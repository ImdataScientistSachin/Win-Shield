"""Isolated search index and cleanup journal database (index.db)."""

from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path

from winshield.core.models import (
    ActionState,
    CleanupIntent,
    FileRecord,
    SearchFilter,
    SearchHit,
)
from winshield.index.fts5 import build_fts_match
from winshield.store.index_schema import INDEX_DDL_V1, INDEX_DDL_V2
from winshield.store.mappers import (
    build_filter_clauses,
    execute_fts_search,
    row_to_file,
    row_to_hit,
    row_to_intent,
    upsert_single_record,
)
from winshield.store.migrations import apply_migrations
from winshield.store.storage_breakdown import query_storage_breakdown
from winshield.store.writer_queue import SingleWriterSqlite


class SqliteIndexStore:
    """Manages index.db with automatic corruption rebuild and zero vault dependency."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self.rebuilt_from_corruption = False
        self._writer = self._open_or_rebuild(db_path)

    def _open_or_rebuild(self, db_path: Path) -> SingleWriterSqlite:
        if db_path.exists():
            candidate: SingleWriterSqlite | None = None
            try:
                candidate = SingleWriterSqlite(db_path, default_synchronous="NORMAL")
                if candidate.quick_check():
                    candidate.write(
                        lambda c: apply_migrations(c, [(1, INDEX_DDL_V1), (2, INDEX_DDL_V2)])
                    )
                    return candidate
                candidate.close()
            except (sqlite3.DatabaseError, RuntimeError):
                if candidate is not None:
                    candidate.close()
            corrupt_dest = db_path.with_name(f"{db_path.name}.corrupt.{time.time_ns()}")
            os.replace(db_path, corrupt_dest)
            for suffix in ("-wal", "-shm"):
                side = Path(str(db_path) + suffix)
                if side.exists():
                    side.unlink()
            self.rebuilt_from_corruption = True

        writer = SingleWriterSqlite(db_path, default_synchronous="NORMAL")
        writer.write(lambda c: apply_migrations(c, [(1, INDEX_DDL_V1), (2, INDEX_DDL_V2)]))
        return writer

    def close(self) -> None:
        self._writer.close()

    def add_root(self, path_key: str, display_path: str, added_at_utc: str) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO roots(path_key, display_path, added_at_utc) VALUES (?, ?, ?)
                ON CONFLICT(path_key) DO UPDATE SET display_path=excluded.display_path
                """,
                (path_key, display_path, added_at_utc),
            )

        self._writer.write(_op)

    def list_roots(self) -> list[tuple[str, str]]:
        def _op(conn: sqlite3.Connection) -> list[tuple[str, str]]:
            rows = conn.execute(
                "SELECT path_key, display_path FROM roots ORDER BY added_at_utc ASC"
            ).fetchall()
            return [(str(r["path_key"]), str(r["display_path"])) for r in rows]

        return self._writer.read(_op)

    def remove_root(self, path_key: str) -> None:
        self._writer.write(lambda c: c.execute("DELETE FROM roots WHERE path_key = ?", (path_key,)))

    def add_exclusion(self, rule_id: str, kind: str, pattern: str, created_at_utc: str) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO user_exclusions(rule_id, kind, pattern, created_at_utc)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(kind, pattern) DO NOTHING
                """,
                (rule_id, kind, pattern, created_at_utc),
            )

        self._writer.write(_op)

    def list_exclusions(self) -> list[dict[str, str]]:
        def _op(conn: sqlite3.Connection) -> list[dict[str, str]]:
            rows = conn.execute(
                "SELECT rule_id, kind, pattern, created_at_utc "
                "FROM user_exclusions ORDER BY created_at_utc ASC"
            ).fetchall()
            return [
                {
                    "rule_id": str(r["rule_id"]),
                    "kind": str(r["kind"]),
                    "pattern": str(r["pattern"]),
                    "created_at_utc": str(r["created_at_utc"]),
                }
                for r in rows
            ]

        return self._writer.read(_op)

    def remove_exclusion(self, rule_id: str) -> bool:
        def _op(conn: sqlite3.Connection) -> bool:
            cur = conn.execute("DELETE FROM user_exclusions WHERE rule_id = ?", (rule_id,))
            return cur.rowcount > 0

        return self._writer.write(_op)

    def upsert_files_batch(self, records: list[FileRecord]) -> None:
        if not records:
            return

        def _op(conn: sqlite3.Connection) -> None:
            for rec in records:
                upsert_single_record(conn, rec)

        self._writer.write(_op)

    def get_file(self, path_key: str) -> FileRecord | None:
        def _op(conn: sqlite3.Connection) -> FileRecord | None:
            row = conn.execute("SELECT * FROM files WHERE path_key = ?", (path_key,)).fetchone()
            return row_to_file(row) if row is not None else None

        return self._writer.read(_op)

    def list_all_files(self) -> list[FileRecord]:
        def _op(conn: sqlite3.Connection) -> list[FileRecord]:
            rows = conn.execute("SELECT * FROM files ORDER BY path_key ASC").fetchall()
            return [row_to_file(r) for r in rows]

        return self._writer.read(_op)

    def update_hashes(
        self,
        path_key: str,
        partial_hash: str | None,
        full_hash_blake3: str | None,
        full_hash_sha256: str | None,
    ) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                UPDATE files SET
                    partial_hash = COALESCE(?, partial_hash),
                    full_hash_blake3 = COALESCE(?, full_hash_blake3),
                    full_hash_sha256 = COALESCE(?, full_hash_sha256)
                WHERE path_key = ?
                """,
                (partial_hash, full_hash_blake3, full_hash_sha256, path_key),
            )

        self._writer.write(_op)

    def purge_file_from_index(self, path_key: str, *, mark_vaulted: bool = True) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            row = conn.execute("SELECT id FROM files WHERE path_key = ?", (path_key,)).fetchone()
            if row is not None:
                fid = int(row[0])
                conn.execute("DELETE FROM files_fts WHERE rowid = ?", (fid,))
                conn.execute("DELETE FROM files_name_trigram WHERE rowid = ?", (fid,))
            if mark_vaulted:
                conn.execute("UPDATE files SET is_vaulted = 1 WHERE path_key = ?", (path_key,))

        self._writer.write(_op, sync_full=True)

    def delete_file_record(self, path_key: str) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            row = conn.execute("SELECT id FROM files WHERE path_key = ?", (path_key,)).fetchone()
            if row is not None:
                fid = int(row[0])
                conn.execute("DELETE FROM files_fts WHERE rowid = ?", (fid,))
                conn.execute("DELETE FROM files_name_trigram WHERE rowid = ?", (fid,))
                conn.execute("DELETE FROM files WHERE id = ?", (fid,))

        self._writer.write(_op)

    def save_checkpoint(self, root_key: str, last_path_key: str, updated_at_utc: str) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO scan_checkpoints(root_key, last_completed_path_key, updated_at_utc)
                VALUES (?, ?, ?)
                ON CONFLICT(root_key) DO UPDATE SET
                    last_completed_path_key=excluded.last_completed_path_key,
                    updated_at_utc=excluded.updated_at_utc
                """,
                (root_key, last_path_key, updated_at_utc),
            )

        self._writer.write(_op)

    def get_checkpoint(self, root_key: str) -> str | None:
        def _op(conn: sqlite3.Connection) -> str | None:
            row = conn.execute(
                "SELECT last_completed_path_key FROM scan_checkpoints WHERE root_key = ?",
                (root_key,),
            ).fetchone()
            return str(row[0]) if row is not None else None

        return self._writer.read(_op)

    def clear_checkpoint(self, root_key: str) -> None:
        self._writer.write(
            lambda c: c.execute("DELETE FROM scan_checkpoints WHERE root_key = ?", (root_key,))
        )

    def count_files(self) -> int:
        return self._writer.read(
            lambda c: int(
                c.execute("SELECT COUNT(*) FROM files WHERE is_vaulted = 0").fetchone()[0]
            )
        )

    def get_index_stats(self) -> dict[str, int]:
        """Aggregate live corpus, sensitivity, cloud placeholder, and quarantine telemetry."""

        def _op(conn: sqlite3.Connection) -> dict[str, int]:
            row = conn.execute(
                """
                SELECT
                    COALESCE(SUM(CASE WHEN is_vaulted = 0 THEN 1 ELSE 0 END), 0) AS live_files,
                    COALESCE(SUM(CASE WHEN is_vaulted = 0 THEN logical_size_bytes ELSE 0 END), 0)
                        AS live_bytes,
                    COALESCE(SUM(CASE WHEN is_cloud_placeholder = 1 THEN 1 ELSE 0 END), 0)
                        AS cloud_count,
                    COALESCE(SUM(CASE WHEN is_vaulted = 1 THEN 1 ELSE 0 END), 0) AS vaulted_stubs,
                    COALESCE(
                        SUM(CASE WHEN is_vaulted = 0 AND sensitivity_level = 'CRITICAL'
                            THEN 1 ELSE 0 END), 0
                    ) AS critical_count,
                    COALESCE(
                        SUM(CASE WHEN is_vaulted = 0 AND sensitivity_level = 'HIGH'
                            THEN 1 ELSE 0 END), 0
                    ) AS high_count,
                    COALESCE(
                        SUM(CASE WHEN is_vaulted = 0 AND sensitivity_level = 'MEDIUM'
                            THEN 1 ELSE 0 END), 0
                    ) AS medium_count
                FROM files
                """
            ).fetchone()
            q_row = conn.execute(
                """
                SELECT COUNT(*), COALESCE(SUM(size_bytes), 0)
                FROM cleanup_journal
                WHERE action_type = 'quarantine' AND state = 'done'
                """
            ).fetchone()
            return {
                "live_files": int(row["live_files"]),
                "live_bytes": int(row["live_bytes"]),
                "cloud_placeholders": int(row["cloud_count"]),
                "vaulted_stubs": int(row["vaulted_stubs"]),
                "critical_count": int(row["critical_count"]),
                "high_count": int(row["high_count"]),
                "medium_count": int(row["medium_count"]),
                "quarantined_count": int(q_row[0]),
                "quarantined_bytes": int(q_row[1]),
            }

        return self._writer.read(_op)

    def get_storage_breakdown(self) -> dict[str, object]:
        """Return hierarchical folder/category byte and file count breakdown (<5 ms)."""
        return self._writer.read(query_storage_breakdown)

    def search_files(self, query: SearchFilter) -> tuple[SearchHit, ...]:
        def _op(conn: sqlite3.Connection) -> tuple[SearchHit, ...]:
            where, params = build_filter_clauses(query)
            if query.text_terms:
                fts_expr = build_fts_match(query.text_terms)
                if not fts_expr:
                    return ()
                return execute_fts_search(conn, fts_expr, query, where, params)
            sql = (
                "SELECT f.*, '' AS redacted_snippet FROM files f "
                f"{'WHERE ' + where if where else ''} ORDER BY f.mtime_ns DESC LIMIT ?"
            )
            rows = conn.execute(sql, (*params, query.limit)).fetchall()
            return tuple(row_to_hit(r, score=1.0) for r in rows)

        return self._writer.read(_op)

    def insert_pending(self, intent: CleanupIntent) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO cleanup_journal (
                    action_id, action_group_id, action_type, state,
                    source_path_key, source_display_path, dest_path,
                    volume_serial, pre_move_blake3, size_bytes,
                    created_at_utc, completed_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    intent.action_id,
                    intent.action_group_id,
                    intent.action_type.value,
                    intent.state.value,
                    intent.source_path_key,
                    intent.source_display_path,
                    intent.dest_path,
                    intent.volume_serial,
                    intent.pre_move_blake3,
                    intent.size_bytes,
                    intent.created_at_utc,
                    intent.completed_at_utc,
                ),
            )

        self._writer.write(_op, sync_full=True)

    def mark_state(
        self,
        action_id: str,
        state: ActionState,
        dest_path: str,
        completed_at_utc: str,
    ) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                UPDATE cleanup_journal
                SET state = ?, dest_path = ?, completed_at_utc = ?
                WHERE action_id = ?
                """,
                (state.value, dest_path, completed_at_utc, action_id),
            )

        self._writer.write(_op, sync_full=True)

    def get_action(self, action_id: str) -> CleanupIntent | None:
        def _op(conn: sqlite3.Connection) -> CleanupIntent | None:
            row = conn.execute(
                "SELECT * FROM cleanup_journal WHERE action_id = ?", (action_id,)
            ).fetchone()
            return row_to_intent(row) if row is not None else None

        return self._writer.read(_op)

    def list_actions(self, state: ActionState | None = None) -> list[CleanupIntent]:
        def _op(conn: sqlite3.Connection) -> list[CleanupIntent]:
            if state is None:
                rows = conn.execute(
                    "SELECT * FROM cleanup_journal ORDER BY created_at_utc DESC"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM cleanup_journal WHERE state = ? ORDER BY created_at_utc DESC",
                    (state.value,),
                ).fetchall()
            return [row_to_intent(r) for r in rows]

        return self._writer.read(_op)

    def list_by_group(self, action_group_id: str) -> list[CleanupIntent]:
        def _op(conn: sqlite3.Connection) -> list[CleanupIntent]:
            rows = conn.execute(
                "SELECT * FROM cleanup_journal "
                "WHERE action_group_id = ? ORDER BY created_at_utc ASC",
                (action_group_id,),
            ).fetchall()
            return [row_to_intent(r) for r in rows]

        return self._writer.read(_op)
