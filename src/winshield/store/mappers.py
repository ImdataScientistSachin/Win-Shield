"""SQLite row mappers and filter clause builders for index.db."""

from __future__ import annotations

import json
import sqlite3

from winshield.core.models import (
    ActionState,
    ActionType,
    CleanupIntent,
    FileRecord,
    ScanOutcome,
    SearchFilter,
    SearchHit,
    SensitivityLevel,
)
from winshield.index.fts5 import build_trigram_match


def build_filter_clauses(query: SearchFilter) -> tuple[str, list[object]]:
    """Build parameterized SQL WHERE clauses from structured SearchFilter fields."""
    clauses: list[str] = []
    params: list[object] = []
    if query.ext is not None:
        clauses.append("f.ext = ?")
        params.append(query.ext)
    if query.min_size_bytes is not None:
        clauses.append("f.logical_size_bytes >= ?")
        params.append(query.min_size_bytes)
    if query.max_size_bytes is not None:
        clauses.append("f.logical_size_bytes <= ?")
        params.append(query.max_size_bytes)
    if query.sensitivity is not None:
        clauses.append("f.sensitivity_level = ?")
        params.append(query.sensitivity.value)
    if query.vaulted_only:
        clauses.append("f.is_vaulted = 1")
    else:
        clauses.append("f.is_vaulted = 0")
    return " AND ".join(clauses), params


def row_to_file(row: sqlite3.Row) -> FileRecord:
    raw_tags = json.loads(str(row["sensitivity_tags_json"]))
    return FileRecord(
        path_key=str(row["path_key"]),
        display_path=str(row["display_path"]),
        volume_serial=str(row["volume_serial"]),
        file_id=str(row["file_id"]),
        nlink=int(row["nlink"]),
        name=str(row["name"]),
        ext=str(row["ext"]),
        logical_size_bytes=int(row["logical_size_bytes"]),
        allocated_size_bytes=int(row["allocated_size_bytes"]),
        mtime_ns=int(row["mtime_ns"]),
        ctime_ns=int(row["ctime_ns"]),
        partial_hash=str(row["partial_hash"]) if row["partial_hash"] is not None else None,
        full_hash_blake3=(
            str(row["full_hash_blake3"]) if row["full_hash_blake3"] is not None else None
        ),
        full_hash_sha256=(
            str(row["full_hash_sha256"]) if row["full_hash_sha256"] is not None else None
        ),
        scan_outcome=ScanOutcome(str(row["scan_outcome"])),
        is_cloud_placeholder=bool(row["is_cloud_placeholder"]),
        sensitivity_level=SensitivityLevel(str(row["sensitivity_level"])),
        sensitivity_tags=tuple(str(t) for t in raw_tags),
        is_vaulted=bool(row["is_vaulted"]),
        last_indexed_at_utc=str(row["last_indexed_at_utc"]),
    )


def row_to_hit(row: sqlite3.Row, *, score: float) -> SearchHit:
    raw_tags = json.loads(str(row["sensitivity_tags_json"]))
    return SearchHit(
        path_key=str(row["path_key"]),
        display_path=str(row["display_path"]),
        name=str(row["name"]),
        ext=str(row["ext"]),
        logical_size_bytes=int(row["logical_size_bytes"]),
        mtime_ns=int(row["mtime_ns"]),
        sensitivity_level=SensitivityLevel(str(row["sensitivity_level"])),
        sensitivity_tags=tuple(str(t) for t in raw_tags),
        is_cloud_placeholder=bool(row["is_cloud_placeholder"]),
        is_vaulted=bool(row["is_vaulted"]),
        score=score,
        snippet=str(row["redacted_snippet"] or ""),
    )


def row_to_intent(row: sqlite3.Row) -> CleanupIntent:
    return CleanupIntent(
        action_id=str(row["action_id"]),
        action_group_id=str(row["action_group_id"]),
        action_type=ActionType(str(row["action_type"])),
        state=ActionState(str(row["state"])),
        source_path_key=str(row["source_path_key"]),
        source_display_path=str(row["source_display_path"]),
        dest_path=str(row["dest_path"]),
        volume_serial=str(row["volume_serial"]),
        pre_move_blake3=str(row["pre_move_blake3"]),
        size_bytes=int(row["size_bytes"]),
        created_at_utc=str(row["created_at_utc"]),
        completed_at_utc=str(row["completed_at_utc"]),
    )


_UPSERT_FILE_SQL = """
INSERT INTO files (
    path_key, display_path, volume_serial, file_id, nlink, name, ext,
    logical_size_bytes, allocated_size_bytes, mtime_ns, ctime_ns,
    partial_hash, full_hash_blake3, full_hash_sha256,
    scan_outcome, is_cloud_placeholder, sensitivity_level,
    sensitivity_tags_json, is_vaulted, last_indexed_at_utc
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(path_key) DO UPDATE SET
    display_path=excluded.display_path,
    volume_serial=excluded.volume_serial,
    file_id=excluded.file_id,
    nlink=excluded.nlink,
    name=excluded.name,
    ext=excluded.ext,
    logical_size_bytes=excluded.logical_size_bytes,
    allocated_size_bytes=excluded.allocated_size_bytes,
    mtime_ns=excluded.mtime_ns,
    ctime_ns=excluded.ctime_ns,
    partial_hash=CASE
        WHEN excluded.partial_hash IS NOT NULL THEN excluded.partial_hash
        WHEN files.logical_size_bytes = excluded.logical_size_bytes
         AND files.mtime_ns = excluded.mtime_ns
         AND files.volume_serial = excluded.volume_serial
         AND files.file_id = excluded.file_id
        THEN files.partial_hash
        ELSE NULL
    END,
    full_hash_blake3=CASE
        WHEN excluded.full_hash_blake3 IS NOT NULL THEN excluded.full_hash_blake3
        WHEN files.logical_size_bytes = excluded.logical_size_bytes
         AND files.mtime_ns = excluded.mtime_ns
         AND files.volume_serial = excluded.volume_serial
         AND files.file_id = excluded.file_id
        THEN files.full_hash_blake3
        ELSE NULL
    END,
    full_hash_sha256=CASE
        WHEN excluded.full_hash_sha256 IS NOT NULL THEN excluded.full_hash_sha256
        WHEN files.logical_size_bytes = excluded.logical_size_bytes
         AND files.mtime_ns = excluded.mtime_ns
         AND files.volume_serial = excluded.volume_serial
         AND files.file_id = excluded.file_id
        THEN files.full_hash_sha256
        ELSE NULL
    END,
    scan_outcome=excluded.scan_outcome,
    is_cloud_placeholder=excluded.is_cloud_placeholder,
    sensitivity_level=excluded.sensitivity_level,
    sensitivity_tags_json=excluded.sensitivity_tags_json,
    is_vaulted=excluded.is_vaulted,
    last_indexed_at_utc=excluded.last_indexed_at_utc
RETURNING id
"""


def upsert_single_record(conn: sqlite3.Connection, rec: FileRecord) -> None:
    """Upsert one file record and synchronize FTS5 tables by O(log N) integer rowid."""
    tags_json = json.dumps(list(rec.sensitivity_tags))
    fid_row = conn.execute(
        _UPSERT_FILE_SQL,
        (
            rec.path_key,
            rec.display_path,
            rec.volume_serial,
            rec.file_id,
            rec.nlink,
            rec.name,
            rec.ext,
            rec.logical_size_bytes,
            rec.allocated_size_bytes,
            rec.mtime_ns,
            rec.ctime_ns,
            rec.partial_hash,
            rec.full_hash_blake3,
            rec.full_hash_sha256,
            rec.scan_outcome.value,
            int(rec.is_cloud_placeholder),
            rec.sensitivity_level.value,
            tags_json,
            int(rec.is_vaulted),
            rec.last_indexed_at_utc,
        ),
    ).fetchone()
    assert fid_row is not None
    _sync_fts_rows(conn, int(fid_row[0]), rec)


def _sync_fts_rows(conn: sqlite3.Connection, file_rowid: int, rec: FileRecord) -> None:
    conn.execute("DELETE FROM files_fts WHERE rowid = ?", (file_rowid,))
    conn.execute("DELETE FROM files_name_trigram WHERE rowid = ?", (file_rowid,))
    if rec.is_vaulted:
        return
    safe_snippet = (
        ""
        if rec.sensitivity_level in {SensitivityLevel.HIGH, SensitivityLevel.CRITICAL}
        else rec.redacted_snippet
    )
    conn.execute(
        "INSERT INTO files_fts(rowid, path_key, name, display_path, redacted_snippet, tags) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (
            file_rowid,
            rec.path_key,
            rec.name,
            rec.display_path,
            safe_snippet,
            " ".join(rec.sensitivity_tags),
        ),
    )
    parent_seg = rec.display_path.rsplit("\\", 2)
    tri_text = f"{parent_seg[-2]} {rec.name}" if len(parent_seg) >= 2 else rec.name
    conn.execute(
        "INSERT INTO files_name_trigram(rowid, path_key, name) VALUES (?, ?, ?)",
        (file_rowid, rec.path_key, tri_text),
    )


def execute_fts_search(
    conn: sqlite3.Connection,
    fts_expr: str,
    query: SearchFilter,
    where: str,
    params: list[object],
) -> tuple[SearchHit, ...]:
    """Execute rank-optimized FTS5 lexical + trigram fallback search."""
    hits: list[SearchHit] = []
    seen: set[str] = set()
    has_meta = bool(query.ext or query.min_size_bytes or query.max_size_bytes or query.sensitivity)
    if not has_meta and not query.vaulted_only:
        sql = (
            "WITH matched AS ("
            "  SELECT rowid, rank AS rank_score, redacted_snippet "
            "  FROM files_fts WHERE files_fts MATCH ? ORDER BY rank LIMIT ?"
            ") "
            "SELECT f.*, matched.rank_score, matched.redacted_snippet "
            "FROM matched JOIN files f ON f.id = matched.rowid "
            "WHERE f.is_vaulted = 0 ORDER BY matched.rank_score ASC"
        )
        rows = conn.execute(sql, (fts_expr, query.limit)).fetchall()
    else:
        sql = (
            "SELECT f.*, bm25(files_fts) AS rank_score, files_fts.redacted_snippet "
            "FROM files_fts JOIN files f ON f.id = files_fts.rowid "
            f"WHERE files_fts MATCH ? {'AND ' + where if where else ''} "
            "ORDER BY rank_score ASC LIMIT ?"
        )
        rows = conn.execute(sql, (fts_expr, *params, query.limit)).fetchall()

    for row in rows:
        hit = row_to_hit(row, score=-float(row["rank_score"]))
        hits.append(hit)
        seen.add(hit.path_key)

    tri_expr = build_trigram_match(query.text_terms)
    if tri_expr and len(hits) < query.limit:
        rem = query.limit - len(hits)
        tri_sql = (
            "SELECT f.*, '' AS redacted_snippet FROM files_name_trigram t "
            "JOIN files f ON f.id = t.rowid "
            f"WHERE files_name_trigram MATCH ? {'AND ' + where if where else ''} LIMIT ?"
        )
        for row in conn.execute(tri_sql, (tri_expr, *params, rem)).fetchall():
            pk = str(row["path_key"])
            if pk not in seen:
                hits.append(row_to_hit(row, score=0.5))
                seen.add(pk)
    return tuple(hits)
