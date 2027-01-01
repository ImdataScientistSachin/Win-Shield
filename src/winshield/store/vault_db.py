"""Isolated vault metadata and tamper-evident audit database (vault.db, synchronous=FULL)."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

from winshield.core.errors import VaultIntegrityError
from winshield.core.models import (
    AssuranceClass,
    AuditEntry,
    SensitivityLevel,
    VaultItemMeta,
    VaultMeta,
)
from winshield.store.migrations import apply_migrations
from winshield.store.writer_queue import SingleWriterSqlite

_VAULT_DDL_V1 = """
CREATE TABLE IF NOT EXISTS vault_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    kek_id TEXT NOT NULL,
    kdf_algo TEXT NOT NULL,
    kdf_params_json TEXT NOT NULL,
    kdf_salt_b64 TEXT NOT NULL,
    dpapi_wrapped_kek_b64 TEXT NOT NULL,
    passphrase_nonce_b64 TEXT NOT NULL,
    recovery_wrapped_kek_b64 TEXT NOT NULL,
    recovery_nonce_b64 TEXT NOT NULL,
    recovery_verified INTEGER NOT NULL DEFAULT 0,
    pin_hash_b64 TEXT,
    created_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vault_items (
    vault_id TEXT PRIMARY KEY,
    kek_id TEXT NOT NULL,
    original_path_key TEXT NOT NULL,
    original_display_path TEXT NOT NULL,
    original_name TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256_plain TEXT NOT NULL,
    content_nonce_b64 TEXT NOT NULL,
    dek_wrap_nonce_b64 TEXT NOT NULL,
    wrapped_dek_b64 TEXT NOT NULL,
    metadata_mac_b64 TEXT NOT NULL,
    format_version INTEGER NOT NULL,
    sensitivity_level TEXT NOT NULL,
    locked_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor_assurance TEXT NOT NULL,
    target_ref_hash TEXT NOT NULL,
    outcome TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    row_hash TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
"""

_GENESIS_HASH = "0" * 64


def _compute_audit_row_hash(
    prev_hash: str,
    fields: tuple[str, str, str, str, str],
) -> str:
    timestamp_utc, event_type, actor_assurance, target_ref_hash, outcome = fields
    payload = (
        f"{prev_hash}|{timestamp_utc}|{event_type}|{actor_assurance}|{target_ref_hash}|{outcome}"
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class SqliteVaultStore:
    """Separate vault.db manager enforcing synchronous=FULL and hash-chained audit logs."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        writer: SingleWriterSqlite | None = None
        try:
            writer = SingleWriterSqlite(db_path, default_synchronous="FULL")
            if not writer.quick_check():
                raise VaultIntegrityError(
                    code="VAULT_DB_CORRUPT",
                    message=f"Vault metadata database failed integrity check at '{db_path}'.",
                    remediation="Restore vault.db from backup before unlocking.",
                )
            writer.write(lambda c: apply_migrations(c, [(1, _VAULT_DDL_V1)]))
        except VaultIntegrityError:
            if writer is not None:
                writer.close()
            raise
        except (sqlite3.DatabaseError, RuntimeError) as exc:
            if writer is not None:
                writer.close()
            raise VaultIntegrityError(
                code="VAULT_DB_CORRUPT",
                message=f"Unable to open Vault metadata database '{db_path}'.",
                remediation="Restore vault.db from backup or verify disk health.",
            ) from exc
        self._writer = writer
        self._cached_chain_valid: bool | None = None

    def close(self) -> None:
        self._writer.close()

    def quick_check(self) -> bool:
        return self._writer.quick_check()

    def get_meta(self) -> VaultMeta | None:
        def _op(conn: sqlite3.Connection) -> VaultMeta | None:
            row = conn.execute("SELECT * FROM vault_meta WHERE id = 1").fetchone()
            return _row_to_meta(row) if row is not None else None

        return self._writer.read(_op)

    def save_meta(self, meta: VaultMeta) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO vault_meta (
                    id, kek_id, kdf_algo, kdf_params_json, kdf_salt_b64,
                    dpapi_wrapped_kek_b64, passphrase_nonce_b64,
                    recovery_wrapped_kek_b64, recovery_nonce_b64,
                    recovery_verified, pin_hash_b64, created_at_utc
                ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    kek_id=excluded.kek_id,
                    kdf_algo=excluded.kdf_algo,
                    kdf_params_json=excluded.kdf_params_json,
                    kdf_salt_b64=excluded.kdf_salt_b64,
                    dpapi_wrapped_kek_b64=excluded.dpapi_wrapped_kek_b64,
                    passphrase_nonce_b64=excluded.passphrase_nonce_b64,
                    recovery_wrapped_kek_b64=excluded.recovery_wrapped_kek_b64,
                    recovery_nonce_b64=excluded.recovery_nonce_b64,
                    recovery_verified=excluded.recovery_verified,
                    pin_hash_b64=excluded.pin_hash_b64
                """,
                (
                    meta.kek_id,
                    meta.kdf_algo,
                    meta.kdf_params_json,
                    meta.kdf_salt_b64,
                    meta.dpapi_wrapped_kek_b64,
                    meta.passphrase_nonce_b64,
                    meta.recovery_wrapped_kek_b64,
                    meta.recovery_nonce_b64,
                    int(meta.recovery_verified),
                    meta.pin_hash_b64,
                    meta.created_at_utc,
                ),
            )

        self._writer.write(_op, sync_full=True)

    def mark_recovery_verified(self, kek_id: str) -> None:
        self._writer.write(
            lambda c: c.execute(
                "UPDATE vault_meta SET recovery_verified = 1 WHERE id = 1 AND kek_id = ?",
                (kek_id,),
            ),
            sync_full=True,
        )

    def insert_item(self, item: VaultItemMeta) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO vault_items (
                    vault_id, kek_id, original_path_key, original_display_path, original_name,
                    size_bytes, sha256_plain, content_nonce_b64, dek_wrap_nonce_b64,
                    wrapped_dek_b64, metadata_mac_b64, format_version,
                    sensitivity_level, locked_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.vault_id,
                    item.kek_id,
                    item.original_path_key,
                    item.original_display_path,
                    item.original_name,
                    item.size_bytes,
                    item.sha256_plain,
                    item.content_nonce_b64,
                    item.dek_wrap_nonce_b64,
                    item.wrapped_dek_b64,
                    item.metadata_mac_b64,
                    item.format_version,
                    item.sensitivity_level.value,
                    item.locked_at_utc,
                ),
            )

        self._writer.write(_op, sync_full=True)

    def get_item(self, vault_id: str) -> VaultItemMeta | None:
        def _op(conn: sqlite3.Connection) -> VaultItemMeta | None:
            row = conn.execute(
                "SELECT * FROM vault_items WHERE vault_id = ?", (vault_id,)
            ).fetchone()
            return _row_to_item(row) if row is not None else None

        return self._writer.read(_op)

    def list_items(self) -> list[VaultItemMeta]:
        def _op(conn: sqlite3.Connection) -> list[VaultItemMeta]:
            rows = conn.execute("SELECT * FROM vault_items ORDER BY locked_at_utc DESC").fetchall()
            return [_row_to_item(r) for r in rows]

        return self._writer.read(_op)

    def count_items(self) -> int:
        return self._writer.read(
            lambda c: int(c.execute("SELECT COUNT(*) FROM vault_items").fetchone()[0])
        )

    def delete_item(self, vault_id: str) -> None:
        self._writer.write(
            lambda c: c.execute("DELETE FROM vault_items WHERE vault_id = ?", (vault_id,)),
            sync_full=True,
        )

    def append_event(
        self,
        timestamp_utc: str,
        event_type: str,
        actor_assurance: AssuranceClass,
        target_ref_hash: str,
        outcome: str,
    ) -> None:
        def _op(conn: sqlite3.Connection) -> None:
            last = conn.execute(
                "SELECT row_hash FROM audit_log ORDER BY seq_id DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last["row_hash"]) if last is not None else _GENESIS_HASH
            row_hash = _compute_audit_row_hash(
                prev_hash,
                (timestamp_utc, event_type, actor_assurance.value, target_ref_hash, outcome),
            )
            conn.execute(
                """
                INSERT INTO audit_log (
                    timestamp_utc, event_type, actor_assurance,
                    target_ref_hash, outcome, prev_hash, row_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp_utc,
                    event_type,
                    actor_assurance.value,
                    target_ref_hash,
                    outcome,
                    prev_hash,
                    row_hash,
                ),
            )

        self._writer.write(_op, sync_full=True)
        self._cached_chain_valid = None

    def is_chain_valid_cached(self) -> bool:
        if self._cached_chain_valid is None:
            self._cached_chain_valid = self.verify_chain()
        return self._cached_chain_valid

    def verify_chain(self) -> bool:
        def _op(conn: sqlite3.Connection) -> bool:
            rows = conn.execute("SELECT * FROM audit_log ORDER BY seq_id ASC").fetchall()
            expected_prev = _GENESIS_HASH
            for row in rows:
                if str(row["prev_hash"]) != expected_prev:
                    return False
                calc = _compute_audit_row_hash(
                    expected_prev,
                    (
                        str(row["timestamp_utc"]),
                        str(row["event_type"]),
                        str(row["actor_assurance"]),
                        str(row["target_ref_hash"]),
                        str(row["outcome"]),
                    ),
                )
                if calc != str(row["row_hash"]):
                    return False
                expected_prev = calc
            return True

        valid = self._writer.read(_op)
        self._cached_chain_valid = valid
        return valid

    def list_events(self, limit: int = 100) -> list[AuditEntry]:
        def _op(conn: sqlite3.Connection) -> list[AuditEntry]:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY seq_id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [_row_to_audit(r) for r in rows]

        return self._writer.read(_op)


def _row_to_meta(row: sqlite3.Row) -> VaultMeta:
    return VaultMeta(
        kek_id=str(row["kek_id"]),
        kdf_algo=str(row["kdf_algo"]),
        kdf_params_json=str(row["kdf_params_json"]),
        kdf_salt_b64=str(row["kdf_salt_b64"]),
        dpapi_wrapped_kek_b64=str(row["dpapi_wrapped_kek_b64"]),
        passphrase_nonce_b64=str(row["passphrase_nonce_b64"]),
        recovery_wrapped_kek_b64=str(row["recovery_wrapped_kek_b64"]),
        recovery_nonce_b64=str(row["recovery_nonce_b64"]),
        recovery_verified=bool(row["recovery_verified"]),
        pin_hash_b64=str(row["pin_hash_b64"]) if row["pin_hash_b64"] is not None else None,
        created_at_utc=str(row["created_at_utc"]),
    )


def _row_to_item(row: sqlite3.Row) -> VaultItemMeta:
    return VaultItemMeta(
        vault_id=str(row["vault_id"]),
        kek_id=str(row["kek_id"]),
        original_path_key=str(row["original_path_key"]),
        original_display_path=str(row["original_display_path"]),
        original_name=str(row["original_name"]),
        size_bytes=int(row["size_bytes"]),
        sha256_plain=str(row["sha256_plain"]),
        content_nonce_b64=str(row["content_nonce_b64"]),
        dek_wrap_nonce_b64=str(row["dek_wrap_nonce_b64"]),
        wrapped_dek_b64=str(row["wrapped_dek_b64"]),
        metadata_mac_b64=str(row["metadata_mac_b64"]),
        format_version=int(row["format_version"]),
        sensitivity_level=SensitivityLevel(str(row["sensitivity_level"])),
        locked_at_utc=str(row["locked_at_utc"]),
    )


def _row_to_audit(row: sqlite3.Row) -> AuditEntry:
    return AuditEntry(
        seq_id=int(row["seq_id"]),
        timestamp_utc=str(row["timestamp_utc"]),
        event_type=str(row["event_type"]),
        actor_assurance=AssuranceClass(str(row["actor_assurance"])),
        target_ref_hash=str(row["target_ref_hash"]),
        outcome=str(row["outcome"]),
        prev_hash=str(row["prev_hash"]),
        row_hash=str(row["row_hash"]),
    )
