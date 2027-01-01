"""Storage repository Protocols for split index.db and vault.db persistence."""

from __future__ import annotations

from typing import Protocol

from winshield.core.models import (
    ActionState,
    AssuranceClass,
    AuditEntry,
    CleanupIntent,
    FileRecord,
    SearchFilter,
    SearchHit,
    VaultItemMeta,
    VaultMeta,
)


class IndexRepoPort(Protocol):
    """Index metadata, FTS5 search, checkpoints, and root tracking repository."""

    def add_root(self, path_key: str, display_path: str, added_at_utc: str) -> None: ...

    def list_roots(self) -> list[tuple[str, str]]: ...

    def remove_root(self, path_key: str) -> None: ...

    def upsert_files_batch(self, records: list[FileRecord]) -> None: ...

    def get_file(self, path_key: str) -> FileRecord | None: ...

    def list_all_files(self) -> list[FileRecord]: ...

    def search_files(self, query: SearchFilter) -> tuple[SearchHit, ...]: ...

    def update_hashes(
        self,
        path_key: str,
        partial_hash: str | None,
        full_hash_blake3: str | None,
        full_hash_sha256: str | None,
    ) -> None: ...

    def purge_file_from_index(self, path_key: str, *, mark_vaulted: bool = True) -> None: ...

    def delete_file_record(self, path_key: str) -> None: ...

    def save_checkpoint(self, root_key: str, last_path_key: str, updated_at_utc: str) -> None: ...

    def get_checkpoint(self, root_key: str) -> str | None: ...

    def clear_checkpoint(self, root_key: str) -> None: ...

    def count_files(self) -> int: ...


class JournalRepoPort(Protocol):
    """Write-ahead cleanup intent journal repository."""

    def insert_pending(self, intent: CleanupIntent) -> None: ...

    def mark_state(
        self,
        action_id: str,
        state: ActionState,
        dest_path: str,
        completed_at_utc: str,
    ) -> None: ...

    def get_action(self, action_id: str) -> CleanupIntent | None: ...

    def list_actions(self, state: ActionState | None = None) -> list[CleanupIntent]: ...

    def list_by_group(self, action_group_id: str) -> list[CleanupIntent]: ...


class VaultRepoPort(Protocol):
    """Isolated vault metadata repository (vault.db)."""

    def get_meta(self) -> VaultMeta | None: ...

    def save_meta(self, meta: VaultMeta) -> None: ...

    def mark_recovery_verified(self, kek_id: str) -> None: ...

    def insert_item(self, item: VaultItemMeta) -> None: ...

    def get_item(self, vault_id: str) -> VaultItemMeta | None: ...

    def list_items(self) -> list[VaultItemMeta]: ...

    def delete_item(self, vault_id: str) -> None: ...


class AuditRepoPort(Protocol):
    """Append-only hash-chained security audit repository."""

    def append_event(
        self,
        timestamp_utc: str,
        event_type: str,
        actor_assurance: AssuranceClass,
        target_ref_hash: str,
        outcome: str,
    ) -> None: ...

    def verify_chain(self) -> bool: ...

    def list_events(self, limit: int = 100) -> list[AuditEntry]: ...
