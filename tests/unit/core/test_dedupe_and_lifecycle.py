"""Unit tests for hard-link-safe deduplication and lifecycle rationales."""

from __future__ import annotations

from tests.fakes.fake_filesystem import FakeFileSystem, FakePathPolicy
from tests.fakes.fake_system import FakeClock
from winshield.core.dedupe import DedupeService
from winshield.core.lifecycle import LifecycleConfig, LifecycleService
from winshield.core.models import (
    ActionState,
    CleanupIntent,
    FileRecord,
    ScanOutcome,
    SearchFilter,
    SearchHit,
    SensitivityLevel,
)


class _InMemoryIndex:
    def __init__(self) -> None:
        self.rows: dict[str, FileRecord] = {}
        self.hash_updates: int = 0
        self.purged: list[str] = []

    def add_root(self, path_key: str, display_path: str, added_at_utc: str) -> None:
        pass

    def list_roots(self) -> list[tuple[str, str]]:
        return []

    def remove_root(self, path_key: str) -> None:
        pass

    def upsert_files_batch(self, records: list[FileRecord]) -> None:
        for r in records:
            self.rows[r.path_key] = r

    def get_file(self, path_key: str) -> FileRecord | None:
        return self.rows.get(path_key)

    def list_all_files(self) -> list[FileRecord]:
        return list(self.rows.values())

    def search_files(self, query: SearchFilter) -> tuple[SearchHit, ...]:
        return ()

    def update_hashes(
        self,
        path_key: str,
        partial_hash: str | None,
        full_hash_blake3: str | None,
        full_hash_sha256: str | None,
    ) -> None:
        self.hash_updates += 1
        rec = self.rows[path_key]
        self.rows[path_key] = FileRecord(
            path_key=rec.path_key,
            display_path=rec.display_path,
            volume_serial=rec.volume_serial,
            file_id=rec.file_id,
            nlink=rec.nlink,
            name=rec.name,
            ext=rec.ext,
            logical_size_bytes=rec.logical_size_bytes,
            allocated_size_bytes=rec.allocated_size_bytes,
            mtime_ns=rec.mtime_ns,
            ctime_ns=rec.ctime_ns,
            partial_hash=partial_hash or rec.partial_hash,
            full_hash_blake3=full_hash_blake3 or rec.full_hash_blake3,
            full_hash_sha256=full_hash_sha256 or rec.full_hash_sha256,
            scan_outcome=rec.scan_outcome,
            is_cloud_placeholder=rec.is_cloud_placeholder,
            sensitivity_level=rec.sensitivity_level,
            sensitivity_tags=rec.sensitivity_tags,
            is_vaulted=rec.is_vaulted,
            last_indexed_at_utc=rec.last_indexed_at_utc,
            redacted_snippet=rec.redacted_snippet,
        )

    def purge_file_from_index(self, path_key: str, *, mark_vaulted: bool = True) -> None:
        self.purged.append(path_key)

    def delete_file_record(self, path_key: str) -> None:
        self.rows.pop(path_key, None)

    def save_checkpoint(self, root_key: str, last_path_key: str, updated_at_utc: str) -> None:
        pass

    def get_checkpoint(self, root_key: str) -> str | None:
        return None

    def clear_checkpoint(self, root_key: str) -> None:
        pass

    def count_files(self) -> int:
        return len(self.rows)

    def insert_pending(self, intent: CleanupIntent) -> None:
        pass

    def mark_state(
        self, action_id: str, state: ActionState, dest_path: str, completed_at_utc: str
    ) -> None:
        pass

    def get_action(self, action_id: str) -> CleanupIntent | None:
        return None

    def list_actions(self, state: ActionState | None = None) -> list[CleanupIntent]:
        return []

    def list_by_group(self, action_group_id: str) -> list[CleanupIntent]:
        return []


def test_dedupe_collapses_hard_links_and_detects_real_duplicates() -> None:
    policy = FakePathPolicy()
    fs = FakeFileSystem(policy)
    idx = _InMemoryIndex()

    # Two hard links pointing to same (volume, file_id) must NOT count as duplicates.
    p_hl1 = "D:\\Work\\notes.txt"
    p_hl2 = "D:\\Work\\notes_link.txt"
    fs.add_file(p_hl1, b"hardlinked-bytes", volume_serial="0001", file_id="00aa", nlink=2)
    fs.add_file(p_hl2, b"hardlinked-bytes", volume_serial="0001", file_id="00aa", nlink=2)

    # Real duplicate pair (distinct file_id): one in Documents, one in Downloads.
    p_doc = "D:\\Documents\\installer_copy.zip"
    p_dl = "D:\\Downloads\\installer_copy.zip"
    fs.add_file(p_doc, b"real-duplicate-zip-payload", volume_serial="0001", file_id="00b1")
    fs.add_file(p_dl, b"real-duplicate-zip-payload", volume_serial="0001", file_id="00b2")

    # Different content with same length must be rejected by Stage 2/3.
    p_diff = "D:\\Documents\\different.zip"
    fs.add_file(p_diff, b"real-duplicate-zip-payloaa", volume_serial="0001", file_id="00b3")

    for path_str in (p_hl1, p_hl2, p_doc, p_dl, p_diff):
        norm = policy.normalize(path_str)
        entry = fs.inspect_entry(norm)
        idx.upsert_files_batch(
            [
                FileRecord(
                    path_key=norm.path_key,
                    display_path=norm.display_path,
                    volume_serial=entry.identity.volume_serial,
                    file_id=entry.identity.file_id,
                    nlink=entry.identity.nlink,
                    name=entry.name,
                    ext=entry.ext,
                    logical_size_bytes=entry.logical_size_bytes,
                    allocated_size_bytes=entry.allocated_size_bytes,
                    mtime_ns=entry.mtime_ns,
                    ctime_ns=entry.ctime_ns,
                )
            ]
        )

    svc = DedupeService(policy, fs, idx)
    groups = svc.find_duplicates()
    assert len(groups) == 1
    assert groups[0].reclaimable_bytes == len(b"real-duplicate-zip-payload")
    keeps = [c for c in groups[0].candidates if c.recommended_keep]
    assert len(keeps) == 1
    assert keeps[0].display_path == p_doc

    # Second run reuses persisted hashes with zero additional hash updates.
    prev_updates = idx.hash_updates
    groups_cached = svc.find_duplicates()
    assert len(groups_cached) == 1
    assert idx.hash_updates == prev_updates


def test_lifecycle_rationales_and_sensitivity_protection() -> None:
    clock = FakeClock(start_epoch=1_700_000_000.0)
    old_mtime = int((1_700_000_000.0 - 100 * 86_400) * 1_000_000_000)
    cfg = LifecycleConfig(stale_download_days=60, dormant_large_days=90, dormant_large_bytes=10_000)
    svc = LifecycleService(clock, cfg)

    records = [
        FileRecord(
            path_key="d:\\downloads\\setup.exe",
            display_path="D:\\Downloads\\setup.exe",
            volume_serial="0001",
            file_id="0001",
            nlink=1,
            name="setup.exe",
            ext=".exe",
            logical_size_bytes=5000,
            allocated_size_bytes=5000,
            mtime_ns=old_mtime,
            ctime_ns=old_mtime,
        ),
        FileRecord(
            path_key="d:\\archives\\big_backup.dat",
            display_path="D:\\Archives\\big_backup.dat",
            volume_serial="0001",
            file_id="0002",
            nlink=1,
            name="big_backup.dat",
            ext=".dat",
            logical_size_bytes=20_000,
            allocated_size_bytes=20_000,
            mtime_ns=old_mtime,
            ctime_ns=old_mtime,
            sensitivity_level=SensitivityLevel.CRITICAL,
        ),
        FileRecord(
            path_key="d:\\temp\\scratch.tmp",
            display_path="D:\\Temp\\scratch.tmp",
            volume_serial="0001",
            file_id="0003",
            nlink=1,
            name="scratch.tmp",
            ext=".tmp",
            logical_size_bytes=200,
            allocated_size_bytes=200,
            mtime_ns=old_mtime,
            ctime_ns=old_mtime,
            scan_outcome=ScanOutcome.OK,
        ),
    ]
    cands = svc.find_candidates(records)
    assert len(cands) == 3
    by_rule = {c.rule_id: c for c in cands}
    assert by_rule["STALE_DOWNLOAD_ARCHIVE"].risk_level == "low"
    assert "Downloads" in by_rule["STALE_DOWNLOAD_ARCHIVE"].rationale
    assert by_rule["LARGE_DORMANT_FILE"].risk_level == "high"
    assert by_rule["TEMP_OR_LOG_BLOAT"].risk_level == "low"
