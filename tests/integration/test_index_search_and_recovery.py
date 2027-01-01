"""Integration tests for FTS5 search, secret isolation, concurrency, and DB recovery."""

from __future__ import annotations

import concurrent.futures
import sqlite3
from pathlib import Path

from winshield.core.models import SensitivityLevel
from winshield.core.search import SearchService
from winshield.index.scanner import IncrementalScanner, ScanOptions
from winshield.platform.paths import WindowsPathPolicy
from winshield.platform.win32_fs import SystemClock, WindowsFileSystem
from winshield.store.index_db import SqliteIndexStore


def test_fts5_prefix_trigram_and_zero_secret_leakage(tmp_path: Path) -> None:
    data_dir = tmp_path / "winshield_data"
    root = tmp_path / "docs"
    root.mkdir()
    (root / "quarterly_report.txt").write_text(
        "Annual revenue summary and budget.", encoding="utf-8"
    )
    (root / "passwords.txt").write_text("Reminder to rotate router settings.", encoding="utf-8")
    (root / ".env").write_text("AWS_SECRET_ACCESS_KEY=SuperSecretValue123456789", encoding="utf-8")
    (root / "leak_check.txt").write_text(
        "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
        encoding="utf-8",
    )

    policy = WindowsPathPolicy(data_dir)
    fs = WindowsFileSystem(policy)
    store = SqliteIndexStore(data_dir / "index.db")
    try:
        scanner = IncrementalScanner(policy, fs, store, SystemClock())
        prog = scanner.scan_roots([policy.normalize(str(root))], ScanOptions(batch_size=2))
        assert prog.files_seen == 4
        assert prog.files_updated == 4

        svc = SearchService(store)
        # Prefix match on 'rep' matches quarterly_report.txt
        prefix_hits = svc.search("rep")
        assert any(h.name == "quarterly_report.txt" for h in prefix_hits)

        # Substring fallback via filename trigram matches 'passwords.txt' for 'asswor'
        sub_hits = svc.search("asswor")
        assert any(h.name == "passwords.txt" for h in sub_hits)

        # Rule N3 invariant: zero plaintext secrets anywhere in files_fts
        with sqlite3.connect(data_dir / "index.db") as con:
            secret_rows = con.execute(
                "SELECT COUNT(*) FROM files_fts WHERE redacted_snippet LIKE '%PRIVATE KEY%' "
                "OR redacted_snippet LIKE '%SuperSecretValue%'"
            ).fetchone()[0]
        assert secret_rows == 0

        # Filename search for .env still works (metadata-only)
        env_hits = svc.search("sensitive:critical")
        assert len(env_hits) == 2

        # Purge on vault lock removes FTS entries immediately
        leak_key = policy.normalize(str(root / "leak_check.txt")).path_key
        store.purge_file_from_index(leak_key, mark_vaulted=True)
        vaulted = svc.search("vaulted:true")
        assert len(vaulted) == 1
        assert vaulted[0].name == "leak_check.txt"
        assert store.get_file(leak_key) is not None
        assert store.get_file(leak_key).sensitivity_level == SensitivityLevel.CRITICAL  # type: ignore[union-attr]
    finally:
        store.close()


def test_corrupt_index_rebuilds_without_touching_vault_and_concurrent_readers(
    tmp_path: Path,
) -> None:
    data_dir = tmp_path / "winshield_data"
    data_dir.mkdir()
    vault_sentinel = data_dir / "vault.db"
    vault_sentinel.write_bytes(b"VAULT_SENTINEL_BYTES")

    idx_path = data_dir / "index.db"
    idx_path.write_bytes(b"not-a-valid-sqlite-database-file-0000")

    store = SqliteIndexStore(idx_path)
    try:
        assert store.rebuilt_from_corruption is True
        assert vault_sentinel.read_bytes() == b"VAULT_SENTINEL_BYTES"

        # Stress concurrent reads alongside queued writes
        policy = WindowsPathPolicy(data_dir)
        root = tmp_path / "work"
        root.mkdir()
        for i in range(40):
            (root / f"item_{i:02d}.txt").write_text(f"searchable content {i}", encoding="utf-8")
        fs = WindowsFileSystem(policy)
        scanner = IncrementalScanner(policy, fs, store, SystemClock())
        scanner.scan_roots([policy.normalize(str(root))], ScanOptions(batch_size=10))

        svc = SearchService(store)
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futs = [pool.submit(svc.search, "searchable") for _ in range(20)]
            for fut in futs:
                assert len(fut.result()) == 40
    finally:
        store.close()
    # Proof that all worker-thread SQLite reader handles were closed on Windows:
    idx_path.unlink()
    assert not idx_path.exists()


def test_ghost_file_pruning_removed_roots_and_adversarial_fts(tmp_path: Path) -> None:
    from winshield.config import WinShieldSettings
    from winshield.runtime import WinShieldRuntime

    data_dir = tmp_path / "ws_data"
    root_a = tmp_path / "folder_a"
    root_b = tmp_path / "folder_b"
    root_a.mkdir()
    root_b.mkdir()

    ghost = root_a / "ephemeral_note.txt"
    kept = root_a / "permanent_note.txt"
    other = root_b / "other_folder_doc.txt"
    ghost.write_text("alpha ghost document", encoding="utf-8")
    kept.write_text("alpha permanent document", encoding="utf-8")
    other.write_text("alpha secondary folder document", encoding="utf-8")

    rt = WinShieldRuntime(WinShieldSettings(data_dir=data_dir))
    try:
        rt.add_root(str(root_a))
        rt.add_root(str(root_b))
        roots = [rt.policy.normalize(d) for _k, d in rt.index_db.list_roots()]
        rt.scanner.scan_roots(roots, ScanOptions())
        assert len(rt.search_service.search("alpha")) == 3

        # Adversarial FTS5 syntax queries must never raise OperationalError.
        for noisy_q in ('"unclosed quote', "NEAR(a, b)", "foo* OR (bar", "---", "C:\\bad\\query:"):
            assert isinstance(rt.search_service.search(noisy_q), tuple)

        # Externally deleted file is purged on next full scan (zero ghost search hits).
        ghost.unlink()
        rt.scanner.scan_roots(roots, ScanOptions())
        names_after_unlink = {h.name for h in rt.search_service.search("alpha")}
        assert names_after_unlink == {"permanent_note.txt", "other_folder_doc.txt"}

        # Removing watched root_b purges root_b's non-vaulted index records immediately.
        rt.remove_root(str(root_b))
        names_after_remove = {h.name for h in rt.search_service.search("alpha")}
        assert names_after_remove == {"permanent_note.txt"}
    finally:
        rt.close()
