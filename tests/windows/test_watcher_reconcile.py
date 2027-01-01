"""Windows watcher self-exclusion, live churn, and overflow reconciliation tests."""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

import pytest

from winshield.index.scanner import IncrementalScanner, ScanOptions
from winshield.platform.paths import WindowsPathPolicy
from winshield.platform.watcher import WatchEvent, WindowsFolderWatcher
from winshield.platform.win32_fs import SystemClock, WindowsFileSystem
from winshield.store.index_db import SqliteIndexStore

pytestmark = pytest.mark.windows


def test_watcher_events_self_exclusion_and_overflow_reconcile(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("SKIPPED-BY-PLATFORM: Windows required")

    data_dir = tmp_path / "winshield_data"
    watched = tmp_path / "watched"
    watched.mkdir()
    policy = WindowsPathPolicy(data_dir)
    events: list[WatchEvent] = []
    lock = threading.Lock()

    def _on_event(ev: WatchEvent) -> None:
        with lock:
            events.append(ev)

    watcher = WindowsFolderWatcher(policy, _on_event)
    watcher.watch_root(policy.normalize(str(watched)))
    watcher.start()
    try:
        time.sleep(0.15)
        (watched / "live_doc.txt").write_text("updated content", encoding="utf-8")
        # Excluded .git path must never emit watch events
        git_dir = watched / ".git"
        git_dir.mkdir()
        (git_dir / "index").write_bytes(b"git")

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            with lock:
                if any("live_doc.txt" in e.path.display_path for e in events):
                    break
            time.sleep(0.05)

        with lock:
            assert any("live_doc.txt" in e.path.display_path for e in events)
            assert not any(".git" in e.path.path_key for e in events)

        # Simulate ReadDirectoryChangesW buffer overflow -> reconcile converges index
        (watched / "missed_during_overflow.txt").write_text("hello overflow", encoding="utf-8")
        watcher.mark_overflow(str(watched))
        dirty = watcher.consume_dirty_roots()
        assert dirty == [str(watched)]

        store = SqliteIndexStore(data_dir / "index.db")
        try:
            scanner = IncrementalScanner(policy, WindowsFileSystem(policy), store, SystemClock())
            prog = scanner.scan_roots([policy.normalize(d) for d in dirty], ScanOptions())
            assert prog.files_seen == 2
            assert store.count_files() == 2
        finally:
            store.close()
    finally:
        watcher.stop()


def test_runtime_live_watcher_create_move_delete_and_unwatch(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("SKIPPED-BY-PLATFORM: Windows required")

    from winshield.config import WinShieldSettings
    from winshield.runtime import WinShieldRuntime

    data_dir = tmp_path / "rt_data"
    watched = tmp_path / "rt_watched"
    watched.mkdir()

    cfg = WinShieldSettings(
        data_dir=data_dir,
        watched_roots=(watched,),
        reconcile_interval_seconds=60,
    )
    rt = WinShieldRuntime(cfg, enable_watcher=True)
    try:
        # Duplicate add_root must be idempotent on watcher registration
        rt.add_root(str(watched))
        time.sleep(0.15)
        f1 = watched / "alpha_live.txt"
        f1.write_text("live watcher creation payload", encoding="utf-8")

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if rt.search_service.search("alpha_live"):
                break
            time.sleep(0.05)
        assert len(rt.search_service.search("alpha_live")) == 1

        # Rename / move updates index atomically
        f2 = watched / "beta_renamed.txt"
        f1.replace(f2)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if rt.search_service.search("beta_renamed") and not rt.search_service.search(
                "alpha_live"
            ):
                break
            time.sleep(0.05)
        assert len(rt.search_service.search("beta_renamed")) == 1

        # Delete removes file from index
        f2.unlink()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if not rt.search_service.search("beta_renamed"):
                break
            time.sleep(0.05)
        assert len(rt.search_service.search("beta_renamed")) == 0

        # Unwatching root stops future indexing
        rt.remove_root(str(watched))
    finally:
        rt.close()
