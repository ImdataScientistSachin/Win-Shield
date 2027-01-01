"""Phase 0 Spike G3: Watchdog continuous-churn starvation check & 5,000-file burst convergence."""

from __future__ import annotations

import importlib.metadata
import json
import shutil
import threading
import time
from pathlib import Path

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer


class CountingHandler(FileSystemEventHandler):
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.seen_paths: set[str] = set()
        self.first_event_time: float | None = None
        self.event_count = 0

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        with self.lock:
            self.event_count += 1
            if self.first_event_time is None:
                self.first_event_time = time.perf_counter()
            self.seen_paths.add(str(event.src_path).lower())


def main() -> int:
    tmp_root = Path("scripts/spikes/.tmp/g3_watch")
    if tmp_root.exists():
        shutil.rmtree(tmp_root, ignore_errors=True)
    tmp_root.mkdir(parents=True, exist_ok=True)

    handler = CountingHandler()
    observer = Observer()
    observer.schedule(handler, str(tmp_root), recursive=True)
    observer.start()
    time.sleep(0.2)

    try:
        # Test 1: Continuous churn (detects watchdog 7.1.0 Windows starvation regression)
        churn_start = time.perf_counter()
        events_mid_churn = 0
        for i in range(25):
            (tmp_root / f"churn_{i:03d}.txt").write_text(f"payload-{i}", encoding="utf-8")
            time.sleep(0.08)
            if i == 12:
                with handler.lock:
                    events_mid_churn = handler.event_count
        churn_elapsed_s = time.perf_counter() - churn_start
        no_starvation = events_mid_churn > 0

        # Test 2: 5,000-file burst + reconciliation convergence
        burst_dir = tmp_root / "burst"
        burst_dir.mkdir(exist_ok=True)
        burst_start = time.perf_counter()
        expected = 5000
        for i in range(expected):
            (burst_dir / f"f_{i:05d}.txt").write_bytes(b"x")
        write_elapsed_s = time.perf_counter() - burst_start

        # Wait briefly for watcher events, then run reconciliation pass
        time.sleep(1.5)
        with handler.lock:
            watcher_seen_burst = sum(1 for p in handler.seen_paths if "f_" in p)

        reconcile_start = time.perf_counter()
        actual_disk = {str(p).lower() for p in burst_dir.iterdir() if p.is_file()}
        with handler.lock:
            missed_by_watcher = len(actual_disk - handler.seen_paths)
            handler.seen_paths |= actual_disk
        reconcile_ms = (time.perf_counter() - reconcile_start) * 1000.0
        total_convergence_s = time.perf_counter() - burst_start

        passed = no_starvation and len(actual_disk) == expected and total_convergence_s < 30.0
        result = {
            "gate": "G3",
            "passed": passed,
            "watchdog_version": importlib.metadata.version("watchdog"),
            "events_mid_churn": events_mid_churn,
            "no_starvation": no_starvation,
            "churn_elapsed_s": round(churn_elapsed_s, 2),
            "burst_files": expected,
            "burst_write_s": round(write_elapsed_s, 2),
            "watcher_seen_before_reconcile": watcher_seen_burst,
            "missed_requiring_reconcile": missed_by_watcher,
            "reconcile_ms": round(reconcile_ms, 2),
            "total_convergence_s": round(total_convergence_s, 2),
        }
        print(json.dumps(result, indent=2))
        return 0 if passed else 1
    finally:
        observer.stop()
        observer.join(timeout=5)
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
