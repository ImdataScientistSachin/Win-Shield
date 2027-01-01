"""SLO regression gates: FTS5 search p95 latency, scan throughput, and Tier RSS."""

from __future__ import annotations

import statistics
import time
from pathlib import Path

import psutil
import pytest

from winshield.core.models import FileRecord, SearchFilter
from winshield.index.scanner import IncrementalScanner, ScanOptions
from winshield.platform.paths import WindowsPathPolicy
from winshield.platform.win32_fs import SystemClock, WindowsFileSystem
from winshield.store.index_db import SqliteIndexStore

pytestmark = pytest.mark.slow


def test_search_latency_scan_throughput_and_rss_slos(tmp_path: Path) -> None:
    data_dir = tmp_path / "perf_data"
    store = SqliteIndexStore(data_dir / "index.db")
    try:
        # Insert 5,000 synthetic records in batches to verify FTS5 prefix='2 3' p95 latency.
        batch: list[FileRecord] = []
        for i in range(5000):
            batch.append(
                FileRecord(
                    path_key=f"d:\\corp\\folder_{i % 50}\\quarterly_report_{i:05d}.txt",
                    display_path=f"D:\\Corp\\folder_{i % 50}\\quarterly_report_{i:05d}.txt",
                    volume_serial="0001",
                    file_id=f"{i + 1:016x}",
                    nlink=1,
                    name=f"quarterly_report_{i:05d}.txt",
                    ext=".txt",
                    logical_size_bytes=2048,
                    allocated_size_bytes=4096,
                    mtime_ns=1_700_000_000_000_000_000,
                    ctime_ns=1_700_000_000_000_000_000,
                    redacted_snippet=f"financial statement budget summary item {i}",
                )
            )
            if len(batch) == 500:
                store.upsert_files_batch(batch)
                batch.clear()

        full_times: list[float] = []
        prefix_times: list[float] = []
        for _ in range(25):
            t0 = time.perf_counter()
            hits = store.search_files(SearchFilter(raw_query="budget", text_terms=("budget",)))
            full_times.append((time.perf_counter() - t0) * 1000.0)
            assert len(hits) == 50

            t1 = time.perf_counter()
            p_hits = store.search_files(SearchFilter(raw_query="rep", text_terms=("rep",)))
            prefix_times.append((time.perf_counter() - t1) * 1000.0)
            assert len(p_hits) == 50

        full_times.sort()
        prefix_times.sort()
        full_p95 = full_times[int(len(full_times) * 0.95)]
        prefix_p95 = prefix_times[int(len(prefix_times) * 0.95)]
        assert full_p95 <= 50.0
        assert prefix_p95 <= 120.0

        # Measure real filesystem metadata pass throughput on 250 files (target >= 2,000 files/min).
        scan_root = tmp_path / "scan_bench"
        scan_root.mkdir()
        for i in range(250):
            (scan_root / f"doc_{i:03d}.bin").write_bytes(b"x")
        policy = WindowsPathPolicy(data_dir)
        scanner = IncrementalScanner(policy, WindowsFileSystem(policy), store, SystemClock())
        t_scan = time.perf_counter()
        prog = scanner.scan_roots(
            [policy.normalize(str(scan_root))], ScanOptions(scan_content=False)
        )
        elapsed_s = max(0.001, time.perf_counter() - t_scan)
        files_per_min = (prog.files_seen / elapsed_s) * 60.0
        assert files_per_min >= 2000.0

        # Verify current process RSS stays well below Tier 1 (200 MB) budget.
        rss_mb = psutil.Process().memory_info().rss / (1024.0 * 1024.0)
        assert rss_mb <= 200.0
        assert statistics.median(full_times) < 50.0
    finally:
        store.close()
