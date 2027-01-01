"""Comprehensive, reproducible Windows 11 benchmark suite for Win-Shield."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sqlite3
import statistics
import sys
import tempfile
import time
from pathlib import Path

import blake3
import psutil

from winshield.core.dedupe import DedupeService
from winshield.core.models import FileRecord, SearchFilter
from winshield.core.sensitivity import scan_and_redact_text
from winshield.index.scanner import IncrementalScanner, ScanOptions
from winshield.platform.paths import WindowsPathPolicy
from winshield.platform.win32_fs import SystemClock, SystemEntropy, WindowsFileSystem
from winshield.ports.security import RestoreBlobRequest, SealFileRequest
from winshield.security.aead import AesGcmVaultCrypto
from winshield.security.argon2_kdf import Argon2KdfAdapter
from winshield.security.dpapi_win32 import WindowsDpapiAdapter
from winshield.store.index_db import SqliteIndexStore
from winshield.store.vault_db import SqliteVaultStore


def _pct(samples_ms: list[float], q: float) -> float:
    ordered = sorted(samples_ms)
    idx = min(len(ordered) - 1, max(0, int(len(ordered) * q)))
    return round(ordered[idx], 3)


def _rss_mb() -> float:
    return round(psutil.Process().memory_info().rss / (1024.0 * 1024.0), 2)


def _db_footprint_mb(db_path: Path) -> float:
    total = 0
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if p.exists():
            total += p.stat().st_size
    return round(total / (1024.0 * 1024.0), 2)


def bench_fts5_scaling(work_dir: Path, doc_counts: tuple[int, ...]) -> list[dict[str, object]]:
    """Measure FTS5 full-token, prefix='2 3', filename trigram, and filtered p50/p95 latency."""
    topics = (
        "budget forecast finance",
        "deployment pipeline docker",
        "incident postmortem latency",
        "compiler optimization vector",
        "architecture hexagonal ports",
        "cryptography envelope dpapi",
        "quarantine journal recovery",
        "telemetry governor battery",
        "onboarding handbook checklist",
        "procurement vendor contract",
    )
    stems = (
        "quarterly_report",
        "service_runbook",
        "design_review",
        "release_manifest",
        "audit_summary",
    )
    results: list[dict[str, object]] = []
    for count in doc_counts:
        db_path = work_dir / f"fts_{count}" / "index.db"
        store = SqliteIndexStore(db_path)
        try:
            t_ins = time.perf_counter()
            batch: list[FileRecord] = []
            for i in range(count):
                stem = stems[i % len(stems)]
                topic = topics[i % len(topics)]
                batch.append(
                    FileRecord(
                        path_key=f"d:\\bench\\dept_{i % 100}\\{stem}_{i:06d}.txt",
                        display_path=f"D:\\Bench\\dept_{i % 100}\\{stem}_{i:06d}.txt",
                        volume_serial="0000000000000001",
                        file_id=f"{i + 1:016x}",
                        nlink=1,
                        name=f"{stem}_{i:06d}.txt",
                        ext=".txt",
                        logical_size_bytes=4096 + (i % 8192),
                        allocated_size_bytes=8192,
                        mtime_ns=1_730_000_000_000_000_000 + i,
                        ctime_ns=1_730_000_000_000_000_000 + i,
                        redacted_snippet=(
                            f"engineering {topic} milestone {i} "
                            f"platform resilience sector_{i % 250}"
                        ),
                    )
                )
                if len(batch) == 1000:
                    store.upsert_files_batch(batch)
                    batch.clear()
            if batch:
                store.upsert_files_batch(batch)
            insert_s = max(0.001, time.perf_counter() - t_ins)

            queries = {
                "full_token": SearchFilter("budget", text_terms=("budget",)),
                "prefix_3char": SearchFilter("rep", text_terms=("rep",)),
                "trigram_substring": SearchFilter("eport_00", text_terms=("eport_00",)),
                "filtered_lexical": SearchFilter(
                    "budget ext:txt size:>2kb",
                    text_terms=("budget",),
                    ext=".txt",
                    min_size_bytes=2048,
                ),
            }
            # Warmup
            for qf in queries.values():
                store.search_files(qf)

            latencies: dict[str, dict[str, float]] = {}
            for name, qf in queries.items():
                samples: list[float] = []
                for _ in range(40):
                    t0 = time.perf_counter()
                    hits = store.search_files(qf)
                    samples.append((time.perf_counter() - t0) * 1000.0)
                    assert len(hits) > 0
                latencies[name] = {
                    "p50_ms": round(statistics.median(samples), 3),
                    "p95_ms": _pct(samples, 0.95),
                    "p99_ms": _pct(samples, 0.99),
                }

            results.append(
                {
                    "docs": count,
                    "index_rate_docs_per_sec": round(count / insert_s, 1),
                    "db_size_mb": _db_footprint_mb(db_path),
                    "rss_mb": _rss_mb(),
                    "queries": latencies,
                }
            )
        finally:
            store.close()
    return results


def bench_scanner_throughput(work_dir: Path) -> dict[str, object]:
    """Measure real NTFS metadata-only, content+redaction, and warm incremental scan speed."""
    data_dir = work_dir / "scan_data"
    corpus = work_dir / "scan_corpus"
    corpus.mkdir(parents=True, exist_ok=True)
    file_count = 800
    for i in range(file_count):
        sub = corpus / f"sub_{i % 16}"
        sub.mkdir(exist_ok=True)
        (sub / f"note_{i:04d}.txt").write_text(
            f"Win-Shield local benchmark document {i} with normal prose and metrics.\n" * 6,
            encoding="utf-8",
        )

    policy = WindowsPathPolicy(data_dir)
    fs = WindowsFileSystem(policy)
    root_norm = policy.normalize(str(corpus))

    meta_store = SqliteIndexStore(data_dir / "meta_index.db")
    try:
        meta_scanner = IncrementalScanner(policy, fs, meta_store, SystemClock())
        t0 = time.perf_counter()
        p_meta = meta_scanner.scan_roots([root_norm], ScanOptions(scan_content=False))
        dt_meta = max(0.001, time.perf_counter() - t0)
    finally:
        meta_store.close()

    full_store = SqliteIndexStore(data_dir / "full_index.db")
    try:
        full_scanner = IncrementalScanner(policy, fs, full_store, SystemClock())
        t1 = time.perf_counter()
        p_full = full_scanner.scan_roots([root_norm], ScanOptions(scan_content=True))
        dt_full = max(0.001, time.perf_counter() - t1)

        t2 = time.perf_counter()
        p_warm = full_scanner.scan_roots([root_norm], ScanOptions(scan_content=True))
        dt_warm = max(0.001, time.perf_counter() - t2)
    finally:
        full_store.close()

    return {
        "files_tested": file_count,
        "cold_metadata_files_per_min": round((p_meta.files_seen / dt_meta) * 60.0, 1),
        "cold_metadata_elapsed_ms": round(dt_meta * 1000.0, 2),
        "cold_content_redaction_files_per_min": round((p_full.files_seen / dt_full) * 60.0, 1),
        "cold_content_elapsed_ms": round(dt_full * 1000.0, 2),
        "warm_unchanged_files_per_min": round((p_warm.files_seen / dt_warm) * 60.0, 1),
        "warm_unchanged_elapsed_ms": round(dt_warm * 1000.0, 2),
    }


def bench_hashing_and_dedupe(work_dir: Path) -> dict[str, object]:
    """Benchmark BLAKE3 vs SHA-256 streaming throughput and multi-stage DedupeService."""
    blob = os.urandom(32 * 1024 * 1024)  # 32 MB buffer
    passes = 4
    total_mb = (len(blob) * passes) / (1024.0 * 1024.0)

    t_b3 = time.perf_counter()
    for _ in range(passes):
        blake3.blake3(blob).hexdigest()
    b3_mbs = round(total_mb / max(0.0001, time.perf_counter() - t_b3), 1)

    t_sha = time.perf_counter()
    for _ in range(passes):
        hashlib.sha256(blob).hexdigest()
    sha_mbs = round(total_mb / max(0.0001, time.perf_counter() - t_sha), 1)

    # Multi-stage dedupe over 300 real files (50 duplicate pairs + 200 unique)
    ded_dir = work_dir / "dedupe_corpus"
    ded_dir.mkdir(parents=True, exist_ok=True)
    for i in range(50):
        payload = os.urandom(16_384)
        (ded_dir / f"dup_a_{i:03d}.bin").write_bytes(payload)
        (ded_dir / f"dup_b_{i:03d}.bin").write_bytes(payload)
    for i in range(200):
        (ded_dir / f"uniq_{i:03d}.bin").write_bytes(os.urandom(8192 + (i % 7) * 128))

    data_dir = work_dir / "dedupe_data"
    policy = WindowsPathPolicy(data_dir)
    fs = WindowsFileSystem(policy)
    store = SqliteIndexStore(data_dir / "index.db")
    try:
        scanner = IncrementalScanner(policy, fs, store, SystemClock())
        scanner.scan_roots([policy.normalize(str(ded_dir))], ScanOptions(scan_content=False))
        deduper = DedupeService(policy, fs, store)
        t_ded = time.perf_counter()
        groups = deduper.find_duplicates()
        ded_ms = round((time.perf_counter() - t_ded) * 1000.0, 2)
        assert len(groups) == 50
    finally:
        store.close()

    return {
        "blake3_mb_per_sec": b3_mbs,
        "sha256_mb_per_sec": sha_mbs,
        "blake3_speedup_x": round(b3_mbs / max(1.0, sha_mbs), 2),
        "dedupe_300_files_50_groups_ms": ded_ms,
    }


def bench_vault_and_audit(work_dir: Path) -> dict[str, object]:
    """Measure Argon2id (64 MB) + Windows DPAPI latency, AES-256-GCM fsync seal, and audit chain."""
    kdf = Argon2KdfAdapter()  # Production 64 MB, t=3, p=2
    dpapi = WindowsDpapiAdapter()
    crypto = AesGcmVaultCrypto()
    entropy = SystemEntropy()
    salt = entropy.random_bytes(16)
    kek = entropy.random_bytes(32)
    nonce = entropy.random_bytes(12)

    wrapped = dpapi.protect(
        crypto.wrap_kek(kdf.derive_key("BenchVaultPass!2026", salt), kek, nonce)
    )

    unlock_samples: list[float] = []
    for _ in range(5):
        t0 = time.perf_counter()
        unwrapped_blob = dpapi.unprotect(wrapped)
        derived = kdf.derive_key("BenchVaultPass!2026", salt)
        out = crypto.unwrap_kek(derived, unwrapped_blob, nonce)
        unlock_samples.append((time.perf_counter() - t0) * 1000.0)
        assert out == kek

    # 8 MB crash-safe seal (encrypt + fsync + replace + disk re-read SHA-256 verify) + unvault
    policy = WindowsPathPolicy(work_dir / "vlt_data")
    src_file = work_dir / "payload_8mb.bin"
    raw_8mb = os.urandom(8 * 1024 * 1024)
    src_file.write_bytes(raw_8mb)
    src_norm = policy.normalize(str(src_file))
    vault_dir = str(work_dir / "vlt_data" / "vault")

    t_seal = time.perf_counter()
    receipt = crypto.seal_file_to_vault(
        SealFileRequest(
            vault_id="vlt-bench-8mb",
            kek_id="kek-bench",
            source_extended_path=src_norm.extended_path,
            original_display_path=src_norm.display_path,
            original_path_key=src_norm.path_key,
            original_name=src_file.name,
            vault_dir_path=vault_dir,
        ),
        kek,
    )
    seal_ms = round((time.perf_counter() - t_seal) * 1000.0, 2)
    seal_mbs = round(8.0 / max(0.0001, seal_ms / 1000.0), 1)

    from winshield.core.models import AssuranceClass, SensitivityLevel, VaultItemMeta

    item = VaultItemMeta(
        vault_id="vlt-bench-8mb",
        kek_id="kek-bench",
        original_path_key=src_norm.path_key,
        original_display_path=src_norm.display_path,
        original_name=src_file.name,
        size_bytes=receipt.size_bytes,
        sha256_plain=receipt.sha256_plain,
        content_nonce_b64=receipt.content_nonce_b64,
        dek_wrap_nonce_b64=receipt.dek_wrap_nonce_b64,
        wrapped_dek_b64=receipt.wrapped_dek_b64,
        metadata_mac_b64=receipt.metadata_mac_b64,
        format_version=receipt.format_version,
        sensitivity_level=SensitivityLevel.HIGH,
        locked_at_utc="2026-12-11T00:00:00+00:00",
    )
    restored_norm = policy.normalize(str(work_dir / "restored_8mb.bin"))
    t_unv = time.perf_counter()
    crypto.restore_vault_blob(
        RestoreBlobRequest(
            vault_dir_path=vault_dir,
            dest_extended_path=restored_norm.extended_path,
            master_kek=kek,
            item=item,
        )
    )
    unvault_ms = round((time.perf_counter() - t_unv) * 1000.0, 2)
    unvault_mbs = round(8.0 / max(0.0001, unvault_ms / 1000.0), 1)

    vstore = SqliteVaultStore(work_dir / "vlt_data" / "vault.db")
    try:
        clock = SystemClock()
        for i in range(200):
            vstore.append_event(
                clock.now_utc_iso(),
                "BENCH_EVENT",
                AssuranceClass.WINSHIELD_PASSPHRASE,
                f"ref_{i:04d}",
                "ok",
            )
        t_ver = time.perf_counter()
        valid = vstore.verify_chain()
        verify_ms = round((time.perf_counter() - t_ver) * 1000.0, 2)
        assert valid is True
    finally:
        vstore.close()

    return {
        "argon2id_64mb_plus_dpapi_p50_ms": round(statistics.median(unlock_samples), 2),
        "argon2id_64mb_plus_dpapi_p95_ms": _pct(unlock_samples, 0.95),
        "seal_8mb_fsync_and_reread_verify_ms": seal_ms,
        "seal_effective_mb_per_sec": seal_mbs,
        "unvault_8mb_verify_and_fsync_ms": unvault_ms,
        "unvault_effective_mb_per_sec": unvault_mbs,
        "audit_chain_verify_200_rows_ms": verify_ms,
    }


def bench_sensitivity_classifier() -> dict[str, object]:
    """Evaluate precision, recall, F1, and redaction throughput MB/s."""
    positives = [
        (
            "k.txt",
            "-----BEGIN RSA "
            + "PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234\n-----END RSA PRIVATE KEY-----",
        ),
        ("aws.cfg", "key = " + "AKIA" + "IOSFODNN7EXAMPLE"),
        ("gh.txt", "tok=" + "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"),
        ("api.txt", "Authorization: Bearer " + "sk_live_" + "9876543210abcdef123456"),
        ("pay.txt", "Card: 4532-0151-1283-0366"),
        ("id.txt", "Aadhaar: 4991 1866 5246"),
        ("tax_pan.txt", "Income Tax PAN: ABCPZ1234F"),
        ("cfg.ini", 'client_secret = "xK9#mP2$vL8@qR5!zW3&nB7*tY4^jH6%"'),
    ]
    negatives = [
        ("readme.md", "Build ID 550e8400-e29b-41d4-a716-446655440000 passed all checks."),
        ("orders.csv", "order_id,timestamp\n100200300400500,2026-12-11T10:15:30Z"),
        ("git.log", "commit 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b merged cleanly"),
        ("phone.txt", "Office desk extension: 0000-1111-2222"),
        ("sample.cfg", "password = changeme_local_development"),
        ("code.py", "MODEL_CODE = 'ABCPZ1234F'  # hardware SKU serial identifier"),
        ("card_bad.txt", "Invalid Luhn number: 4532-0151-1283-0367"),
        ("aadhaar_bad.txt", "Invalid Verhoeff number: 1991 1866 5246"),
    ]
    tp = fp = fn = tn = 0
    for name, text in positives:
        _, _, findings = scan_and_redact_text(name, text)
        if findings:
            tp += 1
        else:
            fn += 1
    for name, text in negatives:
        _, _, findings = scan_and_redact_text(name, text)
        if findings:
            fp += 1
        else:
            tn += 1

    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    f1 = (2 * precision * recall) / max(1e-9, precision + recall)

    corpus_block = ("\n".join(t for _, t in positives + negatives) + "\n") * 800
    block_mb = len(corpus_block.encode("utf-8")) / (1024.0 * 1024.0)
    t0 = time.perf_counter()
    scan_and_redact_text("mixed_log.txt", corpus_block)
    redact_mbs = round(block_mb / max(0.0001, time.perf_counter() - t0), 2)

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "redaction_throughput_mb_per_sec": redact_mbs,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Win-Shield comprehensive benchmark suite")
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    vm = psutil.virtual_memory()
    rss_start = _rss_mb()
    with tempfile.TemporaryDirectory(prefix="ws_bench_") as tmp:
        work = Path(tmp)
        fts_res = bench_fts5_scaling(work, (20_000, 50_000))
        scan_res = bench_scanner_throughput(work)
        hash_res = bench_hashing_and_dedupe(work)
        vault_res = bench_vault_and_audit(work)
        sens_res = bench_sensitivity_classifier()
        rss_end = _rss_mb()

    report: dict[str, object] = {
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": {
            "os": f"{platform.system()} {platform.release()} ({platform.version()})",
            "python": sys.version.split()[0],
            "sqlite": sqlite3.sqlite_version,
            "physical_cores": psutil.cpu_count(logical=False),
            "logical_cores": psutil.cpu_count(logical=True),
            "total_ram_gb": round(vm.total / (1024.0**3), 2),
        },
        "memory_rss_mb": {
            "baseline_mb": rss_start,
            "post_full_suite_mb": rss_end,
            "tier_0_budget_mb": 120.0,
            "tier_1_budget_mb": 200.0,
        },
        "fts5_scaling": fts_res,
        "scanner_throughput": scan_res,
        "hashing_and_dedupe": hash_res,
        "vault_and_audit": vault_res,
        "sensitivity_classifier": sens_res,
    }

    rendered = json.dumps(report, indent=2)
    print(rendered)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(rendered + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
