# Win-Shield — Project Phase, Gate & Task Status Tracker

**Repository:** https://github.com/ImdataScientistSachin/Win-Shield
**Constitution:** [instructions.md](./instructions.md) · **Overview:** [PROJECT_OVERVIEW.md](./PROJECT_OVERVIEW.md) · **Blueprint:** [docs/BLUEPRINT.md](./docs/BLUEPRINT.md) · **Architecture:** [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) · **Threat Model:** [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md)

**Last Updated:** 2026-12-11

---

## Phase Overview

| Phase | Scope | Status | Verification Gate |
| :--- | :--- | :---: | :--- |
| **Pre-Build — Constitution & Design (`v2.0`)** | Audit cross-check, refined `instructions.md`, `BLUEPRINT.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `PROJECT_OVERVIEW.md`, `REVIEW_CHECKLIST.md`, `NOTICE`, ADRs `0001..0004` | **DONE** | All docs aligned with N1–N7 & R1–R6; user choices locked |
| **Phase 0 — De-Risking Spikes (`G1–G6`)** | 6 standalone Windows 11 verification scripts (`scripts/spikes/g1..g6`) proving platform behavior & real numbers before product code | **DONE** | All 6 gates (`G1–G6`) passed with measured numbers recorded below |
| **Phase 1a — Repo Scaffold, Verify Gate & Governor** | `.venv` (`uv`), `pyproject.toml`, `.gitattributes`, `scripts/verify.py`, `config.py`, `core/models.py`, `core/errors.py`, `core/hardware_governor.py`, import-linter | **DONE** | `scripts/verify.py` green; `core/` has 0 forbidden imports |
| **Phase 1b — Windows Platform Layer** | `ports/filesystem.py`, `platform/paths.py` (`\\?\`, case-fold, self-exclusion), `platform/win32_fs.py` (hex `volume_serial`/`file_id`, OneDrive attrs, locked taxonomy), `recycle_probe.py`, `quarantine.py`, fakes | **DONE** | 300+ char paths, Unicode, exclusive lock, quarantine, OneDrive bitmask, fail-closed recycle tests pass |
| **Phase 2 — Split Storage, FTS5 & Resilient Watcher** | `writer_queue.py`, `migrations.py`, `index_db.py` (`prefix='2 3'` + filename trigram), `scanner.py`, `watcher.py` (overflow + reconciliation) | **DONE** | Concurrent readers/writer, DB corruption auto-rebuild without touching `vault.db`, watcher self-exclusion & overflow pass |
| **Phase 3 — Cleaner, Per-Volume Quarantine & Undo** | Multi-stage `dedupe.py` (hard-link safe + BLAKE3), `lifecycle.py`, Write-Ahead Intent Journal, per-volume quarantine, byte-verified Undo, probed Recycle Bin | **DONE** | Fault-injection pending reconciliation recovers cleanly; Recycle Bin refuses safely |
| **Phase 4a — Redaction-First Sensitivity Scanner** | Metadata-only enforcement for sensitive types, pre-FTS redaction, Verhoeff/BIN+Luhn/PAN/entropy classifiers, labeled eval suite | **DONE** | Zero secrets in `files_fts`; labeled eval `precision >= 0.90` & `recall >= 0.90` |
| **Phase 4b — Hardened Shield Vault & VeriFace Gate** | Separate `vault.db` (`synchronous=FULL`), Argon2id + DPAPI layered KEK, verified Recovery Key, crash-safe `fsync` lock, separate nonces, MAC metadata check, trigger-protected hash-chained `audit_log`, authenticated VeriFace sidecar | **DONE** | Full lock/unlock/unvault, metadata tamper detection, trigger protection, spoof/replay rejection & PIN lockout pass |
| **Phase 5 — Job API, Hardened UI, CLI & Ops** | Async `JobManager` (`POST /v1/jobs` + SSE + cancel), `Host`/`Origin`/per-boot token middleware, zero-build Swiss Obsidian UI, Edge `--app` launcher, `cli/main.py` (`serve`, `desktop`, `scan`, `search`, `dedupe`, `vault-status`, `diagnose`, `uninstall`) | **DONE** | Security (DNS rebinding, CSRF, token), full E2E, CLI, and perf SLO tests pass (`43 passed, 1 skipped` sandbox hard-link) |
| **Phase 6 — Optional Capped Semantic Search (Post-v1)** | Tier-2-only fixed-dim `int8` mmap vector index (`<= 50k` docs), gated on G4/G5 headroom | **DEFERRED** | Post-v1 optional enhancement |

---

## Task-Level Checklist

### Pre-Build (Architecture & Governance)
- [x] **Task 0.0:** Audit v1 plan ([WinShield_Plan_Audit.md](./WinShield_Plan_Audit.md)), resolve VeriFace-Shield contract gaps, refine [instructions.md](./instructions.md), and create `docs/BLUEPRINT.md`, `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, `docs/REVIEW_CHECKLIST.md`, `docs/adr/0001..0004`, `NOTICE`, `PROJECT_OVERVIEW.md`, and `PROJECT_STATUS.md`.

### Phase 0 — De-Risking Spikes (Blocking Before Product Code)
- [x] **Gate G1 (`g1_recycle_probe.py`):** Probe Recycle Bin capability (`SHQueryRecycleBin`, volume type, bin quota) across local/removable volumes and prove refusal before permanent delete.
- [x] **Gate G2 (`g2_dpapi_scope.py`):** Verify `CryptProtectData` / `CryptUnprotectData` with app entropy + Argon2id layered KEK round-trip and confirm exact protection boundaries.
- [x] **Gate G3 (`g3_watcher_burst.py`):** Burst 5,000 file events + continuous churn on pinned `watchdog` version; verify overflow detection and `< 30 s` convergence.
- [x] **Gate G4 (`g4_fts5_bench.py`):** Benchmark SQLite 3.45.3 FTS5 (`unicode61 + prefix='2 3'` vs filename trigram) at 20k docs on this Windows 11 host; record p50/p95 and DB size.
- [x] **Gate G5 (`g5_memory_rss.py`):** Measure real FastAPI+uvicorn daemon RSS idle (Tier 0 lazy-loaded vs Tier 1 with optional libs) and after scan.
- [x] **Gate G6 (`g6_onedrive_attrs.py`):** Verify Windows `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS (0x400000)` / `OFFLINE (0x1000)` attribute inspection without triggering hydration.

### Phase 1a — Repo Scaffold, Verify Gate & Hardware Governor
- [x] **Task 1a.1:** Initialize `.venv` (Python 3.12 via `uv`), `.gitattributes` (LF enforcement), `.gitignore`, `pyproject.toml`, `uv.lock`, and `NOTICE`.
- [x] **Task 1a.2:** Build `scripts/verify.py` (UTF-8/LF parse, Rule N4 check, Rule R1 import-direction check, stub sweep, code shape check, `ruff format --check`, `ruff check`, `mypy --strict`, `pytest --cov-branch >= 90%`) and `docs/REVIEW_CHECKLIST.md`.
- [x] **Task 1a.3:** Implement immutable `config.py`, `core/models.py`, `core/errors.py`, `ports/system.py`, and pure-logic `core/hardware_governor.py` (EWMA + 5-min dwell hysteresis) + unit tests.

### Phase 1b — Windows Platform Layer
- [x] **Task 1b.1:** Define `ports/filesystem.py` and in-memory fakes in `tests/fakes/`.
- [x] **Task 1b.2:** Implement `platform/paths.py` (canonicalize → `\\?\` prefix, NTFS case-fold `path_key`, reserved names, NFC normalization, hard-coded canonical self-exclusion).
- [x] **Task 1b.3:** Implement `platform/win32_fs.py` (fixed hex `(volume_serial, file_id)` hard-link identity, logical vs allocated size, OneDrive placeholder detection, locked-file outcome enum).
- [x] **Task 1b.4:** Add Windows platform tests (300+ char paths, Unicode/emoji, locked handles, quarantine round-trip, OneDrive attributes, fail-closed recycle probe).

### Phase 2 — Split Storage, FTS5 Indexer & Resilient Watcher
- [x] **Task 2.1:** Implement `store/writer_queue.py` (single writer thread, bounded queue, `busy_timeout=5000`, `query_only` reader pool) and `store/migrations.py` (`PRAGMA user_version`).
- [x] **Task 2.2:** Implement `store/index_db.py` (`files`, `files_fts` with `prefix='2 3'`, `files_name_trigram`, `scan_checkpoints`, `cleanup_journal`) + `PRAGMA quick_check` auto-rebuild.
- [x] **Task 2.3:** Implement `index/text_extractor.py`, resumable `index/scanner.py`, `index/fts5.py`, and `core/search.py` (structured query filters + BM25).
- [x] **Task 2.4:** Implement `platform/watcher.py` (pinned `watchdog`, overflow marking + reconciliation) + concurrency & watcher tests.

### Phase 3 — Cleaner, Per-Volume Quarantine & Undo
- [x] **Task 3.1:** Implement `core/dedupe.py` (`(volume_serial, file_id)` hard-link dedupe → size → 4 KB partial → full BLAKE3 + SHA-256).
- [x] **Task 3.2:** Implement `core/lifecycle.py` (stale Downloads, large dormant files, temp/log bloat) with plain-language rationale and risk level.
- [x] **Task 3.3:** Implement `platform/quarantine.py` (per-volume atomic rename), `platform/recycle_probe.py` (refuse-don't-fallback), and `core/cleanup.py` (Write-Ahead Intent Journal + byte-verified Undo + startup reconciliation).
- [x] **Task 3.4:** Add fault-injection (`PENDING` crash recovery), Recycle refusal, and hard-link deduplication tests.

### Phase 4a & 4b — Sensitivity Scanner, Hardened Vault & VeriFace Gate
- [x] **Task 4a.1:** Implement `core/sensitivity.py` (metadata-only gate for sensitive extensions, extraction-time redaction, Verhoeff Aadhaar, BIN+Luhn card, PAN cap, entropy) + labeled eval test (`precision >= 0.90`, `recall >= 0.90`) + zero-secret FTS invariant test.
- [x] **Task 4b.1:** Implement `store/vault_db.py` (separate `vault.db`, `synchronous=FULL`, `vault_meta`, `vault_items`, trigger-protected hash-chained `audit_log`).
- [x] **Task 4b.2:** Implement `security/argon2_kdf.py`, `security/dpapi_win32.py`, `security/aead.py` (separate `content_nonce` + `dek_wrap_nonce` + metadata MAC + disk re-read SHA-256 verify), and `core/vault_service.py` (mandatory Recovery Key verification, crash-safe `fsync` lock, startup self-test, FTS purge on lock).
- [x] **Task 4b.3:** Implement `security/veriface_client.py` (sidecar-only `127.0.0.1:8000` with HMAC challenge binding, short-lived lease renewal, rate-limited `WINSHIELD_FALLBACK_PIN`) + tamper & spoof/replay tests.

### Phase 5 — Job API, Hardened UI, CLI & Ops
- [x] **Task 5.1:** Implement `core/jobs.py`, `runtime.py`, and `api/` (`POST /v1/jobs`, SSE progress, cancel, strict `Host`/`Origin`/per-boot bearer token middleware, typed error handler).
- [x] **Task 5.2:** Build zero-build Swiss Obsidian Web UI (`ui/static/index.html`) + Edge WebView2 launcher (`ui/desktop.py`) showing real RSS HUD, Undo drawer, Vault unlock controls, and honest limitation copy.
- [x] **Task 5.3:** Build `cli/main.py` (`serve`, `desktop`, `scan`, `search`, `dedupe`, `vault-status`, `diagnose`, `uninstall`) + DNS rebinding/CSRF/auth/E2E tests + `tests/perf/test_slos.py`.

---

## Measured Hardware Metrics (Zero Fabricated Numbers — Windows 11 Host)

| Metric | Target Budget (Baseline Laptop) | Measured Value (Local Win11 Host) | Source Gate / Test |
| :--- | :--- | :--- | :--- |
| **G1 — Recycle Bin Capability Prediction** | 100% refusal on non-recyclable / oversized targets | **PASS** — `SHQueryRecycleBinW` `hr=0` on all 8 fixed drives (host user session); refused `500 GB` oversized, USB, network, and sandbox `E_ACCESSDENIED` | `scripts/spikes/g1_recycle_probe.py` |
| **G2 — Layered Argon2id + DPAPI Round-Trip** | `<= 250 ms` unlock; in-session DPAPI-only fails | **PASS** — **`113.47 ms`** total (`113.13 ms` Argon2id 64 MB + `0.34 ms` DPAPI unwrap); DPAPI-only & wrong-entropy blocked | `scripts/spikes/g2_dpapi_scope.py` |
| **G3 — Watcher 5k Burst Convergence** | `< 30 s` convergence after overflow | **PASS** — `watchdog==7.1.1`, `0` starvation (`26` events mid-churn), `5000/5000` seen, `440.41 ms` reconcile, **`5.06 s`** total convergence | `scripts/spikes/g3_watcher_burst.py` |
| **G4 — FTS5 (`prefix='2 3'`) Search Latency** | `p95 <= 50 ms` full-token, `<= 120 ms` prefix | **PASS** (20k docs, SQLite 3.45.3) — full **`p95 = 0.059 ms`**, prefix **`p95 = 0.120 ms`** (`28.19 MB`); filename trigram **`p95 = 0.150 ms`** (`2.39 MB`) | `scripts/spikes/g4_fts5_bench.py` |
| **G5 — Daemon Peak RSS by Tier** | Tier 0 `<= 120 MB`, Tier 1 `<= 200 MB`, Tier 2 `<= 350 MB` | **PASS** — Tier 0 active **`52.12 MB`**; 50k-doc benchmark peak **`41.63 MB`**; post-Vault/Dedupe **`54.52 MB`** | `scripts/spikes/g5_memory_rss.py` & `scripts/run_benchmarks.py` |
| **G6 — OneDrive Placeholder Hydration** | `0` bytes hydrated during metadata-only scan | **PASS** — `7` dehydrated placeholders detected in `%ONEDRIVE%` (`15` entries), **`0` bytes hydrated** | `scripts/spikes/g6_onedrive_attrs.py` |
| **FTS5 Scaling (20k & 50k Docs, `rowid` + Rank CTE)** | `p95 <= 50 ms` full, `<= 120 ms` prefix | **PASS** — **20k docs:** full `p95 = 3.71 ms`, prefix `p95 = 5.88 ms`, trigram `p95 = 1.47 ms` (`26.87 MB`); **50k docs:** full **`p95 = 11.46 ms`**, prefix **`p95 = 15.29 ms`**, trigram **`p95 = 1.37 ms`** (`59.13 MB`, `12,360 docs/s`) | `scripts/run_benchmarks.py` |
| **NTFS Incremental Scanner Throughput (800 files)** | `>= 2,000 files/min` | **PASS** — Cold metadata **`96,809 files/min`**; Cold content+redaction **`14,486 files/min`**; Warm unchanged **`82,989 files/min`** | `scripts/run_benchmarks.py` |
| **BLAKE3 vs SHA-256 & Vault Seal/Unvault (8 MB)** | Fast dedupe & crash-safe `fsync` round-trip | **PASS** — `BLAKE3` **`2,618.6 MB/s`** (`8.04x` SHA-256); 8 MB `fsync` + disk re-read seal **`121.7 ms`** (`65.7 MB/s`); 8 MB verified unvault **`67.1 ms`** (`119.3 MB/s`) | `scripts/run_benchmarks.py` |
| **Sensitivity Classifier Precision / Recall** | `Precision >= 0.90`, `Recall >= 0.90` | **PASS** — **`Precision = 1.0000`**, **`Recall = 1.0000`**, **`F1 = 1.0000`** (`2.38 MB/s` redaction throughput) | `scripts/run_benchmarks.py` & `test_sensitivity_eval.py` |
| **Verification Gate (`scripts/verify.py`)** | All 9 gates green, `>= 90%` branch coverage | **PASS** — UTF-8/LF/AST, Rule N4, Rule R1, stub sweep, code shape, `ruff`, `mypy --strict`, zero-`unsafe-inline` CSP UI, **`46 passed, 1 skipped`** (sandbox `CreateHardLinkW`), **`> 91%`** branch coverage | `scripts/verify.py` |
