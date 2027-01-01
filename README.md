# Win-Shield — Local-First Windows Disk Hygiene, Shield Vault & FTS5 Search

[![CI](https://github.com/ImdataScientistSachin/Win-Shield/actions/workflows/ci.yml/badge.svg)](https://github.com/ImdataScientistSachin/Win-Shield/actions/workflows/ci.yml)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB.svg?logo=python&logoColor=white)](#5-how-to-run--showcase-win-shield)
[![Tests: 55 Passed](https://img.shields.io/badge/Pytest-55%2F55%20Passing-10b981.svg)](./tests)
[![Branch Coverage: 91%](https://img.shields.io/badge/Branch%20Coverage-91.0%25-0ea5e9.svg)](./scripts/verify.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b.svg)](./LICENSE)

**Win-Shield** is a local-first Windows 11 workstation platform engineered for personal power users—including modest 4–8 GB RAM laptops—combining **reversible disk hygiene**, **layered Argon2id + Windows DPAPI file encryption** with optional **VeriFace-Shield** local biometric lease gating, and **sub-15 ms SQLite FTS5 search** with zero cloud dependencies and zero telemetry.

> **Documentation Map:** [instructions.md](./instructions.md) · [PROJECT_OVERVIEW.md](./PROJECT_OVERVIEW.md) · [PROJECT_STATUS.md](./PROJECT_STATUS.md) · [docs/BLUEPRINT.md](./docs/BLUEPRINT.md) · [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) · [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md) · [docs/INTERVIEW_MASTER_GUIDE.md](./docs/INTERVIEW_MASTER_GUIDE.md) · [NOTICE](./NOTICE)

---

## 1. Core Capabilities

1. **Reversible Disk Hygiene (Zero Auto-Delete):**
   - **4-Stage Exact Duplicate Detector:** Collapses NTFS hard links sharing `(volume_serial, file_id)` (which reclaim zero bytes if deleted), groups by file size, filters via 4 KB head/tail `BLAKE3` partial hashes, and confirms via full streaming `BLAKE3 + SHA-256`.
   - **Plain-Language Lifecycle Scanner:** Surfaces stale `Downloads` installers/archives, dormant large files, and aged `.tmp`/`.bak`/oversized `.log` artifacts with human-readable rationales and sensitivity risk badges.
   - **Per-Volume Soft Quarantine & 1-Click Undo:** Moves files atomically on the same NTFS volume (`<vol>:\$WinShield\quarantine\<action_id>\` or same-volume `.winshield_quarantine`) backed by a `synchronous=FULL` Write-Ahead Intent Journal (`pending → done → restored`) and byte-for-byte `BLAKE3` Undo verification.
   - **Fail-Closed Recycle Bin Probe:** Opt-in Windows Recycle Bin support probes `GetDriveTypeW`, `SHQueryRecycleBinW`, and conservative volume quota beforehand—**refusing rather than falling back** to permanent deletion when recoverability cannot be guaranteed.
2. **Shield Vault & VeriFace-Shield Biometric Gate:**
   - **Layered Master KEK:** 32-byte Master KEK wrapped under an **Argon2id** (`64 MB`, `time_cost=3`, `parallelism=2`) user passphrase key *and* **Current-User Windows DPAPI** (`CryptProtectData` + static application entropy).
   - **Mandatory 256-bit Recovery Key Gate:** File sealing is cryptographically blocked until the user verifies their one-time 256-bit Recovery Key (`recovery_verified = 1`).
   - **Crash-Safe Envelope Encryption:** Each file is sealed with a unique 32-byte `DEK`, distinct `content_nonce` and `dek_wrap_nonce` (`AES-256-GCM`), an encrypted JSON metadata header, an `HMAC-SHA256` `metadata_mac`, `os.fsync` + atomic `os.replace`, and a **disk re-read SHA-256 round-trip check** before FTS5 purge and plaintext unlink.
   - **Sidecar Biometric Lease Renewal:** Connects over `127.0.0.1:8000` to the companion `VeriFace-Shield` biometric engine using per-boot HMAC challenge/verdict binding to renew short-lived (`120 s`) active session leases, with a rate-limited local Argon2id fallback PIN (`5` failures → `300 s` cooldown).
   - **Tamper-Evident Audit Ledger:** Isolated `vault.db` (`synchronous=FULL`) maintains an append-only `SHA-256` hash-chained `audit_log` protected by SQLite `BEFORE UPDATE` / `BEFORE DELETE` `RAISE(ABORT)` triggers.
3. **Redaction-First Instant Search & Adaptive Hardware Governor:**
   - **Zero Secret Leakage in FTS5 (Rule N3):** Sensitive extensions (`.env`, `.pem`, `.key`, `.pfx`, `.kdbx`, `id_rsa`) and `HIGH`/`CRITICAL` content matches (PEM keys, AWS keys, GitHub PATs, API tokens, Verhoeff Aadhaar, BIN+Luhn payment cards, high-entropy assignments) are indexed **metadata-only**—zero plaintext secrets ever enter `files_fts`, logs, or `audit_log`.
   - **Rank-Optimized FTS5 + Filename Trigram:** `unicode61 remove_diacritics 2` with `prefix='2 3'` + `files_name_trigram` synchronized by $O(\log N)$ integer `rowid`, supporting structured filters (`ext:`, `size:>`, `size:<`, `sensitive:`, `vaulted:true`).
   - **OneDrive Cloud-Hydration Guard:** Inspects Win32 `FILE_ATTRIBUTE_OFFLINE`, `RECALL_ON_OPEN`, and `RECALL_ON_DATA_ACCESS` via `lstat` without opening dehydrated cloud placeholders (`0` bytes hydrated).
   - **EWMA + Hysteresis Hardware Governor:** Dynamically selects `Tier 0 (120 MB cap)`, `Tier 1 (200 MB cap)`, or `Tier 2 (350 MB cap)` using 30 s EWMA CPU smoothing, 5-minute dwell hysteresis, Schmitt-trigger deadbands, and immediate battery downshifting.
4. **Hardened Local Daemon & Swiss-Industrial Workstation UI:**
   - **Strict Loopback Boundary (Rule N5):** Binds `127.0.0.1` only, enforces `Host` allowlist (DNS-rebinding defense), `Origin` CSRF validation on state-changing verbs, per-boot `X-WinShield-Token` header auth, and a **zero-`unsafe-inline` Content Security Policy** (`script-src 'self'; style-src 'self'`).
   - **Zero-Build Modular UI + Edge WebView2 App Shell:** Served from `/static/styles.css` and `/static/app.js` with keyboard navigation (`Ctrl+K`, `Alt+1..4`), an in-app **Swiss-Industrial Folder & File Browser Modal** (local drive & quick-access picker with protected-path guardrails), live telemetry gauges, and optional borderless Edge `--app` desktop mode.

---

## 2. System Architecture

```mermaid
flowchart LR
    subgraph UI_CLI["Driving Adapters"]
        WEB["Swiss-Industrial Web UI<br/>(/, /static/app.js, /static/styles.css)"]
        EDGE["Desktop App Launcher<br/>(Edge WebView2 --app)"]
        CLI["Click CLI<br/>(serve, desktop, demo, scan, search, dedupe, diagnose, uninstall)"]
        API["FastAPI Local Daemon (127.0.0.1:8765)<br/>Host + Origin + X-WinShield-Token + Strict CSP"]
    end

    subgraph CORE["Pure Hexagonal Core (Zero OS / DB / Crypto / HTTP Imports)"]
        GOV["HardwareGovernor<br/>(EWMA + Dwell Hysteresis)"]
        SRCH["SearchService & Sensitivity<br/>(Verhoeff, BIN+Luhn, Entropy)"]
        CLN["Dedupe, Lifecycle & CleanupService<br/>(Write-Ahead Journal + Refuse-Don't-Fallback)"]
        VLT["VaultService & VaultKeys<br/>(Layered KEK, Leases, Rate Limiter)"]
        JOBS["JobManager<br/>(Bounded Async Pool + Cancel)"]
    end

    subgraph ADAPTERS["Driven Adapters"]
        PLAT["Windows Platform<br/>(\\?\ Paths, FileID, OneDrive Guard, Quarantine,Probed Recycle, Watcher)"]
        IDXDB["index.db (Single-Writer WAL)<br/>(files, files_fts, files_name_trigram, cleanup_journal)"]
        VLTDB["vault.db (Single-Writer, sync=FULL)<br/>(vault_meta, vault_items, hash-chained audit_log)"]
        SEC["Crypto & Sidecar Client<br/>(Argon2id 64MB, Win32 DPAPI, AES-256-GCM, VeriFace HMAC Client)"]
    end

    VF["VeriFace-Shield Sidecar<br/>(http://127.0.0.1:8000)"]

    WEB --> API
    EDGE --> WEB
    CLI --> CORE
    API --> CORE
    CORE --> PLAT
    CORE --> IDXDB
    CORE --> VLTDB
    CORE --> SEC
    SEC <--> VF
```

---

## 3. Measured Windows 11 Benchmarks

All numbers below were measured on the reference Windows 11 (`10.0.26300`) host running Python `3.12.4` and SQLite `3.45.3` (`FTS5` enabled) via `scripts/run_benchmarks.py` and `scripts/spikes/g1..g6`:

### 3.1 FTS5 Search Scaling (`unicode61 + prefix='2 3'` + `files_name_trigram`)

| Corpus Size | Index Throughput | DB Size (incl. WAL) | Process RSS | Full-Token (`p50` / `p95`) | 3-Char Prefix (`p50` / `p95`) | Filename Substring Trigram (`p50` / `p95`) | Filtered Lexical (`p50` / `p95`) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **20,000 docs** | `15,996 docs/s` | `26.87 MB` | `40.79 MB` | `2.92 ms` / **`3.71 ms`** | `4.93 ms` / **`5.88 ms`** | `0.77 ms` / **`1.47 ms`** | `8.30 ms` / **`10.34 ms`** |
| **50,000 docs** | `12,360 docs/s` | `59.13 MB` | `41.63 MB` | `7.77 ms` / **`11.46 ms`** | `12.17 ms` / **`15.29 ms`** | `0.72 ms` / **`1.37 ms`** | `20.08 ms` / **`24.32 ms`** |
| *Baseline SLO* | `>= 33 docs/s` | — | `<= 120 MB` (T0) | `p95 <= 50 ms` | `p95 <= 120 ms` | `p95 <= 120 ms` | `p95 <= 120 ms` |

### 3.2 Scanner, Deduplication, Cryptography & Memory Telemetry

| Subsystem Benchmark | Measured Result | Target / Budget | Source |
| :--- | :--- | :--- | :--- |
| **Cold NTFS Metadata Scan (800 files)** | **`96,809 files/min`** (`495.8 ms`) | `>= 2,000 files/min` | `scripts/run_benchmarks.py` |
| **Cold Content + Secret-Redaction Scan (800 files)** | **`14,486 files/min`** (`3.31 s`) | Bounded `256 KB`/file | `scripts/run_benchmarks.py` |
| **Warm Incremental Unchanged Scan (800 files)** | **`82,989 files/min`** (`578.4 ms`) | `mtime_ns + size` skip | `scripts/run_benchmarks.py` |
| **Streaming `BLAKE3` vs `SHA-256` Throughput** | **`2,618.6 MB/s`** vs `325.5 MB/s` (**`8.04x` faster**) | Multi-stage dedupe | `scripts/run_benchmarks.py` |
| **Argon2id (64 MB, t=3, p=2) + Win32 DPAPI Unwrap** | **`p50 = 146.37 ms`** (`G2` single-pass: `113.47 ms`) | `<= 250 ms` interactive | `scripts/run_benchmarks.py` / `g2` |
| **Crash-Safe 8 MB Vault Seal (`encrypt + fsync + disk re-read SHA-256`)** | **`121.70 ms`** (`65.7 MB/s` effective) | Atomic `.wsv.tmp` → `.wsv` | `scripts/run_benchmarks.py` |
| **Verified 8 MB Unvault (`MAC + decrypt + SHA-256 + fsync`)** | **`67.05 ms`** (`119.3 MB/s` effective) | Byte-exact restore | `scripts/run_benchmarks.py` |
| **Hash-Chained `audit_log` Verification (200 rows)** | **`11.24 ms`** | Trigger-protected SHA-256 | `scripts/run_benchmarks.py` |
| **Sensitivity Classifier Precision / Recall / F1** | **`Precision = 1.00` · `Recall = 1.00` · `F1 = 1.00`** (`2.38 MB/s`) | `>= 0.90` P & R | `scripts/run_benchmarks.py` |
| **Daemon Active Memory Footprint (`RSS`)** | **`32.88–54.52 MB`** across full workload & daemon tests | Tier 0 `<= 120 MB` | `scripts/run_benchmarks.py` / `g5` |
| **Watcher 5,000-Event Burst Convergence (`watchdog 7.1.1`)** | **`5.06 s`** total (`440.4 ms` reconcile, `0` starvation) | `< 30 s` convergence | `scripts/spikes/g3_watcher_burst.py` |
| **OneDrive Dehydrated Placeholder Scan** | **`0` bytes hydrated** across `7` live cloud placeholders | `0` bytes hydrated | `scripts/spikes/g6_onedrive_attrs.py` |

---

## 4. Honest Security Boundaries

Every security claim in Win-Shield traces directly to [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md):

- **Protected When Locked:** Offline disk theft, other local Windows accounts, accidental cloud uploads of `vault/`, and **same-user background processes while the Vault is locked** (because `CryptUnprotectData` alone yields only the Argon2id-encrypted KEK envelope).
- **Protected Against Browser Attacks:** Loopback `127.0.0.1` binding, strict `Host` header allowlist (blocks DNS rebinding), `Origin` verification on mutations, per-boot `X-WinShield-Token`, and strict CSP (`script-src 'self'; style-src 'self'`).
- **Disclosed User-Mode Limitations:** No user-mode application can defend against an active keylogger or process-memory dumper running as the same Windows user *while the Vault is unlocked*. Additionally, unlinking a plaintext file after sealing cannot erase residual sectors in SSD wear-leveling blocks, NTFS journals, Volume Shadow Copies (VSS), or OneDrive cloud version history—enable **Windows BitLocker** for full-volume protection.

---

## 5. How to Run & Showcase Win-Shield

### Step 1 — Environment Setup (`uv` + Python 3.12)

```powershell
git clone https://github.com/ImdataScientistSachin/Win-Shield.git
cd Win-Shield
uv sync --extra dev --frozen
```

*(All commands can be invoked directly through `.\.venv\Scripts\winshield.exe` or `.\.venv\Scripts\python.exe -m winshield.cli.main`.)*

### Step 2 — 60-Second Guided Showcase Sandbox (Safe Synthetic Data)

Seed an isolated demo folder containing exact duplicates, a 95-day-old stale `Downloads` installer archive, aged `.bak` clutter, synthetic `.env`/API credentials (demonstrating metadata-only redaction), and searchable technical documents—without touching your personal files:

```powershell
.\.venv\Scripts\winshield.exe demo --dir .\showcase_sandbox
```

Now launch the **Swiss-Industrial Workstation UI** against that demo dataset:

```powershell
# Option A: Launch local daemon and open http://127.0.0.1:8765 in any browser
.\.venv\Scripts\winshield.exe serve --data-dir .\showcase_sandbox\.ws_demo_data

# Option B: Launch as a native-feel borderless Edge WebView2 desktop window
.\.venv\Scripts\winshield.exe desktop --data-dir .\showcase_sandbox\.ws_demo_data
```

### Step 3 — What to Showcase Live in the Workstation UI

1. **Top Telemetry Strip & Left Hardware Governor Rail:**
   - Show live **Process RSS** (`~52 MB` vs `120/200 MB` budget), CPU EWMA, worker pool cap, and switch the **Hardware Governor Override** dropdown (`Auto` → `Tier 0` → `Tier 2`) to watch live resource budgets adapt immediately.
2. **`01 · Instant Search` (`Ctrl+K`):**
   - Type `for` or `rep` for live `140 ms`-debounced prefix search, or `eport` for trigram filename substring matching.
   - Click the **`CRITICAL Secrets`** filter chip: observe that `staging_sample.env` and `incident_handoff_redaction_demo.txt` are flagged `CRITICAL` with **zero secret bytes** stored in `files_fts`.
3. **`02 · Cleaner & Undo` (`Alt+2`):**
   - Click **Scan Exact Duplicates** and **Scan Lifecycle Clutter**.
   - In **Exact Duplicate Groups**, notice how `Reports\Q4_Storage_Forecast_2026.txt` is marked **`PRIMARY KEEP`** while the `Downloads` copy is marked **`REDUNDANT COPY`**. Click **Quarantine 1 Duplicate(s)**.
   - Scroll down to **Write-Ahead Quarantine & 1-Click Undo Journal** and click **1-Click Undo**: Win-Shield verifies the `BLAKE3` checksum, restores the file atomically on the same volume, and re-indexes it immediately.
4. **`03 · Shield Vault & VeriFace Biometric` (`Alt+3`):**
   - Enter a passphrase (`>= 8` chars) and optional 6-digit Fallback PIN → click **Initialize Shield Vault**.
   - Click **Copy Key**, paste the 256-bit **Recovery Key**, and click **Verify Recovery Key** (demonstrating the mandatory lockout-prevention gate).
   - Unlock the session (watch the 120-second lease bar activate), seal a file from the demo folder into an encrypted `.wsv` blob, confirm it vanishes from disk and normal search, and click **Unvault & Restore** to verify MAC + `SHA-256` restoration.
5. **`04 · Audit Ledger` (`Alt+4`):**
   - Inspect the **`GENESIS → HEAD SHA-256 VERIFIED`** hash-chained audit ledger and filter events by assurance class (`Passphrase`, `VeriFace Biometric`, `Fallback PIN`).

### Step 4 — Optional Live Pairing with `VeriFace-Shield` Biometric Sidecar

In a second PowerShell terminal, start the companion biometric sidecar on `127.0.0.1:8000`:

```powershell
git clone https://github.com/ImdataScientistSachin/VeriFace-Shield.git
cd VeriFace-Shield
.\.venv\Scripts\python.exe -m uvicorn app.server:app --host 127.0.0.1 --port 8000
```

Win-Shield's left rail automatically switches to **`VeriFace: Sidecar Online`** (emerald LED). Expand **VeriFace-Shield Biometric Presence & Lease Renewal** in `03 · Shield Vault` to capture a live webcam frame (or send a synthetic frame) and renew active Vault leases with cryptographic HMAC challenge binding.

---

## 6. CLI & Verification Reference

```powershell
# Index, search, and dedupe from the terminal
.\.venv\Scripts\winshield.exe scan ".\showcase_sandbox" --data-dir ".\showcase_sandbox\.ws_demo_data"
.\.venv\Scripts\winshield.exe search "Forecast ext:txt" --data-dir ".\showcase_sandbox\.ws_demo_data"
.\.venv\Scripts\winshield.exe dedupe --data-dir ".\showcase_sandbox\.ws_demo_data"
.\.venv\Scripts\winshield.exe vault-status --data-dir ".\showcase_sandbox\.ws_demo_data"

# Export privacy-safe local diagnostics (zero secrets or queries)
.\.venv\Scripts\winshield.exe diagnose --out .\diag_bundle.zip --data-dir ".\showcase_sandbox\.ws_demo_data"

# Safe uninstall (decrypts & exports any remaining Vault items first when --vault-out is supplied)
.\.venv\Scripts\winshield.exe uninstall --yes --data-dir ".\showcase_sandbox\.ws_demo_data" --vault-out ".\exported_vault" --passphrase "YourVaultPassphrase"

# Run the 9-stage engineering verification gate (AST/LF, Rule N4, Rule R1, stub sweep, shape, ruff, mypy --strict, pytest >=90% branch cov)
.\.venv\Scripts\python.exe scripts\verify.py

# Run the full reproducible Windows 11 benchmark suite
.\.venv\Scripts\python.exe scripts\run_benchmarks.py
```
