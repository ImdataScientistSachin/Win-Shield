# Win-Shield — Complete System Mastery, Architecture & Interview Proof Guide

> **Purpose:** This single-document master reference gives you **100% end-to-end mastery** of **Win-Shield** from three perspectives:
> 1. **Your Perspective (Builder & Owner):** Everything we built, why every decision was made, how every module works, real bugs we caught and fixed, and all measured Windows 11 numbers.
> 2. **Technical Interviewer Perspective (SDE / Security / Systems):** Deep system-design, cryptography, SQLite internals, Windows NTFS, and performance Q&A—with crisp, defensible answers and honest trade-offs.
> 3. **HR & Hiring Manager Perspective (Behavioral & Impact):** 30-second / 2-minute / 5-minute pitches, STAR behavioral stories, ownership examples, and resume-ready bullet points.
>
> **Governing Docs:** [README.md](../README.md) · [PROJECT_OVERVIEW.md](../PROJECT_OVERVIEW.md) · [PROJECT_STATUS.md](../PROJECT_STATUS.md) · [BLUEPRINT.md](./BLUEPRINT.md) · [ARCHITECTURE.md](./ARCHITECTURE.md) · [THREAT_MODEL.md](./THREAT_MODEL.md)

---

## PART 1 — YOUR PERSPECTIVE: COMPLETE TECHNICAL MASTERY

### 1.1 What Is Win-Shield & What Problem Does It Solve?

Personal Windows power users—especially those on **4–8 GB RAM laptops**—face three fragmented, risky problems that existing tools handle poorly:

1. **Unsafe Disk Cleanup:** Windows Recycle Bin silently permanently deletes files that exceed quota, reside on USB/network drives, or have recycling disabled—and moving files from `D:\` to `C:\` copies gigabytes across drives.
   - **Win-Shield's Solution:** Zero auto-deletion. Cleanup defaults to **Per-Volume Soft Quarantine** (`<vol>:\$WinShield\quarantine\<action_id>\`) using atomic same-volume renames, backed by a `synchronous=FULL` **Write-Ahead Intent Journal** (`pending → done → restored`) and byte-verified (`BLAKE3`) **1-click Undo**. Opt-in Recycle Bin is guarded by a **fail-closed capability probe** (`SHQueryRecycleBinW` + `GetDriveTypeW` + quota check) that *refuses* rather than falling back to permanent delete.
2. **Dishonest Local File Security ("DPAPI-Only Theater"):** Many Windows utilities encrypt files using only `CryptProtectData` (DPAPI), which allows *any* background script or malware running in the same logged-in Windows user session to silently call `CryptUnprotectData` and decrypt everything. Meanwhile, adding local biometric AI in-process balloons RAM past 400 MB.
   - **Win-Shield's Solution:** **Shield Vault** layers an **Argon2id (`64 MB`) User Passphrase** *on top of* **Current-User Windows DPAPI + static app entropy**, requires mandatory **256-bit Recovery Key verification** before locking the first file, seals each file with a fresh 32-byte DEK (`AES-256-GCM`) + `os.fsync` + disk re-read SHA-256 verification, and integrates **`VeriFace-Shield`** (`127.0.0.1:8000`) strictly as a **loopback HMAC-authenticated sidecar** for short-lived (`120 s`) active-session biometric lease renewal.
3. **Slow / Heavy / Leaky Desktop Search:** Heavy semantic AI indexers thrash low-end CPUs and RAM, accidentally download dehydrated OneDrive cloud files, or index `.env` / private keys straight into plaintext search tables.
   - **Win-Shield's Solution:** A **Redaction-First SQLite FTS5 Search Engine** (`unicode61 + prefix='2 3'` + `files_name_trigram`) governed by an **EWMA + 5-minute dwell hysteresis Hardware Governor** (`Tier 0: 120 MB` / `Tier 1: 200 MB` / `Tier 2: 350 MB`), inspecting OneDrive `RECALL_ON_DATA_ACCESS` via `lstat` (`0` bytes hydrated) and indexing `HIGH`/`CRITICAL` sensitive files **metadata-only** (`0` secret bytes in `files_fts`).

---

### 1.2 End-to-End Architecture & Layering (Hexagonal / Ports & Adapters)

Win-Shield enforces **Rule R1**: strict one-way dependencies under `src/winshield/`, verified automatically by AST inspection in [verify.py](../scripts/verify.py) and `tests/contract/test_architecture_rules.py`:

```text
Driving Adapters (api/, cli/, ui/)
        │
        ▼
Pure Domain Core (core/)          <-- ZERO OS, DB, HTTP, or crypto imports!
        │
        ▼
Ports / Protocols (ports/)        <-- typing.Protocol interfaces owned by core/
        ▲
        │ implements
Driven Adapters (platform/, store/, index/, security/)
```

#### Complete Subsystem & File Map

| Layer | File(s) | Exact Responsibility |
| :--- | :--- | :--- |
| **Config & Wiring** | `config.py`, `runtime.py` | Immutable `WinShieldSettings` (`frozen=True`, `extra="forbid"`, loopback-only validators); `WinShieldRuntime` composition root wiring all adapters, jobs, watcher, and periodic reconciliation. |
| **Pure Core (`core/`)** | `models.py`, `errors.py` | Canonical immutable dataclasses/enums (`HardwareTier`, `ScanOutcome`, `SensitivityLevel`, `VaultLease`, `CleanupIntent`, `JobSnapshot`) and typed `WinShieldError` hierarchy with stable `code`, `message`, `remediation`. |
| | `hardware_governor.py` | Control-system governor: `alpha=0.30` EWMA CPU smoothing, `300 s` dwell hysteresis, Schmitt trigger (`>75%` downshift / `<=60%` upshift), immediate battery/low-RAM emergency downshift. |
| | `search.py` | Query parser supporting `ext:`, `size:>`, `size:<`, `sensitive:`, `vaulted:true` + lexical terms. |
| | `dedupe.py` | 4-stage deduplication: `(volume_serial, file_id)` hard-link collapse → `logical_size_bytes` grouping → 4 KB head/tail `BLAKE3` partial hash → full streaming `BLAKE3 + SHA-256`. |
| | `lifecycle.py` | Rule engine surfacing `STALE_DOWNLOAD_ARCHIVE`, `LARGE_DORMANT_FILE`, and `TEMP_OR_LOG_BLOAT` with plain-language rationales (never auto-deletes). |
| | `cleanup.py` | Write-ahead cleanup executor (`PENDING` before move → atomic rename → verify → `DONE`), byte-verified `BLAKE3` Undo, and startup crash reconciliation. |
| | `sensitivity.py` | Metadata-only extension/filename gate + pre-FTS redactor (`PEM`, `AWS`, `GitHub`, API tokens, `Verhoeff` Aadhaar, `BIN+Luhn` cards, context-gated Indian `PAN` capped at `MEDIUM`, Shannon entropy `>= 3.95`). |
| | `vault_keys.py`, `vault_service.py` | Layered Master KEK setup, mandatory Recovery Key check, `RLock` session/lease management (`120 s` TTL), `AttemptRateLimiter` (5 failures → `300 s` lockout), `max_vault_file_bytes` (`256 MB`) guard, crash-safe lock/unvault. |
| | `jobs.py` | Bounded `ThreadPoolExecutor` (`max_workers=4`), active-kind conflict guard, cooperative `cancel_event`, terminal job pruning (`max_retained_terminal=100`). |
| **Ports (`ports/`)** | `filesystem.py`, `storage.py`, `security.py`, `system.py` | `PathPolicyPort`, `FileSystemPort`, `RecycleProbePort`, `QuarantineStorePort`, `IndexRepoPort`, `JournalRepoPort`, `VaultRepoPort`, `AuditRepoPort`, `KdfPort`, `DpapiPort`, `VaultCryptoPort`, `BiometricSidecarPort`, `ClockPort`, `EntropyPort`, `HardwareProbePort`. |
| **Platform (`platform/`)** | `paths.py` | NFC Unicode normalization, segment validation *before* `abspath` (catches trailing spaces/dots), `\\?\` & `\\?\UNC\` extended prefixing, NTFS `.casefold()` keys, reserved device name rejection (`CON`, `NUL`, `COM1`..), canonical self-exclusion (`$winshield`, `data_dir`, `C:\Windows`). |
| | `win32_fs.py` | `os.stat(follow_symlinks=False)`, fixed 16-char hex `volume_serial` / `file_id`, `GetCompressedFileSizeW` allocated bytes, OneDrive `0x00441000` placeholder mask (`0` hydration), locked-file `WinError 32/33` taxonomy, `BLAKE3` + `SHA-256` streaming. |
| | `recycle_probe.py` | Pre-flight `GetDriveTypeW`, `GetDiskFreeSpaceExW`, `SHQueryRecycleBinW`, and conservative 5% quota check (`refuse-don't-fallback` via `send2trash`). |
| | `quarantine.py` | Same-volume quarantine root resolution (`preferred_root/.winshield_quarantine`, `<drive>:\$WinShield\quarantine`, etc.), `st_dev` cross-volume refusal, `\\?\` atomic `os.replace`, empty dir cleanup on restore. |
| | `watcher.py` | `watchdog 7.1.1` `ReadDirectoryChangesW` bridge with self-exclusion, idempotent `watch_root`/`unwatch_root`, and overflow dirty-root tracking. |
| **Split Storage (`store/`)** | `writer_queue.py`, `migrations.py` | `SingleWriterSqlite`: 1 dedicated writer thread per DB (`queue.Queue(2048)`), `PRAGMA journal_mode=WAL`, `busy_timeout=5000`, `sync_full` override support, lock-tracked `query_only=1` reader registry closed cleanly on shutdown. |
| | `index_schema.py`, `mappers.py`, `index_db.py` | Isolated `index.db` (`synchronous=NORMAL` for index batches, `FULL` for `cleanup_journal`); `files_fts` (`unicode61 + prefix='2 3'`) + `files_name_trigram` synchronized by integer `rowid`; `PRAGMA quick_check` startup self-heal; `/v1/system/overview` stats. |
| | `vault_db.py` | Isolated `vault.db` (`synchronous=FULL` always): `vault_meta`, `vault_items`, and `audit_log` protected by `BEFORE UPDATE`/`BEFORE DELETE` `RAISE(ABORT)` triggers and `SHA-256` chaining. |
| **Index (`index/`)** | `fts5.py`, `text_extractor.py`, `scanner.py` | Sanitized FTS5 `MATCH` builders, bounded `256 KB` extraction with pre-FTS redaction, resumable checkpointed directory walker + `index_single_file()` for live watcher/undo/unvault. |
| **Security (`security/`)** | `argon2_kdf.py`, `dpapi_win32.py`, `aead.py`, `veriface_client.py` | `Argon2id` (`64 MB`, `t=3`, `p=2`), Win32 `CryptProtectData`/`CryptUnprotectData` with error taxonomy, `AES-256-GCM` envelope encryption + `HKDF-SHA256` metadata MAC, and HMAC-challenge-bound `httpx` client to `VeriFace-Shield` (`127.0.0.1:8000`). |
| **API, UI & CLI** | `api/` (`server.py`, `security_middleware.py`, `schemas.py`, `routes_*.py`) | FastAPI `127.0.0.1:8765` daemon, `Host`/`Origin`/`X-WinShield-Token` guard, zero-`unsafe-inline` CSP (`script-src 'self'; style-src 'self'`), strict `extra="forbid"` DTOs, SSE job stream. |
| | `ui/` (`index.html`, `styles.css`, `app.js`, `desktop.py`) | Zero-build Swiss-Industrial Obsidian workstation + Edge WebView2 (`--app`) launcher. |
| | `cli/` (`main.py`, `demo_seed.py`) | `serve`, `desktop`, `demo`, `scan`, `search`, `dedupe`, `vault-status`, `diagnose`, `uninstall --vault-out`. |

---

### 1.3 What "Models" & Algorithms Does Win-Shield Use?

> **Important Interview Distinction:** Win-Shield v1 **deliberately does NOT run heavy neural/LLM embedding models in-process**. On a 4–8 GB laptop, embedding models would violate the Tier 0 `<= 120 MB` RSS budget. Instead:
> - **Biometric / Vision / Anti-Spoofing AI** is isolated in the companion **`VeriFace-Shield`** sidecar (`127.0.0.1:8000`: MiniFASNet passive PAD, optical active liveness, KLT tracking, 112×112 face recognition).
> - **Win-Shield itself** uses deterministic, zero-bloat algorithmic models:
>   1. **Control-System Hardware Governor:** Exponentially Weighted Moving Average (`EWMA`, $\alpha=0.30$) + `300 s` Dwell Hysteresis + Schmitt-trigger deadbands (`75%` / `60%`).
>   2. **Information Retrieval Ranking:** SQLite FTS5 **BM25** (`unicode61 remove_diacritics 2`, `prefix='2 3'`) + **Filename Trigram** fallback.
>   3. **Deterministic Secret & PII Classifiers:** **Verhoeff** mod-10 dihedral checksum (12-digit Aadhaar), **BIN prefix + Luhn mod-10** (payment cards), **Shannon Entropy** ($H \ge 3.95$ bits/char with placeholder allowlist), **Context-gated regex** (Indian PAN capped at `MEDIUM` confidence), and exact token rules (`PEM`, `AKIA/ASIA`, `ghp_/github_pat_`, `sk-/sk_live_/xox*`).
>   4. **Cryptographic Primitives:** `Argon2id` (`64 MB`), `Windows DPAPI`, `AES-256-GCM` (unique 32B DEK, distinct 12B nonces), `HKDF-SHA256`, `HMAC-SHA256`, `SHA-256`, and `BLAKE3` (`2.62 GB/s`).
>   5. **Phase 6 (Intentionally Deferred):** Optional Tier-2-only fixed-dimension `int8` memory-mapped semantic vector search (`<= 50k` recent docs, `<= 350 MB` RSS).

---

### 1.4 Real Engineering Bugs We Caught & Fixed (Great Interview Stories)

1. **$O(N^2)$ FTS5 `UNINDEXED` `path_key` Bottleneck (`17.5x` Latency Fix):**
   - *Symptom:* In our 50,000-doc benchmark, `full_token` `p95` was `201.2 ms` (above our `50 ms` SLO!) and ingestion slowed down as the table grew.
   - *Root Cause:* `files_fts` had `path_key UNINDEXED`, so `DELETE FROM files_fts WHERE path_key = ?` performed a full FTS scan on every upsert, and joining `files_fts` to `files` before `LIMIT` forced SQLite to join all matching rows before sorting by BM25.
   - *Fix:* Mapped `files_fts.rowid` and `files_name_trigram.rowid` directly to `files.id` (`INTEGER PRIMARY KEY`) for $O(\log N)$ synchronization, and added a rank-first CTE (`WITH matched AS (... ORDER BY rank LIMIT ?)`) before joining `files`. Result: 50k `p95` dropped from **`201.2 ms` → `11.46 ms`** (`17.5x` speedup) and `prefix_3char` `p95` dropped from **`255.5 ms` → `15.29 ms`**.
2. **NTFS 64-bit Unsigned `st_dev` Overflow in SQLite:**
   - *Symptom:* Real NTFS volume serials (e.g., `10826258295243172303`) exceed signed 64-bit `INTEGER` max (`2^63 - 1`), causing SQLite `OverflowError`.
   - *Fix:* Encoded `volume_serial` and `file_id` as fixed 16-character lowercase hex `TEXT` (`f"{int(st.st_dev):016x}"`).
3. **Win32 `os.path.abspath` Silently Stripping Trailing Dots/Spaces:**
   - *Symptom:* Calling `os.path.abspath` before segment validation caused Windows `GetFullPathNameW` to silently strip trailing spaces/dots (e.g. `trailingspace `), bypassing validation!
   - *Fix:* Validated raw segments *before* calling `os.path.abspath`, then applied `\\?\` extended-length prefixing afterward so `.` and `..` still resolve safely.
4. **SQLite Worker-Thread Reader Connection Leak on Windows:**
   - *Symptom:* `SingleWriterSqlite` cached `ro_conn` in `threading.local()`, so `close()` only closed the calling thread's connection—leaving FastAPI/worker threads holding open Windows file locks on `index.db`.
   - *Fix:* Tracked every opened `ro_conn` in a `threading.Lock`-guarded list and closed all of them deterministically in `close()`.
5. **Unvaulting Left `is_vaulted = 1` Stuck in `index.db`:**
   - *Symptom:* Locking a file set `is_vaulted = 1`, and unvaulting restored it on disk without removing the stale `is_vaulted = 1` row—causing `vaulted:true` to still show it and `CleanupService` to permanently refuse cleaning it.
   - *Fix:* Deleted the stale `is_vaulted = 1` record on unvault and immediately invoked `scanner.index_single_file()` on both Quarantine Undo and Vault Unvault.

---

### 1.5 Verified Metrics & Benchmarks Cheat Sheet (Zero Fabricated Numbers)

*Host: Windows 11 (`10.0.26300`), Python `3.12.4`, SQLite `3.45.3`, 4 physical / 8 logical cores, 15.84 GB RAM.*

- **FTS5 Search (50,000 docs, `59.13 MB` DB, `12,360 docs/s` ingest):** Full-token `p95 = 11.46 ms` · Prefix `p95 = 15.29 ms` · Filename trigram `p95 = 1.37 ms` · Filtered lexical `p95 = 24.32 ms`.
- **FTS5 Search (20,000 docs, `26.87 MB` DB, `15,996 docs/s` ingest):** Full-token `p95 = 3.71 ms` · Prefix `p95 = 5.88 ms` · Trigram `p95 = 1.47 ms`.
- **NTFS Incremental Scanner (800 real files):** Cold metadata **`96,809 files/min`** · Cold content + secret redaction **`14,486 files/min`** · Warm unchanged skip **`82,989 files/min`**.
- **Hashing & Vault Crypto:** `BLAKE3` **`2,618.6 MB/s`** (`8.04x` faster than `SHA-256` at `325.5 MB/s`) · Argon2id (`64 MB`) + DPAPI unwrap **`p50 = 146.37 ms`** (`G2` spike: `113.47 ms`) · 8 MB crash-safe seal (`encrypt + fsync + disk re-read SHA-256`): **`121.7 ms`** (`65.7 MB/s`) · 8 MB verified unvault: **`67.05 ms`** (`119.3 MB/s`) · 200-row audit chain verification: **`11.24 ms`**.
- **Sensitivity Classifier:** `Precision = 1.00`, `Recall = 1.00`, `F1 = 1.00` (`2.38 MB/s` redaction throughput).
- **Memory & Live Windows Spikes:** Active RSS **`32.88–54.52 MB`** (well under `120 MB` Tier 0 budget) · 5,000-event `watchdog 7.1.1` burst converged in **`5.06 s`** (`0` starvation) · OneDrive dehydrated placeholder scan hydrated **`0` bytes** across `7` real cloud files.
- **Verification Gate (`scripts/verify.py`):** 9-stage CI gate green (`0` errors, `0` warnings, `46 passed, 1 skipped` sandbox `CreateHardLinkW`, **`92.26%` branch coverage** on `core/` + `platform/paths.py`, `64` files `mypy --strict` clean).

---

## PART 2 — INTERVIEWER PERSPECTIVE: TECHNICAL & SYSTEM DESIGN Q&A

### 2.1 Architecture & System Design

**Q1: Why did you choose Hexagonal (Ports & Adapters) architecture for a local desktop utility?**
- *Strong Answer:* "Because Win-Shield touches high-risk Windows primitives—`ctypes` Win32 calls, DPAPI, `Send2Trash`, `ReadDirectoryChangesW`, and two SQLite databases—alongside strict safety invariants like write-ahead quarantine and Vault lease gating. By keeping `core/` 100% pure Python with zero OS, DB, HTTP, or crypto imports (enforced automatically via AST checks in `scripts/verify.py`), we can unit-test every state transition, rate limiter, deduper stage, and crash-recovery path deterministically in milliseconds using in-memory fakes, achieving `92.26%` branch coverage."

**Q2: Why a local FastAPI daemon (`127.0.0.1:8765`) + modular Web UI + optional Edge `--app` instead of Electron or Tauri?**
- *Strong Answer:* "Electron ships a Chromium + Node runtime that consumes ~150–250 MB RSS before doing any work, blowing past our `120 MB` Tier 0 laptop budget. Python 3.12 + FastAPI + zero-build static assets runs at `33–55 MB` RSS, gives us direct `ctypes` access to Win32 APIs (`SHQueryRecycleBinW`, `CryptProtectData`, `GetCompressedFileSizeW`), and shares the exact same Python 3.12 runtime family as our `VeriFace-Shield` sidecar."

**Q3: Why run `VeriFace-Shield` as a separate loopback sidecar (`:8000`) instead of importing its ML models in-process?**
- *Strong Answer:* "Two reasons: **memory isolation** and **fault isolation**. Loading ONNX/OpenCV/anti-spoofing models in-process would push idle RSS way above `120 MB` on 4 GB laptops, and a native C++ crash in a camera/ML library would take down the cleanup journal or Vault daemon. Keeping `VeriFace-Shield` as an optional loopback sidecar bound by a per-boot HMAC challenge/verdict channel lets Win-Shield stay lightweight and work seamlessly offline via the rate-limited Argon2id fallback PIN."

### 2.2 Security & Cryptography

**Q4: Why isn't Windows DPAPI alone enough to protect the Vault? What does your threat model actually protect—and what does it *not* protect?**
- *Strong Answer:* "DPAPI (`CryptProtectData` with Current-User scope) protects against offline disk theft and other local Windows accounts, *not* against a script running inside your own active Windows session—because any process running as you can call `CryptUnprotectData`. That is why Win-Shield layers an **Argon2id (`64 MB`) User Passphrase** over DPAPI: while the Vault is locked, an in-session script calling DPAPI alone still gets an Argon2id-encrypted blob it cannot unwrap. Equally important, we are **honest about limitations** (Rule N4): no user-mode app can defeat a live keylogger while the Vault is unlocked, and unlinking plaintext cannot erase SSD wear-leveling blocks or VSS shadow copies—so we explicitly disclose that in the UI and recommend BitLocker."

**Q5: Walk me through your crash-safe file-locking sequence. What happens if power is lost mid-operation?**
- *Strong Answer:* "We refuse to lock any file until the user has proven they saved their 256-bit Recovery Key (`recovery_verified = 1`). Then we generate a fresh 32-byte DEK and two separate 12-byte nonces (`content_nonce`, `dek_wrap_nonce`), encrypt the file + JSON header using `AES-256-GCM` into `<vault_id>.wsv.tmp`, call `flush()` + `os.fsync()`, atomically `os.replace()` to `.wsv`, and **re-open `.wsv` from disk to decrypt and verify the plaintext `SHA-256`**. Only after disk round-trip verification passes do we commit to `vault.db` (`synchronous=FULL`), purge `files_fts`, and unlink the plaintext. A crash before commit leaves the original file completely untouched."

**Q6: How do you prevent a malicious browser tab or rogue local process from abusing your local `127.0.0.1:8765` API?**
- *Strong Answer:* "Four layers in `security_middleware.py`: (1) `127.0.0.1`-only socket binding; (2) strict `Host` header allowlist rejecting DNS-rebinding attacks with `403`; (3) `Origin` verification on all state-changing HTTP verbs rejecting cross-site CSRF with `403`; (4) per-boot cryptographic `X-WinShield-Token` required on every `/v1/*` route (`401` otherwise); plus a strict **zero-`unsafe-inline` Content Security Policy** (`script-src 'self'; style-src 'self'`)."

### 2.3 Databases, Storage & Performance

**Q7: Why split `index.db` and `vault.db`, and why use a single-writer thread queue in Python?**
- *Strong Answer:* "SQLite WAL permits concurrent readers alongside one writer, but multi-threaded writes trigger `SQLITE_BUSY` contention. Dedicating one writer thread per DB (`SingleWriterSqlite`) serializes writes cleanly while allowing concurrent `PRAGMA query_only=1` reads. Splitting `index.db` (`synchronous=NORMAL` for high-throughput 500-row FTS batches) from `vault.db` (`synchronous=FULL` always) ensures that if `index.db` ever suffers WAL corruption, Win-Shield quarantines and rebuilds it automatically without ever touching `vault_meta`, `vault_items`, or the trigger-protected hash-chained `audit_log`."

**Q8: How did you hit `< 16 ms` `p95` search at 50,000 files without eating hundreds of MB of RAM?**
- *Strong Answer:* "First, we combined SQLite FTS5 `unicode61 remove_diacritics 2` with `prefix='2 3'` (making 2–3 character prefix queries O(1) index lookups instead of linear scans) and a lightweight `files_name_trigram` table only on filenames rather than duplicating the body text. Second, during benchmarking we discovered an $O(N^2)$ `UNINDEXED` `path_key` delete and pre-`LIMIT` join bottleneck—switching FTS sync to `files.id` (`rowid`) and using a rank-first CTE brought 50k full-token `p95` from `201 ms` down to **`11.46 ms`** (`15.29 ms` for 3-char prefix) at just `41.6 MB` RSS."

### 2.4 Windows Internals & Cleanup Safety

**Q9: How does Win-Shield avoid false duplicates on NTFS hard links, OneDrive hydration storms, and silent Recycle Bin deletion?**
- *Strong Answer:*
  - **Hard Links:** `DedupeService` deduplicates by `(volume_serial, file_id)` first—deleting one hard link reclaims `0` bytes.
  - **OneDrive Cloud Files:** `WindowsFileSystem.inspect_entry` uses `os.stat(..., follow_symlinks=False)` to inspect `FILE_ATTRIBUTE_OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS` without opening the file (`0` bytes hydrated).
  - **Recycle Bin vs. Quarantine:** Cleanup defaults to same-volume Soft Quarantine (`os.replace` verified by `st_dev` + `BLAKE3` Undo). Opt-in Recycle Bin runs `SHQueryRecycleBinW` + drive-type + 5% quota checks beforehand and fails closed on non-fixed drives, oversized files, or non-zero `HRESULT`s.

---

## PART 3 — HR & BEHAVIORAL PERSPECTIVE: PITCHES, STAR STORIES & RESUME

### 3.1 Three Ready-to-Use Project Pitches

- **30-Second Pitch (HR / Recruiter Screen):**
  > "I built **Win-Shield**, a local-first Windows 11 workstation platform for safe disk cleanup, encrypted file protection, and instant local search—engineered specifically to stay under `120 MB` of RAM on everyday laptops. Unlike typical utilities that rely on risky Recycle Bin calls or weak DPAPI-only encryption, Win-Shield uses a write-ahead per-volume Quarantine with 1-click checksum-verified Undo, layers Argon2id + Windows DPAPI with an optional local biometric sidecar (`VeriFace-Shield`), and delivers `11 ms` search across 50,000 files with zero cloud dependency."

- **2-Minute Pitch (Hiring Manager / Technical Screen):**
  > Walk through the **3 core pillars** (Reversible Hygiene → Redaction-First Search + Hardware Governor → Hardened Shield Vault + VeriFace Sidecar), mention the **Hexagonal Architecture** keeping pure domain logic isolated from Win32/SQLite, and close with **3 concrete numbers**: `11.46 ms` p95 search at 50k docs, `17.5x` optimization from benchmarking, and `92.26%` branch coverage enforced by a 9-stage CI gate (`ruff`, `mypy --strict`, AST checks, fault-injection tests).

---

### 3.2 STAR Behavioral Interview Stories (From Real Work on This Repo)

#### Story 1 — Finding & Fixing a Hidden Performance Cliff via Benchmarking (*Problem Solving / Ownership*)
- **Situation:** During our 50,000-document scaling benchmark, full-token FTS5 search `p95` spiked to `201.2 ms`—4× slower than our `50 ms` SLO target—even though SQLite FTS5 should be sub-20 ms.
- **Task:** Diagnose why latency degraded super-linearly and bring 50k search well under the `50 ms` / `120 ms` targets without increasing memory usage.
- **Action:** Profiled the query plan and schema. Found that `files_fts` had `path_key UNINDEXED`, causing $O(N)$ FTS scans during updates and forcing SQLite to join all matching `files` rows before applying `ORDER BY rank LIMIT`. Rewrote synchronization to bind `files_fts.rowid` directly to `files.id` and introduced a rank-first CTE (`ORDER BY rank LIMIT ?`) before joining `files`.
- **Result:** 50k full-token `p95` dropped **`17.5x`** from `201.2 ms` to **`11.46 ms`** (3-char prefix **`15.29 ms`**) at `41.63 MB` RSS, and ingestion jumped to `12,360 docs/s`.

#### Story 2 — Saying "No" to Scope Creep & De-Risking Before Building (*Engineering Judgment / Prioritization*)
- **Situation:** The initial concept included local neural/semantic vector search alongside FTS5, cleaners, and an encrypted vault for v1.
- **Task:** Ensure the platform ships reliably on 4–8 GB RAM Windows laptops without sacrificing crash safety or responsiveness.
- **Action:** Ran Phase 0 Windows 11 measurement spikes (`G1–G6`) first. Proved that FTS5 `prefix='2 3'` + trigram already hit sub-millisecond/low-millisecond latency at `~41–52 MB` RSS, while in-process neural embeddings would breach Tier 0's `120 MB` RAM ceiling. Formally deferred Phase 6 Semantic Search post-v1 and isolated biometric AI into the `VeriFace-Shield` loopback sidecar.
- **Result:** Shipped a zero-compromise v1 where all 6 platform spikes, security boundaries, and SLO regression gates pass deterministically.

#### Story 3 — Designing for Honest Security & Zero Silent Data Loss (*Security Mindset / Integrity*)
- **Situation:** Standard desktop cleaners silently lose files via Recycle Bin edge cases, and DPAPI-only vaults give users a false sense of security against same-user malware.
- **Task:** Build cleanup and encryption workflows that fail safely and never overclaim security properties.
- **Action:** Built a write-ahead cleanup journal (`synchronous=FULL`) with startup crash reconciliation, per-volume quarantine, and a fail-closed Recycle Bin probe; layered Argon2id (`64 MB`) over DPAPI; added mandatory 256-bit Recovery Key verification before locking; and enforced an automated Rule N4 linter blocking exaggerated security claims in code/docs.
- **Result:** Fault-injection tests prove zero file loss across simulated crashes, and every security boundary in the UI/docs maps 1-to-1 to [THREAT_MODEL.md](./THREAT_MODEL.md).

---

### 3.3 Resume & Portfolio Bullet Points

- **Engineered Win-Shield**, a local-first Windows 11 disk-hygiene, encryption, and search platform in **Python 3.12 / FastAPI / SQLite FTS5**, maintaining **`33–55 MB` RSS** via an **EWMA + 5-minute dwell Hardware Governor** (`Tier 0/1/2`).
- **Optimized SQLite FTS5 (`unicode61 + prefix='2 3'` + filename trigram)** using integer `rowid` synchronization and rank-first CTEs, cutting 50,000-document `p95` search latency **`17.5x`** (`201.2 ms` → **`11.46 ms`**) and indexing at **`12,360 docs/s`**.
- **Designed crash-safe reversible cleanup & `AES-256-GCM` Vault**, combining a `synchronous=FULL` Write-Ahead Intent Journal, `BLAKE3` (`2.62 GB/s`) hard-link-aware deduplication, **Argon2id (`64 MB`) + Windows DPAPI** layered keys, and an HMAC-authenticated loopback biometric sidecar (`VeriFace-Shield`).
- **Hardened local daemon & frontend** against DNS rebinding, CSRF, and XSS using `Host`/`Origin`/per-boot token middleware and a strict zero-`unsafe-inline` CSP, enforced by a 9-stage CI gate (`mypy --strict`, `ruff`, AST import-direction checks, **`92.26%` branch coverage**).
