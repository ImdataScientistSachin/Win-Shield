# Win-Shield — System Architecture (`v2.0`)

> **Read order:** [instructions.md](../instructions.md) → [BLUEPRINT.md](./BLUEPRINT.md) → **this file** → [THREAT_MODEL.md](./THREAT_MODEL.md)

---

## 1. Hexagonal Architecture & Dependency Direction (Rule R1)

Win-Shield enforces strict one-way dependency boundaries under `src/winshield/`:

```mermaid
flowchart TB
    subgraph DRIVING["Driving Adapters (I/O, HTTP, CLI, UI)"]
        API["api/ (FastAPI Daemon, Host/Origin/Token Guard, Job SSE)"]
        CLI["cli/ (serve, scan, search, dedupe, vault, diagnose, uninstall)"]
        UI["ui/ (Zero-Build Local Web UI + Edge WebView2 Launcher)"]
    end

    subgraph CORE["Pure Core (Zero OS / DB / Crypto / HTTP Imports)"]
        MODELS["core/models.py & core/errors.py (Domain Types & WinShieldError)"]
        GOV["core/hardware_governor.py (EWMA + Hysteresis Controller)"]
        DEDUPE["core/dedupe.py & core/lifecycle.py (Candidate & Policy Logic)"]
        CLEAN["core/cleanup.py (Write-Ahead Intent & Refuse-Don't-Fallback)"]
        SENS["core/sensitivity.py (Redaction-First Classifiers & Checksums)"]
        VLOGIC["core/vault_service.py (Crash-Safe Lock/Unlock Orchestration)"]
        SEARCH["core/search.py (Query Parser & Rank Fusion)"]
        JOBS["core/jobs.py (Bounded Async Job Coordinator)"]
    end

    subgraph PORTS["Ports (typing.Protocol owned by core/)"]
        P_FS["ports/filesystem.py (Paths, FileID, OneDrive, Recycle Probe)"]
        P_DB["ports/storage.py (IndexRepo, VaultRepo, JournalRepo, AuditRepo)"]
        P_SEC["ports/security.py (KDF, AEAD, DPAPI, BiometricGate)"]
        P_SYS["ports/system.py (Clock, Entropy, HardwareProbe)"]
    end

    subgraph DRIVEN["Driven Adapters (Real Implementations)"]
        PLAT["platform/ (paths.py, win32_fs.py, recycle_probe.py, watcher.py)"]
        STORE["store/ (writer_queue.py, index_db.py, vault_db.py, migrations/)"]
        IDX["index/ (fts5.py, scanner.py, text_extractor.py)"]
        SEC["security/ (argon2_kdf.py, aead.py, dpapi_win32.py, veriface_client.py)"]
    end

    VF["VeriFace-Shield Sidecar (127.0.0.1:8000)<br/>HMAC-Signed Challenge/Verdict Channel"]

    DRIVING --> CORE
    CORE --> PORTS
    DRIVEN -. "implements" .-> PORTS
    SEC <--> VF
```

---

## 2. Canonical Project Directory Setup

```text
Win-Shield/
├── .gitattributes                   # Enforces LF for *.py, *.md, *.toml, *.html, *.css, *.js
├── .gitignore
├── README.md                        # Root quickstart, benchmarks, architecture, & showcase guide
├── instructions.md                  # Binding engineering constitution (N1-N7, R1-R6)
├── PROJECT_OVERVIEW.md              # In-depth project overview & final assessment
├── PROJECT_STATUS.md                # Live phase, gate (G1-G6), benchmark, and task tracker
├── WinShield_Plan_Audit.md          # Independent adversarial audit (archived reference)
├── pyproject.toml                   # Python >=3.12,<3.13, ruff, mypy --strict, pytest
├── uv.lock                          # Deterministic cross-checked dependency lockfile
├── NOTICE                           # Third-party license attributions
├── docs/
│   ├── BLUEPRINT.md                 # Product scope, hardware baseline, glossary, roadmap
│   ├── ARCHITECTURE.md              # This file (hexagonal design, schemas, ledger)
│   ├── THREAT_MODEL.md              # Assets, actors, STRIDE, honest security claims
│   ├── REVIEW_CHECKLIST.md          # Step 5 mandatory self-review checklist
│   └── adr/                         # Architecture Decision Records (0001..0004)
├── scripts/
│   ├── verify.py                    # 9-stage quality gate (parse, N4, R1, stubs, shape, ruff, mypy, pytest)
│   ├── run_benchmarks.py            # Reproducible 20k/50k FTS5, NTFS scan, BLAKE3, Vault, & RSS suite
│   └── spikes/                      # Phase 0 de-risking spikes (G1..G6)
│       ├── g1_recycle_probe.py
│       ├── g2_dpapi_scope.py
│       ├── g3_watcher_burst.py
│       ├── g4_fts5_bench.py
│       ├── g5_memory_rss.py
│       └── g6_onedrive_attrs.py
├── src/
│   └── winshield/
│       ├── __init__.py
│       ├── config.py                # Immutable pydantic-settings validated at startup
│       ├── runtime.py               # Composition root wiring stores, services, watcher, & jobs
│       ├── core/                    # Pure domain logic (zero I/O or OS imports)
│       │   ├── models.py
│       │   ├── errors.py
│       │   ├── hardware_governor.py
│       │   ├── dedupe.py
│       │   ├── lifecycle.py
│       │   ├── cleanup.py
│       │   ├── sensitivity.py
│       │   ├── vault_keys.py
│       │   ├── vault_service.py
│       │   ├── search.py
│       │   └── jobs.py
│       ├── ports/                   # typing.Protocol boundaries
│       │   ├── filesystem.py
│       │   ├── storage.py
│       │   ├── security.py
│       │   └── system.py
│       ├── platform/                # Windows-specific implementations
│       │   ├── paths.py             # Canonicalize -> \\?\ prefix, NTFS case-fold, self-exclusion
│       │   ├── fs_browser.py        # Drive/shortcut discovery & protected-path directory browser
│       │   ├── win32_fs.py          # Volume serial, file_id (hard links), OneDrive attributes
│       │   ├── recycle_probe.py     # SHQueryRecycleBin + volume capability check
│       │   ├── quarantine.py        # Per-volume <vol>:\$WinShield\quarantine atomic rename
│       │   └── watcher.py           # Pinned watchdog + idempotent watch/unwatch + overflow flags
│       ├── store/                   # Split SQLite persistence + single-writer queue
│       │   ├── writer_queue.py      # Dedicated writer thread + tracked query_only reader pool
│       │   ├── migrations.py        # PRAGMA user_version numbered migration runner
│       │   ├── index_schema.py      # index.db DDL (files, files_fts, files_name_trigram, journal)
│       │   ├── mappers.py           # Row mappers, O(log N) rowid FTS sync, & CTE rank search
│       │   ├── index_db.py          # index.db store + corruption self-heal + overview telemetry
│       │   └── vault_db.py          # vault.db (vault_meta, vault_items, hash-chained audit_log)
│       ├── index/                   # Extraction & FTS5 query engine
│       │   ├── text_extractor.py    # Bounded extraction + pre-FTS secret redaction
│       │   ├── scanner.py           # Resumable directory walker + single-file live indexer
│       │   └── fts5.py              # unicode61 + prefix='2 3' + filename trigram builders
│       ├── security/                # Crypto & VeriFace-Shield sidecar adapter
│       │   ├── argon2_kdf.py        # Argon2id (64 MB) KEK & fallback PIN verifier
│       │   ├── aead.py              # AES-256-GCM envelope encryption + inner header verification
│       │   ├── dpapi_win32.py       # CryptProtectData/CryptUnprotectData + error taxonomy
│       │   └── veriface_client.py   # Authenticated loopback HTTP client to 127.0.0.1:8000
│       ├── api/                     # FastAPI daemon & local security middleware
│       │   ├── schemas.py           # Strict Pydantic v2 DTOs (extra="forbid")
│       │   ├── security_middleware.py # Host/Origin/X-WinShield-Token + strict zero-inline CSP
│       │   ├── server.py            # ASGI app factory + /static mount + error mapper
│       │   ├── routes_system.py     # /healthz, /v1/system/*, /v1/roots, /v1/fs/browse
│       │   ├── routes_jobs.py       # POST /v1/jobs, GET /v1/jobs/{id}, SSE, cancel
│       │   ├── routes_search.py     # GET /v1/search
│       │   ├── routes_cleanup.py    # Quarantine, Recycle (probed), Undo + auto-reindex
│       │   └── routes_vault.py      # Init, Recovery verify, Lock, Unlock, Unvault, Export, Biometric
│       ├── ui/
│       │   ├── static/index.html    # Swiss-Industrial Workstation HTML shell
│       │   ├── static/styles.css    # Zero-purple 8-pt design system (CSP style-src 'self')
│       │   ├── static/app.js        # Modular ES2022 UI controller (CSP script-src 'self')
│       │   └── desktop.py           # Edge WebView2 (--app) launcher
│       └── cli/
│           ├── demo_seed.py         # Synthetic showcase workspace seeder & Vault export helper
│           └── main.py              # serve, desktop, demo, scan, search, dedupe, diagnose, uninstall
└── tests/
    ├── fakes/                       # In-memory fakes for every Protocol in ports/
    ├── unit/core/                   # Pure logic & AEAD/JobManager guard tests
    ├── contract/                    # Import-direction (R1), Rule N4, LF, & stub-sweep checks
    ├── integration/                 # SQLite concurrency, fault-injection, security/CSRF/E2E tests
    ├── windows/                     # Windows-only tests (DPAPI, paths, OneDrive, live watcher)
    └── perf/                        # FTS5 p95 latency, scan throughput, & peak RSS regression gates
```

---

## 3. Split SQLite Storage & Concurrency Model (Rules R2 & R3)

### Single-Writer Architecture
- **One writer thread** per SQLite file (`index.db` and `vault.db`), fed by a bounded `queue.Queue`.
- **Concurrent readers** use thread-local connections opened with `PRAGMA query_only=1; PRAGMA busy_timeout=5000;` and tracked in a lock-protected registry so `close()` cleanly releases every worker-thread Windows file handle.
- **O(log N) Integer `rowid` FTS Synchronization & Rank-First CTE:** `files_fts.rowid` and `files_name_trigram.rowid` are synchronized directly to `files.id` (`INTEGER PRIMARY KEY`), avoiding full-table scans on `UNINDEXED` `path_key` columns and enabling rank-first CTE queries (`p95 = 11.46 ms` full-token / `15.29 ms` prefix at `50,000` docs).
- **Startup health check:** `PRAGMA quick_check;` runs on both DBs at startup. If `index.db` is corrupt, Win-Shield quarantines the corrupt file and triggers an automatic index rebuild without ever touching `vault.db`.

### Database 1: `%LOCALAPPDATA%\WinShield\index.db` (`synchronous=NORMAL`, WAL)
- `files`: `id`, `path_key` (`UNIQUE`, NTFS case-folded canonical key), `display_path`, `volume_serial`, `file_id`, `name`, `ext`, `logical_size_bytes`, `allocated_size_bytes`, `mtime_ns`, `ctime_ns`, `partial_hash`, `full_hash_blake3`, `full_hash_sha256`, `perceptual_hash`, `scan_outcome`, `is_cloud_placeholder`, `sensitivity_level`, `sensitivity_tags_json`, `is_vaulted`, `last_indexed_at_utc`.
- `files_fts`: `FTS5` virtual table (`name`, `display_path`, `redacted_snippet`, `tags`, `tokenize='unicode61 remove_diacritics 2'`, `prefix='2 3'`). **Never receives content for `HIGH`/`CRITICAL` files or sensitive extensions.**
- `files_name_trigram` *(Tier 1/2 optional)*: filename-only `trigram` FTS5 table for fast substring matching without 2× body bloat.
- `scan_checkpoints`: `root_id`, `last_completed_path_key`, `updated_at_utc` (enables resumable scans after crash/cancel).
- `cleanup_journal` *(committed with `synchronous=FULL`)*: `action_id`, `action_group_id`, `action_type` (`quarantine | recycle`), `state` (`pending | done | aborted | restored`), `source_path_key`, `source_display_path`, `dest_path`, `volume_serial`, `pre_move_blake3`, `size_bytes`, `created_at_utc`, `completed_at_utc`.

### Database 2: `%LOCALAPPDATA%\WinShield\vault.db` (`synchronous=FULL`, WAL)
- `vault_meta`: `kek_id`, `kdf_algo` (`argon2id`), `kdf_params_json`, `kdf_salt_b64`, `dpapi_wrapped_kek_b64`, `recovery_wrapped_kek_b64`, `recovery_verified` (`0 | 1`), `created_at_utc`.
- `vault_items`: `vault_id`, `kek_id`, `original_path_key`, `original_display_path`, `original_name`, `size_bytes`, `sha256_plain`, `content_nonce_b64`, `dek_wrap_nonce_b64`, `wrapped_dek_b64`, `metadata_mac_b64`, `format_version`, `sensitivity_level`, `locked_at_utc`.
- `audit_log`: `seq_id`, `timestamp_utc`, `event_type`, `actor_assurance` (`WINSHIELD_PASSPHRASE | WINSHIELD_FALLBACK_PIN | VERIFACE_HIGH_ACTIVE_OPTICAL | VERIFACE_MEDIUM_PASSIVE_PAD`), `target_ref_hash` (redacted/hashed path — never raw secrets or search queries), `outcome`, `prev_hash`, `row_hash` (`SHA-256` chain), protected by SQLite `BEFORE UPDATE` and `BEFORE DELETE` `RAISE(ABORT)` triggers.

---

## 4. Safety-Critical Sequences

### 4.1 Crash-Safe Vault Lock Sequence
1. Refuse if `recovery_verified == 0` (user must complete Recovery Key re-entry test at Vault init).
2. Generate fresh 32-byte `DEK`, 12-byte `content_nonce`, and 12-byte `dek_wrap_nonce`.
3. Encrypt plaintext + encrypted metadata header (`vault_id`, `original_path`, `size_bytes`, `mtime_ns`) to `<vault_id>.wsv.tmp` via `AES-256-GCM`.
4. `flush()` + `os.fsync(fd)` on `.wsv.tmp`, then atomic `os.replace()` to `<vault_id>.wsv`.
5. **Re-open `<vault_id>.wsv` from disk**, decrypt, and verify `SHA-256` matches plaintext hash.
6. Commit `vault_items` row to `vault.db` (`synchronous=FULL`) and append `audit_log` row.
7. Purge the file's `files_fts` row and extracted text in `index.db`.
8. Unlink original plaintext file (best-effort; disclose SSD/VSS/cloud residue honestly).

### 4.2 Write-Ahead Quarantine & Undo Sequence
1. Verify target is not a system path, not self-excluded, and not a vaulted blob.
2. Compute `pre_move_blake3` and resolve per-volume quarantine target `<volume>:\$WinShield\quarantine\<action_id>\`.
3. Commit `cleanup_journal` intent row with `state='pending'` (`synchronous=FULL`).
4. Execute atomic same-volume rename (`os.replace` / `MoveFileEx`).
5. Verify source no longer exists and destination exists; update `state='done'`.
6. On daemon startup, reconcile any `pending` rows idempotently by checking source & destination presence.
7. **Undo (`POST /v1/cleanup/undo/{action_id}`)**: Only permitted for `quarantine` actions; verifies `pre_move_blake3` before restoring atomically to original path and marking `state='restored'`.

---

## 5. VeriFace-Shield Sidecar Integration Contract

- **Mode:** Sidecar-only (`http://127.0.0.1:8000`, configurable via `WINSHIELD_VERIFACE_URL`), preserving Win-Shield's low-RAM Tier 0 budget and isolating ML crash domains.
- **Channel Authentication:** Win-Shield spawns or connects to `VeriFace-Shield` using a per-boot shared HMAC secret (`WINSHIELD_SIDECAR_HMAC_KEY`, stored in DPAPI-protected runtime state) to bind every `/v1/session/init` challenge nonce and verify verdict freshness, preventing loopback port-squatting or replay.
- **Role in Vault Security:**
  - **First Unlock (Cold Boot / Locked):** Requires **Argon2id User Passphrase** (unwraps the Passphrase-KEK layer on top of DPAPI).
  - **Biometric Presence / Re-Unlock:** While the session is active, **VeriFace-Shield** (`PASS` + `assurance_level >= MEDIUM_PASSIVE_PAD`) can renew short-lived (`120 s`) Vault unlock leases and provide high-assurance presence evidence in `audit_log`.
  - **Offline / No-Camera Fallback:** Rate-limited local **Argon2id** passphrase/PIN fallback, explicitly logged as `WINSHIELD_FALLBACK_PIN`.

---

## 6. Dependency Ledger (Rule §6)

| Package | Purpose | License | Windows Wheels | Notes |
| :--- | :--- | :--- | :---: | :--- |
| `fastapi` + `uvicorn` | Local HTTP/SSE daemon | MIT / BSD-3 | Pure Python | Bound `127.0.0.1` only |
| `pydantic` + `pydantic-settings` | Strict boundary schemas & immutable config | MIT | Yes (`pydantic-core`) | `extra="forbid"` |
| `httpx` | Async loopback client for VeriFace-Shield | BSD-3 | Pure Python | No external calls |
| `watchdog` | Windows `ReadDirectoryChangesW` watcher | Apache-2.0 | Pure Python | Pinned past 7.1.0 starvation fix |
| `cryptography` | `AES-256-GCM`, `HKDF`, `SHA-256` | Apache-2.0 / BSD | Yes | Lazy-imported on Vault use |
| `argon2-cffi` | OWASP-recommended Argon2id KDF (64 MB) | MIT | Yes | Replaces weak 120k PBKDF2 |
| `blake3` | Fast cryptographic hashing (`~4.6 GB/s`) | CC0 / Apache-2.0 | Yes | 4.3× faster than SHA-256 |
| `psutil` | CPU, available RAM, and Windows battery probe | BSD-3 | Yes | Cached 45 s battery poll |
| `send2trash` | Optional opt-in Recycle Bin convenience | BSD-3 | Pure Python | Always behind capability probe |
| `click` | Local CLI (`winshield`) | BSD-3 | Pure Python | Direct declared dependency |
| `Pillow` *(optional, Tier 1/2)* | Image `pHash`/`dHash` near-duplicate detection | MIT-CMU | Yes | Lazy-loaded / short-lived worker |
| `pytest`, `ruff`, `mypy` *(dev)* | Verification gate (`scripts/verify.py`) | MIT / Apache-2.0 | Yes | Locked via `uv.lock` |
