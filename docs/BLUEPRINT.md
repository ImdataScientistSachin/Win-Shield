# Win-Shield — Product Blueprint (`v2.0`)

> **Read order:** [instructions.md](../instructions.md) → **this file** → [ARCHITECTURE.md](./ARCHITECTURE.md) → [THREAT_MODEL.md](./THREAT_MODEL.md)

---

## 1. Product Identity & Positioning

**Win-Shield** is a local-first Windows platform for personal power users who want three tightly related jobs done safely on everyday or low-end Windows hardware:

1. **Reversible Disk Hygiene (Primary Differentiator):** Find exact duplicates (excluding NTFS hard links) and stale lifecycle clutter (old installers, large dormant archives, cache bloat), explain *why* each item is a candidate in plain language, and execute cleanups through **per-volume Soft Quarantine** with write-ahead intent logging and 1-click byte-verified Undo.
2. **Honest Data-Centric Security (Shield Vault):** Detect sensitive local files (private keys, `.env` secrets, credentials, verified PII) without leaking their contents into the search index, and protect them in an **Argon2id + Windows DPAPI** envelope-encrypted Vault with **VeriFace-Shield** biometric presence/re-unlock and tamper-evident audit logging.
3. **Instant Local Search (FTS5):** Fast, low-RAM search across user-selected folders and libraries (`unicode61 + prefix='2 3'` + optional filename trigram), powered by a **Hardware-Adaptive Governor** that never freezes or overloads a low-end laptop.

### What Win-Shield Explicitly Does NOT Try to Be in v1
- **Not an Everything (voidtools) replacement:** Win-Shield runs without UAC Administrator privileges by default (user-selected roots + `ReadDirectoryChangesW` + periodic reconciliation). Full-volume NTFS MFT/USN Journal indexing is an optional elevated future provider, not a v1 requirement.
- **Not a cloud sync or SaaS product:** Zero cloud accounts, zero telemetry, zero remote config.
- **Not an unverified semantic AI bloatware stack:** Neural/semantic search is deferred to **Phase 6** behind strict RAM/latency budgets; v1 focuses on rock-solid lexical search, safe cleaning, and real encryption.

---

## 2. Supported Hardware & OS Baseline

| Dimension | Baseline Target (Authoritative for SLOs) | Development / Reference Host |
| :--- | :--- | :--- |
| **OS** | Windows 11 (22H2+ / 24H2+), x64 | Windows 11 (`10.0.26300`), Python 3.12.4 |
| **CPU** | 4-core low-power laptop CPU (~2020 i3 / N305 class) | Local workstation (benchmarks scaled 3–5× conservatively) |
| **RAM** | 8 GB total RAM (Tier 0 supports 4 GB systems) | Tiered dynamically via `HardwareGovernor` |
| **Storage** | SATA SSD or 64–128 GB eMMC + external USB/D: volumes | Multi-volume tested (C:, D:, removable) |

### Hardware-Adaptive Tiers (With EWMA + Dwell Hysteresis)

| Tier | Trigger Conditions (Total/Available RAM, Cores, Power, 30 s EWMA CPU) | Active Capabilities | Peak RSS Budget | Worker Cap |
| :--- | :--- | :--- | :---: | :---: |
| **Tier 0 — Ultra-Light / Battery** | Total RAM `< 6 GB`, available RAM `< 1.5 GB`, `<= 2` physical cores, EWMA CPU `> 75%`, or on battery | FTS5 lexical (`prefix='2 3'`), metadata/hash indexing, sensitivity filename/fast-rule scan, per-volume quarantine, Vault | `<= 120 MB` | 1 worker (IO-throttled) |
| **Tier 1 — Balanced CPU (Default)** | Total RAM `6–15 GB`, `4+` cores, AC power, EWMA CPU `<= 70%` | All Tier 0 + filename trigram substring table + full sensitivity content scan (with extraction-time redaction) + optional image `pHash`/`dHash` worker | `<= 200 MB` | 2 workers |
| **Tier 2 — Rich Local AI** | Total RAM `>= 16 GB`, `6+` cores, AC power, EWMA CPU `<= 65%` | All Tier 1 + Phase 6 optional capped fixed-dim `int8` mmap semantic index (`<= 50k` recent docs) | `<= 350 MB` | `min(4, cores // 2)` |

*Controller rules:* 30 s EWMA CPU smoothing, 5-minute dwell time between tier transitions, Schmitt-trigger deadband (`75%` downshift / `60%` upshift), and battery polling every 45 s.

---

## 3. Domain Glossary (Canonical Terms — Use Everywhere)

| Term | Exact Meaning |
| :--- | :--- |
| **Root** | A user-configured directory watched and indexed by Win-Shield (e.g., `C:\Users\<user>\Documents`). |
| **Candidate** | A file or group surfaced by the Duplicate or Lifecycle engine for human review (never auto-acted upon). |
| **Decision** | An explicit user approval mapping a Candidate to an Action (`quarantine`, `recycle`, `keep`, `vault_lock`). |
| **Action** | A single tracked filesystem mutation inside an `action_group_id`, logged via Write-Ahead Intent (`pending → done | aborted | restored`). |
| **Quarantine** | Win-Shield's per-volume reversible holding store (`<volume>:\$WinShield\quarantine\<action_id>\`) that restores via atomic same-volume rename. |
| **Vault Item** | A sensitive file envelope-encrypted with a unique 32-byte DEK (`AES-256-GCM`) stored in `vault/` and tracked in `vault.db`. |
| **Lease** | A short-lived (`120 s` default), HMAC-signed in-memory unlock grant issued after Passphrase + optional VeriFace-Shield biometric verification. |
| **Outcome** | Per-file scan/index status enum: `ok | locked | access_denied | too_large | cloud_placeholder | not_found | transient | skipped_by_policy`. |

---

## 4. Phased Delivery Roadmap (Audit-Hardened)

| Phase | Name | Core Deliverable | Blocking Exit Gate |
| :--- | :--- | :--- | :--- |
| **Phase 0** | **De-Risking Spikes (`G1–G6`)** | 6 standalone Windows verification scripts (`scripts/spikes/`) measuring real Recycle Bin limits, DPAPI scope, `watchdog` burst overflow, FTS5 `prefix='2 3'` latency, daemon RSS, and OneDrive placeholder attributes. | All 6 gates (`G1–G6`) recorded with measured pass/fail numbers in `PROJECT_STATUS.md`. |
| **Phase 1a** | **Core Foundation & Hardware Governor** | `pyproject.toml`, `.gitattributes`, `scripts/verify.py`, immutable `Settings`, typed `WinShieldError`, pure-logic `core/hardware_governor.py` (EWMA + hysteresis), and import-direction test. | `scripts/verify.py` green; `core/` has 0 forbidden imports. |
| **Phase 1b** | **Windows Platform Layer** | `ports/filesystem.py` + `platform/paths.py` (`\\?\` long paths, NTFS case-fold `path_key`, reserved names), `platform/win32_fs.py` (volume serial + file ID for hard links, OneDrive placeholder detection, locked-file taxonomy), hard-coded self-exclusion, and fakes. | Windows platform tests pass (300-char paths, Unicode, hard links, OneDrive attributes, self-exclusion). |
| **Phase 2** | **Split Storage, FTS5 Indexer & Resilient Watcher** | Separate `index.db` + `vault.db` with `PRAGMA user_version` migrations, single-writer queue (`busy_timeout=5000`), FTS5 (`unicode61 + prefix='2 3'`), resumable incremental scanner, `watchdog` overflow recovery + 30-min periodic reconciliation. | Overflow burst converges `< 30 s`; FTS5 p95 meets baseline SLO; DB corruption test rebuilds index without touching `vault.db`. |
| **Phase 3** | **Duplicate/Lifecycle Cleaner & Per-Volume Quarantine** | Multi-stage deduper (`(volume, file_id)` hard-link dedupe → size → 4 KB partial → full BLAKE3 + SHA-256), lifecycle rule engine, Write-Ahead Intent Journal, per-volume Quarantine + 1-click byte-verified Undo, capability-probed Recycle Bin (refuse-don't-fallback). | Fault-injection (`kill` between steps) loses 0 files; Recycle Bin refuses oversized/USB targets safely. |
| **Phase 4a** | **Redaction-First Sensitivity Scanner** | Metadata-only enforcement for sensitive extensions & `HIGH`/`CRITICAL` files, extraction-time redaction, Verhoeff (Aadhaar) + BIN/Luhn (cards) + entropy + labeled evaluation fixture (`precision >= 0.90`, `recall >= 0.90`). | Zero secret leakage invariant test (`SELECT count(*) FROM files_fts` = 0 for synthetic keys). |
| **Phase 4b** | **Hardened Shield Vault & VeriFace-Shield Gate** | `Argon2id` (64 MB) + Windows DPAPI layered KEK, `kek_id` versioning, mandatory Recovery Key re-entry test, crash-safe `fsync` lock sequence, separate `content_nonce` + `dek_wrap_nonce`, hash-chained `audit_log`, authenticated loopback `VeriFace-Shield` sidecar client + rate-limited fallback. | Fault-injection vault lock test passes; tamper/swap detection passes; startup self-test green. |
| **Phase 5** | **Job-Based FastAPI Daemon, Hardened UI & CLI** | Async Job Engine (`POST /v1/jobs`, SSE progress, cancel), strict `Host`/`Origin`/bearer-token middleware, rate limiting, zero-build Swiss Obsidian Web UI, Edge WebView2 launcher, `winshield diagnose` & `winshield uninstall`. | Security test suite (DNS rebinding, CSRF, unauthenticated reject, PIN lockout) + full E2E green. |
| **Phase 6** | **Optional Capped Semantic Search (Post-v1)** | Fixed-dim `int8` mmap vector index (`<= 50k` docs, Tier 2 only) if G4/G5 headroom confirms budget compliance. | Peak RSS `<= 350 MB` and p95 latency within budget. |
