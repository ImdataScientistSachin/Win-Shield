# Win-Shield — Project Overview & Final Architecture Assessment

**Repository:** https://github.com/ImdataScientistSachin/Win-Shield
**Companion Biometric Engine:** https://github.com/ImdataScientistSachin/VeriFace-Shield
**Governing Constitution:** [instructions.md](./instructions.md) · **Quickstart & Showcase:** [README.md](./README.md)
**Core Specs:** [docs/BLUEPRINT.md](./docs/BLUEPRINT.md) · [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) · [docs/THREAT_MODEL.md](./docs/THREAT_MODEL.md) · [PROJECT_STATUS.md](./PROJECT_STATUS.md)

---

## 1. Final Assessment: What We Are Truly Building

Across our architecture discovery, adversarial audit ([WinShield_Plan_Audit.md](./WinShield_Plan_Audit.md)), and engineering refinement, **Win-Shield** has crystallized from a broad concept into a **disciplined, world-class local Windows platform** built around one unifying promise:

> **Give Windows personal power users—even on modest 4–8 GB laptops—safe, reversible disk hygiene, honest cryptographic protection for sensitive local files, and fast local search, with zero cloud dependency and zero silent data loss.**

### What Makes This Architecture World-Class (Not Another Utility Script)
1. **Reversibility by Construction, Not Library Faith:** Instead of trusting Windows' Recycle Bin (which silently permanently deletes large files, USB files, and quota-exceeded items), Win-Shield defaults to **per-volume Soft Quarantine** (`<volume>:\$WinShield\quarantine\`) backed by a **Write-Ahead Intent Journal** (`pending → done`, startup-reconciled) and byte-verified 1-click Undo. Recycle Bin is an opt-in path guarded by a pre-flight capability probe that **refuses rather than falls back**.
2. **Honest Layered Cryptography + Biometric Presence:** Instead of DPAPI-only "security theater" (which any in-session process can unwrap), the **Shield Vault** layers an **Argon2id User Passphrase (64 MB)** over **Windows DPAPI (Current User)**, isolates `vault.db` from `index.db`, uses crash-safe `fsync` + disk round-trip verification before unlinking, requires Recovery Key re-entry before the first lock, and integrates **`VeriFace-Shield`** as an authenticated loopback sidecar for convenient biometric presence, short-lived lease renewal, and tamper-evident audit trails.
3. **Zero Index Secret Leakage:** Sensitive extensions (`.env`, `.pem`, `.key`, `.pfx`, `id_rsa`, `.kdbx`) and `HIGH`/`CRITICAL` files are indexed **metadata-only**—their contents never touch `files_fts`, logs, or `audit_log`—and any existing FTS row is purged on Vault lock.
4. **Real Windows Platform Engineering:** Built for actual Windows NTFS realities from Day 1: `\\?\` extended-length paths, NTFS case-folded `path_key`, `(volume_serial, file_id)` hard-link deduplication, OneDrive Files On-Demand `RECALL_ON_DATA_ACCESS` metadata-only guard (zero accidental cloud downloads), locked-file error taxonomy, and `ReadDirectoryChangesW` overflow recovery + periodic reconciliation.
5. **Hardware-Adaptive Resource Governance:** A real EWMA + hysteresis controller (`Tier 0 / Tier 1 / Tier 2`) keeps idle RAM and CPU impact low on cheap laptops, using `FTS5 (unicode61 + prefix='2 3')` for sub-millisecond prefix search, lazy-loaded optional libraries, and an async **Job Engine** (`POST /v1/jobs` + SSE) so scans never freeze the UI.
6. **Hexagonal Purity & Enforced Verification:** One-way dependencies (`api/cli/ui → core → ports ← platform/store/index/security`), immutable startup `Settings`, single-writer SQLite queues, and a single-command verification gate (`scripts/verify.py`) enforcing formatting, `ruff`, `mypy --strict`, import-direction checks, stub sweeps, and fault-injection tests.

---

## 2. Summary of Confirmed Decisions

| Decision Area | Final Locked Choice | Rationale |
| :--- | :--- | :--- |
| **Runtime & Shell** | Python 3.12 (`>=3.12,<3.13`) FastAPI local daemon (`127.0.0.1:8765`) + zero-build Web UI (optional Edge WebView2 `--app` window) | Lowest RAM footprint, zero Electron/Rust build friction, direct Win32 `ctypes` access, shares runtime family with `VeriFace-Shield`. |
| **Vault Trust Anchor** | **Argon2id User Passphrase + Windows DPAPI** + Recovery Key (mandatory verification at init) | Protects locked Vault even against in-session malware; DPAPI binds blobs to user/machine; Recovery Key prevents permanent lockout. |
| **VeriFace-Shield Integration** | **Sidecar-only** (`127.0.0.1:8000`) with per-boot HMAC challenge/verdict binding + rate-limited local Argon2id fallback | Keeps ML memory out of Win-Shield's Tier 0 budget, isolates crash domains, blocks loopback port-squatting/replay. |
| **Indexing Scope** | User-selected folders & libraries without UAC Admin; optional elevated USN Journal deferred | Zero-UAC friction, safe system-path boundaries, honest trade-off vs Everything. |
| **Cleanup Safety** | **Per-volume Soft Quarantine** (default, byte-verified Undo) + capability-probed Recycle Bin (opt-in, refuse-don't-fallback) | Eliminates silent permanent deletes and cross-volume `C:` disk-full crashes. |
| **Delivery Sequence** | **Phase 0 De-Risking Spikes (`G1–G6`)** → **Platform Layer** → **Split Storage & FTS5** → **Cleaner/Quarantine** → **Sensitivity & Hardened Vault** → **Job API & UI** → **Phase 6 Semantic Search (deferred)** | Validates every platform assumption with measured Windows 11 numbers before writing product code; ships a focused, rock-solid v1. |

---

## 3. Companion Integration: `VeriFace-Shield`

`VeriFace-Shield` ([ImdataScientistSachin/VeriFace-Shield](https://github.com/ImdataScientistSachin/VeriFace-Shield)) is already a completed, tested Python 3.12 biometric verification engine (`40/40 pytest`, `ruff`, `mypy --strict`, SHA-256 pinned MIT/Apache-2.0 weights, `8.2 ms` p50 KLT). Win-Shield integrates with its `/v1/session/init`, `/v1/verify`, `/ws/stream`, and `/v1/fallback/verify` endpoints through `src/winshield/security/veriface_client.py`, adding loopback HMAC authentication and verdict nonce binding so biometric presence and re-unlock leases are cryptographically tied to the requesting Win-Shield session.

---

## 4. Non-Negotiable Quality Invariants (Enforced in CI)

1. **Zero Silent Data Loss:** Fault-injection tests kill the process between every cleanup/vault step and verify zero lost files and clean startup reconciliation.
2. **Zero Index Secret Leakage:** Automated invariant asserts `0` matches in `files_fts`, logs, and `audit_log` after scanning synthetic keys/secrets and locking a file.
3. **Measured Performance Contracts:** `tests/perf/` enforces baseline SLOs (`p95 <= 50 ms` full-token, `<= 120 ms` prefix at 100k files; Peak RSS `<= 120 MB` Tier 0 / `<= 200 MB` Tier 1).
4. **Hexagonal Boundary Integrity:** `scripts/verify.py` fails immediately if `core/` imports OS, DB, HTTP, or crypto implementations, or if any placeholder/stub body is committed.
