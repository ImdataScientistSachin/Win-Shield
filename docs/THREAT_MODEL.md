# Win-Shield — Threat Model & Honest Security Boundaries

> **Read order:** [instructions.md](../instructions.md) → [BLUEPRINT.md](./BLUEPRINT.md) → [ARCHITECTURE.md](./ARCHITECTURE.md) → **this file**
>
> **Rule N4:** Every security claim in Win-Shield's UI, README, or CLI must trace to a row in this document.

---

## 1. Assets to Protect

| Asset | Location | Confidentiality | Integrity | Availability |
| :--- | :--- | :---: | :---: | :---: |
| **User's Vaulted Files** | `%LOCALAPPDATA%\WinShield\vault\*.wsv` | Critical | Critical | Critical (may be user's only copy) |
| **Vault Metadata & Wrapped Keys** | `%LOCALAPPDATA%\WinShield\vault.db` | High | Critical | Critical (isolated from `index.db`) |
| **Search Index (`index.db`)** | `%LOCALAPPDATA%\WinShield\index.db` | High (maps user's disk) | Medium | Medium (rebuildable) |
| **Quarantined Files & Undo Journal** | `<vol>:\$WinShield\quarantine\` + `index.db` | Medium | Critical | Critical (must never lose user files) |
| **Tamper-Evident Audit Log** | `vault.db` (`audit_log`) | Medium (no raw secrets/queries) | High | Medium |

---

## 2. Threat Actors & Honest Protection Matrix

| Threat / Scenario | Protected by Win-Shield? | Mechanism & Honest Limitation |
| :--- | :---: | :--- |
| **Stolen laptop / removed SSD / offline disk imaging** | ✅ **Yes** | Vault blobs are `AES-256-GCM` encrypted; KEK requires both **Windows DPAPI (Current User)** and **Argon2id User Passphrase**. |
| **Another local Windows user account on the same PC** | ✅ **Yes** | DPAPI Current-User scope + Argon2id passphrase prevent other Windows accounts from unwrapping the KEK. |
| **Accidental cloud upload of Vault directory** | ✅ **Yes** | Only ciphertext `.wsv` blobs exist on disk. |
| **Malicious process / script running as the SAME Windows user (while Vault is LOCKED)** | ✅ **Yes (at rest)** | Because the KEK is wrapped with **Argon2id User Passphrase** (never persisted) in addition to DPAPI, a silent in-session script calling `CryptUnprotectData` alone **cannot** decrypt the Vault. |
| **Malicious process / keylogger running as the SAME Windows user (while Vault is UNLOCKED or typing passphrase)** | ❌ **No** | No user-mode Windows application can defend against a live keylogger or process-memory dumper running in the same privilege ring. |
| **Malicious website in browser (DNS rebinding / CSRF / XSS)** | ✅ **Yes** | Strict `Host` allowlist (`127.0.0.1:<port>`, `localhost:<port>`), `Origin` check on mutations, per-boot `X-WinShield-Token`, zero CORS, and strict zero-`unsafe-inline` CSP (`script-src 'self'; style-src 'self'`). |
| **Local process impersonating `VeriFace-Shield` on `:8000`** | ✅ **Yes** | Ephemeral per-boot HMAC shared secret + challenge-bound verdict nonce; VeriFace-Shield alone never bypasses initial cold-boot passphrase KEK. |
| **Accidental permanent deletion during cleanup** | ✅ **Yes (by design)** | Zero auto-delete; per-volume Soft Quarantine is default; Recycle Bin runs pre-flight capability/quota checks and refuses if recoverability cannot be guaranteed. |
| **Forensic recovery of plaintext after Vault Lock on SSD** | ❌ **No (disclosed)** | User-mode unlinking cannot erase SSD wear-levelled blocks, NTFS `$LogFile`/`$UsnJrnl`, Volume Shadow Copies (VSS), OneDrive version history, thumbnail caches, or `pagefile.sys`. UI explicitly discloses this and recommends BitLocker for full-disk erasure. |

---

## 3. STRIDE Analysis

| Category | Threat | Control Implemented |
| :--- | :--- | :--- |
| **Spoofing** | Rogue local process binds `127.0.0.1:8000` and returns fake `PASS`; or browser tab calls `127.0.0.1:8765`. | Sidecar HMAC challenge/verdict binding; daemon `Host`/`Origin` allowlist + per-boot bearer token; rate-limiting + lockout on `/v1/biometric/*`. |
| **Tampering** | Attacker swaps `original_path`/`original_name` in `vault_items` or deletes rows in `audit_log`. | Vault metadata bound via authenticated encrypted header + `metadata_mac_b64`; `audit_log` protected by `UPDATE`/`DELETE` abort triggers + SHA-256 hash chain. |
| **Repudiation** | Disputed vault unlock or cleanup action. | Append-only hash-chained `audit_log` recording exact assurance class (`WINSHIELD_PASSPHRASE`, `WINSHIELD_FALLBACK_PIN`, `VERIFACE_HIGH_ACTIVE_OPTICAL`, etc.). |
| **Information Disclosure** | `.env`/`.pem`/`id_rsa` indexed into `files_fts`; search queries or raw secrets written to logs. | Metadata-only indexing for sensitive extensions & `HIGH`/`CRITICAL` files; extraction-time redaction (`[REDACTED:<type>]`); FTS purge on lock; zero raw secrets/queries in logs or `audit_log`. |
| **Denial of Service** | Blocking scan freezes API; watcher feedback loop on `%LOCALAPPDATA%\WinShield`; OneDrive hydration drains metered network; cross-volume quarantine fills `C:`; multi-GB file OOMs Vault seal. | Async Job Engine (`POST /v1/jobs`) with terminal retention pruning; hard-coded canonical self-exclusion; OneDrive `RECALL_ON_DATA_ACCESS` metadata-only guard; per-volume quarantine roots; `max_vault_file_bytes` (256 MB default) memory guard; Hardware Governor EWMA throttling. |
| **Elevation of Privilege** | Symlink/junction trickery escaping watched roots or targeting `C:\Windows`. | All paths canonicalized via `platform/paths.py` before `\\?\` prefixing; `(volume_serial, file_id)` cycle tracking; hard refusal on system paths and active Vault paths. |

---

## 4. Cryptography & Key Lifecycle Specification

- **Content Encryption:** `AES-256-GCM`, unique 32-byte CSPRNG `DEK` per file, unique 12-byte `content_nonce`.
- **DEK Wrapping:** `AES-256-GCM` with distinct 12-byte `dek_wrap_nonce` using the active Master KEK (`kek_id`).
- **Master KEK Protection (Layered):**
  1. **User Passphrase Layer:** `Argon2id` (`time_cost=3`, `memory_cost=65536` [64 MB], `parallelism=2`, 16-byte salt) derives `passphrase_key`.
  2. **Device/User Layer:** `Windows DPAPI` (`CryptProtectData`, Current User scope + static app entropy) wraps the passphrase-encrypted KEK blob so offline extraction from another machine fails even before Argon2id.
- **Recovery Key:** 256-bit CSPRNG key formatted as human-readable groups, wrapping a copy of the Master KEK. **Mandatory verification:** user must re-enter the Recovery Key during Vault initialization (`recovery_verified = 1`) before the first file can be locked.
- **Startup Self-Test:** Verifies `vault.db` integrity (`PRAGMA quick_check`), DPAPI unwrap health, and distinct error taxonomy (`wrong_user | different_machine | profile_corrupted | credential_changed`).
