# ADR-0002 — Layered Argon2id + Windows DPAPI Vault & Sidecar-Only VeriFace Gate

**Status:** Accepted  
**Date:** 2026-12-11  

## Context
Windows DPAPI (`CryptProtectData`, Current User scope) allows *any* process running inside the same Windows user session to call `CryptUnprotectData`. Using DPAPI alone as the Vault trust anchor would fail against in-session scripts or malware. Additionally, importing `VeriFace-Shield` (`ShieldEngine`) in-process would exceed Tier 0's `120 MB` RSS budget.

## Decision
1. **Layered Master KEK:** Wrap the 32-byte Master KEK with an **Argon2id** (`64 MB`, `time_cost=3`, `parallelism=2`) user passphrase key *and* wrap that ciphertext with **Windows DPAPI + static app entropy**. Both are required on cold unlock (`G2` measured `113.47 ms`).
2. **Mandatory Recovery Verification:** Users must re-enter and cryptographically verify their 256-bit Recovery Key (`recovery_verified = 1`) before the first file can be locked.
3. **Envelope Encryption:** Each file uses a fresh 32-byte `DEK`, distinct `content_nonce` and `dek_wrap_nonce` (`AES-256-GCM`), an encrypted header binding metadata, and an `HMAC-SHA256` `metadata_mac` so DB row swaps are detected.
4. **Sidecar-Only VeriFace Integration:** `VeriFace-Shield` runs only as a loopback sidecar (`127.0.0.1:8000`) authenticated via per-boot HMAC challenge/verdict binding, renewing short-lived (`120 s`) in-session Vault leases and recording assurance in `audit_log`. Offline/no-camera fallback uses a rate-limited local Argon2id PIN (`WINSHIELD_FALLBACK_PIN`).

## Consequences
- Locked Vault blobs remain protected against both offline theft and silent in-session DPAPI calls.
- Honest limitations (live keylogger while unlocked; SSD/VSS/OneDrive plaintext residue after unlink) are disclosed in `THREAT_MODEL.md` and UI copy.
