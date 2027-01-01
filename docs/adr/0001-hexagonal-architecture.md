# ADR-0001 — One-Way Hexagonal Architecture (`core/` Purity)

**Status:** Accepted  
**Date:** 2026-12-11  

## Context
Win-Shield blends Win32 filesystem primitives (`ctypes`, `ReadDirectoryChangesW`, DPAPI), SQLite concurrency, cryptography, and an HTTP daemon. Mixing OS/DB calls into business policies makes safety-critical code impossible to test deterministically without touching real disks or Windows APIs.

## Decision
Enforce strict one-way dependencies under `src/winshield/`:
- `api/`, `cli/`, `ui/` (driving adapters) → `core/` (pure policies & use cases) → `ports/` (`typing.Protocol` interfaces) ← `platform/`, `store/`, `index/`, `security/` (driven adapters).
- `core/` must never import OS, DB, HTTP, or crypto modules (`os`, `time`, `datetime.now`, `secrets`, `sqlite3`, `ctypes`, `fastapi`, `cryptography`, `argon2`, `blake3`, `watchdog`, `psutil`, `httpx`, `send2trash`).
- Automated enforcement runs in `scripts/verify.py` and `tests/contract/test_architecture_rules.py`.

## Consequences
- Every `core/` use case is unit-tested in milliseconds using `tests/fakes/` with zero filesystem I/O.
- Platform behaviors remain isolated in `platform/` and `security/` behind explicit Protocols.
