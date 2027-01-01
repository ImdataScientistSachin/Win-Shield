# ADR-0003 — Split SQLite Storage (`index.db` vs `vault.db`) & Single-Writer Queue

**Status:** Accepted  
**Date:** 2026-12-11  

## Context
SQLite WAL permits concurrent readers alongside one writer, while multiple background subsystems (watcher, scanner, deduper, cleanup journal, vault) all mutate state. Putting `vault_items` in the same DB as a high-churn search index also risks unrecoverable vault metadata loss if `index.db` suffers WAL corruption.

## Decision
1. **Separate Database Files:** `index.db` (`files`, `files_fts`, `files_name_trigram`, `scan_checkpoints`, `cleanup_journal`) is completely isolated from `vault.db` (`vault_meta`, `vault_items`, `audit_log`).
2. **Single-Writer Queue:** Each DB is owned by a dedicated writer thread fed by a bounded queue (`busy_timeout=5000`). Readers use pooled `PRAGMA query_only=1` connections.
3. **Split Durability Pragmas:** Index writes use `synchronous=NORMAL` in 500-row batches; `cleanup_journal` intent commits and all `vault.db` transactions use `synchronous=FULL`.
4. **FTS5 Configuration:** `files_fts` uses `unicode61 remove_diacritics 2` with `prefix='2 3'`, paired with a lightweight `files_name_trigram` table for filename substring queries (`G4` measured `p95 = 0.059 ms` full / `0.120 ms` prefix / `0.150 ms` filename substring).
5. **Startup Self-Heal & Tamper-Evident Audit:** `PRAGMA quick_check` runs on startup; corrupt `index.db` is quarantined and rebuilt without touching `vault.db`. `audit_log` is protected by `UPDATE`/`DELETE` `RAISE(ABORT)` triggers and a SHA-256 hash chain.
