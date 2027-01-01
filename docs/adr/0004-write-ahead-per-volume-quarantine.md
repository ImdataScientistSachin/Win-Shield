# ADR-0004 — Write-Ahead Per-Volume Quarantine & Fail-Closed Recycle Probe

**Status:** Accepted  
**Date:** 2026-12-11  

## Context
Windows `SHFileOperation` / `IFileOperation` (`send2trash`) silently permanently deletes files when they exceed Recycle Bin quota, reside on USB/network drives, or when recycling is disabled. Furthermore, moving files from `D:\` to `%LOCALAPPDATA%` on `C:` performs a slow cross-volume copy that can fill `C:` while trying to free space. Finally, Windows has no reliable API to programmatically undo a Recycle Bin move.

## Decision
1. **Per-Volume Soft Quarantine as Default Undoable Mode:** Moves files atomically within the same `volume_serial` (`<volume>:\$WinShield\quarantine\<action_id>\`, or `<watched_root>\.winshield_quarantine` if volume root ACL forbids creation), guaranteeing instant same-volume rename and 1-click byte-verified Undo (`pre_move_blake3`).
2. **Write-Ahead Intent Logging:** Every cleanup records a `pending` row in `cleanup_journal` (`synchronous=FULL`) *before* moving the file, verifies source absence & destination presence, then updates to `done`. Startup reconciliation resolves any `pending` rows idempotently.
3. **Fail-Closed Recycle Bin:** Opt-in Recycle Bin execution runs `RecycleProbePort` (`GetDriveTypeW`, `SHQueryRecycleBinW`, `GetDiskFreeSpaceExW`, conservative quota check) beforehand. Any non-zero `HRESULT`, non-fixed drive, or quota exceedance **refuses** with `RecycleUnsupportedError` recommending Quarantine—never falling back to permanent delete.
