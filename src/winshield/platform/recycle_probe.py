"""Fail-closed Windows Recycle Bin capability probe and verified execution."""

from __future__ import annotations

import ctypes
import os
import sys
from ctypes import wintypes

# send2trash ships without PEP 561 type stubs; capability and outcome checks wrap the call.
from send2trash import send2trash  # type: ignore[import-untyped]

from winshield.core.errors import RecycleUnsupportedError
from winshield.ports.filesystem import NormalizedPath, RecycleCapability

_DRIVE_TYPE_FIXED = 3


class _SHQUERYRBINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("i64Size", ctypes.c_int64),
        ("i64NumItems", ctypes.c_int64),
    ]


class WindowsRecycleProbe:
    """Verifies Recycle Bin safety via send2trash; refuses rather than falls back."""

    def check_capability(self, norm: NormalizedPath, file_size_bytes: int) -> RecycleCapability:
        if sys.platform != "win32":
            return RecycleCapability(False, "RECYCLE_NON_WINDOWS", 0)
        if not norm.drive_root or norm.drive_root.startswith("\\\\"):
            return RecycleCapability(False, "RECYCLE_NETWORK_OR_UNC_UNSUPPORTED", 0)

        drive_type = int(ctypes.windll.kernel32.GetDriveTypeW(norm.drive_root))
        if drive_type != _DRIVE_TYPE_FIXED:
            return RecycleCapability(False, f"RECYCLE_DRIVE_TYPE_{drive_type}_UNSUPPORTED", 0)

        free_avail = ctypes.c_uint64(0)
        total_bytes = ctypes.c_uint64(0)
        total_free = ctypes.c_uint64(0)
        space_ok = bool(
            ctypes.windll.kernel32.GetDiskFreeSpaceExW(
                norm.drive_root,
                ctypes.byref(free_avail),
                ctypes.byref(total_bytes),
                ctypes.byref(total_free),
            )
        )
        if not space_ok or total_bytes.value <= 0:
            return RecycleCapability(False, "RECYCLE_VOLUME_SIZE_UNAVAILABLE", 0)

        rb = _SHQUERYRBINFO()
        rb.cbSize = ctypes.sizeof(_SHQUERYRBINFO)
        hr = int(ctypes.windll.shell32.SHQueryRecycleBinW(norm.drive_root, ctypes.byref(rb)))
        if hr != 0:
            return RecycleCapability(False, f"RECYCLE_PROBE_UNAVAILABLE_HR_{hr}", 0)

        if not os.path.exists(os.path.join(norm.drive_root, "$RECYCLE.BIN")):
            return RecycleCapability(False, "RECYCLE_DIR_MISSING", 0)

        conservative_quota = int(total_bytes.value * 0.05)
        remaining = max(0, conservative_quota - int(rb.i64Size))
        if file_size_bytes <= 0 or file_size_bytes >= remaining:
            return RecycleCapability(False, "RECYCLE_QUOTA_EXCEEDED", remaining)

        return RecycleCapability(True, "RECYCLE_OK", remaining)

    def send_to_recycle_bin(self, norm: NormalizedPath) -> None:
        if not os.path.exists(norm.extended_path):
            raise RecycleUnsupportedError(
                code="RECYCLE_SOURCE_MISSING",
                message=f"Source file no longer exists: '{norm.display_path}'.",
                remediation="Refresh scan results before repeating cleanup.",
            )
        size_bytes = os.path.getsize(norm.extended_path)
        cap = self.check_capability(norm, size_bytes)
        if not cap.is_recyclable:
            raise RecycleUnsupportedError(
                code=cap.reason,
                message=(
                    f"Refused Recycle Bin move for '{norm.display_path}' "
                    f"because safety cannot be verified ({cap.reason})."
                ),
                remediation="Use per-volume Soft Quarantine so the file stays 100% recoverable.",
            )
        send2trash(norm.display_path)
        if os.path.exists(norm.extended_path):
            raise RecycleUnsupportedError(
                code="RECYCLE_OUTCOME_UNVERIFIED",
                message=(
                    f"Source file still exists after Recycle Bin request: '{norm.display_path}'."
                ),
                remediation="Check file permissions or use Soft Quarantine.",
            )
