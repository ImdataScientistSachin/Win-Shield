"""Phase 0 Spike G1: Windows Recycle Bin capability probe and refusal verification."""

from __future__ import annotations

import ctypes
import json
import os
import sys
from ctypes import wintypes
from dataclasses import asdict, dataclass
from pathlib import Path

DRIVE_TYPES = {
    0: "UNKNOWN",
    1: "NO_ROOT_DIR",
    2: "REMOVABLE",
    3: "FIXED",
    4: "REMOTE",
    5: "CDROM",
    6: "RAMDISK",
}


class SHQUERYRBINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("i64Size", ctypes.c_int64),
        ("i64NumItems", ctypes.c_int64),
    ]


@dataclass(frozen=True, slots=True)
class VolumeRecycleProbe:
    root: str
    drive_type: str
    total_gb: float | None
    free_gb: float | None
    sh_query_hr: int
    bin_items: int | None
    bin_bytes: int | None
    has_recycle_dir: bool
    conservative_quota_gb: float
    recyclable_supported: bool


def list_drives() -> list[str]:
    buf = ctypes.create_unicode_buffer(256)
    length = ctypes.windll.kernel32.GetLogicalDriveStringsW(len(buf), buf)
    raw = buf.value if length == 0 else buf[:length]
    return [d for d in "".join(raw).split("\x00") if d]


def probe_volume(root: str) -> VolumeRecycleProbe:
    drive_type_id = int(ctypes.windll.kernel32.GetDriveTypeW(root))
    drive_type = DRIVE_TYPES.get(drive_type_id, f"OTHER_{drive_type_id}")

    free_avail = ctypes.c_uint64(0)
    total_bytes = ctypes.c_uint64(0)
    total_free = ctypes.c_uint64(0)
    space_ok = bool(
        ctypes.windll.kernel32.GetDiskFreeSpaceExW(
            root,
            ctypes.byref(free_avail),
            ctypes.byref(total_bytes),
            ctypes.byref(total_free),
        )
    )

    rb = SHQUERYRBINFO()
    rb.cbSize = ctypes.sizeof(SHQUERYRBINFO)
    hr = int(ctypes.windll.shell32.SHQueryRecycleBinW(root, ctypes.byref(rb)))
    has_recycle_dir = Path(root, "$RECYCLE.BIN").exists()
    # Assume max 5% of volume as conservative bin cap if registry quota is unavailable.
    conservative_quota = int(total_bytes.value * 0.05) if space_ok else 0

    return VolumeRecycleProbe(
        root=root,
        drive_type=drive_type,
        total_gb=round(total_bytes.value / (1024**3), 2) if space_ok else None,
        free_gb=round(free_avail.value / (1024**3), 2) if space_ok else None,
        sh_query_hr=hr,
        bin_items=int(rb.i64NumItems) if hr == 0 else None,
        bin_bytes=int(rb.i64Size) if hr == 0 else None,
        has_recycle_dir=has_recycle_dir,
        conservative_quota_gb=round(conservative_quota / (1024**3), 2),
        recyclable_supported=(drive_type == "FIXED" and hr == 0 and has_recycle_dir),
    )


def decide_recycle_safety(vol_info: VolumeRecycleProbe, file_size_bytes: int) -> str:
    if not vol_info.recyclable_supported:
        return "REFUSE_USE_QUARANTINE"
    quota_bytes = int(vol_info.conservative_quota_gb * (1024**3))
    used_bytes = vol_info.bin_bytes or 0
    if file_size_bytes <= 0 or (used_bytes + file_size_bytes) >= quota_bytes:
        return "REFUSE_EXCEEDS_QUOTA_USE_QUARANTINE"
    return "ALLOW_RECYCLE"


def main() -> int:
    if sys.platform != "win32":
        print("G1 requires Windows.")
        return 1

    volumes = [probe_volume(d) for d in list_drives()]
    fixed = next((v for v in volumes if v.recyclable_supported), None)
    unsupported = VolumeRecycleProbe(
        root="X:\\",
        drive_type="REMOVABLE",
        total_gb=None,
        free_gb=None,
        sh_query_hr=-1,
        bin_items=None,
        bin_bytes=None,
        has_recycle_dir=False,
        conservative_quota_gb=0.0,
        recyclable_supported=False,
    )

    simulated_cases = {
        "small_file_fixed": decide_recycle_safety(fixed, 1024 * 1024) if fixed else "NO_FIXED",
        "oversized_500gb_fixed": (
            decide_recycle_safety(fixed, 500 * 1024**3) if fixed else "NO_FIXED"
        ),
        "removable_usb": decide_recycle_safety(unsupported, 1024 * 1024),
        "network_share": decide_recycle_safety(unsupported, 1024 * 1024),
    }

    passed = (
        fixed is not None
        and simulated_cases["small_file_fixed"] == "ALLOW_RECYCLE"
        and simulated_cases["oversized_500gb_fixed"] == "REFUSE_EXCEEDS_QUOTA_USE_QUARANTINE"
        and simulated_cases["removable_usb"] == "REFUSE_USE_QUARANTINE"
        and simulated_cases["network_share"] == "REFUSE_USE_QUARANTINE"
    )
    result = {
        "gate": "G1",
        "passed": passed,
        "cwd_drive": os.path.splitdrive(os.getcwd())[0],
        "volumes": [asdict(v) for v in volumes],
        "decision_matrix_check": simulated_cases,
    }
    print(json.dumps(result, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
