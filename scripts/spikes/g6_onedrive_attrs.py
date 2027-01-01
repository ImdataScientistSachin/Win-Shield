"""Phase 0 Spike G6: Windows OneDrive placeholder attribute inspection (zero hydration)."""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import sys
from pathlib import Path

FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF

CLOUD_DEHYDRATED_MASK = (
    FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)


def get_win32_attrs(path: Path) -> int:
    attrs = int(ctypes.windll.kernel32.GetFileAttributesW(str(path)))
    if attrs == INVALID_FILE_ATTRIBUTES:
        raise OSError(f"GetFileAttributesW failed for {path}: {ctypes.GetLastError()}")
    return attrs


def is_cloud_placeholder(attrs: int) -> bool:
    return bool(attrs & CLOUD_DEHYDRATED_MASK)


def main() -> int:
    if sys.platform != "win32":
        print("G6 requires Windows.")
        return 1

    tmp_root = Path("scripts/spikes/.tmp/g6_onedrive")
    tmp_root.mkdir(parents=True, exist_ok=True)
    local_file = tmp_root / "local_normal.txt"
    local_file.write_text("local content", encoding="utf-8")

    try:
        local_attrs = get_win32_attrs(local_file)
        local_flagged = is_cloud_placeholder(local_attrs)

        # Synthetic attribute mask verification
        synthetic_dehydrated = is_cloud_placeholder(FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
        synthetic_reparse_only = is_cloud_placeholder(FILE_ATTRIBUTE_REPARSE_POINT)

        # Optional read-only metadata scan of user's OneDrive folder if present (zero opens!)
        onedrive_env = os.environ.get("ONEDRIVE") or os.environ.get("ONEDRIVECONSUMER")
        onedrive_summary: dict[str, object] = {"present": False}
        if onedrive_env and Path(onedrive_env).exists():
            od_root = Path(onedrive_env)
            inspected = 0
            placeholders = 0
            reparse_dirs = 0
            for entry in od_root.iterdir():
                if inspected >= 100:
                    break
                try:
                    a = get_win32_attrs(entry)
                except OSError:
                    continue
                inspected += 1
                if is_cloud_placeholder(a):
                    placeholders += 1
                if a & FILE_ATTRIBUTE_REPARSE_POINT:
                    reparse_dirs += 1
            onedrive_summary = {
                "present": True,
                "inspected_entries": inspected,
                "dehydrated_placeholders_detected": placeholders,
                "reparse_entries_detected": reparse_dirs,
                "bytes_hydrated": 0,
            }

        passed = (not local_flagged) and synthetic_dehydrated and (not synthetic_reparse_only)
        result = {
            "gate": "G6",
            "passed": passed,
            "local_file_attrs_hex": hex(local_attrs),
            "local_file_flagged_as_placeholder": local_flagged,
            "synthetic_recall_on_data_access_detected": synthetic_dehydrated,
            "reparse_point_alone_not_misclassified": not synthetic_reparse_only,
            "onedrive_probe": onedrive_summary,
        }
        print(json.dumps(result, indent=2))
        return 0 if passed else 1
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
