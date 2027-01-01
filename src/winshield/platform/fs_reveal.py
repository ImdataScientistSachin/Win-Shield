"""Safe Windows Explorer reveal helper with protected-path and reparse-point guards."""

from __future__ import annotations

import contextlib
import os
import stat
import subprocess
import sys

from winshield.core.errors import PathPolicyError
from winshield.platform.win32_fs import is_link_or_junction
from winshield.ports.filesystem import NormalizedPath, PathPolicyPort


def _is_drive_root(norm: NormalizedPath) -> bool:
    root_clean = norm.drive_root.rstrip("\\").casefold()
    cur_clean = norm.display_path.rstrip("\\").casefold()
    return bool(cur_clean and cur_clean == root_clean)


def _stat_reveal_target(
    policy: PathPolicyPort, raw_path: str
) -> tuple[NormalizedPath, os.stat_result]:
    norm = policy.normalize(raw_path)
    if policy.is_system_protected(norm):
        raise PathPolicyError(
            code="PATH_SYSTEM_PROTECTED",
            message=f"Path '{norm.display_path}' is protected by Win-Shield safety rules.",
            remediation="Choose a user or workspace file outside OS and Win-Shield stores.",
        )
    try:
        st = os.stat(norm.extended_path, follow_symlinks=False)
    except FileNotFoundError as exc:
        raise PathPolicyError(
            code="REVEAL_PATH_NOT_FOUND",
            message=f"Target '{norm.display_path}' does not exist on disk.",
            remediation="The file may have been moved, quarantined, or sealed in Shield Vault.",
        ) from exc
    except PermissionError as exc:
        raise PathPolicyError(
            code="REVEAL_ACCESS_DENIED",
            message=f"Access denied while inspecting '{norm.display_path}'.",
            remediation="Verify your Windows user account has read access to this location.",
        ) from exc
    except OSError as exc:
        raise PathPolicyError(
            code="REVEAL_IO_ERROR",
            message=f"Unable to access '{norm.display_path}' ({exc}).",
            remediation="Verify the volume is mounted and accessible.",
        ) from exc
    return norm, st


def reveal_in_explorer(
    policy: PathPolicyPort,
    raw_path: str,
    *,
    dry_run: bool = False,
) -> dict[str, object]:
    """Validate target path against safety rules and highlight it in Windows Explorer."""
    norm, st = _stat_reveal_target(policy, raw_path)
    attrs = int(getattr(st, "st_file_attributes", 0))
    if not _is_drive_root(norm) and is_link_or_junction(norm.extended_path, st.st_mode, attrs):
        raise PathPolicyError(
            code="REVEAL_REPARSE_POINT_REFUSED",
            message=f"Refused to reveal symbolic link or junction '{norm.display_path}'.",
            remediation="Inspect the canonical target path directly.",
        )

    real_norm: NormalizedPath | None = None
    with contextlib.suppress(OSError, PathPolicyError):
        real_norm = policy.normalize(os.path.realpath(norm.display_path))
    if real_norm is not None and policy.is_system_protected(real_norm):
        raise PathPolicyError(
            code="PATH_SYSTEM_PROTECTED",
            message=f"Path '{norm.display_path}' resolves into a protected location.",
            remediation="Choose a user file outside OS and Win-Shield stores.",
        )

    is_dir = stat.S_ISDIR(st.st_mode)
    launched = False
    if sys.platform == "win32" and not dry_run:
        args = (
            ["explorer.exe", norm.display_path]
            if is_dir
            else ["explorer.exe", f"/select,{norm.display_path}"]
        )
        subprocess.Popen(args)
        launched = True
    return {
        "revealed_path": norm.display_path,
        "is_dir": is_dir,
        "launched": launched,
    }
