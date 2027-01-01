"""Per-volume reversible quarantine ensuring atomic same-volume renames."""

from __future__ import annotations

import contextlib
import ctypes
import os
import sys
from pathlib import Path

from winshield.core.errors import CleanupStateError
from winshield.ports.filesystem import NormalizedPath, PathPolicyPort

_FILE_ATTRIBUTE_HIDDEN = 0x02


def _mark_hidden_dir(path: str) -> None:
    if sys.platform == "win32":
        ctypes.windll.kernel32.SetFileAttributesW(path, _FILE_ATTRIBUTE_HIDDEN)


class WindowsQuarantineStore:
    """Moves files atomically within the same volume into reversible quarantine."""

    def __init__(
        self,
        path_policy: PathPolicyPort,
        fallback_root: Path | None = None,
    ) -> None:
        self._policy = path_policy
        self._fallback_root = fallback_root

    def prepare_destination(
        self,
        source: NormalizedPath,
        action_id: str,
        preferred_root: NormalizedPath | None = None,
    ) -> NormalizedPath:
        if not action_id or any(tok in action_id for tok in ("\\", "/", "..", ":", "\x00")):
            raise CleanupStateError(
                code="QUARANTINE_INVALID_ACTION_ID",
                message=f"Invalid quarantine action identifier '{action_id}'.",
                remediation="Generate quarantine action IDs via EntropyPort only.",
            )
        if not os.path.exists(source.extended_path):
            raise CleanupStateError(
                code="QUARANTINE_SOURCE_MISSING",
                message=f"Cannot quarantine missing file '{source.display_path}'.",
                remediation="Refresh the scan before retrying cleanup.",
            )
        src_dev = os.stat(source.extended_path, follow_symlinks=False).st_dev
        q_base, action_dir_norm = self._resolve_same_volume_action_dir(
            source, src_dev, action_id, preferred_root
        )
        dest_norm = self._policy.normalize(
            str(Path(action_dir_norm.display_path) / Path(source.display_path).name)
        )

        # Verify destination stays on the exact same volume so os.replace never cross-copies.
        dir_dev = os.stat(q_base.extended_path, follow_symlinks=False).st_dev
        if dir_dev != src_dev:
            raise CleanupStateError(
                code="QUARANTINE_CROSS_VOLUME_REFUSED",
                message=(
                    f"Quarantine root '{q_base.display_path}' is on a different volume "
                    f"from '{source.display_path}'."
                ),
                remediation="Ensure a writable quarantine root exists on the same drive.",
            )
        return dest_norm

    def move_to_quarantine(
        self,
        source: NormalizedPath,
        action_id: str,
        preferred_root: NormalizedPath | None = None,
    ) -> NormalizedPath:
        dest_norm = self.prepare_destination(source, action_id, preferred_root)
        os.replace(source.extended_path, dest_norm.extended_path)
        return dest_norm

    def restore_from_quarantine(
        self,
        quarantined: NormalizedPath,
        destination: NormalizedPath,
    ) -> None:
        if not os.path.exists(quarantined.extended_path):
            raise CleanupStateError(
                code="QUARANTINE_BLOB_MISSING",
                message=f"Quarantined file is missing: '{quarantined.display_path}'.",
                remediation="Check whether the quarantine directory was modified externally.",
            )
        if os.path.exists(destination.extended_path):
            raise CleanupStateError(
                code="RESTORE_TARGET_EXISTS",
                message=f"Destination already exists at '{destination.display_path}'.",
                remediation="Move or rename the existing file before restoring.",
            )
        parent_norm = self._policy.normalize(str(Path(destination.display_path).parent))
        os.makedirs(parent_norm.extended_path, exist_ok=True)
        os.replace(quarantined.extended_path, destination.extended_path)
        action_dir_ext = os.path.dirname(quarantined.extended_path)
        with contextlib.suppress(OSError):
            os.rmdir(action_dir_ext)

    def purge_from_quarantine(self, quarantined: NormalizedPath) -> int:
        segments = {seg for seg in quarantined.path_key.split("\\") if seg}
        if not (segments & {"$winshield", ".winshield_quarantine"}):
            raise CleanupStateError(
                code="QUARANTINE_OUTSIDE_STORE_REFUSED",
                message="Refused to purge path outside Win-Shield quarantine directories.",
                remediation="Only files inside Win-Shield quarantine stores can be purged.",
            )
        freed = 0
        if os.path.exists(quarantined.extended_path):
            with contextlib.suppress(OSError):
                freed = int(os.stat(quarantined.extended_path, follow_symlinks=False).st_size)
            os.unlink(quarantined.extended_path)
        action_dir_ext = os.path.dirname(quarantined.extended_path)
        with contextlib.suppress(OSError):
            os.rmdir(action_dir_ext)
        return freed

    def _resolve_same_volume_action_dir(
        self,
        source: NormalizedPath,
        src_dev: int,
        action_id: str,
        preferred_root: NormalizedPath | None,
    ) -> tuple[NormalizedPath, NormalizedPath]:
        candidates: list[Path] = []
        if preferred_root is not None:
            candidates.append(Path(preferred_root.display_path) / ".winshield_quarantine")
        if source.drive_root:
            candidates.append(Path(source.drive_root) / "$WinShield" / "quarantine")
        if self._fallback_root is not None:
            candidates.append(self._fallback_root / ".winshield_quarantine")
        candidates.append(Path(source.display_path).parent / ".winshield_quarantine")

        for cand in candidates:
            try:
                norm = self._policy.normalize(str(cand))
                os.makedirs(norm.extended_path, exist_ok=True)
                _mark_hidden_dir(norm.extended_path)
                if os.stat(norm.extended_path, follow_symlinks=False).st_dev != src_dev:
                    continue
                action_dir = self._policy.normalize(str(Path(norm.display_path) / action_id))
                os.makedirs(action_dir.extended_path, exist_ok=True)
                return norm, action_dir
            except OSError:
                continue

        raise CleanupStateError(
            code="QUARANTINE_NO_SAME_VOLUME_ROOT",
            message=(
                f"Unable to create a same-volume quarantine folder for '{source.display_path}'."
            ),
            remediation="Check write permissions on the target drive.",
        )
