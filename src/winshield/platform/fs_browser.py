"""Local filesystem directory and file browser with protected-path guardrails."""

from __future__ import annotations

import contextlib
import os
import stat
import time
from dataclasses import dataclass
from pathlib import Path

import psutil

from winshield.core.errors import PathPolicyError
from winshield.platform.win32_fs import CLOUD_PLACEHOLDER_MASK, is_link_or_junction
from winshield.ports.filesystem import NormalizedPath, PathPolicyPort


@dataclass(frozen=True, slots=True)
class BrowseShortcut:
    """Mounted drive or quick-access folder root."""

    label: str
    path: str
    kind: str


@dataclass(frozen=True, slots=True)
class BreadcrumbItem:
    """Clickable ancestor segment for the current directory."""

    label: str
    path: str


@dataclass(frozen=True, slots=True)
class BrowseEntry:
    """Single directory or file entry returned by the local filesystem browser."""

    name: str
    display_path: str
    path_key: str
    ext: str
    is_dir: bool
    size_bytes: int
    is_cloud_placeholder: bool
    is_protected: bool
    is_excluded: bool
    badge: str | None
    navigable: bool
    selectable: bool


@dataclass(frozen=True, slots=True)
class BrowseListing:
    """Complete directory browse payload for the Workstation UI picker."""

    current_path: str
    parent_path: str | None
    current_selectable: bool
    current_badge: str | None
    drives: tuple[BrowseShortcut, ...]
    shortcuts: tuple[BrowseShortcut, ...]
    breadcrumbs: tuple[BreadcrumbItem, ...]
    entries: tuple[BrowseEntry, ...]
    total_entries: int
    truncated: bool


def _build_breadcrumbs(norm: NormalizedPath) -> tuple[BreadcrumbItem, ...]:
    display = norm.display_path
    drive = norm.drive_root
    if not drive:
        return (BreadcrumbItem(label=display, path=display),)
    root_clean = drive if drive.endswith("\\") else f"{drive}\\"
    items: list[BreadcrumbItem] = [BreadcrumbItem(label=root_clean, path=root_clean)]
    rel = display[len(root_clean) :].strip("\\")
    if not rel:
        return tuple(items)
    acc = root_clean.rstrip("\\")
    for part in rel.split("\\"):
        acc = f"{acc}\\{part}"
        items.append(BreadcrumbItem(label=part, path=acc))
    return tuple(items)


def _is_drive_root(norm: NormalizedPath) -> bool:
    root_clean = norm.drive_root.rstrip("\\").casefold()
    cur_clean = norm.display_path.rstrip("\\").casefold()
    return bool(cur_clean and cur_clean == root_clean)


def _compute_parent(norm: NormalizedPath) -> str | None:
    if not norm.display_path.rstrip("\\") or _is_drive_root(norm):
        return None
    parent = str(Path(norm.display_path).parent)
    if parent.rstrip("\\").casefold() == norm.display_path.rstrip("\\").casefold():
        return None
    return parent


def _classify_badge(
    *,
    is_protected: bool,
    is_reparse: bool = False,
    is_excluded: bool = False,
    reason: str | None = None,
    is_cloud: bool = False,
) -> str | None:
    if is_protected:
        return "PROTECTED"
    if is_reparse:
        return "LINK / JUNCTION"
    if is_excluded:
        if reason and ":" in reason:
            return f"EXCLUDED ({reason.split(':', 1)[1]})"
        return "EXCLUDED"
    if is_cloud:
        return "CLOUD ONLY"
    return None


class LocalDirectoryBrowser:
    """Enumerates local drives, shortcuts, folders, and files without cloud hydration."""

    def __init__(self, policy: PathPolicyPort, workspace_dir: Path | None = None) -> None:
        self._policy = policy
        self._workspace_dir = workspace_dir or Path.cwd()
        self._drives_cache: tuple[float, tuple[BrowseShortcut, ...]] | None = None
        self._shortcuts_cache: tuple[float, tuple[BrowseShortcut, ...]] | None = None

    def list_drives(self) -> tuple[BrowseShortcut, ...]:
        """Discover mounted local fixed/removable drives with short TTL caching."""
        now = time.monotonic()
        if self._drives_cache is not None and (now - self._drives_cache[0]) < 15.0:
            return self._drives_cache[1]
        seen: set[str] = set()
        drives: list[BrowseShortcut] = []
        candidates: list[str] = []
        with contextlib.suppress(OSError):
            for part in psutil.disk_partitions(all=False):
                if part.mountpoint:
                    candidates.append(part.mountpoint)
        for fallback in (self._workspace_dir.anchor, Path.home().anchor):
            if fallback:
                candidates.append(fallback)

        for raw in candidates:
            with contextlib.suppress(PathPolicyError, OSError):
                norm = self._policy.normalize(raw)
                root_disp = norm.drive_root or norm.display_path
                key = root_disp.casefold()
                if key in seen or not os.path.isdir(norm.extended_path):
                    continue
                seen.add(key)
                drives.append(BrowseShortcut(label=root_disp, path=root_disp, kind="drive"))
        drives.sort(key=lambda d: d.label.casefold())
        result = tuple(drives)
        self._drives_cache = (now, result)
        return result

    def list_shortcuts(self) -> tuple[BrowseShortcut, ...]:
        """Return safe, existing quick-access user and workspace folders with short TTL caching."""
        now = time.monotonic()
        if self._shortcuts_cache is not None and (now - self._shortcuts_cache[0]) < 15.0:
            return self._shortcuts_cache[1]
        home = Path.home()
        named_candidates = (
            ("Workspace", self._workspace_dir),
            ("Home", home),
            ("Desktop", home / "Desktop"),
            ("Downloads", home / "Downloads"),
            ("Documents", home / "Documents"),
        )
        seen: set[str] = set()
        shortcuts: list[BrowseShortcut] = []
        for label, candidate in named_candidates:
            with contextlib.suppress(PathPolicyError, OSError):
                norm = self._policy.normalize(str(candidate))
                if norm.path_key in seen or self._policy.is_system_protected(norm):
                    continue
                if os.path.isdir(norm.extended_path):
                    seen.add(norm.path_key)
                    shortcuts.append(
                        BrowseShortcut(label=label, path=norm.display_path, kind="shortcut")
                    )
        result = tuple(shortcuts)
        self._shortcuts_cache = (now, result)
        return result

    def browse(
        self,
        raw_path: str | None = None,
        *,
        include_files: bool = False,
        limit: int = 300,
    ) -> BrowseListing:
        """List subdirectories (and optional files) at raw_path with policy badges."""
        target = (raw_path or "").strip() or self._default_start_path()
        norm = self._validate_browse_dir(target)
        is_excl, excl_reason = self._policy.is_excluded(norm)
        cur_badge = _classify_badge(is_protected=False, is_excluded=is_excl, reason=excl_reason)
        capped = max(1, min(1000, limit))
        entries, total = self._scan_entries(norm, include_files=include_files, limit=capped)
        return BrowseListing(
            current_path=norm.display_path,
            parent_path=_compute_parent(norm),
            current_selectable=(not include_files) and (not is_excl),
            current_badge=cur_badge,
            drives=self.list_drives(),
            shortcuts=self.list_shortcuts(),
            breadcrumbs=_build_breadcrumbs(norm),
            entries=entries,
            total_entries=total,
            truncated=total > len(entries),
        )

    def _default_start_path(self) -> str:
        for candidate in (self._workspace_dir, Path.home()):
            with contextlib.suppress(PathPolicyError, OSError):
                norm = self._policy.normalize(str(candidate))
                if not self._policy.is_system_protected(norm) and os.path.isdir(norm.extended_path):
                    return norm.display_path
        drives = self.list_drives()
        return drives[0].path if drives else str(Path.cwd())

    def _validate_browse_dir(self, raw_path: str) -> NormalizedPath:
        norm = self._policy.normalize(raw_path)
        if self._policy.is_system_protected(norm):
            raise PathPolicyError(
                code="PATH_SYSTEM_PROTECTED",
                message=f"Directory '{norm.display_path}' is protected by Win-Shield safety rules.",
                remediation="Choose a user or project directory outside OS and Win-Shield stores.",
            )
        try:
            st = os.stat(norm.extended_path, follow_symlinks=False)
        except FileNotFoundError as exc:
            raise PathPolicyError(
                code="BROWSE_PATH_NOT_FOUND",
                message=f"Directory '{norm.display_path}' does not exist.",
                remediation="Select an existing local folder or drive.",
            ) from exc
        except PermissionError as exc:
            raise PathPolicyError(
                code="BROWSE_ACCESS_DENIED",
                message=f"Access denied while opening '{norm.display_path}'.",
                remediation="Choose a folder accessible to your current Windows user account.",
            ) from exc
        except OSError as exc:
            raise PathPolicyError(
                code="BROWSE_IO_ERROR",
                message=f"Unable to open '{norm.display_path}' ({exc}).",
                remediation="Verify the drive is ready and accessible.",
            ) from exc

        attrs = int(getattr(st, "st_file_attributes", 0))
        if not _is_drive_root(norm) and is_link_or_junction(norm.extended_path, st.st_mode, attrs):
            raise PathPolicyError(
                code="BROWSE_REPARSE_POINT_REFUSED",
                message=(f"Refused to traverse symbolic link or junction '{norm.display_path}'."),
                remediation="Open the real target directory directly instead of a link/junction.",
            )
        if not stat.S_ISDIR(st.st_mode):
            raise PathPolicyError(
                code="BROWSE_NOT_A_DIRECTORY",
                message=f"Path '{norm.display_path}' is a file, not a directory.",
                remediation="Open its parent directory instead.",
            )
        self._enforce_resolved_target_not_protected(norm)
        return norm

    def _enforce_resolved_target_not_protected(self, norm: NormalizedPath) -> None:
        real_norm: NormalizedPath | None = None
        with contextlib.suppress(OSError, PathPolicyError):
            real_norm = self._policy.normalize(os.path.realpath(norm.display_path))
        if real_norm is not None and self._policy.is_system_protected(real_norm):
            raise PathPolicyError(
                code="PATH_SYSTEM_PROTECTED",
                message=f"Directory '{norm.display_path}' resolves into a protected location.",
                remediation="Choose a user directory outside OS and Win-Shield stores.",
            )

    def _scan_entries(
        self,
        norm_dir: NormalizedPath,
        *,
        include_files: bool,
        limit: int,
    ) -> tuple[tuple[BrowseEntry, ...], int]:
        dirs: list[BrowseEntry] = []
        files: list[BrowseEntry] = []
        try:
            with os.scandir(norm_dir.extended_path) as it:
                for d_entry in it:
                    parsed = self._inspect_dir_entry(d_entry, include_files=include_files)
                    if parsed is None:
                        continue
                    if parsed.is_dir:
                        dirs.append(parsed)
                    else:
                        files.append(parsed)
        except PermissionError as exc:
            raise PathPolicyError(
                code="BROWSE_ACCESS_DENIED",
                message=f"Access denied while listing '{norm_dir.display_path}'.",
                remediation="Choose a folder accessible to your current Windows user account.",
            ) from exc
        except OSError as exc:
            raise PathPolicyError(
                code="BROWSE_IO_ERROR",
                message=f"Unable to read directory '{norm_dir.display_path}' ({exc}).",
                remediation="Verify the folder exists and the volume is mounted.",
            ) from exc

        dirs.sort(key=lambda e: e.name.casefold())
        files.sort(key=lambda e: e.name.casefold())
        combined = dirs + files
        return tuple(combined[:limit]), len(combined)

    def _inspect_dir_entry(
        self,
        d_entry: os.DirEntry[str],
        *,
        include_files: bool,
    ) -> BrowseEntry | None:
        with contextlib.suppress(PathPolicyError, OSError):
            st = d_entry.stat(follow_symlinks=False)
            attrs = int(getattr(st, "st_file_attributes", 0))
            entry_norm = self._policy.normalize(d_entry.path)
            is_reparse = is_link_or_junction(entry_norm.extended_path, st.st_mode, attrs)
            is_dir = stat.S_ISDIR(st.st_mode) or (
                is_reparse and d_entry.is_dir(follow_symlinks=False)
            )
            if not is_dir and not include_files:
                return None
            is_prot = self._policy.is_system_protected(entry_norm)
            is_excl, reason = self._policy.is_excluded(entry_norm)
            is_cloud = bool(attrs & CLOUD_PLACEHOLDER_MASK)
            selectable = (
                (not is_dir and not is_prot and not is_excl and not is_cloud and not is_reparse)
                if include_files
                else (is_dir and not is_prot and not is_excl and not is_reparse)
            )
            return BrowseEntry(
                name=d_entry.name,
                display_path=entry_norm.display_path,
                path_key=entry_norm.path_key,
                ext="" if is_dir else Path(d_entry.name).suffix.casefold(),
                is_dir=is_dir,
                size_bytes=0 if is_dir else int(st.st_size),
                is_cloud_placeholder=is_cloud,
                is_protected=is_prot,
                is_excluded=is_excl,
                badge=_classify_badge(
                    is_protected=is_prot,
                    is_reparse=is_reparse,
                    is_excluded=is_excl,
                    reason=reason,
                    is_cloud=(not is_dir and is_cloud),
                ),
                navigable=is_dir and not is_prot and not is_reparse,
                selectable=selectable,
            )
        return None
