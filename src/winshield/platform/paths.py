"""Canonical Windows path normalization, extended-length prefixing, and self-exclusion."""

from __future__ import annotations

import os
import unicodedata
from pathlib import Path

from winshield.core.errors import PathPolicyError
from winshield.ports.filesystem import NormalizedPath

_RESERVED_DEVICE_STEMS = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)

_SELF_PROTECTED_SEGMENTS = frozenset(
    {
        "$winshield",
        ".winshield_quarantine",
        "$recycle.bin",
        "system volume information",
    }
)

_DEFAULT_EXCLUDED_SEGMENTS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)

_SYSTEM_ROOT_PREFIXES = (
    "c:\\windows",
    "c:\\program files",
    "c:\\program files (x86)",
    "c:\\programdata\\microsoft",
)


def _strip_extended_prefix(raw: str) -> str:
    if raw.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw[8:]
    if raw.startswith("\\\\?\\"):
        return raw[4:]
    return raw


def _to_extended_length(display_path: str) -> str:
    if display_path.startswith("\\\\?\\"):
        return display_path
    if display_path.startswith("\\\\"):
        return "\\\\?\\UNC\\" + display_path[2:]
    return "\\\\?\\" + display_path


def _validate_segments(display_path: str) -> tuple[str, ...]:
    trimmed = display_path.lstrip("\\")
    parts = [p for p in trimmed.split("\\") if p]
    for idx, part in enumerate(parts):
        if idx == 0 and ":" in part:
            continue
        if part.endswith((" ", ".")) and part not in {".", ".."}:
            raise PathPolicyError(
                code="PATH_TRAILING_SPACE_OR_DOT",
                message=f"Unsafe trailing space or dot in Windows path segment '{part}'.",
                remediation="Rename the file or directory before processing.",
            )
        stem = part.split(".", 1)[0].casefold()
        if stem in _RESERVED_DEVICE_STEMS:
            raise PathPolicyError(
                code="PATH_RESERVED_DEVICE_NAME",
                message=f"Path contains Windows reserved device name '{part}'.",
                remediation="Skip reserved Windows device names.",
            )
    return tuple(parts)


class WindowsPathPolicy:
    """Canonical path policy guaranteeing self-exclusion and safe NTFS path keys."""

    def __init__(
        self,
        data_dir: Path,
        excluded_segments: frozenset[str] | None = None,
    ) -> None:
        self._excluded_segments = (
            excluded_segments if excluded_segments is not None else _DEFAULT_EXCLUDED_SEGMENTS
        )
        # Canonicalize data_dir without invoking self-exclusion recursively.
        raw_data = unicodedata.normalize("NFC", _strip_extended_prefix(str(data_dir))).strip()
        abs_data = os.path.abspath(raw_data).rstrip("\\/")
        self._data_dir_key = abs_data.casefold()
        self._data_dir_prefix = self._data_dir_key + "\\"
        self._user_rules: tuple[frozenset[str], frozenset[str], tuple[str, ...]] = (
            frozenset(),
            frozenset(),
            (),
        )

    @property
    def default_excluded_segments(self) -> tuple[str, ...]:
        """Return sorted built-in excluded directory segment names."""
        return tuple(sorted(self._excluded_segments))

    def set_user_exclusions(
        self,
        *,
        segments: frozenset[str] = frozenset(),
        extensions: frozenset[str] = frozenset(),
        path_prefixes: tuple[str, ...] = (),
    ) -> None:
        """Atomically replace active user-defined exclusion rules."""
        clean_segs = frozenset(s.strip().casefold() for s in segments if s.strip())
        clean_exts = frozenset(
            (e.strip().casefold() if e.strip().startswith(".") else f".{e.strip().casefold()}")
            for e in extensions
            if e.strip().lstrip(".")
        )
        clean_prefixes = tuple(p.rstrip("\\/").casefold() for p in path_prefixes if p.strip())
        self._user_rules = (clean_segs, clean_exts, clean_prefixes)

    def normalize(self, raw_path: str) -> NormalizedPath:
        """Normalize a raw path to NFC, resolve relative segments, then apply extended prefix."""
        if not raw_path.strip() or "\x00" in raw_path:
            raise PathPolicyError(
                code="PATH_INVALID",
                message="Path is empty or contains NUL bytes.",
                remediation="Provide a valid local directory or file path.",
            )
        cleaned = unicodedata.normalize("NFC", raw_path).lstrip()
        stripped = _strip_extended_prefix(cleaned)
        if len(stripped) == 2 and stripped[0].isalpha() and stripped[1] == ":":
            stripped = stripped + "\\"
        # Validate raw segments before os.path.abspath, because Win32 GetFullPathName
        # silently strips trailing spaces and dots from path components.
        _validate_segments(stripped.replace("/", "\\"))
        # Canonicalize BEFORE applying \\?\ so '.' and '..' are always resolved.
        display_path = os.path.abspath(stripped)
        if len(display_path) >= 2 and display_path[0].isalpha() and display_path[1] == ":":
            display_path = display_path[0].upper() + display_path[1:]
        if len(display_path) > 3 and display_path.endswith("\\"):
            display_path = display_path.rstrip("\\")
        _validate_segments(display_path)

        drive, _ = os.path.splitdrive(display_path)
        drive_root = (drive.upper() + "\\") if (drive and not drive.startswith("\\\\")) else drive
        return NormalizedPath(
            display_path=display_path,
            path_key=display_path.casefold(),
            extended_path=_to_extended_length(display_path),
            drive_root=drive_root,
        )

    def is_system_protected(self, norm: NormalizedPath) -> bool:
        """Return True when path is Win-Shield's own store or a protected OS location."""
        key = norm.path_key
        if key == self._data_dir_key or key.startswith(self._data_dir_prefix):
            return True
        for prefix in _SYSTEM_ROOT_PREFIXES:
            if key == prefix or key.startswith(prefix + "\\"):
                return True
        segments = {seg for seg in key.split("\\") if seg}
        return bool(segments & _SELF_PROTECTED_SEGMENTS)

    def is_excluded(self, norm: NormalizedPath) -> tuple[bool, str | None]:
        """Return (True, reason) if path must never be indexed, watched, or cleaned."""
        if self.is_system_protected(norm):
            return True, "self_or_system_protected"
        parts = [seg for seg in norm.path_key.split("\\") if seg]
        segments = set(parts)
        matched = segments & self._excluded_segments
        if matched:
            return True, f"excluded_segment:{sorted(matched)[0]}"
        user_segs, user_exts, user_prefixes = self._user_rules
        user_seg_hit = segments & user_segs
        if user_seg_hit:
            return True, f"user_segment:{sorted(user_seg_hit)[0]}"
        if parts and user_exts:
            leaf = parts[-1]
            dot = leaf.rfind(".")
            if dot > 0 and leaf[dot:] in user_exts:
                return True, f"user_ext:{leaf[dot:]}"
        for prefix in user_prefixes:
            if norm.path_key == prefix or norm.path_key.startswith(prefix + "\\"):
                return True, "user_path"
        return False, None
