"""Win32 filesystem metadata inspector, bounded readers, hashing, and system probes."""

from __future__ import annotations

import ctypes
import hashlib
import os
import secrets
import stat
import sys
import time
from collections.abc import Iterator
from ctypes import wintypes
from datetime import UTC, datetime
from pathlib import Path

import blake3
import psutil

from winshield.core.errors import PathPolicyError
from winshield.core.models import FileIdentity, HardwareSnapshot, ScanOutcome
from winshield.ports.filesystem import InspectedEntry, NormalizedPath, PathPolicyPort

FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000

CLOUD_PLACEHOLDER_MASK = (
    FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)
_WIN_LOCK_ERRORS = frozenset({32, 33})
_HASH_CHUNK_BYTES = 65536


class SystemClock:
    """Real monotonic and UTC clock implementation."""

    def now_monotonic(self) -> float:
        return time.monotonic()

    def now_epoch(self) -> float:
        return time.time()

    def now_utc_iso(self) -> str:
        return datetime.now(UTC).isoformat()


class SystemEntropy:
    """OS CSPRNG and opaque identifier generator."""

    def random_bytes(self, num_bytes: int) -> bytes:
        return secrets.token_bytes(num_bytes)

    def new_id(self) -> str:
        return secrets.token_hex(16)


class PsutilHardwareProbe:
    """Live Windows CPU, RAM, RSS, and cached 45-second battery telemetry probe."""

    def __init__(self) -> None:
        self._proc = psutil.Process()
        self._last_battery_monotonic: float = -60.0
        self._cached_on_battery: bool = False
        psutil.cpu_percent(interval=None)

    def snapshot(self) -> HardwareSnapshot:
        now = time.monotonic()
        vm = psutil.virtual_memory()
        cpu_pct = float(psutil.cpu_percent(interval=None))
        if now - self._last_battery_monotonic >= 45.0:
            self._cached_on_battery = _read_on_battery()
            self._last_battery_monotonic = now

        rss_mb = float(self._proc.memory_info().rss) / (1024.0 * 1024.0)
        phys_cores = psutil.cpu_count(logical=False) or 1
        log_cores = psutil.cpu_count(logical=True) or phys_cores
        return HardwareSnapshot(
            total_ram_gb=round(float(vm.total) / (1024.0**3), 2),
            available_ram_gb=round(float(vm.available) / (1024.0**3), 2),
            physical_cores=phys_cores,
            logical_cores=log_cores,
            cpu_percent=cpu_pct,
            on_battery=self._cached_on_battery,
            process_rss_mb=round(rss_mb, 2),
            sampled_at_monotonic=now,
        )


def _read_on_battery() -> bool:
    bat = psutil.sensors_battery()
    if bat is None:
        return False
    return not bool(bat.power_plugged)


_INVALID_FILE_SIZE_DWORD = 0xFFFFFFFF


def _query_allocated_size(extended_path: str, fallback: int) -> int:
    if sys.platform != "win32":
        return fallback
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    fn = kernel32.GetCompressedFileSizeW
    fn.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    fn.restype = wintypes.DWORD
    high = wintypes.DWORD(0)
    ctypes.set_last_error(0)
    low = int(fn(extended_path, ctypes.byref(high))) & _INVALID_FILE_SIZE_DWORD
    if low == _INVALID_FILE_SIZE_DWORD and ctypes.get_last_error() != 0:
        return fallback
    return (int(high.value) << 32) | low


def is_link_or_junction(extended_path: str, st_mode: int, attrs: int) -> bool:
    """Return True for symlinks or NTFS directory junctions without mistaking OneDrive roots."""
    if stat.S_ISLNK(st_mode) or os.path.islink(extended_path):
        return True
    if sys.platform == "win32" and (attrs & FILE_ATTRIBUTE_REPARSE_POINT):
        try:
            # os.path.isjunction detects IO_REPARSE_TAG_MOUNT_POINT without flagging cloud roots.
            return bool(os.path.isjunction(extended_path))
        except OSError:
            return False
    return False


def _map_os_error(exc: OSError) -> ScanOutcome:
    winerr = getattr(exc, "winerror", None)
    if winerr in _WIN_LOCK_ERRORS:
        return ScanOutcome.LOCKED
    if isinstance(exc, FileNotFoundError):
        return ScanOutcome.NOT_FOUND
    if isinstance(exc, PermissionError):
        return ScanOutcome.ACCESS_DENIED
    return ScanOutcome.TRANSIENT


class WindowsFileSystem:
    """Win32-safe filesystem operations respecting extended paths and cloud placeholders."""

    def __init__(self, path_policy: PathPolicyPort) -> None:
        self._policy = path_policy

    def exists(self, norm: NormalizedPath) -> bool:
        return os.path.exists(norm.extended_path)

    def inspect_entry(self, norm: NormalizedPath) -> InspectedEntry:
        """Inspect entry metadata via lstat only; never triggers cloud hydration."""
        p = Path(norm.display_path)
        name = p.name or norm.display_path
        ext = p.suffix.casefold()
        try:
            st = os.stat(norm.extended_path, follow_symlinks=False)
        except OSError as exc:
            return _error_entry(norm, name, ext, _map_os_error(exc))

        attrs = int(getattr(st, "st_file_attributes", 0))
        is_dir = stat.S_ISDIR(st.st_mode)
        is_placeholder = bool(attrs & CLOUD_PLACEHOLDER_MASK)
        is_link = is_link_or_junction(norm.extended_path, st.st_mode, attrs)
        logical_size = 0 if is_dir else int(st.st_size)
        allocated = (
            0
            if (is_dir or is_placeholder)
            else _query_allocated_size(norm.extended_path, logical_size)
        )

        # Format 64-bit unsigned NTFS identifiers as fixed hex strings to prevent SQLite overflow.
        identity = FileIdentity(
            volume_serial=f"{int(st.st_dev):016x}",
            file_id=f"{int(st.st_ino):016x}",
            nlink=max(1, int(st.st_nlink)),
        )
        outcome = ScanOutcome.CLOUD_PLACEHOLDER if is_placeholder else ScanOutcome.OK
        return InspectedEntry(
            norm_path=norm,
            name=name,
            ext=ext,
            is_dir=is_dir,
            is_symlink_or_junction=is_link,
            is_cloud_placeholder=is_placeholder,
            identity=identity,
            logical_size_bytes=logical_size,
            allocated_size_bytes=allocated,
            mtime_ns=int(st.st_mtime_ns),
            ctime_ns=int(st.st_ctime_ns),
            outcome=outcome,
        )

    def iter_dir_entries(self, norm_dir: NormalizedPath) -> Iterator[NormalizedPath]:
        with os.scandir(norm_dir.extended_path) as it:
            for entry in it:
                yield self._policy.normalize(entry.path)

    def read_head_tail(self, norm: NormalizedPath, chunk_bytes: int = 4096) -> tuple[bytes, bytes]:
        with open(norm.extended_path, "rb") as fh:
            head = fh.read(chunk_bytes)
            fh.seek(0, os.SEEK_END)
            total = fh.tell()
            if total <= chunk_bytes:
                return head, head
            fh.seek(max(0, total - chunk_bytes), os.SEEK_SET)
            tail = fh.read(chunk_bytes)
            return head, tail

    def partial_hash_blake3(self, norm: NormalizedPath, chunk_bytes: int = 4096) -> str:
        head, tail = self.read_head_tail(norm, chunk_bytes)
        hasher = blake3.blake3()
        hasher.update(head)
        hasher.update(tail)
        return hasher.hexdigest()

    def stream_blake3_and_sha256(self, norm: NormalizedPath) -> tuple[str, str]:
        b3 = blake3.blake3()
        sha = hashlib.sha256()
        with open(norm.extended_path, "rb") as fh:
            while chunk := fh.read(_HASH_CHUNK_BYTES):
                b3.update(chunk)
                sha.update(chunk)
        return b3.hexdigest(), sha.hexdigest()

    def stream_blake3(self, norm: NormalizedPath) -> str:
        b3 = blake3.blake3()
        with open(norm.extended_path, "rb") as fh:
            while chunk := fh.read(_HASH_CHUNK_BYTES):
                b3.update(chunk)
        return b3.hexdigest()

    def read_text_bounded(self, norm: NormalizedPath, max_bytes: int) -> str:
        entry = self.inspect_entry(norm)
        if entry.is_cloud_placeholder:
            raise PathPolicyError(
                code="CLOUD_PLACEHOLDER_HYDRATION_BLOCKED",
                message=(
                    f"Refused content read on dehydrated cloud placeholder '{norm.display_path}'."
                ),
                remediation="Download the file explicitly in OneDrive before scanning content.",
            )
        with open(norm.extended_path, "rb") as fh:
            raw = fh.read(max_bytes)
        if b"\x00" in raw[:4096]:
            return ""
        return raw.decode("utf-8", errors="replace")

    def atomic_unlink(self, norm: NormalizedPath) -> None:
        os.unlink(norm.extended_path)


def _error_entry(
    norm: NormalizedPath,
    name: str,
    ext: str,
    outcome: ScanOutcome,
) -> InspectedEntry:
    return InspectedEntry(
        norm_path=norm,
        name=name,
        ext=ext,
        is_dir=False,
        is_symlink_or_junction=False,
        is_cloud_placeholder=False,
        identity=FileIdentity(volume_serial="0" * 16, file_id="0" * 16, nlink=1),
        logical_size_bytes=0,
        allocated_size_bytes=0,
        mtime_ns=0,
        ctime_ns=0,
        outcome=outcome,
    )
