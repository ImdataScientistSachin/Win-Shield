"""In-memory fake filesystem, path policy, recycle probe, and quarantine store."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from dataclasses import dataclass

import blake3

from winshield.core.errors import CleanupStateError, PathPolicyError, RecycleUnsupportedError
from winshield.core.models import FileIdentity, ScanOutcome
from winshield.ports.filesystem import (
    InspectedEntry,
    NormalizedPath,
    RecycleCapability,
)


@dataclass
class FakeNode:
    content: bytes
    volume_serial: str = "0000000000000001"
    file_id: str = "0000000000000001"
    nlink: int = 1
    mtime_ns: int = 1_700_000_000_000_000_000
    ctime_ns: int = 1_700_000_000_000_000_000
    is_dir: bool = False
    is_symlink_or_junction: bool = False
    is_cloud_placeholder: bool = False
    forced_outcome: ScanOutcome | None = None


class FakePathPolicy:
    def __init__(self, data_dir: str = "C:\\Users\\Test\\AppData\\Local\\WinShield") -> None:
        self._data_key = data_dir.rstrip("\\").casefold()

    def normalize(self, raw_path: str) -> NormalizedPath:
        cleaned = raw_path.strip().replace("/", "\\")
        if not cleaned or "\x00" in cleaned:
            raise PathPolicyError("PATH_INVALID", "Invalid path.", "Provide a non-empty path.")
        drive = cleaned[:2].upper() + "\\" if len(cleaned) >= 2 and cleaned[1] == ":" else ""
        return NormalizedPath(
            display_path=cleaned,
            path_key=cleaned.casefold(),
            extended_path="\\\\?\\" + cleaned,
            drive_root=drive,
        )

    def is_system_protected(self, norm: NormalizedPath) -> bool:
        k = norm.path_key
        return (
            k == self._data_key
            or k.startswith(self._data_key + "\\")
            or k.startswith("c:\\windows")
            or "$winshield" in k
            or ".winshield_quarantine" in k
        )

    def is_excluded(self, norm: NormalizedPath) -> tuple[bool, str | None]:
        if self.is_system_protected(norm):
            return True, "self_or_system_protected"
        if "\\.git" in norm.path_key or "\\node_modules" in norm.path_key:
            return True, "excluded_segment"
        return False, None


class FakeFileSystem:
    def __init__(self, policy: FakePathPolicy | None = None) -> None:
        self._policy = policy or FakePathPolicy()
        self.files: dict[str, FakeNode] = {}
        self.fault_on_move: Exception | None = None

    def add_file(self, path: str, content: bytes, **kwargs: object) -> NormalizedPath:
        norm = self._policy.normalize(path)
        node = FakeNode(
            content=content,
            volume_serial=str(kwargs.get("volume_serial", "0000000000000001")),
            file_id=str(kwargs.get("file_id", f"{len(self.files) + 1:016x}")),
            nlink=int(str(kwargs.get("nlink", 1))),
            mtime_ns=int(str(kwargs.get("mtime_ns", 1_700_000_000_000_000_000))),
            ctime_ns=int(str(kwargs.get("ctime_ns", 1_700_000_000_000_000_000))),
            is_cloud_placeholder=bool(kwargs.get("is_cloud_placeholder", False)),
            is_symlink_or_junction=bool(kwargs.get("is_symlink_or_junction", False)),
        )
        self.files[norm.path_key] = node
        return norm

    def exists(self, norm: NormalizedPath) -> bool:
        return norm.path_key in self.files

    def inspect_entry(self, norm: NormalizedPath) -> InspectedEntry:
        node = self.files.get(norm.path_key)
        name = norm.display_path.rsplit("\\", 1)[-1]
        ext = ("." + name.rsplit(".", 1)[-1]).casefold() if "." in name else ""
        if node is None:
            return InspectedEntry(
                norm_path=norm,
                name=name,
                ext=ext,
                is_dir=False,
                is_symlink_or_junction=False,
                is_cloud_placeholder=False,
                identity=FileIdentity("0" * 16, "0" * 16, 1),
                logical_size_bytes=0,
                allocated_size_bytes=0,
                mtime_ns=0,
                ctime_ns=0,
                outcome=ScanOutcome.NOT_FOUND,
            )
        outcome = node.forced_outcome or (
            ScanOutcome.CLOUD_PLACEHOLDER if node.is_cloud_placeholder else ScanOutcome.OK
        )
        return InspectedEntry(
            norm_path=norm,
            name=name,
            ext=ext,
            is_dir=node.is_dir,
            is_symlink_or_junction=node.is_symlink_or_junction,
            is_cloud_placeholder=node.is_cloud_placeholder,
            identity=FileIdentity(node.volume_serial, node.file_id, node.nlink),
            logical_size_bytes=len(node.content),
            allocated_size_bytes=0 if node.is_cloud_placeholder else len(node.content),
            mtime_ns=node.mtime_ns,
            ctime_ns=node.ctime_ns,
            outcome=outcome,
        )

    def iter_dir_entries(self, norm_dir: NormalizedPath) -> Iterator[NormalizedPath]:
        prefix = norm_dir.path_key.rstrip("\\") + "\\"
        for key in sorted(self.files):
            if key.startswith(prefix):
                yield self._policy.normalize(key)

    def read_head_tail(self, norm: NormalizedPath, chunk_bytes: int = 4096) -> tuple[bytes, bytes]:
        data = self.files[norm.path_key].content
        return data[:chunk_bytes], data[-chunk_bytes:]

    def partial_hash_blake3(self, norm: NormalizedPath, chunk_bytes: int = 4096) -> str:
        head, tail = self.read_head_tail(norm, chunk_bytes)
        return blake3.blake3(head + tail).hexdigest()

    def stream_blake3_and_sha256(self, norm: NormalizedPath) -> tuple[str, str]:
        data = self.files[norm.path_key].content
        return blake3.blake3(data).hexdigest(), hashlib.sha256(data).hexdigest()

    def stream_blake3(self, norm: NormalizedPath) -> str:
        return blake3.blake3(self.files[norm.path_key].content).hexdigest()

    def read_text_bounded(self, norm: NormalizedPath, max_bytes: int) -> str:
        node = self.files[norm.path_key]
        if node.is_cloud_placeholder:
            raise PathPolicyError("CLOUD_PLACEHOLDER", "Hydration blocked.", "Download first.")
        return node.content[:max_bytes].decode("utf-8", errors="replace")

    def atomic_unlink(self, norm: NormalizedPath) -> None:
        self.files.pop(norm.path_key, None)


class FakeRecycleProbe:
    def __init__(self, *, allow: bool = False, reason: str = "RECYCLE_DISABLED") -> None:
        self.allow = allow
        self.reason = reason
        self.recycled: list[str] = []

    def check_capability(self, norm: NormalizedPath, file_size_bytes: int) -> RecycleCapability:
        if not self.allow:
            return RecycleCapability(False, self.reason, 0)
        return RecycleCapability(True, "RECYCLE_OK", 10 * 1024**3)

    def send_to_recycle_bin(self, norm: NormalizedPath) -> None:
        if not self.allow:
            raise RecycleUnsupportedError(self.reason, "Not recyclable.", "Use quarantine.")
        self.recycled.append(norm.path_key)


class FakeQuarantineStore:
    def __init__(self, fs: FakeFileSystem, policy: FakePathPolicy) -> None:
        self._fs = fs
        self._policy = policy

    def prepare_destination(
        self,
        source: NormalizedPath,
        action_id: str,
        preferred_root: NormalizedPath | None = None,
    ) -> NormalizedPath:
        if source.path_key not in self._fs.files:
            raise CleanupStateError("QUARANTINE_SOURCE_MISSING", "Missing.", "Rescan.")
        name = source.display_path.rsplit("\\", 1)[-1]
        if preferred_root is not None:
            return self._policy.normalize(
                f"{preferred_root.display_path}\\.winshield_quarantine\\{action_id}\\{name}"
            )
        return self._policy.normalize(
            f"{source.drive_root}$WinShield\\quarantine\\{action_id}\\{name}"
        )

    def move_to_quarantine(
        self,
        source: NormalizedPath,
        action_id: str,
        preferred_root: NormalizedPath | None = None,
    ) -> NormalizedPath:
        if self._fs.fault_on_move is not None:
            raise self._fs.fault_on_move
        dest = self.prepare_destination(source, action_id, preferred_root)
        node = self._fs.files.pop(source.path_key, None)
        if node is None:
            raise CleanupStateError("QUARANTINE_SOURCE_MISSING", "Missing.", "Rescan.")
        self._fs.files[dest.path_key] = node
        return dest

    def restore_from_quarantine(
        self, quarantined: NormalizedPath, destination: NormalizedPath
    ) -> None:
        if destination.path_key in self._fs.files:
            raise CleanupStateError("RESTORE_TARGET_EXISTS", "Exists.", "Remove conflict.")
        node = self._fs.files.pop(quarantined.path_key, None)
        if node is None:
            raise CleanupStateError("QUARANTINE_BLOB_MISSING", "Missing.", "Cannot restore.")
        self._fs.files[destination.path_key] = node

    def purge_from_quarantine(self, quarantined: NormalizedPath) -> int:
        if (
            "$winshield" not in quarantined.path_key
            and ".winshield_quarantine" not in quarantined.path_key
        ):
            raise CleanupStateError(
                "QUARANTINE_OUTSIDE_STORE_REFUSED", "Outside store.", "Refused."
            )
        node = self._fs.files.pop(quarantined.path_key, None)
        return len(node.content) if node is not None else 0
