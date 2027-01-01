"""Resilient Windows folder watcher with self-exclusion, overflow detection, and reconciliation."""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer
from watchdog.observers.api import ObservedWatch

from winshield.core.errors import PathPolicyError
from winshield.ports.filesystem import NormalizedPath, PathPolicyPort


@dataclass(frozen=True, slots=True)
class WatchEvent:
    event_type: str
    path: NormalizedPath
    dest_path: NormalizedPath | None = None


class _BridgeHandler(FileSystemEventHandler):
    def __init__(
        self,
        policy: PathPolicyPort,
        on_event: Callable[[WatchEvent], None],
        on_overflow: Callable[[str], None],
    ) -> None:
        self._policy = policy
        self._on_event = on_event
        self._on_overflow = on_overflow

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        try:
            src_norm = self._policy.normalize(str(event.src_path))
        except PathPolicyError:
            return
        excluded, _ = self._policy.is_excluded(src_norm)
        if excluded:
            return

        dest_norm: NormalizedPath | None = None
        dest_raw = getattr(event, "dest_path", "")
        if dest_raw:
            try:
                dest_norm = self._policy.normalize(str(dest_raw))
                dest_excl, _ = self._policy.is_excluded(dest_norm)
                if dest_excl:
                    dest_norm = None
            except PathPolicyError:
                dest_norm = None

        self._on_event(
            WatchEvent(event_type=str(event.event_type), path=src_norm, dest_path=dest_norm)
        )

    def handle_overflow(self, root_path: str) -> None:
        """Mark a root dirty when ReadDirectoryChangesW reports buffer overflow."""
        self._on_overflow(root_path)


class WindowsFolderWatcher:
    """Watches user roots via watchdog and tracks dirty subtrees for reconciliation."""

    def __init__(
        self,
        policy: PathPolicyPort,
        on_event: Callable[[WatchEvent], None],
    ) -> None:
        self._policy = policy
        self._on_event = on_event
        self._dirty_lock = threading.Lock()
        self._dirty_roots: set[str] = set()
        self._watch_lock = threading.Lock()
        self._watches: dict[str, ObservedWatch] = {}
        self._observer = Observer()
        self._started = False
        self._handler = _BridgeHandler(policy, on_event, self._mark_dirty)

    def _mark_dirty(self, root_path: str) -> None:
        with self._dirty_lock:
            self._dirty_roots.add(root_path)

    def mark_overflow(self, root_path: str) -> None:
        """Record an explicit buffer-overflow notification requiring subtree rescan."""
        self._handler.handle_overflow(root_path)

    def consume_dirty_roots(self) -> list[str]:
        """Pop all roots flagged by overflow or watch errors for reconciliation."""
        with self._dirty_lock:
            roots = sorted(self._dirty_roots)
            self._dirty_roots.clear()
            return roots

    def watch_root(self, root: NormalizedPath) -> None:
        excluded, _ = self._policy.is_excluded(root)
        if excluded:
            return
        with self._watch_lock:
            if root.path_key in self._watches:
                return
            watch = self._observer.schedule(self._handler, root.display_path, recursive=True)
            self._watches[root.path_key] = watch

    def unwatch_root(self, path_key: str) -> None:
        """Unschedule an active directory watch when a root is removed."""
        with self._watch_lock:
            watch = self._watches.pop(path_key, None)
            if watch is not None:
                self._observer.unschedule(watch)

    def start(self) -> None:
        if not self._started:
            self._observer.start()
            self._started = True

    def stop(self) -> None:
        if self._started:
            self._observer.stop()
            self._observer.join(timeout=5.0)
            self._started = False
