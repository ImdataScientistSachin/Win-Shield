"""Single-writer SQLite queue and pooled query-only reader manager (Rule R2)."""

from __future__ import annotations

import contextlib
import queue
import sqlite3
import threading
from collections.abc import Callable
from concurrent.futures import Future
from pathlib import Path
from typing import TypeVar

T = TypeVar("T")


class SingleWriterSqlite:
    """Owns the sole read-write SQLite connection on a dedicated worker thread."""

    def __init__(self, db_path: Path, *, default_synchronous: str = "NORMAL") -> None:
        self._db_path = db_path
        self._default_synchronous = default_synchronous
        self._queue: queue.Queue[
            tuple[Callable[[sqlite3.Connection], object], bool, Future[object]] | None
        ] = queue.Queue(maxsize=2048)
        self._local = threading.local()
        self._ro_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._ro_conns: list[sqlite3.Connection] = []
        self._closed = False
        self._ready = threading.Event()
        self._init_error: BaseException | None = None
        self._thread = threading.Thread(target=self._writer_loop, daemon=True)
        self._thread.start()
        self._ready.wait()
        if self._init_error is not None:
            raise RuntimeError(f"Failed to initialize SQLite at {db_path}") from self._init_error

    def _open_connection(self, *, read_only: bool) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, check_same_thread=False, timeout=5.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA foreign_keys = ON;")
            if read_only:
                conn.execute("PRAGMA query_only = 1;")
            else:
                conn.execute("PRAGMA journal_mode = WAL;")
                conn.execute(f"PRAGMA synchronous = {self._default_synchronous};")
            return conn
        except BaseException:
            conn.close()
            raise

    def _writer_loop(self) -> None:
        conn: sqlite3.Connection | None = None
        try:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = self._open_connection(read_only=False)
        except BaseException as exc:
            self._init_error = exc
            self._ready.set()
            return
        self._ready.set()

        try:
            while True:
                item = self._queue.get()
                if item is None:
                    break
                fn, sync_full, fut = item
                try:
                    if sync_full and self._default_synchronous != "FULL":
                        if conn.in_transaction:
                            conn.rollback()
                        conn.execute("PRAGMA synchronous = FULL;")
                    result = fn(conn)
                    conn.commit()
                    fut.set_result(result)
                except BaseException as exc:
                    with contextlib.suppress(sqlite3.Error):
                        conn.rollback()
                    fut.set_exception(exc)
                finally:
                    if sync_full and self._default_synchronous != "FULL":
                        with contextlib.suppress(sqlite3.Error):
                            conn.execute(f"PRAGMA synchronous = {self._default_synchronous};")
        finally:
            self._drain_pending_futures()
            conn.close()

    def _drain_pending_futures(self) -> None:
        while True:
            try:
                pending = self._queue.get_nowait()
            except queue.Empty:
                break
            if pending is not None:
                _fn, _sync, fut = pending
                if not fut.done():
                    fut.set_exception(RuntimeError("SingleWriterSqlite stopped."))

    def write(self, fn: Callable[[sqlite3.Connection], T], *, sync_full: bool = False) -> T:
        """Execute a mutating callback sequentially on the single writer thread."""
        fut: Future[object] = Future()
        with self._write_lock:
            if self._closed:
                raise RuntimeError("SingleWriterSqlite is closed.")
            self._queue.put((fn, sync_full, fut))
        return fut.result()  # type: ignore[return-value]

    def _is_closed(self) -> bool:
        return self._closed

    def read(self, fn: Callable[[sqlite3.Connection], T]) -> T:
        """Execute a read-only callback on a thread-local query_only connection."""
        if self._is_closed():
            raise RuntimeError("SingleWriterSqlite is closed.")
        conn: sqlite3.Connection | None = getattr(self._local, "ro_conn", None)
        if conn is None:
            opened = self._open_connection(read_only=True)
            with self._ro_lock:
                if self._is_closed():
                    opened.close()
                    raise RuntimeError("SingleWriterSqlite is closed.")
                self._ro_conns.append(opened)
            self._local.ro_conn = opened
            conn = opened
        return fn(conn)

    def quick_check(self) -> bool:
        """Verify structural integrity via PRAGMA quick_check."""

        def _check(conn: sqlite3.Connection) -> bool:
            rows = conn.execute("PRAGMA quick_check;").fetchall()
            return len(rows) == 1 and str(rows[0][0]).lower() == "ok"

        return self.read(_check)

    def close(self) -> None:
        with self._write_lock:
            if self._closed:
                return
            self._closed = True
            self._queue.put(None)
        self._thread.join(timeout=5.0)
        with self._ro_lock:
            ro_conns = list(self._ro_conns)
            self._ro_conns.clear()
        for ro_conn in ro_conns:
            ro_conn.close()
        self._local.ro_conn = None
