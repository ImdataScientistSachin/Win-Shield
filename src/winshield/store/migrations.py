"""Versioned SQLite schema migration runner using PRAGMA user_version."""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence


def apply_migrations(conn: sqlite3.Connection, migrations: Sequence[tuple[int, str]]) -> int:
    """Apply numbered SQL migrations atomically up to the highest schema version."""
    row = conn.execute("PRAGMA user_version;").fetchone()
    current_version = int(row[0]) if row else 0
    for target_version, ddl in sorted(migrations, key=lambda m: m[0]):
        if target_version <= current_version:
            continue
        conn.executescript(ddl)
        conn.execute(f"PRAGMA user_version = {int(target_version)};")
        conn.commit()
        current_version = target_version
    return current_version
