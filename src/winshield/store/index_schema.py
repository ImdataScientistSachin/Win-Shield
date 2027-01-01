"""SQLite DDL schema definitions for index.db."""

from __future__ import annotations

INDEX_DDL_V1 = """
CREATE TABLE IF NOT EXISTS roots (
    root_id INTEGER PRIMARY KEY AUTOINCREMENT,
    path_key TEXT UNIQUE NOT NULL,
    display_path TEXT NOT NULL,
    added_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path_key TEXT UNIQUE NOT NULL,
    display_path TEXT NOT NULL,
    volume_serial TEXT NOT NULL,
    file_id TEXT NOT NULL,
    nlink INTEGER NOT NULL DEFAULT 1,
    name TEXT NOT NULL,
    ext TEXT NOT NULL,
    logical_size_bytes INTEGER NOT NULL,
    allocated_size_bytes INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    ctime_ns INTEGER NOT NULL,
    partial_hash TEXT,
    full_hash_blake3 TEXT,
    full_hash_sha256 TEXT,
    scan_outcome TEXT NOT NULL,
    is_cloud_placeholder INTEGER NOT NULL DEFAULT 0,
    sensitivity_level TEXT NOT NULL DEFAULT 'NONE',
    sensitivity_tags_json TEXT NOT NULL DEFAULT '[]',
    is_vaulted INTEGER NOT NULL DEFAULT 0,
    last_indexed_at_utc TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_files_size ON files(logical_size_bytes);
CREATE INDEX IF NOT EXISTS idx_files_identity ON files(volume_serial, file_id);
CREATE INDEX IF NOT EXISTS idx_files_hash ON files(full_hash_blake3);

CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(
    path_key UNINDEXED,
    name,
    display_path,
    redacted_snippet,
    tags,
    tokenize='unicode61 remove_diacritics 2',
    prefix='2 3'
);

CREATE VIRTUAL TABLE IF NOT EXISTS files_name_trigram USING fts5(
    path_key UNINDEXED,
    name,
    tokenize='trigram'
);

CREATE TABLE IF NOT EXISTS scan_checkpoints (
    root_key TEXT PRIMARY KEY,
    last_completed_path_key TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cleanup_journal (
    action_id TEXT PRIMARY KEY,
    action_group_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    state TEXT NOT NULL,
    source_path_key TEXT NOT NULL,
    source_display_path TEXT NOT NULL,
    dest_path TEXT NOT NULL,
    volume_serial TEXT NOT NULL,
    pre_move_blake3 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    created_at_utc TEXT NOT NULL,
    completed_at_utc TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_journal_state ON cleanup_journal(state);
CREATE INDEX IF NOT EXISTS idx_journal_group ON cleanup_journal(action_group_id);
"""

INDEX_DDL_V2 = """
CREATE TABLE IF NOT EXISTS user_exclusions (
    rule_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    pattern TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    UNIQUE(kind, pattern)
);
"""
