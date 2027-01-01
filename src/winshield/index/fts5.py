"""Safe FTS5 MATCH expression builders for unicode61+prefix and trigram tables."""

from __future__ import annotations

import re

_TOKEN_SPLIT_RE = re.compile(r"[^\w\-.]+", re.UNICODE)


def _iter_clean_subtokens(terms: tuple[str, ...]) -> list[str]:
    tokens: list[str] = []
    for raw in terms:
        for sub in _TOKEN_SPLIT_RE.split(raw):
            cleaned = sub.strip('*"')
            if cleaned and any(ch.isalnum() for ch in cleaned):
                tokens.append(cleaned)
    return tokens


def build_fts_match(terms: tuple[str, ...]) -> str:
    """Build an FTS5 prefix-enabled MATCH query from sanitized user search terms."""
    parts: list[str] = []
    for cleaned in _iter_clean_subtokens(terms):
        escaped = cleaned.replace('"', '""')
        if len(cleaned) >= 2:
            parts.append(f'"{escaped}"*')
        else:
            parts.append(f'"{escaped}"')
    return " AND ".join(parts)


def build_trigram_match(terms: tuple[str, ...]) -> str:
    """Build a substring trigram MATCH query for terms of length >= 3."""
    parts: list[str] = []
    for cleaned in _iter_clean_subtokens(terms):
        if len(cleaned) >= 3:
            escaped = cleaned.replace('"', '""')
            parts.append(f'"{escaped}"')
    return " AND ".join(parts)
