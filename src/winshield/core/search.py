"""Pure search query parser and orchestration over IndexRepoPort."""

from __future__ import annotations

from winshield.core.models import SearchFilter, SearchHit, SensitivityLevel
from winshield.ports.storage import IndexRepoPort

_SIZE_UNITS = {
    "b": 1,
    "kb": 1024,
    "mb": 1024**2,
    "gb": 1024**3,
}


def parse_search_query(raw_query: str, limit: int = 50) -> SearchFilter:
    """Parse structured filters (`ext:`, `size:>`, `sensitive:`, `vaulted:`) + text terms."""
    ext: str | None = None
    min_size: int | None = None
    max_size: int | None = None
    sensitivity: SensitivityLevel | None = None
    vaulted_only = False
    terms: list[str] = []

    for token in raw_query.strip().split():
        low = token.casefold()
        if low.startswith("ext:") and len(low) > 4:
            ext_val = low[4:]
            ext = ext_val if ext_val.startswith(".") else "." + ext_val
        elif low.startswith("size:>"):
            min_size = _parse_size_expr(low[6:])
        elif low.startswith("size:<"):
            max_size = _parse_size_expr(low[6:])
        elif low.startswith("sensitive:"):
            sensitivity = _parse_sensitivity(low[10:])
        elif low in {"vaulted:true", "vaulted:1", "vaulted:yes"}:
            vaulted_only = True
        elif low in {"vaulted:false", "vaulted:0", "vaulted:no"}:
            vaulted_only = False
        else:
            terms.append(token)

    return SearchFilter(
        raw_query=raw_query,
        text_terms=tuple(terms),
        ext=ext,
        min_size_bytes=min_size,
        max_size_bytes=max_size,
        sensitivity=sensitivity,
        vaulted_only=vaulted_only,
        limit=max(1, min(200, limit)),
    )


def _parse_size_expr(expr: str) -> int | None:
    for suffix, mult in sorted(_SIZE_UNITS.items(), key=lambda kv: -len(kv[0])):
        if expr.endswith(suffix):
            num_part = expr[: -len(suffix)]
            if num_part.isdigit():
                return int(num_part) * mult
    return int(expr) if expr.isdigit() else None


def _parse_sensitivity(val: str) -> SensitivityLevel | None:
    upper = val.upper()
    for level in SensitivityLevel:
        if level.value == upper:
            return level
    return None


class SearchService:
    """Executes parsed lexical and metadata searches against the index repository."""

    def __init__(self, index_repo: IndexRepoPort) -> None:
        self._index = index_repo

    def search(self, raw_query: str, limit: int = 50) -> tuple[SearchHit, ...]:
        parsed = parse_search_query(raw_query, limit=limit)
        return self._index.search_files(parsed)
