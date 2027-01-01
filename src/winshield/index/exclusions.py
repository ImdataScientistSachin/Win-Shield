"""Dynamic user exclusion synchronization and immediate index pruning."""

from __future__ import annotations

from typing import TYPE_CHECKING

from winshield.core.errors import PathPolicyError
from winshield.platform.paths import WindowsPathPolicy
from winshield.store.index_db import SqliteIndexStore

if TYPE_CHECKING:
    from winshield.runtime import WinShieldRuntime

VALID_EXCLUSION_KINDS = frozenset({"segment", "ext", "path"})


def sync_policy_exclusions(
    policy: WindowsPathPolicy,
    index_db: SqliteIndexStore,
) -> list[dict[str, str]]:
    """Load persisted user_exclusions from index.db into WindowsPathPolicy."""
    rows = index_db.list_exclusions()
    segments: set[str] = set()
    extensions: set[str] = set()
    prefixes: list[str] = []
    for r in rows:
        kind = r["kind"]
        pat = r["pattern"]
        if kind == "segment":
            segments.add(pat)
        elif kind == "ext":
            extensions.add(pat)
        elif kind == "path":
            prefixes.append(pat)
    policy.set_user_exclusions(
        segments=frozenset(segments),
        extensions=frozenset(extensions),
        path_prefixes=tuple(prefixes),
    )
    return rows


def normalize_exclusion_input(
    policy: WindowsPathPolicy,
    kind: str,
    raw_pattern: str,
) -> str:
    """Validate and canonicalize a user exclusion pattern by rule kind."""
    clean_kind = kind.strip().lower()
    if clean_kind not in VALID_EXCLUSION_KINDS:
        raise PathPolicyError(
            code="EXCLUSION_INVALID_KIND",
            message=f"Unsupported exclusion kind '{kind}'.",
            remediation="Use 'segment' (folder name), 'ext' (.tmp), or 'path' (folder path).",
        )
    val = raw_pattern.strip()
    if not val or "\x00" in val:
        raise PathPolicyError(
            code="EXCLUSION_EMPTY_PATTERN",
            message="Exclusion pattern cannot be empty.",
            remediation="Enter a folder name, extension (e.g. .log), or full local path.",
        )
    if clean_kind == "segment":
        if any(ch in val for ch in ("\\", "/", ":")):
            raise PathPolicyError(
                code="EXCLUSION_INVALID_SEGMENT",
                message="Segment exclusions must be a single folder/file name without slashes.",
                remediation="Use kind 'path' for full folder paths, or enter a single segment.",
            )
        return val.casefold()
    if clean_kind == "ext":
        clean_ext = val.lstrip(".").casefold()
        if not clean_ext or any(ch in clean_ext for ch in ("\\", "/", ":", " ", ".")):
            raise PathPolicyError(
                code="EXCLUSION_INVALID_EXT",
                message=f"Invalid file extension exclusion '{raw_pattern}'.",
                remediation="Enter a simple file extension such as '.log' or 'tmp'.",
            )
        return f".{clean_ext}"
    norm = policy.normalize(val)
    return norm.path_key


def add_user_exclusion(
    rt: WinShieldRuntime,
    kind: str,
    raw_pattern: str,
) -> dict[str, object]:
    """Persist a user exclusion rule, sync PathPolicy, and prune matching indexed files."""
    clean_kind = kind.strip().lower()
    canonical = normalize_exclusion_input(rt.policy, clean_kind, raw_pattern)
    rule_id = f"excl-{rt.entropy.new_id()[:12]}"
    created_at = rt.clock.now_utc_iso()
    rt.index_db.add_exclusion(rule_id, clean_kind, canonical, created_at)
    rules = sync_policy_exclusions(rt.policy, rt.index_db)

    purged: set[str] = set()
    for rec in rt.index_db.list_all_files():
        if rec.is_vaulted:
            continue
        norm = rt.policy.normalize(rec.display_path)
        if rt.policy.is_excluded(norm)[0]:
            rt.index_db.delete_file_record(rec.path_key)
            purged.add(rec.path_key)
    rt.prune_cached_hygiene(purged)

    saved = next(
        (r for r in rules if r["kind"] == clean_kind and r["pattern"] == canonical),
        {
            "rule_id": rule_id,
            "kind": clean_kind,
            "pattern": canonical,
            "created_at_utc": created_at,
        },
    )
    return {"rule": saved, "pruned_indexed_files": len(purged)}


def remove_user_exclusion(rt: WinShieldRuntime, rule_id: str) -> bool:
    """Remove a custom exclusion rule by ID and resynchronize PathPolicy."""
    removed = rt.index_db.remove_exclusion(rule_id)
    sync_policy_exclusions(rt.policy, rt.index_db)
    return removed
