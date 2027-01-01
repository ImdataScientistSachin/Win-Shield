"""Cleaner results, reversible quarantine/recycle execution, Undo, and explicit Purge endpoints."""

from __future__ import annotations

import hashlib
from dataclasses import asdict

from fastapi import APIRouter, Request

from winshield.api.schemas import CleanupExecuteRequest, QuarantinePurgeRequest
from winshield.core.models import ActionState, ActionType, AssuranceClass, CleanupDecision
from winshield.runtime import WinShieldRuntime

router = APIRouter()


@router.get("/v1/cleanup/dedupe-results")
def get_dedupe_results(request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    groups = rt.get_last_dedupe()
    return {
        "group_count": len(groups),
        "reclaimable_bytes": sum(g.reclaimable_bytes for g in groups),
        "groups": [asdict(g) for g in groups],
    }


@router.get("/v1/cleanup/lifecycle-results")
def get_lifecycle_results(request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    cands = rt.get_last_lifecycle()
    return {
        "candidate_count": len(cands),
        "reclaimable_bytes": sum(c.allocated_size_bytes for c in cands),
        "candidates": [asdict(c) for c in cands],
    }


@router.get("/v1/cleanup/journal")
def get_cleanup_journal(request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    actions = rt.index_db.list_actions()
    return {"actions": [asdict(a) for a in actions]}


@router.post("/v1/cleanup/execute")
def execute_cleanup(req: CleanupExecuteRequest, request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    decisions = [CleanupDecision(d.path_key, d.display_path, d.action_type) for d in req.decisions]
    intents = rt.cleanup_service.execute_decisions(decisions)
    rt.prune_cached_hygiene({i.source_path_key for i in intents})
    return {"executed": [asdict(i) for i in intents]}


@router.post("/v1/cleanup/undo/{action_id}")
def undo_cleanup_action(action_id: str, request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    restored = rt.cleanup_service.undo_action(action_id)
    rt.reindex_path(restored.source_display_path)
    return {"restored": asdict(restored)}


@router.get("/v1/cleanup/quarantine-usage")
def get_quarantine_usage(request: Request) -> dict[str, object]:
    """Return active undoable quarantine byte/file totals grouped by Windows volume."""
    rt: WinShieldRuntime = request.app.state.runtime
    active = [
        a
        for a in rt.index_db.list_actions(ActionState.DONE)
        if a.action_type == ActionType.QUARANTINE
    ]
    counts: dict[tuple[str, str], int] = {}
    sizes: dict[tuple[str, str], int] = {}
    total_bytes = 0
    for a in active:
        drive = (
            a.dest_path[:3].upper() if len(a.dest_path) >= 3 and a.dest_path[1] == ":" else "VOL"
        )
        key = (drive, a.volume_serial)
        counts[key] = counts.get(key, 0) + 1
        sizes[key] = sizes.get(key, 0) + a.size_bytes
        total_bytes += a.size_bytes
    ordered = sorted(sizes, key=lambda k: sizes[k], reverse=True)
    volumes = [
        {"drive_root": d, "volume_serial": vs, "files": counts[(d, vs)], "bytes": sizes[(d, vs)]}
        for d, vs in ordered
    ]
    return {
        "active_files": len(active),
        "active_bytes": total_bytes,
        "volumes": volumes,
    }


@router.post("/v1/cleanup/purge")
def purge_quarantine_items(req: QuarantinePurgeRequest, request: Request) -> dict[str, object]:
    """Explicitly unlink confirmed items from Soft Quarantine and record an audit event."""
    rt: WinShieldRuntime = request.app.state.runtime
    purged = rt.cleanup_service.purge_quarantined(
        req.action_ids,
        purge_all=req.purge_all,
        confirmed=req.confirm,
    )
    freed_bytes = sum(i.size_bytes for i in purged)
    if purged:
        ref_digest = hashlib.sha256(
            "|".join(sorted(i.action_id for i in purged)).encode("utf-8")
        ).hexdigest()[:16]
        rt.vault_db.append_event(
            rt.clock.now_utc_iso(),
            "QUARANTINE_PURGE",
            AssuranceClass.WINSHIELD_PASSPHRASE,
            ref_digest,
            f"purged:{len(purged)}:{freed_bytes}B",
        )
    return {
        "purged_count": len(purged),
        "freed_bytes": freed_bytes,
        "purged": [asdict(i) for i in purged],
    }
