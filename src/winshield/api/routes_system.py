"""System health, HardwareGovernor HUD, watched roots, and audit log endpoints."""

from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Query, Request

from winshield.api.schemas import (
    AddExclusionRequest,
    AddRootRequest,
    RevealPathRequest,
    TierOverrideRequest,
)
from winshield.core.errors import PathPolicyError, WinShieldError
from winshield.index.exclusions import add_user_exclusion, remove_user_exclusion
from winshield.platform.fs_reveal import reveal_in_explorer
from winshield.runtime import WinShieldRuntime

router = APIRouter()


@router.get("/healthz")
def healthz(request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    return {
        "status": "ok",
        "version": "0.1.0",
        "indexed_files": rt.index_db.count_files(),
        "rebuilt_from_corruption": rt.index_db.rebuilt_from_corruption,
        "veriface_reachable": rt.sidecar.health(),
    }


@router.get("/v1/system/hardware")
def get_hardware_hud(request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    decision = rt.governor.evaluate()
    return {
        "tier": decision.tier.value,
        "ewma_cpu_percent": decision.ewma_cpu_percent,
        "worker_count": decision.worker_count,
        "io_yield_ms": decision.io_yield_ms,
        "reason": decision.reason,
        "is_override": decision.is_override,
        "snapshot": asdict(decision.snapshot),
    }


@router.get("/v1/system/overview")
def get_system_overview(request: Request) -> dict[str, object]:
    """Return unified telemetry for the Win-Shield Command Center HUD."""
    rt: WinShieldRuntime = request.app.state.runtime
    decision = rt.governor.evaluate()
    idx_stats = rt.index_db.get_index_stats()
    dedupe = rt.get_last_dedupe()
    lifecycle = rt.get_last_lifecycle()
    meta = rt.vault_db.get_meta()
    lease = rt.vault_service.active_lease
    return {
        "version": "0.1.0",
        "hardware": {
            "tier": decision.tier.value,
            "ewma_cpu_percent": decision.ewma_cpu_percent,
            "worker_count": decision.worker_count,
            "io_yield_ms": decision.io_yield_ms,
            "reason": decision.reason,
            "is_override": decision.is_override,
            "snapshot": asdict(decision.snapshot),
        },
        "index": {
            **idx_stats,
            "roots_count": len(rt.index_db.list_roots()),
            "rebuilt_from_corruption": rt.index_db.rebuilt_from_corruption,
        },
        "hygiene": {
            "dedupe_groups": len(dedupe),
            "dedupe_reclaimable_bytes": sum(g.reclaimable_bytes for g in dedupe),
            "lifecycle_candidates": len(lifecycle),
            "lifecycle_reclaimable_bytes": sum(c.allocated_size_bytes for c in lifecycle),
        },
        "vault": {
            "initialized": meta is not None,
            "recovery_verified": meta.recovery_verified if meta is not None else False,
            "has_fallback_pin": bool(meta.pin_hash_b64) if meta is not None else False,
            "session_unlocked": rt.vault_service.is_session_unlocked,
            "active_lease": asdict(lease) if lease is not None else None,
            "item_count": rt.vault_db.count_items() if meta is not None else 0,
            "audit_chain_valid": rt.vault_db.is_chain_valid_cached(),
            "veriface_reachable": rt.sidecar.health(),
        },
    }


@router.get("/v1/system/storage-breakdown")
def get_storage_breakdown(request: Request) -> dict[str, object]:
    """Return hierarchical folder and category storage breakdown for the Overview sunburst."""
    rt: WinShieldRuntime = request.app.state.runtime
    return rt.index_db.get_storage_breakdown()


@router.post("/v1/system/tier-override")
def set_tier_override(req: TierOverrideRequest, request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    rt.governor.set_override(req.override)
    decision = rt.governor.evaluate()
    return {"tier": decision.tier.value, "is_override": decision.is_override}


@router.get("/v1/roots")
def list_roots(request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    roots = [{"path_key": k, "display_path": d} for k, d in rt.index_db.list_roots()]
    return {"roots": roots}


@router.post("/v1/roots", status_code=201)
def add_root(req: AddRootRequest, request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    key, display = rt.add_root(req.path)
    return {"path_key": key, "display_path": display}


@router.delete("/v1/roots")
def remove_root(
    request: Request,
    path: str = Query(min_length=1, max_length=1024),
) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    removed_key = rt.remove_root(path)
    return {"removed": removed_key}


@router.get("/v1/exclusions")
def list_exclusions(request: Request) -> dict[str, object]:
    """Return built-in excluded segments and user-defined exclusion rules."""
    rt: WinShieldRuntime = request.app.state.runtime
    return {
        "default_segments": list(rt.policy.default_excluded_segments),
        "user_rules": rt.index_db.list_exclusions(),
    }


@router.post("/v1/exclusions", status_code=201)
def create_exclusion(req: AddExclusionRequest, request: Request) -> dict[str, object]:
    """Create a custom exclusion rule and prune matching indexed records immediately."""
    rt: WinShieldRuntime = request.app.state.runtime
    return add_user_exclusion(rt, req.kind, req.pattern)


@router.delete("/v1/exclusions/{rule_id}")
def delete_exclusion(rule_id: str, request: Request) -> dict[str, object]:
    """Remove a user exclusion rule by ID."""
    rt: WinShieldRuntime = request.app.state.runtime
    if not remove_user_exclusion(rt, rule_id):
        raise PathPolicyError(
            code="EXCLUSION_NOT_FOUND",
            message=f"Exclusion rule '{rule_id}' was not found.",
            remediation="Refresh the exclusions list and try again.",
        )
    return {"removed": rule_id}


@router.get("/v1/audit/logs")
def get_audit_logs(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    entries = [asdict(e) for e in rt.vault_db.list_events(limit=limit)]
    return {"chain_valid": rt.vault_db.verify_chain(), "events": entries}


@router.get("/v1/fs/browse")
def browse_filesystem(
    request: Request,
    path: str | None = Query(default=None, max_length=2048),
    include_files: bool = False,
    limit: int = Query(default=300, ge=1, le=1000),
) -> dict[str, object]:
    """List local drives, quick-access shortcuts, and folder/file entries with policy badges."""
    rt: WinShieldRuntime = request.app.state.runtime
    listing = rt.fs_browser.browse(path, include_files=include_files, limit=limit)
    return asdict(listing)


@router.post("/v1/fs/reveal")
def reveal_filesystem_target(req: RevealPathRequest, request: Request) -> dict[str, object]:
    """Highlight a validated local file or folder in Windows Explorer."""
    rt: WinShieldRuntime = request.app.state.runtime
    return reveal_in_explorer(rt.policy, req.path, dry_run=req.dry_run)


def _resolve_inspector_blake3(
    rt: WinShieldRuntime, norm_path: object, rec: object, exists_now: bool
) -> str | None:
    from winshield.core.models import FileRecord
    from winshield.ports.filesystem import NormalizedPath

    assert isinstance(rec, FileRecord) and isinstance(norm_path, NormalizedPath)
    if (
        rec.full_hash_blake3 is not None
        or not exists_now
        or rec.is_vaulted
        or rec.is_cloud_placeholder
        or rec.logical_size_bytes > 64 * 1024 * 1024
    ):
        return rec.full_hash_blake3
    try:
        digest = rt.fs.stream_blake3(norm_path)
        rt.index_db.update_hashes(rec.path_key, rec.partial_hash, digest, rec.full_hash_sha256)
        return digest
    except (OSError, WinShieldError):
        return None


@router.get("/v1/fs/inspect")
def inspect_file_details(
    request: Request,
    path: str = Query(min_length=1, max_length=2048),
) -> dict[str, object]:
    """Return full indexed metadata and on-demand BLAKE3 hash for the UI Inspector Capsule."""
    rt: WinShieldRuntime = request.app.state.runtime
    norm = rt.policy.normalize(path)
    if rt.policy.is_system_protected(norm):
        raise PathPolicyError(
            code="PATH_SYSTEM_PROTECTED",
            message=f"Path '{norm.display_path}' is protected by Win-Shield safety rules.",
            remediation="Inspect a user or workspace file outside OS and Win-Shield stores.",
        )
    rec = rt.index_db.get_file(norm.path_key)
    if rec is None:
        raise PathPolicyError(
            code="INSPECT_NOT_INDEXED",
            message=f"File '{norm.display_path}' is not in the active search index.",
            remediation="Add its parent folder to Watched Roots and run an Index Scan.",
        )
    exists_now = rt.fs.exists(norm)
    blake3_hex = _resolve_inspector_blake3(rt, norm, rec, exists_now)
    parent_dir = rec.display_path.rsplit("\\", 1)[0] if "\\" in rec.display_path else ""
    return {
        "path_key": rec.path_key,
        "display_path": rec.display_path,
        "parent_dir": parent_dir,
        "name": rec.name,
        "ext": rec.ext,
        "logical_size_bytes": rec.logical_size_bytes,
        "allocated_size_bytes": rec.allocated_size_bytes,
        "mtime_ns": rec.mtime_ns,
        "ctime_ns": rec.ctime_ns,
        "volume_serial": rec.volume_serial,
        "nlink": rec.nlink,
        "blake3": blake3_hex,
        "sha256": rec.full_hash_sha256,
        "sensitivity_level": rec.sensitivity_level.value,
        "sensitivity_tags": list(rec.sensitivity_tags),
        "is_cloud_placeholder": rec.is_cloud_placeholder,
        "is_vaulted": rec.is_vaulted,
        "scan_outcome": rec.scan_outcome.value,
        "exists_on_disk": exists_now,
        "last_indexed_at_utc": rec.last_indexed_at_utc,
    }
