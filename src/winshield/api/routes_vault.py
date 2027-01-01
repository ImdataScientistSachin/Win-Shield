"""Shield Vault lifecycle, encrypted items, and VeriFace-Shield biometric gate routes."""

from __future__ import annotations

import contextlib
import os
from dataclasses import asdict

from fastapi import APIRouter, Request

from winshield.api.schemas import (
    BiometricChallengeRequest,
    BiometricVerifyDTO,
    FallbackPinRequest,
    RecoveryConfirmRequest,
    VaultExportRequest,
    VaultInitRequest,
    VaultLockFileRequest,
    VaultRecoverRequest,
    VaultUnlockRequest,
)
from winshield.core.errors import PathPolicyError, VaultLockedError
from winshield.core.models import VaultLease
from winshield.ports.security import BiometricVerifyRequest
from winshield.runtime import WinShieldRuntime

router = APIRouter()


def _require_lease(rt: WinShieldRuntime) -> VaultLease:
    lease = rt.vault_service.active_lease
    if lease is None:
        raise VaultLockedError(
            code="VAULT_LOCKED",
            message="Vault session is locked or expired.",
            remediation="Unlock with your passphrase or re-verify via VeriFace-Shield / PIN.",
        )
    return lease


@router.get("/v1/vault/status")
def vault_status(request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    meta = rt.vault_db.get_meta()
    lease = rt.vault_service.active_lease
    return {
        "initialized": meta is not None,
        "recovery_verified": meta.recovery_verified if meta is not None else False,
        "has_fallback_pin": bool(meta.pin_hash_b64) if meta is not None else False,
        "session_unlocked": rt.vault_service.is_session_unlocked,
        "active_lease": asdict(lease) if lease is not None else None,
        "item_count": rt.vault_db.count_items() if meta is not None else 0,
        "veriface_reachable": rt.sidecar.health(),
    }


@router.post("/v1/vault/init")
def vault_init(req: VaultInitRequest, request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    recovery_key = rt.vault_service.initialize_vault(req.passphrase, req.fallback_pin)
    return {"recovery_key": recovery_key, "recovery_verified": False}


@router.post("/v1/vault/confirm-recovery")
def vault_confirm_recovery(req: RecoveryConfirmRequest, request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    rt.vault_service.confirm_recovery_key(req.recovery_key)
    return {"recovery_verified": True}


@router.post("/v1/vault/unlock")
def vault_unlock(req: VaultUnlockRequest, request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    lease = rt.vault_service.unlock_with_passphrase(req.passphrase)
    return {"lease": asdict(lease)}


@router.post("/v1/vault/lock-session")
def vault_lock_session(request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    rt.vault_service.lock_vault()
    return {"session_unlocked": False}


@router.post("/v1/vault/recover")
def vault_recover(req: VaultRecoverRequest, request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    lease = rt.vault_service.recover_with_recovery_key(req.recovery_key, req.new_passphrase)
    return {"lease": asdict(lease)}


@router.get("/v1/vault/items")
def vault_items(request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    return {"items": [asdict(i) for i in rt.vault_db.list_items()]}


@router.post("/v1/vault/lock-file")
def vault_lock_file(req: VaultLockFileRequest, request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    lease = _require_lease(rt)
    item = rt.vault_service.lock_file(req.path, lease)
    rt.prune_cached_hygiene({item.original_path_key})
    return {"item": asdict(item)}


@router.post("/v1/vault/unvault/{vault_id}")
def vault_unvault(vault_id: str, request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    lease = _require_lease(rt)
    dest = rt.vault_service.unvault_file(vault_id, lease)
    rt.reindex_path(dest.display_path)
    return {"restored_path": dest.display_path}


@router.post("/v1/vault/export/{vault_id}")
def vault_export_to_dir(
    vault_id: str,
    req: VaultExportRequest,
    request: Request,
) -> dict[str, object]:
    """Decrypt and export a vaulted item into a user-selected local directory."""
    rt: WinShieldRuntime = request.app.state.runtime
    lease = _require_lease(rt)
    real_dir = None
    with contextlib.suppress(OSError, PathPolicyError):
        dir_norm = rt.policy.normalize(req.dest_dir)
        real_dir = rt.policy.normalize(os.path.realpath(dir_norm.display_path))
    if real_dir is not None and rt.policy.is_system_protected(real_dir):
        raise PathPolicyError(
            "PATH_SYSTEM_PROTECTED",
            f"Export folder '{req.dest_dir}' resolves into a protected location.",
            "Choose a user folder outside OS and Win-Shield stores.",
        )
    dest = rt.vault_service.export_item_to_dir(vault_id, req.dest_dir, lease)
    rt.reindex_path(dest.display_path)
    return {"exported_path": dest.display_path}


@router.post("/v1/biometric/challenge")
def biometric_challenge(req: BiometricChallengeRequest, request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    challenge = rt.sidecar.init_challenge(
        req.user_id,
        consent_granted=req.consent_granted,
        camera_hfov_deg=req.camera_hfov_deg,
    )
    return asdict(challenge)


@router.post("/v1/biometric/verify")
def biometric_verify(req: BiometricVerifyDTO, request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    verdict = rt.sidecar.verify_biometric(
        BiometricVerifyRequest(
            challenge_id=req.challenge_id,
            user_id=req.user_id,
            client_secret=req.client_secret,
            frame_b64=req.frame_b64,
        )
    )
    lease = rt.vault_service.renew_with_biometric(verdict)
    return {"verdict": asdict(verdict), "lease": asdict(lease)}


@router.post("/v1/biometric/fallback-pin")
def biometric_fallback_pin(req: FallbackPinRequest, request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    lease = rt.vault_service.renew_with_fallback_pin(req.pin)
    return {"lease": asdict(lease)}
