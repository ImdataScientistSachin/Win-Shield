"""Strict Pydantic v2 request/response DTOs for Win-Shield HTTP routes."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from winshield.core.models import ActionType, JobKind, TierOverride


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AddRootRequest(StrictModel):
    path: str = Field(min_length=1, max_length=1024)


class TierOverrideRequest(StrictModel):
    override: TierOverride


class SubmitJobRequest(StrictModel):
    kind: JobKind


class CleanupDecisionDTO(StrictModel):
    path_key: str = Field(min_length=1, max_length=2048)
    display_path: str = Field(min_length=1, max_length=2048)
    action_type: ActionType


class CleanupExecuteRequest(StrictModel):
    decisions: list[CleanupDecisionDTO] = Field(min_length=1, max_length=500)


class VaultInitRequest(StrictModel):
    passphrase: str = Field(min_length=8, max_length=256)
    fallback_pin: str | None = Field(default=None, min_length=6, max_length=64)


class RecoveryConfirmRequest(StrictModel):
    recovery_key: str = Field(min_length=16, max_length=128)


class VaultUnlockRequest(StrictModel):
    passphrase: str = Field(min_length=1, max_length=256)


class VaultRecoverRequest(StrictModel):
    recovery_key: str = Field(min_length=16, max_length=128)
    new_passphrase: str = Field(min_length=8, max_length=256)


class VaultLockFileRequest(StrictModel):
    path: str = Field(min_length=1, max_length=2048)


class VaultExportRequest(StrictModel):
    dest_dir: str = Field(min_length=1, max_length=2048)


class RevealPathRequest(StrictModel):
    path: str = Field(min_length=1, max_length=2048)
    dry_run: bool = False


class AddExclusionRequest(StrictModel):
    kind: str = Field(min_length=2, max_length=16)
    pattern: str = Field(min_length=1, max_length=1024)


class QuarantinePurgeRequest(StrictModel):
    action_ids: list[str] = Field(default_factory=list, max_length=500)
    purge_all: bool = False
    confirm: bool = False


class BiometricChallengeRequest(StrictModel):
    user_id: str = Field(min_length=1, max_length=128)
    consent_granted: bool = True
    camera_hfov_deg: float = Field(default=65.0, ge=30.0, le=130.0)


class BiometricVerifyDTO(StrictModel):
    challenge_id: str = Field(min_length=4, max_length=128)
    user_id: str = Field(min_length=1, max_length=128)
    client_secret: str = Field(min_length=1, max_length=256)
    frame_b64: str = Field(min_length=8, max_length=8_000_000)


class FallbackPinRequest(StrictModel):
    pin: str = Field(min_length=4, max_length=64)
