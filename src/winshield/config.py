"""Immutable startup configuration validated via Pydantic Settings (Rule R5)."""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from winshield.core.models import AssuranceClass, TierOverride


def default_data_dir() -> Path:
    """Resolve default local app data directory outside watched user folders."""
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        return Path(local_app_data) / "WinShield"
    return Path.home() / "AppData" / "Local" / "WinShield"


class WinShieldSettings(BaseSettings):
    """Validated, immutable runtime configuration passed explicitly from composition root."""

    model_config = SettingsConfigDict(
        frozen=True,
        extra="forbid",
        env_prefix="WINSHIELD_",
    )

    data_dir: Path = Field(default_factory=default_data_dir)
    watched_roots: tuple[Path, ...] = ()
    host: str = "127.0.0.1"
    port: int = Field(default=8765, ge=1024, le=65535)
    veriface_url: str = "http://127.0.0.1:8000"
    min_veriface_assurance: AssuranceClass = AssuranceClass.VERIFACE_MEDIUM_PASSIVE_PAD
    lease_ttl_seconds: int = Field(default=120, ge=30, le=900)
    tier_override: TierOverride = TierOverride.AUTO
    stale_download_days: int = Field(default=60, ge=1, le=3650)
    dormant_large_days: int = Field(default=90, ge=1, le=3650)
    dormant_large_bytes: int = Field(default=100 * 1024 * 1024, ge=1024 * 1024)
    quarantine_retention_days: int = Field(default=30, ge=1, le=365)
    max_extract_bytes: int = Field(default=256 * 1024, ge=4096, le=2 * 1024 * 1024)
    max_vault_file_bytes: int = Field(
        default=256 * 1024 * 1024,
        ge=1024 * 1024,
        le=2 * 1024 * 1024 * 1024,
    )
    reconcile_interval_seconds: int = Field(default=1800, ge=5, le=86400)

    @field_validator("host")
    @classmethod
    def _enforce_loopback_only(cls, value: str) -> str:
        # Rule N5: Win-Shield must never bind a non-loopback network interface.
        if value != "127.0.0.1":
            raise ValueError("Rule N5 forbids non-loopback host binding; host must be 127.0.0.1.")
        return value

    @field_validator("veriface_url")
    @classmethod
    def _enforce_local_sidecar(cls, value: str) -> str:
        # Rule N5: Outbound sidecar traffic is strictly confined to loopback.
        allowed_prefixes = ("http://127.0.0.1:", "http://localhost:")
        if not value.startswith(allowed_prefixes):
            raise ValueError("Rule N5 requires veriface_url to target 127.0.0.1 or localhost.")
        return value.rstrip("/")
