"""Unit tests for typed domain errors and immutable WinShieldSettings."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from winshield.config import WinShieldSettings
from winshield.core.errors import PathPolicyError, RecycleUnsupportedError, WinShieldError


def test_winshield_error_carries_code_message_and_remediation() -> None:
    err = RecycleUnsupportedError(
        code="RECYCLE_QUOTA_EXCEEDED",
        message="File exceeds Recycle Bin quota.",
        remediation="Use per-volume Soft Quarantine instead.",
    )
    assert isinstance(err, WinShieldError)
    assert err.code == "RECYCLE_QUOTA_EXCEEDED"
    assert "Quarantine" in str(err)

    p_err = PathPolicyError("PATH_RESERVED", "Reserved name.", "Skip reserved device names.")
    assert p_err.code == "PATH_RESERVED"


def test_settings_enforce_loopback_and_immutability() -> None:
    cfg = WinShieldSettings(data_dir=Path("G:/TestWinShield"))
    assert cfg.host == "127.0.0.1"
    assert cfg.veriface_url == "http://127.0.0.1:8000"

    with pytest.raises(ValidationError):
        cfg.port = 9999  # type: ignore[misc]

    with pytest.raises(ValidationError):
        WinShieldSettings(host="0.0.0.0")

    with pytest.raises(ValidationError):
        WinShieldSettings(veriface_url="https://evil.example.com:8000")
