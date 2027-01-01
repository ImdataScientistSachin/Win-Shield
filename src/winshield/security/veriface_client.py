"""Authenticated loopback HTTP client for the VeriFace-Shield biometric sidecar."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
from dataclasses import dataclass

import httpx

from winshield.core.errors import SidecarVerificationError
from winshield.core.models import AssuranceClass
from winshield.ports.security import (
    BiometricChallenge,
    BiometricVerdict,
    BiometricVerifyRequest,
)
from winshield.ports.system import ClockPort

_ASSURANCE_MAP = {
    "HIGH_ACTIVE_OPTICAL": AssuranceClass.VERIFACE_HIGH_ACTIVE_OPTICAL,
    "MEDIUM_PASSIVE_PAD": AssuranceClass.VERIFACE_MEDIUM_PASSIVE_PAD,
    "LOW_RECOGNITION_ONLY": AssuranceClass.VERIFACE_LOW_RECOGNITION_ONLY,
}


@dataclass(slots=True)
class _PendingChallenge:
    challenge: BiometricChallenge
    consumed: bool = False


class VeriFaceSidecarClient:
    """Sidecar-only VeriFace-Shield client with per-boot HMAC challenge binding."""

    def __init__(
        self,
        base_url: str,
        clock: ClockPort,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._clock = clock
        self._hmac_key = secrets.token_bytes(32)
        self._lock = threading.Lock()
        self._challenges: dict[str, _PendingChallenge] = {}
        self._use_health_cache = transport is None
        self._health_cache: tuple[float, bool] | None = None
        self._client = httpx.Client(
            base_url=self._base_url,
            timeout=5.0,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def health(self) -> bool:
        now = self._clock.now_monotonic()
        if self._use_health_cache and self._health_cache is not None:
            cached_at, cached_ok = self._health_cache
            if (now - cached_at) < 10.0:
                return cached_ok
        ok = False
        try:
            resp = self._client.get("/healthz", timeout=0.15)
            if resp.status_code == 200:
                body = resp.json()
                ok = isinstance(body, dict) and body.get("status") == "ok"
        except (httpx.HTTPError, ValueError):
            ok = False
        if self._use_health_cache:
            self._health_cache = (now, ok)
        return ok

    def init_challenge(
        self,
        user_id: str,
        *,
        consent_granted: bool = True,
        camera_hfov_deg: float = 65.0,
    ) -> BiometricChallenge:
        try:
            resp = self._client.post(
                "/v1/session/init",
                json={
                    "user_id": user_id,
                    "consent_granted": consent_granted,
                    "camera_hfov_deg": camera_hfov_deg,
                },
            )
        except httpx.HTTPError as exc:
            self._health_cache = (self._clock.now_monotonic(), False)
            raise SidecarVerificationError(
                "VERIFACE_SIDECAR_UNREACHABLE",
                f"VeriFace-Shield sidecar unavailable at {self._base_url}.",
                "Start VeriFace-Shield or use your local fallback PIN.",
            ) from exc

        if resp.status_code != 200:
            raise SidecarVerificationError(
                "VERIFACE_CHALLENGE_FAILED",
                f"VeriFace-Shield rejected session init (HTTP {resp.status_code}).",
                "Ensure biometric consent is granted or use local fallback PIN.",
            )
        session_nonce, expires_at, sectors = _parse_challenge_payload(resp)
        challenge_id = f"vf-{secrets.token_hex(12)}"
        tag = self._sign_challenge(challenge_id, session_nonce, user_id, expires_at)
        challenge = BiometricChallenge(
            challenge_id, session_nonce, user_id, expires_at, sectors, tag
        )
        with self._lock:
            self._prune_challenges_locked()
            self._challenges[challenge_id] = _PendingChallenge(challenge=challenge)
        return challenge

    def verify_biometric(self, req: BiometricVerifyRequest) -> BiometricVerdict:
        ch = self._consume_valid_challenge(req)
        payload: dict[str, object] = {
            "session_nonce": ch.session_nonce,
            "user_id": req.user_id,
            "client_secret": req.client_secret,
            "frame_b64": req.frame_b64,
        }
        if req.lossless_png_112_b64 is not None:
            payload["lossless_png_112_b64"] = req.lossless_png_112_b64
        if req.pcm_16khz_b64 is not None:
            payload["pcm_16khz_b64"] = req.pcm_16khz_b64
        if req.flash_sector_sign is not None:
            payload["flash_sector_sign"] = req.flash_sector_sign

        body = self._post_verify(payload)
        status = str(body.get("status", "UNKNOWN"))
        raw_assurance = str(body.get("assurance_level", "NONE"))
        assurance = _ASSURANCE_MAP.get(raw_assurance)
        raw_reasons = body.get("reason_codes", [])
        reasons = tuple(str(r) for r in raw_reasons) if isinstance(raw_reasons, list) else ()
        verified_uid = body.get("verified_user_id")
        passed = status == "PASS" and verified_uid == req.user_id and assurance is not None
        return BiometricVerdict(
            passed=passed,
            status=status,
            assurance=assurance,
            reason_codes=reasons,
            challenge_id=req.challenge_id,
            verified_user_id=str(verified_uid) if verified_uid is not None else None,
        )

    def _consume_valid_challenge(self, req: BiometricVerifyRequest) -> BiometricChallenge:
        with self._lock:
            pending = self._challenges.get(req.challenge_id)
            if pending is None:
                raise SidecarVerificationError(
                    code="VERIFACE_UNKNOWN_CHALLENGE",
                    message="Biometric challenge does not exist or was not issued by this daemon.",
                    remediation="Request a fresh biometric challenge.",
                )
            ch = pending.challenge
            if pending.consumed:
                raise SidecarVerificationError(
                    code="VERIFACE_CHALLENGE_REPLAYED",
                    message="Biometric challenge has already been consumed.",
                    remediation="Request a fresh biometric challenge.",
                )
            expected_tag = self._sign_challenge(
                ch.challenge_id, ch.session_nonce, ch.user_id, ch.expires_at_epoch
            )
            if not hmac.compare_digest(expected_tag, ch.hmac_tag) or req.user_id != ch.user_id:
                raise SidecarVerificationError(
                    code="VERIFACE_CHALLENGE_BINDING_INVALID",
                    message="Challenge HMAC or user identity binding failed.",
                    remediation="Start a new biometric session.",
                )
            if self._clock.now_epoch() > ch.expires_at_epoch:
                self._challenges.pop(req.challenge_id, None)
                raise SidecarVerificationError(
                    code="VERIFACE_CHALLENGE_EXPIRED",
                    message="Biometric challenge expired.",
                    remediation="Start a new biometric session.",
                )
            pending.consumed = True
            return ch

    def _prune_challenges_locked(self) -> None:
        now = self._clock.now_epoch()
        stale = [
            cid
            for cid, p in self._challenges.items()
            if now > (p.challenge.expires_at_epoch + 60.0)
        ]
        for cid in stale:
            self._challenges.pop(cid, None)

    def _post_verify(self, payload: dict[str, object]) -> dict[str, object]:
        try:
            resp = self._client.post("/v1/verify", json=payload)
        except httpx.HTTPError as exc:
            raise SidecarVerificationError(
                code="VERIFACE_SIDECAR_UNREACHABLE",
                message=f"VeriFace-Shield unreachable during verification at {self._base_url}.",
                remediation="Use local fallback PIN.",
            ) from exc

        if resp.status_code != 200:
            raise SidecarVerificationError(
                code="VERIFACE_VERIFY_HTTP_ERROR",
                message=f"VeriFace-Shield verify returned HTTP {resp.status_code}.",
                remediation="Retry biometric verification or use fallback PIN.",
            )
        try:
            raw = resp.json()
        except ValueError as exc:
            raise SidecarVerificationError(
                code="VERIFACE_INVALID_RESPONSE",
                message="VeriFace-Shield verify returned malformed JSON.",
                remediation="Verify VeriFace-Shield sidecar version or use fallback PIN.",
            ) from exc
        if not isinstance(raw, dict):
            raise SidecarVerificationError(
                code="VERIFACE_INVALID_RESPONSE",
                message="VeriFace-Shield verify returned a non-object JSON payload.",
                remediation="Verify VeriFace-Shield sidecar version or use fallback PIN.",
            )
        return raw

    def _sign_challenge(
        self, challenge_id: str, session_nonce: str, user_id: str, expires_at: float
    ) -> str:
        msg = f"{challenge_id}|{session_nonce}|{user_id}|{expires_at:.3f}".encode()
        return hmac.new(self._hmac_key, msg, hashlib.sha256).hexdigest()


def _parse_challenge_payload(resp: httpx.Response) -> tuple[str, float, tuple[int, ...]]:
    try:
        data = resp.json()
        if not isinstance(data, dict):
            raise TypeError("Expected JSON object")
        session_nonce = str(data["session_nonce"])
        expires_at = float(data["expires_at_epoch"])
        raw_sectors = data.get("spatial_sectors", [])
        if not isinstance(raw_sectors, list):
            raise TypeError("Expected list for spatial_sectors")
        return session_nonce, expires_at, tuple(int(s) for s in raw_sectors)
    except (ValueError, KeyError, TypeError) as exc:
        raise SidecarVerificationError(
            "VERIFACE_INVALID_RESPONSE",
            "VeriFace-Shield returned an invalid challenge payload.",
            "Verify VeriFace-Shield is running on the configured port.",
        ) from exc
