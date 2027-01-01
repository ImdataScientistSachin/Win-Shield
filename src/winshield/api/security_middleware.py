"""Local daemon hardening: Host allowlist, Origin CSRF defense, per-boot bearer token, CSP."""

from __future__ import annotations

import hmac
from collections.abc import Awaitable, Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data: blob:; "
    "media-src 'self' blob: mediastream:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'"
)

_MUTATING_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})


def build_allowed_hosts(port: int, *, allow_test_host: bool) -> frozenset[str]:
    hosts = {
        "127.0.0.1",
        f"127.0.0.1:{port}",
        "localhost",
        f"localhost:{port}",
    }
    if allow_test_host:
        hosts.add("testserver")
    return frozenset(hosts)


def build_allowed_origins(port: int, *, allow_test_host: bool) -> frozenset[str]:
    origins = {
        f"http://127.0.0.1:{port}",
        "http://127.0.0.1",
        f"http://localhost:{port}",
        "http://localhost",
    }
    if allow_test_host:
        origins.add("http://testserver")
    return frozenset(origins)


def apply_owasp_headers(response: Response) -> None:
    response.headers["Content-Security-Policy"] = CSP_POLICY
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"


def create_security_middleware(
    session_token: str,
    port: int,
    *,
    allow_test_host: bool = False,
) -> Callable[[Request, Callable[[Request], Awaitable[Response]]], Awaitable[Response]]:
    """Enforce loopback Host, Origin CSRF check, and per-boot X-WinShield-Token."""
    allowed_hosts = build_allowed_hosts(port, allow_test_host=allow_test_host)
    allowed_origins = build_allowed_origins(port, allow_test_host=allow_test_host)

    async def security_guard(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        host = request.headers.get("host", "").strip().casefold()
        if host not in allowed_hosts:
            return JSONResponse(
                status_code=403,
                content={
                    "code": "HOST_HEADER_REJECTED",
                    "message": "Disallowed Host header (DNS rebinding protection).",
                    "remediation": "Access Win-Shield strictly via 127.0.0.1 or localhost.",
                },
            )

        origin = request.headers.get("origin")
        if (
            request.method in _MUTATING_METHODS
            and origin is not None
            and origin.strip().casefold() not in allowed_origins
        ):
            return JSONResponse(
                status_code=403,
                content={
                    "code": "ORIGIN_HEADER_REJECTED",
                    "message": "Disallowed Origin header on state-changing request.",
                    "remediation": "Submit requests only from the local Win-Shield UI.",
                },
            )

        if request.url.path.startswith("/v1/"):
            presented = request.headers.get("x-winshield-token", "")
            if not hmac.compare_digest(presented, session_token):
                return JSONResponse(
                    status_code=401,
                    content={
                        "code": "SESSION_TOKEN_REQUIRED",
                        "message": "Missing or invalid X-WinShield-Token header.",
                        "remediation": "Reload the local UI or supply the active session token.",
                    },
                )

        response = await call_next(request)
        apply_owasp_headers(response)
        return response

    return security_guard
