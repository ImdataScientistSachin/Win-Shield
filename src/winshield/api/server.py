"""FastAPI composition root for Win-Shield local daemon."""

from __future__ import annotations

import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from winshield.api.routes_cleanup import router as cleanup_router
from winshield.api.routes_jobs import router as jobs_router
from winshield.api.routes_search import router as search_router
from winshield.api.routes_system import router as system_router
from winshield.api.routes_vault import router as vault_router
from winshield.api.security_middleware import create_security_middleware
from winshield.config import WinShieldSettings
from winshield.core.errors import (
    RateLimitExceededError,
    SidecarVerificationError,
    VaultLockedError,
    WinShieldError,
)
from winshield.ports.security import BiometricSidecarPort
from winshield.runtime import WinShieldRuntime

STATIC_DIR = Path(__file__).resolve().parent.parent / "ui" / "static"
STATIC_INDEX_PATH = STATIC_DIR / "index.html"


def _status_for_error(exc: WinShieldError) -> int:
    if isinstance(exc, RateLimitExceededError):
        return 429
    if isinstance(exc, (VaultLockedError, SidecarVerificationError)):
        return 403
    if exc.code.endswith("_ACCESS_DENIED"):
        return 403
    if exc.code.endswith("_NOT_FOUND"):
        return 404
    if exc.code.endswith(("_ALREADY_ACTIVE", "_ALREADY_INITIALIZED", "_TARGET_EXISTS")):
        return 409
    return 400


def create_app(
    settings: WinShieldSettings | None = None,
    *,
    biometric_sidecar: BiometricSidecarPort | None = None,
    enable_watcher: bool = False,
    allow_test_host: bool = False,
) -> FastAPI:
    """Create the hardened local-only FastAPI app with per-boot session auth."""
    cfg = settings or WinShieldSettings()
    session_token = secrets.token_urlsafe(32)

    @asynccontextmanager
    async def lifespan(app_inst: FastAPI) -> AsyncIterator[None]:
        if not hasattr(app_inst.state, "runtime") or app_inst.state.runtime is None:
            app_inst.state.runtime = WinShieldRuntime(
                cfg,
                biometric_sidecar=biometric_sidecar,
                enable_watcher=enable_watcher,
            )
        try:
            yield
        finally:
            app_inst.state.runtime.close()

    app = FastAPI(
        title="Win-Shield Local Daemon",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        lifespan=lifespan,
    )
    app.state.session_token = session_token
    app.middleware("http")(
        create_security_middleware(session_token, cfg.port, allow_test_host=allow_test_host)
    )
    _register_routes_and_handlers(app, session_token)
    return app


def _register_routes_and_handlers(app: FastAPI, session_token: str) -> None:
    @app.exception_handler(WinShieldError)
    async def handle_domain_error(_request: Request, exc: WinShieldError) -> JSONResponse:
        return JSONResponse(
            status_code=_status_for_error(exc),
            content={
                "code": exc.code,
                "message": exc.message,
                "remediation": exc.remediation,
            },
        )

    @app.get("/", response_class=HTMLResponse)
    def serve_ui() -> HTMLResponse:
        if not STATIC_INDEX_PATH.exists():
            return HTMLResponse("<h1>Win-Shield UI missing</h1>", status_code=404)
        html = STATIC_INDEX_PATH.read_text(encoding="utf-8")
        rendered = html.replace("__WINSHIELD_SESSION_TOKEN__", session_token)
        return HTMLResponse(content=rendered, status_code=200)

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    app.include_router(system_router)
    app.include_router(jobs_router)
    app.include_router(search_router)
    app.include_router(cleanup_router)
    app.include_router(vault_router)
