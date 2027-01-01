"""Instant FTS5 lexical + metadata search endpoint."""

from __future__ import annotations

from dataclasses import asdict

from fastapi import APIRouter, Query, Request

from winshield.runtime import WinShieldRuntime

router = APIRouter()


@router.get("/v1/search")
def search_files(
    request: Request,
    q: str = Query(default="", max_length=512),
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    hits = rt.search_service.search(q, limit=limit)
    return {
        "query": q,
        "count": len(hits),
        "hits": [asdict(h) for h in hits],
    }
