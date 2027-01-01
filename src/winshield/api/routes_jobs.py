"""Asynchronous Job endpoints: submit, poll, SSE stream, and cooperative cancel."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from dataclasses import asdict

from fastapi import APIRouter, Request
from fastapi.responses import StreamingResponse

from winshield.api.schemas import SubmitJobRequest
from winshield.core.models import JobStatus
from winshield.runtime import WinShieldRuntime

router = APIRouter()

_TERMINAL_STATES = frozenset({JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.CANCELLED})


@router.post("/v1/jobs", status_code=202)
def submit_job(req: SubmitJobRequest, request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    snap = rt.submit_job(req.kind)
    return asdict(snap)


@router.get("/v1/jobs")
def list_jobs(request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    return {"jobs": [asdict(j) for j in rt.jobs.list_jobs()]}


@router.get("/v1/jobs/{job_id}")
def get_job(job_id: str, request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    return asdict(rt.jobs.get(job_id))


@router.post("/v1/jobs/{job_id}/cancel", status_code=202)
def cancel_job(job_id: str, request: Request) -> dict[str, object]:
    rt: WinShieldRuntime = request.app.state.runtime
    return asdict(rt.jobs.cancel(job_id))


@router.get("/v1/jobs/{job_id}/events")
async def stream_job_events(job_id: str, request: Request) -> StreamingResponse:
    rt: WinShieldRuntime = request.app.state.runtime
    # Validate job existence upfront before opening SSE stream.
    rt.jobs.get(job_id)

    async def _gen() -> AsyncIterator[str]:
        while True:
            snap = rt.jobs.get(job_id)
            yield f"data: {json.dumps(asdict(snap))}\n\n"
            if snap.status in _TERMINAL_STATES:
                break
            await asyncio.sleep(0.2)

    return StreamingResponse(_gen(), media_type="text/event-stream")
