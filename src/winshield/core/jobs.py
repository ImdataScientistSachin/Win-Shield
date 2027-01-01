"""Bounded asynchronous background job coordinator with cancellation and progress tracking."""

from __future__ import annotations

import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace

from winshield.core.errors import JobStateError, WinShieldError
from winshield.core.models import JobKind, JobSnapshot, JobStatus
from winshield.ports.system import ClockPort, EntropyPort


@dataclass(slots=True)
class JobContext:
    """Mutable handle passed into job worker callbacks to report progress and check cancel."""

    job_id: str
    cancel_event: threading.Event
    _update_fn: Callable[[int, int, str], None]

    def report_progress(self, processed: int, total: int, message: str) -> None:
        self._update_fn(processed, total, message)


@dataclass(slots=True)
class _JobEntry:
    snapshot: JobSnapshot
    cancel_event: threading.Event = field(default_factory=threading.Event)


_TERMINAL_JOB_STATES = frozenset({JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.CANCELLED})


class JobManager:
    """Runs heavy scan/dedupe/lifecycle work off the ASGI event loop in a bounded pool."""

    def __init__(
        self,
        clock: ClockPort,
        entropy: EntropyPort,
        *,
        max_workers: int = 4,
        max_retained_terminal: int = 100,
    ) -> None:
        self._clock = clock
        self._entropy = entropy
        self._max_retained_terminal = max(10, max_retained_terminal)
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="ws-job")
        self._lock = threading.Lock()
        self._jobs: dict[str, _JobEntry] = {}
        self._shutdown = False

    def submit(
        self,
        kind: JobKind,
        worker: Callable[[JobContext], dict[str, int | float | str | bool]],
    ) -> JobSnapshot:
        """Queue a background job; rejects duplicate active jobs of the same JobKind."""
        with self._lock:
            if self._shutdown:
                raise JobStateError(
                    code="JOB_MANAGER_SHUTDOWN",
                    message="Cannot submit job while Win-Shield is shutting down.",
                    remediation="Restart the Win-Shield daemon and retry.",
                )
            for entry in self._jobs.values():
                if entry.snapshot.kind == kind and entry.snapshot.status in {
                    JobStatus.QUEUED,
                    JobStatus.RUNNING,
                }:
                    raise JobStateError(
                        code="JOB_ALREADY_ACTIVE",
                        message=(
                            f"A '{kind.value}' job is already active ({entry.snapshot.job_id})."
                        ),
                        remediation="Wait for the active job to finish or cancel it first.",
                    )

            job_id = f"job-{self._entropy.new_id()[:12]}"
            now = self._clock.now_utc_iso()
            snap = JobSnapshot(
                job_id=job_id,
                kind=kind,
                status=JobStatus.QUEUED,
                processed_items=0,
                total_items=0,
                message="Queued",
                created_at_utc=now,
                updated_at_utc=now,
            )
            entry = _JobEntry(snapshot=snap)
            self._jobs[job_id] = entry
            self._prune_terminal_locked()
            try:
                self._pool.submit(self._run_job, job_id, worker)
            except RuntimeError as exc:
                self._jobs.pop(job_id, None)
                raise JobStateError(
                    code="JOB_MANAGER_SHUTDOWN",
                    message="Background worker pool is closed.",
                    remediation="Restart the Win-Shield daemon.",
                ) from exc
        return snap

    def get(self, job_id: str) -> JobSnapshot:
        with self._lock:
            entry = self._jobs.get(job_id)
            if entry is None:
                raise JobStateError(
                    code="JOB_NOT_FOUND",
                    message=f"Unknown job '{job_id}'.",
                    remediation="List jobs via GET /v1/jobs.",
                )
            return entry.snapshot

    def list_jobs(self) -> list[JobSnapshot]:
        with self._lock:
            return sorted(
                (e.snapshot for e in self._jobs.values()),
                key=lambda s: s.created_at_utc,
                reverse=True,
            )

    def cancel(self, job_id: str) -> JobSnapshot:
        with self._lock:
            entry = self._jobs.get(job_id)
            if entry is None:
                raise JobStateError(
                    code="JOB_NOT_FOUND",
                    message=f"Unknown job '{job_id}'.",
                    remediation="List jobs via GET /v1/jobs.",
                )
            entry.cancel_event.set()
            if entry.snapshot.status in {JobStatus.QUEUED, JobStatus.RUNNING}:
                entry.snapshot = replace(
                    entry.snapshot,
                    message="Cancellation requested",
                    updated_at_utc=self._clock.now_utc_iso(),
                )
            return entry.snapshot

    def shutdown(self) -> None:
        with self._lock:
            self._shutdown = True
            for entry in self._jobs.values():
                entry.cancel_event.set()
        self._pool.shutdown(wait=True, cancel_futures=True)

    def _run_job(
        self,
        job_id: str,
        worker: Callable[[JobContext], dict[str, int | float | str | bool]],
    ) -> None:
        with self._lock:
            entry = self._jobs[job_id]
            if entry.cancel_event.is_set():
                entry.snapshot = replace(
                    entry.snapshot,
                    status=JobStatus.CANCELLED,
                    message="Cancelled before start",
                    updated_at_utc=self._clock.now_utc_iso(),
                )
                return
            entry.snapshot = replace(
                entry.snapshot,
                status=JobStatus.RUNNING,
                message="Running",
                updated_at_utc=self._clock.now_utc_iso(),
            )

        ctx = JobContext(
            job_id=job_id,
            cancel_event=entry.cancel_event,
            _update_fn=lambda proc, tot, msg: self._update_progress(job_id, proc, tot, msg),
        )
        try:
            summary = worker(ctx)
            final_status = (
                JobStatus.CANCELLED if entry.cancel_event.is_set() else JobStatus.SUCCEEDED
            )
            final_msg = "Cancelled" if final_status == JobStatus.CANCELLED else "Completed"
            with self._lock:
                entry.snapshot = replace(
                    entry.snapshot,
                    status=final_status,
                    message=final_msg,
                    result_summary=summary,
                    updated_at_utc=self._clock.now_utc_iso(),
                )
        except Exception as exc:
            err_msg = exc.message if isinstance(exc, WinShieldError) else str(exc)
            with self._lock:
                entry.snapshot = replace(
                    entry.snapshot,
                    status=JobStatus.FAILED,
                    message="Failed",
                    error_code=getattr(exc, "code", "JOB_INTERNAL_ERROR"),
                    error_message=err_msg,
                    updated_at_utc=self._clock.now_utc_iso(),
                )

    def _prune_terminal_locked(self) -> None:
        terminal_ids = sorted(
            (jid for jid, e in self._jobs.items() if e.snapshot.status in _TERMINAL_JOB_STATES),
            key=lambda jid: self._jobs[jid].snapshot.updated_at_utc,
        )
        excess = len(terminal_ids) - self._max_retained_terminal
        for jid in terminal_ids[: max(0, excess)]:
            self._jobs.pop(jid, None)

    def _update_progress(self, job_id: str, processed: int, total: int, message: str) -> None:
        with self._lock:
            entry = self._jobs.get(job_id)
            if entry is not None:
                entry.snapshot = replace(
                    entry.snapshot,
                    processed_items=processed,
                    total_items=total,
                    message=message,
                    updated_at_utc=self._clock.now_utc_iso(),
                )
