"""
Analyses run as jobs, apart from the HTTP request that started them.

A job runs the pipeline in its own thread and keeps every event, so a client that reconnects
(a page refresh, a dropped connection) picks up where it left off instead of starting a new,
paid run. Nobody watching for ABANDON_AFTER_S seconds cancels the job: closing the tab still
stops the spending. Each job is also stored in analysis_jobs, so failed and cancelled runs
show up with what they cost.
"""

import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, Generator, List, Optional

from modules.database import JobRepository
from modules.llm import Engine
from modules.logging_config import get_logger
from modules.pipeline import analysis as pipeline

logger = get_logger("jobs")

ABANDON_AFTER_S = 90
KEEP_FINISHED_S = 3600  # finished jobs stay in memory this long for late reconnects
WATCH_EVERY_S = 5


@dataclass
class Job:
    id: str
    label: str
    engine: Engine
    status: str = "running"  # running → complete | error | cancelled
    events: List[dict] = field(default_factory=list)
    report_id: Optional[str] = None
    started: float = field(default_factory=time.time)
    finished: Optional[float] = None
    listeners: int = 0
    unwatched_since: Optional[float] = None
    _cond: threading.Condition = field(default_factory=threading.Condition, repr=False)

    @property
    def done(self) -> bool:
        return self.status != "running"

    def emit(self, e: dict) -> None:
        with self._cond:
            self.events.append(e)
            self._cond.notify_all()

    def finish(self, status: str, record) -> None:
        """Mark the job ended and store it before anyone waiting is woken, so they see it stored."""
        with self._cond:
            self.status = status
            self.finished = time.time()
            record(self)
            self._cond.notify_all()

    def events_after(self, n: int, wait_s: float) -> List[dict]:
        """Events from index n on, waiting up to wait_s for one when there are none yet."""
        with self._cond:
            self._cond.wait_for(lambda: len(self.events) > n or self.done, timeout=wait_s)
            return self.events[n:]

    # who is watching
    def attach(self) -> None:
        with self._cond:
            self.listeners += 1
            self.unwatched_since = None

    def detach(self) -> None:
        with self._cond:
            self.listeners = max(0, self.listeners - 1)
            if self.listeners == 0:
                self.unwatched_since = time.time()

    def summary(self) -> dict:
        last = self.events[-1] if self.events else {}
        return {
            "id": self.id, "label": self.label, "status": self.status,
            "provider": self.engine.provider, "model": self.engine.model,
            "progress": last.get("progress", 0), "stage": last.get("stage", ""), "message": last.get("message", ""),
            "report_id": self.report_id, "events": len(self.events),
            "started_at": datetime.fromtimestamp(self.started).isoformat(),
            "cost_usd": self.engine.ledger.summary()["cost_usd"],
        }


class JobStore:
    def __init__(self):
        self._jobs: Dict[str, Job] = {}
        self._lock = threading.Lock()
        self._watchdog: Optional[threading.Thread] = None

    def start(self, label: str, acquire: Generator, engine: Engine, corpus_dir: str) -> Job:
        job = Job(id=str(uuid.uuid4()), label=label, engine=engine)
        job.unwatched_since = time.time()  # until the starting request attaches
        with self._lock:
            self._jobs[job.id] = job
        _store(JobRepository.create, job)
        threading.Thread(target=self._run, args=(job, acquire, corpus_dir), name=f"job-{job.id[:8]}", daemon=True).start()
        self._ensure_watchdog()
        return job

    def start_task(self, label: str, engine: Engine, work: Callable[[Callable[[dict], None]], dict]) -> Job:
        """A job that runs `work(emit)` instead of the pipeline (agent runs). `work` reports progress through
        emit and returns the result, which becomes the "complete" event's data."""
        job = Job(id=str(uuid.uuid4()), label=label, engine=engine)
        job.unwatched_since = time.time()
        with self._lock:
            self._jobs[job.id] = job
        _store(JobRepository.create, job)
        threading.Thread(target=self._run_task, args=(job, work), name=f"task-{job.id[:8]}", daemon=True).start()
        self._ensure_watchdog()
        return job

    def get(self, job_id: str) -> Optional[Job]:
        with self._lock:
            return self._jobs.get(job_id)

    def list(self) -> List[Job]:
        with self._lock:
            return sorted(self._jobs.values(), key=lambda j: j.started, reverse=True)

    def cancel(self, job_id: str) -> bool:
        job = self.get(job_id)
        if not job or job.done:
            return False
        logger.info(f"Cancelling job {job_id}")
        job.engine.ledger.cancel()
        return True

    # internals
    def _run(self, job: Job, acquire: Generator, corpus_dir: str) -> None:
        status = "error"
        try:
            for e in pipeline.execute(acquire, job.engine, corpus_dir):
                if e["stage"] == "complete":
                    job.report_id = (e.get("data") or {}).get("id")
                    status = "complete"
                elif e["stage"] == "cancelled":
                    status = "cancelled"
                job.emit(e)
        except Exception as e:  # execute() turns failures into events; this is a last resort
            logger.error(f"Job {job.id} crashed: {e}")
            job.emit(pipeline.event("error", 0, str(e)))
        job.finish(status, lambda j: _store(JobRepository.finish, j))
        logger.info(f"Job {job.id} {status}")

    def _run_task(self, job: Job, work: Callable) -> None:
        from modules.llm import LLMError

        def emit(e: dict) -> None:
            job.emit({"progress": 50, **e})

        status = "error"
        try:
            result = work(emit)
            result["usage"] = job.engine.ledger.summary()
            job.emit({"stage": "complete", "progress": 100, "message": "Done", "data": result})
            status = "complete"
        except LLMError as e:
            status = "cancelled" if e.reason == "cancelled" else "error"
            job.emit({"stage": status, "progress": 100, "message": str(e), "data": {"usage": job.engine.ledger.summary()}})
        except Exception as e:  # noqa: BLE001 - the client gets a message, not a hung stream
            logger.error(f"Task {job.id} crashed: {e}")
            job.emit({"stage": "error", "progress": 100, "message": str(e) or type(e).__name__})
        try:
            from modules.database import TokenUsageRepository

            TokenUsageRepository.record_run(job.engine.provider, job.engine.ledger.summary(), "agent")
        except Exception as e:
            logger.error(f"Could not store model usage: {e}")
        job.finish(status, lambda j: _store(JobRepository.finish, j))
        logger.info(f"Task {job.id} {status}")

    def _ensure_watchdog(self) -> None:
        with self._lock:
            if self._watchdog and self._watchdog.is_alive():
                return
            self._watchdog = threading.Thread(target=self._watch, name="job-watchdog", daemon=True)
            self._watchdog.start()

    def _watch(self) -> None:
        while True:
            time.sleep(WATCH_EVERY_S)
            now = time.time()
            for job in self.list():
                if not job.done and job.unwatched_since and now - job.unwatched_since > ABANDON_AFTER_S:
                    logger.info(f"Job {job.id} has had no viewer for {ABANDON_AFTER_S}s")
                    self.cancel(job.id)
                    job.unwatched_since = None
                if job.done and job.finished and now - job.finished > KEEP_FINISHED_S:
                    with self._lock:
                        self._jobs.pop(job.id, None)


def _store(write, job: Job) -> None:
    try:
        write(job)
    except Exception as e:
        logger.error(f"Could not store job {job.id}: {e}")


jobs = JobStore()
