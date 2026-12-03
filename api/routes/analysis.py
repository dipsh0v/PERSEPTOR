"""Report analysis: URL and PDF runs start a job and stream it; jobs can be rejoined and cancelled."""

from typing import Annotated, Optional

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile

from modules.config import config
from modules.database import JobRepository
from modules.jobs import jobs
from modules.middleware import rate_limit
from modules.pipeline import analysis as pipeline
from modules.security import validate_url

from .common import SIGMA_CORPUS_DIR, engine_from, fail, job_stream, session_token

router = APIRouter()


@router.post("/api/analyze/stream", dependencies=[Depends(rate_limit("analysis"))])
def analyze_url_stream(data: dict, request: Request):
    url = data.get("url")
    if not url:
        fail(400, "URL is required")
    ok, error = validate_url(url)
    if not ok:
        fail(400, error)
    try:
        engine = engine_from(data, session_token(request))
    except ValueError as e:
        fail(400, str(e))
    return job_stream(jobs.start(url, pipeline.acquire_url(url, engine), engine, SIGMA_CORPUS_DIR))


@router.post("/api/analyze/pdf/stream", dependencies=[Depends(rate_limit("analysis"))])
async def analyze_pdf_stream(
    request: Request,
    pdf: Annotated[UploadFile, File()],
    provider: Annotated[Optional[str], Form()] = None,
    model: Annotated[Optional[str], Form()] = None,
    api_key: Annotated[Optional[str], Form()] = None,
    openai_api_key: Annotated[Optional[str], Form()] = None,
):
    if not pdf.filename:
        fail(400, "No file selected")
    if not pdf.filename.lower().endswith(".pdf"):
        fail(400, "Only PDF files are accepted")
    limit = config.security.max_upload_size_mb * 1024 * 1024
    pdf_bytes = await pdf.read(limit + 1)
    if len(pdf_bytes) > limit:
        fail(400, f"PDF file exceeds {config.security.max_upload_size_mb}MB limit")
    if not pdf_bytes:
        fail(400, "PDF file is empty")
    # Only the fields the form sent, so a connected session's provider and model still apply.
    sent = {"provider": provider, "model": model, "api_key": api_key, "openai_api_key": openai_api_key}
    try:
        engine = engine_from({k: v for k, v in sent.items() if v}, session_token(request))
    except ValueError as e:
        fail(400, str(e))
    acquire = pipeline.acquire_pdf(pdf_bytes, pdf.filename)
    return job_stream(jobs.start(f"pdf://{pdf.filename}", acquire, engine, SIGMA_CORPUS_DIR))


@router.get("/api/jobs", dependencies=[Depends(rate_limit("read"))])
def list_jobs():
    """Jobs in memory (running or recently finished) and the stored history."""
    return {"active": [j.summary() for j in jobs.list()], "history": JobRepository.list_recent()}


@router.get("/api/jobs/{job_id}/events")
def job_events(job_id: str, after: int = 0):
    """Rejoin a job: its events from index `after` on, then live until it ends."""
    job = jobs.get(job_id)
    if not job:
        fail(404, "Job not found or no longer in memory")
    return job_stream(job, after)


@router.delete("/api/jobs/{job_id}")
def cancel_job(job_id: str):
    """Stop a job. Model calls already running finish; no new ones start."""
    job = jobs.get(job_id)
    if not job:
        fail(404, "Job not found")
    return {"cancelled": jobs.cancel(job_id), "status": job.status}
