"""Helpers shared by the route modules."""

import json
import os
from typing import Optional

import anyio
from fastapi import HTTPException, Request
from fastapi.responses import StreamingResponse

from modules.config import config
from modules.jobs import Job
from modules.llm import PROVIDERS, Engine, Ledger
from modules.llm.registry import DEFAULT_MODELS
from modules.logging_config import get_logger
from modules.security import validate_api_key
from modules.session_manager import session_manager

logger = get_logger("api")

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SIGMA_CORPUS_DIR = os.path.join(ROOT_DIR, "Global_Sigma_Rules")


def fail(status: int, message: str):
    """Stop the request; the client gets {"error": message}."""
    raise HTTPException(status, message)


def session_token(request: Request) -> Optional[str]:
    return request.headers.get("X-Session-Token")


def provider_params(data: dict, token: Optional[str]) -> tuple:
    """
    (api_key, provider, model) for a request.
    The session token wins over the body; `openai_api_key` is still accepted from older clients.
    """
    api_key = ""
    provider_name = data.get("provider") or "openai"
    model_name = data.get("model") or None

    if token:
        session_data = session_manager.validate_session(token)
        if session_data:
            api_key = session_data["api_key"]
            if not data.get("provider"):
                provider_name = session_data.get("provider", "openai")
            if not data.get("model") and session_data.get("model_preference"):
                model_name = session_data["model_preference"]
            logger.info(f"API key resolved from session token (provider: {provider_name})")
        else:
            logger.warning("Invalid or expired session token provided")

    if not api_key:
        api_key = data.get("api_key") or data.get("openai_api_key", "")

    # A key's prefix tells the provider when none was chosen.
    if provider_name == "openai" and api_key:
        if api_key.startswith("sk-ant-"):
            provider_name = "anthropic"
        elif api_key.startswith("AIza"):
            provider_name = "google"

    return api_key, provider_name, model_name


_ENV_KEYS = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY", "google": "GOOGLE_API_KEY"}


def engine_from(data: dict, token: Optional[str] = None) -> Engine:
    """
    The Engine for a request: session or body key, else the server's own key for that provider.
    Ollama needs no key. Raises ValueError with a message for the user.
    """
    api_key, provider, model = provider_params(data, token)
    if provider not in PROVIDERS:
        raise ValueError(f"Unsupported provider '{provider}'. Supported: {', '.join(PROVIDERS)}")
    if provider != "ollama":
        api_key = api_key or os.environ.get(_ENV_KEYS[provider], "")
        ok, error = validate_api_key(api_key)
        if not ok:
            raise ValueError(error)
    if not model:
        model = config.default_model if provider == config.default_provider and config.default_model else DEFAULT_MODELS[provider]
    budget = config.max_run_cost_usd or None
    return Engine(provider=provider, model=model, api_key=api_key if provider != "ollama" else "",
                  ledger=Ledger(budget_usd=budget))


KEEPALIVE_S = 15


def job_stream(job: Job, after: int = 0) -> StreamingResponse:
    """
    A job's events as Server-Sent Events, from index `after` on, until it ends. Each event carries
    its index as the SSE id and in `seq`, so a client that drops can come back for the rest.
    """

    async def body():
        job.attach()
        n = max(0, after)
        try:
            yield f": job {job.id}\n\n"
            while True:
                new = await anyio.to_thread.run_sync(job.events_after, n, KEEPALIVE_S)
                for e in new:
                    yield f"id: {n}\ndata: {json.dumps({**e, 'seq': n, 'job_id': job.id}, default=str)}\n\n"
                    n += 1
                if not new:
                    if job.done:
                        return
                    yield ": keep-alive\n\n"
        finally:
            job.detach()

    return StreamingResponse(
        body(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "X-Job-ID": job.id},
    )
