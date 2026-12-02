"""Sessions: the API key is stored encrypted server-side and referenced by a token."""

from fastapi import APIRouter, Request

from modules.database import TokenUsageRepository
from modules.session_manager import session_manager

from .common import fail, session_token

router = APIRouter()


@router.post("/api/session")
def create_session(data: dict):
    api_key = data.get("api_key", "")
    provider = data.get("provider", "openai")
    if provider == "ollama":
        api_key = "local"  # a local server needs no key; the session only remembers the choice
    if not api_key:
        fail(400, "api_key is required")
    return session_manager.create_session(api_key, provider, data.get("model"))


@router.delete("/api/session")
def destroy_session(request: Request):
    token = session_token(request)
    if not token:
        fail(400, "X-Session-Token header required")
    session_manager.destroy_session(token)
    return {"message": "Session destroyed"}


@router.get("/api/session/usage")
def get_usage():
    """Token usage and cost across all sessions. Calls to models without a known price add no cost."""
    summary = TokenUsageRepository.get_usage_summary(None)
    return {
        "total_prompt_tokens": summary.get("total_prompt_tokens", 0),
        "total_completion_tokens": summary.get("total_completion_tokens", 0),
        "total_cost": summary.get("total_cost_usd", 0),
        "unpriced_requests": summary.get("unpriced_requests", 0),
        "request_count": summary.get("total_requests", 0),
    }
