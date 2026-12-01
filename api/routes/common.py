"""Helpers shared by the route modules."""

import json
import os

from flask import request

from modules.logging_config import get_logger
from modules.session_manager import session_manager

logger = get_logger("api")

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SIGMA_CORPUS_DIR = os.path.join(ROOT_DIR, "Global_Sigma_Rules")


def provider_params(data) -> tuple:
    """
    (api_key, provider, model) for a request.
    The session token wins over the body; `openai_api_key` is still accepted from older clients.
    """
    api_key = ""
    provider_name = data.get("provider", "openai")
    model_name = data.get("model", None)

    session_token = request.headers.get("X-Session-Token")
    if session_token:
        session_data = session_manager.validate_session(session_token)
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


def sse_stream(app, events):
    """Send pipeline events as Server-Sent Events."""

    def body():
        for e in events:
            yield f"data: {json.dumps(e, default=str)}\n\n"

    return app.response_class(
        body(),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"},
    )
