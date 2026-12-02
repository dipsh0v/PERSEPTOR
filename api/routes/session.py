"""Sessions: the API key is stored encrypted server-side and referenced by a token."""

from flask import Blueprint, jsonify, request

from modules.database import TokenUsageRepository
from modules.middleware import validate_json_content_type
from modules.session_manager import session_manager

from .common import logger

bp = Blueprint("session", __name__)


@bp.route("/api/session", methods=["POST"])
@validate_json_content_type
def create_session():
    try:
        data = request.get_json()
        api_key = data.get("api_key", "")
        provider = data.get("provider", "openai")
        if provider == "ollama":
            api_key = "local"  # a local server needs no key; the session only remembers the choice
        if not api_key:
            return jsonify({"error": "api_key is required"}), 400
        return jsonify(session_manager.create_session(api_key, provider, data.get("model")))
    except Exception as e:
        logger.error(f"Error creating session: {e}")
        return jsonify({"error": str(e)}), 500


@bp.route("/api/session", methods=["DELETE"])
def destroy_session():
    try:
        token = request.headers.get("X-Session-Token")
        if not token:
            return jsonify({"error": "X-Session-Token header required"}), 400
        session_manager.destroy_session(token)
        return jsonify({"message": "Session destroyed"})
    except Exception as e:
        logger.error(f"Error destroying session: {e}")
        return jsonify({"error": str(e)}), 500


@bp.route("/api/session/usage", methods=["GET"])
def get_usage():
    """Token usage and cost across all sessions. Calls to models without a known price add no cost."""
    try:
        summary = TokenUsageRepository.get_usage_summary(None)
        return jsonify({
            "total_prompt_tokens": summary.get("total_prompt_tokens", 0),
            "total_completion_tokens": summary.get("total_completion_tokens", 0),
            "total_cost": summary.get("total_cost_usd", 0),
            "unpriced_requests": summary.get("unpriced_requests", 0),
            "request_count": summary.get("total_requests", 0),
        })
    except Exception as e:
        logger.error(f"Error fetching usage: {e}")
        return jsonify({"error": str(e)}), 500
