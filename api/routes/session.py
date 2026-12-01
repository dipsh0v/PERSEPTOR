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
        if not api_key:
            return jsonify({"error": "api_key is required"}), 400
        return jsonify(session_manager.create_session(api_key, data.get("provider", "openai"), data.get("model")))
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
    """Token usage across all sessions, with a rough cost estimate."""
    try:
        summary = TokenUsageRepository.get_usage_summary(None)
        prompt_tokens = summary.get("total_prompt_tokens", 0)
        completion_tokens = summary.get("total_completion_tokens", 0)
        # Rough blended price: $0.002 / 1K input, $0.008 / 1K output.
        estimated_cost = prompt_tokens / 1000 * 0.002 + completion_tokens / 1000 * 0.008
        return jsonify({
            "total_prompt_tokens": prompt_tokens,
            "total_completion_tokens": completion_tokens,
            "total_cost": round(estimated_cost, 6),
            "request_count": summary.get("total_requests", 0),
        })
    except Exception as e:
        logger.error(f"Error fetching usage: {e}")
        return jsonify({"error": str(e)}), 500
