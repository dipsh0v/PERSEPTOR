"""Health and model catalogue."""

import json
import os
from datetime import datetime

from flask import Blueprint, jsonify, request

from modules.config import config
from modules.llm import PROVIDERS
from modules.llm.registry import get_available_providers
from modules.session_manager import session_manager

from .common import SIGMA_CORPUS_DIR

bp = Blueprint("system", __name__)


@bp.route("/api/health", methods=["GET"])
def health_check():
    sigma_count, sigma_ref = 0, None
    manifest_path = os.path.join(SIGMA_CORPUS_DIR, "_manifest.json")
    if os.path.exists(manifest_path):
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
        sigma_count = manifest.get("total_rules", 0)
        sigma_ref = manifest.get("ref")

    return jsonify({
        "status": "ok",
        "version": config.version,
        "app_name": config.app_name,
        "debug": config.debug,
        "default_provider": config.default_provider,
        "default_model": config.default_model,
        "sigma_rules_loaded": sigma_count,
        "sigma_corpus": sigma_ref,
        "available_providers": list(PROVIDERS),
        "timestamp": datetime.now().isoformat(),
    })


@bp.route("/api/models", methods=["GET"])
def get_models():
    """
    Models by provider. With a session token, that provider's live list is fetched
    with the session's key; ?refresh=1 bypasses the cache.
    """
    api_keys = {}
    session_token = request.headers.get("X-Session-Token")
    if session_token:
        session_data = session_manager.validate_session(session_token)
        if session_data:
            api_keys[session_data.get("provider", "openai")] = session_data["api_key"]
    force_refresh = request.args.get("refresh") in ("1", "true")
    return jsonify({
        "providers": get_available_providers(api_keys, force_refresh=force_refresh),
        "default_provider": config.default_provider,
        "default_model": config.default_model,
    })
