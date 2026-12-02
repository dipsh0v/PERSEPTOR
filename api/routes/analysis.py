"""Report analysis: URL and PDF, both streamed."""

from flask import Blueprint, current_app, jsonify, request

from modules.config import config
from modules.middleware import rate_limit
from modules.pipeline import analysis as pipeline
from modules.security import validate_url

from .common import SIGMA_CORPUS_DIR, engine_from, sse_stream

bp = Blueprint("analysis", __name__)


@bp.route("/api/analyze/stream", methods=["POST", "OPTIONS"])
@rate_limit("analysis")
def analyze_url_stream():
    if request.method == "OPTIONS":
        return jsonify({"status": "ok"})
    try:
        data = request.json
        if not data:
            raise ValueError("No JSON data received")
        url = data.get("url")
        if not url:
            raise ValueError("URL is required")
        ok, error = validate_url(url)
        if not ok:
            raise ValueError(error)
        engine = engine_from(data)
    except Exception as e:
        return jsonify({"error": str(e)}), 400

    events = pipeline.execute(pipeline.acquire_url(url), engine, SIGMA_CORPUS_DIR)
    return sse_stream(current_app, events)


@bp.route("/api/analyze/pdf/stream", methods=["POST", "OPTIONS"])
@rate_limit("analysis")
def analyze_pdf_stream():
    if request.method == "OPTIONS":
        return jsonify({"status": "ok"})
    try:
        pdf_file = request.files.get("pdf")
        if pdf_file is None:
            raise ValueError("No PDF file provided")
        if pdf_file.filename == "":
            raise ValueError("No file selected")
        if not pdf_file.filename.lower().endswith(".pdf"):
            raise ValueError("Only PDF files are accepted")
        pdf_bytes = pdf_file.read()
        limit_mb = config.security.max_upload_size_mb
        if len(pdf_bytes) > limit_mb * 1024 * 1024:
            raise ValueError(f"PDF file exceeds {limit_mb}MB limit")
        if not pdf_bytes:
            raise ValueError("PDF file is empty")
        # Only the fields the form sent, so a connected session's provider and model still apply.
        engine = engine_from({k: v for k in ("provider", "model", "api_key", "openai_api_key") if (v := request.form.get(k))})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

    events = pipeline.execute(pipeline.acquire_pdf(pdf_bytes, pdf_file.filename), engine, SIGMA_CORPUS_DIR)
    return sse_stream(current_app, events)
