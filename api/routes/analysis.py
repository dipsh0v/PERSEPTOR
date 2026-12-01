"""Report analysis: URL and PDF, both streamed."""

from flask import Blueprint, current_app, jsonify, request

from modules.config import config
from modules.middleware import rate_limit
from modules.pipeline import analysis as pipeline
from modules.security import validate_api_key, validate_url

from .common import SIGMA_CORPUS_DIR, provider_params, sse_stream

bp = Blueprint("analysis", __name__)


def _engine(data) -> pipeline.Engine:
    """Resolve the model credentials; raises ValueError with a user-facing message."""
    api_key, provider, model = provider_params(data)
    if not api_key:
        raise ValueError("API key is required")
    ok, error = validate_api_key(api_key)
    if not ok:
        raise ValueError(error)
    return pipeline.Engine(api_key=api_key, provider=provider, model=model)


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
        engine = _engine(data)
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
        engine = _engine({
            "provider": request.form.get("provider", "openai"),
            "model": request.form.get("model", None),
            "api_key": request.form.get("api_key", ""),
            "openai_api_key": request.form.get("openai_api_key", ""),
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 400

    events = pipeline.execute(pipeline.acquire_pdf(pdf_bytes, pdf_file.filename), engine, SIGMA_CORPUS_DIR)
    return sse_stream(current_app, events)
