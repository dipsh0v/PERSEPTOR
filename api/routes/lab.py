"""Rule Lab: a Sigma rule from a prompt, scored and saved."""

import uuid
from datetime import datetime

from flask import Blueprint, jsonify, request

from modules.config import config
from modules.database import RuleRepository
from modules.middleware import rate_limit
from modules.quality_analyzer import create_qa_system
from modules.security import validate_api_key, validate_prompt

from .common import logger, provider_params

bp = Blueprint("lab", __name__)


@bp.route("/api/generate_rule", methods=["POST", "OPTIONS"])
@rate_limit("analysis")
def generate_rule():
    if request.method == "OPTIONS":
        return "", 204
    try:
        data = request.get_json() or {}
        prompt = data.get("prompt")
        api_key, provider_name, model_name = provider_params(data)
        if not prompt or not api_key:
            return jsonify({"error": "Missing required parameters (prompt + api_key)"}), 400

        ok, error = validate_prompt(prompt)
        if not ok:
            return jsonify({"error": error}), 400
        ok, error = validate_api_key(api_key)
        if not ok:
            return jsonify({"error": error}), 400

        logger.info(f"Generating rule with {provider_name}/{model_name or config.default_model}")
        qa = create_qa_system(api_key=api_key, model_name=model_name or config.default_model, provider_name=provider_name)
        result = qa._generate_response(prompt, "sigma")
        if not result or "rule" not in result:
            return jsonify({"error": "Failed to generate rule"}), 500

        confidence = qa.confidence_calculator.calculate_confidence(result["rule"], result.get("test_cases", []))

        today = datetime.now().strftime("%Y/%m/%d")
        if isinstance(result["rule"], dict):
            result["rule"]["author"] = "PERSEPTOR"
            result["rule"]["date"] = today

        RuleRepository.create({
            "id": str(uuid.uuid4()),
            "title": result["rule"].get("title", "Untitled Rule"),
            "description": result["rule"].get("description", ""),
            "author": result["rule"].get("author", "PERSEPTOR"),
            "date": result["rule"].get("date", today),
            "product": "sigma",
            "confidence_score": confidence["overall_score"],
            "mitre_techniques": result.get("mitre_techniques", []),
            "test_cases": result.get("test_cases", []),
            "recommendations": result.get("recommendations", []),
            "references": result.get("references", []),
            "rule_content": result["rule"],
            "created_at": datetime.now().isoformat(),
        })

        return jsonify({
            "rule": result["rule"],
            "explanation": result.get("explanation", ""),
            "test_cases": result.get("test_cases", []),
            "mitre_techniques": result.get("mitre_techniques", []),
            "recommendations": result.get("recommendations", []),
            "references": result.get("references", []),
            "confidence_score": confidence["overall_score"],
            "component_scores": confidence["component_scores"],
            "explanations": confidence.get("explanations", {}),
            "weights": confidence.get("weights", {}),
            "maturity": confidence.get("maturity", {}),
            "status": "success",
        })
    except Exception as e:
        logger.error(f"Error in generate_rule: {e}")
        return jsonify({"error": str(e)}), 500
