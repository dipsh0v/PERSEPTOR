"""Rule Lab: a Sigma rule from a prompt, scored and saved."""

import uuid
from datetime import datetime

from flask import Blueprint, jsonify, request

from modules.database import RuleRepository, TokenUsageRepository
from modules.llm import LLMError
from modules.middleware import rate_limit
from modules.quality_analyzer import SigmaQA
from modules.security import validate_prompt

from .common import engine_from, logger

bp = Blueprint("lab", __name__)


@bp.route("/api/generate_rule", methods=["POST", "OPTIONS"])
@rate_limit("analysis")
def generate_rule():
    if request.method == "OPTIONS":
        return "", 204
    try:
        data = request.get_json() or {}
        prompt = data.get("prompt")
        if not prompt:
            return jsonify({"error": "Missing required parameter: prompt"}), 400
        ok, error = validate_prompt(prompt)
        if not ok:
            return jsonify({"error": error}), 400
        try:
            engine = engine_from(data)
        except ValueError as e:
            return jsonify({"error": str(e)}), 400

        logger.info(f"Generating rule with {engine.provider}/{engine.model}")
        qa = SigmaQA(engine)
        try:
            result = qa._generate_response(prompt, "sigma")
        except (LLMError, ValueError) as e:
            return jsonify({"error": f"Failed to generate rule: {e}"}), 502
        finally:
            try:
                TokenUsageRepository.record_run(engine.provider, engine.ledger.summary(), "rule_lab")
            except Exception as e:
                logger.error(f"Could not store model usage: {e}")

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
            "provider": engine.provider,
            "model": engine.model,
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
            "usage": engine.ledger.summary(),
            "status": "success",
        })
    except Exception as e:
        logger.error(f"Error in generate_rule: {e}")
        return jsonify({"error": str(e)}), 500
