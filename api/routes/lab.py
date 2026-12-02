"""Rule Lab: a Sigma rule from a prompt, scored and saved."""

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Request

from modules.database import RuleRepository, TokenUsageRepository
from modules.llm import LLMError
from modules.middleware import rate_limit
from modules.quality_analyzer import SigmaQA
from modules.security import validate_prompt

from .common import engine_from, fail, logger, session_token

router = APIRouter()


@router.post("/api/generate_rule", dependencies=[Depends(rate_limit("analysis"))])
def generate_rule(data: dict, request: Request):
    prompt = data.get("prompt")
    if not prompt:
        fail(400, "Missing required parameter: prompt")
    ok, error = validate_prompt(prompt)
    if not ok:
        fail(400, error)
    try:
        engine = engine_from(data, session_token(request))
    except ValueError as e:
        fail(400, str(e))

    logger.info(f"Generating rule with {engine.provider}/{engine.model}")
    qa = SigmaQA(engine)
    try:
        result = qa._generate_response(prompt, "sigma")
    except (LLMError, ValueError) as e:
        fail(502, f"Failed to generate rule: {e}")
    finally:
        try:
            TokenUsageRepository.record_run(engine.provider, engine.ledger.summary(), "rule_lab")
        except Exception as e:
            logger.error(f"Could not store model usage: {e}")

    confidence = qa.confidence_calculator.calculate_confidence(result["rule"], result.get("test_cases", []))

    today = datetime.now().strftime("%Y/%m/%d")
    result["rule"]["author"] = "PERSEPTOR"
    result["rule"]["date"] = today

    RuleRepository.create({
        "id": str(uuid.uuid4()),
        "title": result["rule"].get("title", "Untitled Rule"),
        "description": result["rule"].get("description", ""),
        "author": "PERSEPTOR",
        "date": today,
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

    return {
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
    }
