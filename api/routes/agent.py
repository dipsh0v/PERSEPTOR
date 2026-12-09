"""Agent mode: improve a rule, or ask about a report. Both run as jobs and stream every tool the model calls."""

import os

from fastapi import APIRouter, Depends, Request

from modules import enrichment
from modules.agent import Toolbox, ask, improve_rule
from modules.database import ReportRepository
from modules.jobs import jobs
from modules.middleware import rate_limit

from .common import engine_from, fail, job_stream, session_token

router = APIRouter()

MAX_RULE_CHARS = 20_000
MAX_QUESTION_CHARS = 2_000
# An agent run calls the model many times; it gets its own, smaller budget than an analysis.
AGENT_BUDGET_USD = float(os.environ.get("AGENT_MAX_COST_USD", "0.5"))


def _engine(data: dict, request: Request):
    try:
        engine = engine_from(data, session_token(request))
    except ValueError as e:
        fail(400, str(e))
    budget = engine.ledger.budget_usd
    engine.ledger.budget_usd = min(budget, AGENT_BUDGET_USD) if budget else AGENT_BUDGET_USD
    return engine


def _toolbox(data: dict) -> Toolbox:
    report_id = data.get("report_id") or None
    if report_id and not ReportRepository.get_by_id(report_id):
        fail(404, "Report not found")
    allow = bool(data.get("allow_enrichment"))
    if allow and not enrichment.configured():
        fail(400, "No lookup service has a key: set VT_API_KEY, OTX_API_KEY or THREATFOX_AUTH_KEY in .env")
    return Toolbox(report_id=report_id, allow_enrichment=allow)


@router.post("/api/agent/improve", dependencies=[Depends(rate_limit("analysis"))])
def agent_improve(data: dict, request: Request):
    rule = (data.get("rule_yaml") or "").strip()
    if not rule:
        fail(400, "rule_yaml is required")
    if len(rule) > MAX_RULE_CHARS:
        fail(400, "The rule is too long")
    goal = str(data.get("goal") or "")[:MAX_QUESTION_CHARS]
    box, engine = _toolbox(data), _engine(data, request)

    def work(emit):
        box.on_event = emit
        emit({"stage": "agent", "message": "Measuring the rule, then improving it"})
        return improve_rule(rule, goal, box, engine)

    return job_stream(jobs.start_task("agent: improve rule", engine, work))


@router.post("/api/agent/ask", dependencies=[Depends(rate_limit("analysis"))])
def agent_ask(data: dict, request: Request):
    question = (data.get("question") or "").strip()
    if not question:
        fail(400, "question is required")
    if len(question) > MAX_QUESTION_CHARS:
        fail(400, "The question is too long")
    if not data.get("report_id"):
        fail(400, "report_id is required")
    history = [h for h in (data.get("history") or []) if isinstance(h, dict)][-4:]
    box, engine = _toolbox(data), _engine(data, request)

    def work(emit):
        box.on_event = emit
        emit({"stage": "agent", "message": "Reading the report"})
        return ask(question, box, engine, history)

    return job_stream(jobs.start_task("agent: ask", engine, work))


@router.get("/api/agent/enrichment", dependencies=[Depends(rate_limit("read"))])
def agent_enrichment():
    """Which lookup services have a key. Nothing is sent unless a run allows it."""
    return {"services": enrichment.configured()}
