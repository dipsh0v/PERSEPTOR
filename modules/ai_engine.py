"""
Model steps of an analysis. Each takes the run's Engine and returns typed output or raises LLMError.

Output formats come from modules/llm/schemas.py (validated, provider-constrained where possible);
the prompts describe the task only. Results are cached in memory per full input and model.
"""

from datetime import datetime

from modules.llm import Engine, run
from modules.llm.schemas import AtomicTests, AttackGraph, HuntingQueries, SiemQueries, SigmaDrafts
from modules.logging_config import get_logger
from modules.pipeline.cache import ResponseCache, get_cache
from modules.prompts.few_shot import FewShotExamples
from modules.prompts.templates import PromptTemplates

logger = get_logger("ai_engine")

# Increment when prompts or schemas change so cached results are not reused.
PROMPT_VERSION = "v4.2"

# How hard the model thinks per step. Reading and reformatting need little; writing detections more.
EFFORT = {
    "summary": "low",
    "attack_graph": "medium",
    "sigma": "medium",
    "siem": "low",
    "hunting": "low",
    "atomic_tests": "low",
}


def _cached(op: str, engine: Engine, *inputs: str):
    """(cache, key, hit) for this step, model and exact input."""
    cache = get_cache()
    key = ResponseCache._make_key(op, PROMPT_VERSION, engine.provider, engine.model, *inputs)
    return cache, key, cache.get(key)


# ─── Attack graph (see modules/graph.py) ──────────────────────────────────


def attack_graph(text: str, candidates: str, commands: str, hints: str, begin: str, end: str, engine: Engine) -> AttackGraph:
    """One model call: steps with evidence, indicator and command roles, names, for a report (or one chunk of it)."""
    cache, key, hit = _cached("attack_graph", engine, text, candidates, commands, hints)
    if hit:
        return AttackGraph.model_validate(hit)
    prompt = PromptTemplates.ATTACK_GRAPH.format(
        candidates=candidates, commands=commands, technique_hints=hints, begin=begin, end=end, text=text
    )
    graph = run(engine, "attack_graph", AttackGraph, PromptTemplates.ATTACK_GRAPH_SYSTEM, prompt, effort=EFFORT["attack_graph"])
    cache.set(key, graph.model_dump())
    return graph


# ─── Summary ──────────────────────────────────────────────────────────────


def summarize_threat_report(digest: str, engine: Engine) -> str:
    """The briefing, written from the attack graph's digest (graph.digest), not from the whole report."""
    cache, key, hit = _cached("summary", engine, digest)
    if hit:
        return hit
    summary = run(
        engine, "summary", str, PromptTemplates.THREAT_ANALYST_SYSTEM,
        PromptTemplates.THREAT_SUMMARY_COT.format(text=digest), effort=EFFORT["summary"],
    ).strip()
    cache.set(key, summary)
    return summary


# ─── Detections ───────────────────────────────────────────────────────────


def draft_sigma_rules(article_text: str, ocr_text: str, engine: Engine) -> str:
    """Behavior-based Sigma drafts as multi-document YAML."""
    prompt = PromptTemplates.SIGMA_GENERATION_COT.format(
        article_text=article_text, images_ocr_text=ocr_text, today=datetime.now().strftime("%Y/%m/%d"),
        example=FewShotExamples.SIGMA_RULE_EXAMPLE.strip().strip("-").strip(),
    )
    drafts = run(engine, "sigma", SigmaDrafts, PromptTemplates.DETECTION_ENGINEER_SYSTEM, prompt, effort=EFFORT["sigma"])
    rules = [_strip_fences(r) for r in drafts.rules if r.strip()]
    return "\n---\n".join(r for r in rules if r)


def _strip_fences(rule: str) -> str:
    lines = [ln for ln in rule.strip().splitlines() if not ln.strip().startswith("```") and ln.strip() != "---"]
    return "\n".join(lines).strip()


def translate_to_siem(sigma_rules: str, engine: Engine) -> dict:
    cache, key, hit = _cached("siem", engine, sigma_rules)
    if hit:
        return hit
    queries = run(
        engine, "siem", SiemQueries, PromptTemplates.SIEM_SPECIALIST_SYSTEM,
        PromptTemplates.SIEM_CONVERSION_COT.format(sigma_rules=sigma_rules), effort=EFFORT["siem"],
    ).model_dump()
    cache.set(key, queries)
    return queries


def hunting_queries(threat_summary: str, ttps_summary: str, iocs_summary: str, engine: Engine) -> dict:
    cache, key, hit = _cached("hunting", engine, threat_summary, ttps_summary, iocs_summary)
    if hit:
        return hit
    prompt = PromptTemplates.THREAT_HUNTING_GENERATION_COT.format(
        threat_summary=threat_summary[:2000], ttps_summary=ttps_summary[:1500], iocs_summary=iocs_summary[:1500]
    )
    queries = run(engine, "hunting", HuntingQueries, PromptTemplates.THREAT_HUNTING_SYSTEM, prompt, effort=EFFORT["hunting"]).model_dump()
    cache.set(key, queries)
    return queries


def atomic_tests(sigma_rules: str, threat_context: str, engine: Engine) -> list:
    """Lab test scenarios for the drafts. `key_fields` comes back as {field: expected} for the UI."""
    ctx = threat_context[:3000] if threat_context else "No additional threat context available."
    cache, key, hit = _cached("atomic_tests", engine, sigma_rules, ctx)
    if hit:
        return hit
    result = run(
        engine, "atomic_tests", AtomicTests, PromptTemplates.ATOMIC_TEST_ENGINEER_SYSTEM,
        PromptTemplates.ATOMIC_TEST_GENERATION_COT.format(sigma_rules=sigma_rules, threat_context=ctx),
        effort=EFFORT["atomic_tests"],
    )
    tests = []
    for t in result.tests:
        d = t.model_dump()
        pairs = d["expected_detection"]["key_fields"]
        d["expected_detection"]["key_fields"] = {
            (p.split(" ", 1)[0] if " " in p else p): (p.split(" ", 1)[1] if " " in p else "") for p in pairs
        }
        d["real_world_reference"]["atomic_red_team_id"] = d["real_world_reference"]["atomic_red_team_id"] or None
        tests.append(d)
    cache.set(key, tests)
    return tests
