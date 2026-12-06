"""
Model steps of an analysis. Each takes the run's Engine and returns typed output or raises LLMError.

Output formats come from modules/llm/schemas.py (validated, provider-constrained where possible);
the prompts describe the task only. Results are cached in memory per full input and model.
"""


from modules.llm import Engine, run
from modules.llm.schemas import AttackGraph, FixedRules, HuntingQueries, RuleDrafts, SiemQueries
from modules.logging_config import get_logger
from modules.pipeline.cache import ResponseCache, get_cache
from modules.prompts.templates import PromptTemplates

logger = get_logger("ai_engine")

# Increment when prompts or schemas change so cached results are not reused.
PROMPT_VERSION = "v5.0"

# How hard the model thinks per step. Reading and reformatting need little; writing detections more.
EFFORT = {
    "summary": "low",
    "attack_graph": "medium",
    "sigma": "medium",
    "siem": "low",
    "hunting": "low",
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


def rules_for_steps(steps: str, examples: str, engine: Engine) -> RuleDrafts:
    """Sigma rules for the attack graph's verified steps (modules/rule_writer.py checks and fixes them)."""
    prompt = PromptTemplates.RULE_WRITING.format(steps=steps, examples=examples)
    return run(engine, "sigma", RuleDrafts, PromptTemplates.DETECTION_ENGINEER_SYSTEM, prompt, effort=EFFORT["sigma"])


def fix_rules(problems: str, steps: str, engine: Engine) -> FixedRules:
    """One pass over the rules that failed their checks, with what failed."""
    prompt = PromptTemplates.RULE_FIXING.format(problems=problems, steps=steps)
    return run(engine, "sigma_fix", FixedRules, PromptTemplates.DETECTION_ENGINEER_SYSTEM, prompt, effort=EFFORT["sigma"])


def fix_false_positives(problems: str, engine: Engine) -> FixedRules:
    """One pass over rules that fired on clean logs, with the events they fired on."""
    prompt = PromptTemplates.RULE_FP_FIX.format(problems=problems)
    return run(engine, "sigma_fp", FixedRules, PromptTemplates.DETECTION_ENGINEER_SYSTEM, prompt, effort=EFFORT["sigma"])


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

