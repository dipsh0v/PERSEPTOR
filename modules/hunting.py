"""
Threat-hunting rules for a report, as Sigma, converted to every SIEM like the detection rules.

    hunts = hunt(attack_graph, report_text, detections_yaml, engine, source_url)
    hunts["hypothesis"]   # what the hunt assumes
    hunts["rules"]        # [{title, source, path, yaml, steps, finds_steps, clean, queries, failed}]
    hunts["rejected"]     # model rules that failed their checks, with why

Hunting rules are broader than detections and are expected to return results, so they are not filtered
for false positives. What is measured instead:
- finds_steps: the report's steps whose events the rule fires on (modules/validation/checks.events_for_step);
- clean: how many events of the clean Windows baseline it returns, as an idea of the volume to review.

Two sources:
1. SigmaHQ's rules-threat-hunting rules that fire on the report's steps. No model call; community-reviewed.
2. Rules the model writes from the verified steps, kept only if they pass the same checks as the detection
   rules (modules/rule_check.py): pySigma, SigmaHQ fields, values from the report or common in SigmaHQ.
"""

import glob
import os
import re
from functools import lru_cache
from typing import Dict, List, Tuple


from modules.logging_config import get_logger
from modules.rule_check import check_rule
from modules.rule_writer import _finish, _steps_text, _strip_fences
from modules.siem import PLATFORMS, convert_rule
from modules.sigma_matcher import SIGMAHQ_BLOB
from modules.validation.checks import events_for_step, fp_check
from modules.validation.engine import CompiledRule, compile_rule
from modules.validation.run import _steps

logger = get_logger("hunting")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ROOT, "Global_Sigma_Rules")
HUNTING_TREE = "rules-threat-hunting"
MAX_COMMUNITY = 4
MAX_DETECTIONS_CHARS = 6000


@lru_cache(maxsize=1)
def community_hunts() -> Tuple[Tuple[str, str, CompiledRule], ...]:
    """(path under the corpus, YAML, compiled rule) for every SigmaHQ threat-hunting rule."""
    out = []
    for path in sorted(glob.glob(os.path.join(CORPUS, HUNTING_TREE, "**", "*.yml"), recursive=True)):
        try:
            text = open(path, encoding="utf-8").read()
            out.append((os.path.relpath(path, CORPUS).replace("\\", "/"), text, compile_rule(text)))
        except Exception as e:  # a rule the evaluator cannot read is left out, not fatal
            logger.debug(f"Skipping hunting rule {path}: {e}")
    return tuple(out)


def _step_events(steps) -> List[Tuple[int, dict]]:
    return [(s.order, ev) for s in steps for ev in events_for_step(s, s.platform or "windows")]


def _finds(rule: CompiledRule, step_events: List[Tuple[int, dict]]) -> List[int]:
    return sorted({n for n, ev in step_events if rule.applies(ev) and rule.matches(ev)})


def _entry(title: str, source: str, rule_yaml: str, rule: CompiledRule, step_events, steps: List[int], path: str = "") -> dict:
    fp = fp_check(rule)
    conv = convert_rule(rule_yaml)
    return {
        "title": title, "source": source, "path": path, "link": f"{SIGMAHQ_BLOB}/{path}" if path else "",
        "yaml": rule_yaml, "steps": steps,
        "finds_steps": _finds(rule, step_events),
        "clean": {k: fp[k] for k in ("status", "hits", "events", "reason") if k in fp},
        "queries": {p: conv[p]["query"] for p in PLATFORMS if conv[p]["query"]},
        "failed": {p: conv[p]["error"] for p in PLATFORMS if not conv[p]["query"]},
    }


def _from_sigmahq(step_events) -> List[dict]:
    out = []
    for path, text, rule in community_hunts():
        finds = _finds(rule, step_events)
        if finds:
            out.append(_entry(rule.title, "sigmahq", text, rule, step_events, finds, path))
    out.sort(key=lambda e: (-len(e["finds_steps"]), e["clean"].get("hits", 0)))
    return out[:MAX_COMMUNITY]


def hunt(attack_graph: dict, report_text: str, detections_yaml: str, engine, source_url: str = "") -> dict:
    from modules.ai_engine import hunting_rules

    steps = [s for s in _steps(attack_graph).values() if s.verified and (s.commands or s.observables)]
    if not steps:
        return {"hypothesis": "", "rules": [], "rejected": []}
    step_events = _step_events(steps)
    rules = _from_sigmahq(step_events)

    by_order = {s.order: s for s in steps}
    hypothesis, rejected = "", []
    if engine is not None:
        answer = hunting_rules(_steps_text(steps), (detections_yaml or "(none)")[:MAX_DETECTIONS_CHARS], engine)
        hypothesis = answer.hypothesis.strip()
        for d in answer.rules:
            text = _strip_fences(d.rule_yaml)
            check = check_rule(text, report_text)
            title = ((check.doc or {}).get("title") if isinstance(check.doc, dict) else "") or _first_title(text)
            if not check.ok:
                rejected.append({"title": title, "errors": check.errors[:4]})
                continue
            final = _finish(check.doc, by_order, d.steps, source_url)
            try:
                compiled = compile_rule(final)
            except Exception as e:
                rejected.append({"title": title, "errors": [f"the evaluator cannot read it: {e}"]})
                continue
            rules.append(_entry(title, "perseptor", final, compiled, step_events, sorted(set(d.steps))))
    logger.info(f"Hunting rules: {sum(r['source'] == 'perseptor' for r in rules)} written, "
                f"{sum(r['source'] == 'sigmahq' for r in rules)} from SigmaHQ, {len(rejected)} rejected")
    return {"hypothesis": hypothesis, "rules": rules, "rejected": rejected}


def _first_title(text: str) -> str:
    m = re.search(r"^title:\s*(.+)$", text or "", re.M)
    return m.group(1).strip().strip("'\"") if m else "Untitled hunting rule"


def summary(hunts: Dict) -> str:
    rules = hunts.get("rules") or []
    own = sum(r["source"] == "perseptor" for r in rules)
    return f"{len(rules)} hunting rules ({own} written for this report, {len(rules) - own} from SigmaHQ)"

