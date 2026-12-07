"""
Validating every delivered rule of an analysis, and one round to cut false positives.

    out = validate_rules(rules_yaml, rule_checks, graph_steps, sigma_match, report_text, engine)
    out.rules_yaml      # the rules, with any accepted false-positive fix
    out.results         # per rule: fp, tp, sample, atomics (modules/validation/checks.py)
    out.atomic_tests    # the official Atomic Red Team tests, in the shape the UI shows

A rule that fires on the clean logs goes back to the model once with what it fired on and is asked
for a filter. The new version replaces it only if it passes the rule checks again, fires on fewer
clean events, and still detects the report's own step when the old one did.
"""

import re
from dataclasses import dataclass, field
from typing import Dict, List

import yaml

from modules.graph import VerifiedStep
from modules.logging_config import get_logger
from modules.rule_check import check_rule
from modules.validation.checks import validate

logger = get_logger("validation.run")


@dataclass
class Validated:
    rules_yaml: str
    results: List[dict] = field(default_factory=list)
    atomic_tests: List[dict] = field(default_factory=list)
    fp_fixed: int = 0


def _steps(attack_graph: dict) -> Dict[int, VerifiedStep]:
    out = {}
    for s in (attack_graph or {}).get("steps") or []:
        out[s["order"]] = VerifiedStep(**{k: v for k, v in s.items() if k in VerifiedStep.__dataclass_fields__})
    return out


def _title(rule_yaml: str) -> str:
    m = re.search(r"^title:\s*(.+)$", rule_yaml, re.M)
    return m.group(1).strip().strip("'\"") if m else ""


def _community(sigma_match: dict) -> Dict[str, str]:
    """Draft title → path of the SigmaHQ rule it overlaps most."""
    out = {}
    for entry in (sigma_match or {}).get("by_rule") or []:
        if entry.get("matches"):
            out[entry["draft_title"]] = entry["matches"][0].get("path")
    return out


def _official_tests(rule_yaml: str, result: dict) -> List[dict]:
    """The rule's Atomic Red Team tests in the UI's test shape: those that fire it, else one related test."""
    doc = yaml.safe_load(rule_yaml) or {}
    ls = doc.get("logsource") or {}
    at = result.get("atomics") or {}
    tests = [t for t in at.get("tests", []) if t["fires"]] or at.get("tests", [])[:1]
    out = []
    for t in tests:
        out.append({
            "sigma_rule_title": result.get("title", ""), "test_name": t["name"], "official": True, "fires": t["fires"],
            "description": "Fires this rule when run." if t["fires"] else "A test of the same technique; it does not fire this rule.",
            "mitre_technique": t["technique"], "platforms": [], "privilege_required": "administrator" if t["elevation"] else "user",
            "prerequisites": [],
            "executor": {"type": t["executor"], "steps": [], "command": t["command"], "elevation_required": t["elevation"]},
            "expected_detection": {
                "log_source": " / ".join(str(v) for v in ls.values() if v), "event_ids": [], "key_fields": {},
                "sigma_condition_match": "fires" if t["fires"] else "does not fire",
            },
            "cleanup": {"command": t["cleanup"], "description": ""},
            "real_world_reference": {"threat_actors": [], "malware_families": [], "atomic_red_team_id": t["guid"],
                                     "mitre_url": f"https://attack.mitre.org/techniques/{t['technique'].replace('.', '/')}/"},
        })
    return out


def validate_rules(rules_yaml: str, rule_checks: List[dict], attack_graph: dict, sigma_match: dict,
                   report_text: str, engine=None) -> Validated:
    rules = [r for r in re.split(r"\n-{3,}\s*\n", rules_yaml or "") if r.strip()]
    steps = _steps(attack_graph)
    step_ids = {c.get("title", ""): c.get("steps") or [] for c in rule_checks or [] if c.get("ok")}
    community = _community(sigma_match)

    def run(rule_yaml: str) -> dict:
        title = _title(rule_yaml)
        own = [steps[n] for n in step_ids.get(title, []) if n in steps]
        return validate(rule_yaml, own, community.get(title))

    results = [run(r) for r in rules]

    noisy = [i for i, v in enumerate(results) if (v.get("fp") or {}).get("status") == "hits"]
    fixed = 0
    if noisy and engine is not None:
        fixed = _fix_false_positives(rules, results, noisy, run, report_text, engine)

    atomic_tests = [t for r, v in zip(rules, results) if "error" not in v for t in _official_tests(r, v)]
    for r, v in zip(rules, results):
        v["title"] = v.get("title") or _title(r)
    return Validated(rules_yaml="\n---\n".join(rules), results=results, atomic_tests=atomic_tests, fp_fixed=fixed)


def _fix_false_positives(rules: List[str], results: List[dict], noisy: List[int], run, report_text: str, engine) -> int:
    from modules.ai_engine import fix_false_positives

    from modules.rule_check import logsource_fields

    def fields(rule_yaml: str) -> str:
        known = logsource_fields((yaml.safe_load(rule_yaml) or {}).get("logsource") or {}) or {}
        return ", ".join(sorted(known, key=lambda f: -known[f])[:25])

    problems = "\n\n".join(
        f"RULE {n}\n{rules[i]}\nFIELDS THIS LOG SOURCE HAS (use only these in a filter): {fields(rules[i])}\n"
        f"FIRED ON {results[i]['fp']['hits']} OF {results[i]['fp']['events']} CLEAN EVENTS, e.g.:\n"
        + "\n".join(f"- {e}" for e in results[i]["fp"]["examples"])
        for n, i in enumerate(noisy, start=1)
    )
    try:
        answer = fix_false_positives(problems, engine)
    except Exception as e:
        logger.warning(f"False-positive fix round failed: {e}")
        return 0
    accepted = 0
    answered = set()
    for fix in answer.rules:
        if not 1 <= fix.number <= len(noisy):
            continue
        i = noisy[fix.number - 1]
        answered.add(i)
        candidate = "\n".join(ln for ln in fix.rule_yaml.strip().splitlines() if not ln.strip().startswith("```"))
        check = check_rule(candidate, report_text)
        if not check.ok:
            results[i]["fp_fix_rejected"] = "the filtered version failed the rule checks: " + "; ".join(check.errors[:3])
            continue
        # Keep PERSEPTOR's metadata (id, author, references) from the delivered rule.
        old, new = yaml.safe_load(rules[i]), check.doc
        merged = {**old, "detection": new["detection"], "falsepositives": new.get("falsepositives", old.get("falsepositives"))}
        candidate = yaml.safe_dump(merged, sort_keys=False, allow_unicode=True, width=200).strip()
        result = run(candidate)
        before, after = results[i], result
        fewer = (after.get("fp") or {}).get("hits", 0) < before["fp"]["hits"]
        still_detects = (before.get("tp") or {}).get("status") != "detects" or (after.get("tp") or {}).get("status") == "detects"
        if fewer and still_detects:
            after["fp_fixed_from"] = before["fp"]["hits"]
            rules[i], results[i] = candidate, after
            accepted += 1
        elif not fewer:
            results[i]["fp_fix_rejected"] = f"the filtered version fired on {(after.get('fp') or {}).get('hits', 0)} clean events, not fewer"
        else:
            results[i]["fp_fix_rejected"] = "the filtered version no longer detects the report's step"
    for i in noisy:
        if i not in answered:
            results[i]["fp_fix_rejected"] = "the model returned no filtered version"
    logger.info(f"False-positive fixes accepted: {accepted} of {len(noisy)}")
    return accepted


def summary(results: List[dict]) -> dict:
    count = lambda check, status: sum(1 for v in results if (v.get(check) or {}).get("status") == status)  # noqa: E731
    return {
        "rules": len(results),
        "fp_clean": count("fp", "clean"), "fp_hits": count("fp", "hits"),
        "tp_detects": count("tp", "detects"), "tp_not_confirmed": count("tp", "misses"),
        "sample_detects": count("sample", "detects"), "sample_misses": count("sample", "misses"),
        "atomics_firing": count("atomics", "fires"),
    }
