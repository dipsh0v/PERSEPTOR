"""
Sigma rules written from the attack graph: one call writes rules for the verified steps, a second
fixes the ones that fail their checks (modules/rule_check.py), and only rules that pass are kept.

    written = write_rules(graph, document, engine, source_url)
    written.yaml        # the rules, as multi-document YAML
    written.checks      # what each rule was checked for, rejected ones included

The model sees the steps, not the whole report: what happened, the quote, the commands the attacker
ran and the observables (process, parent, command-line fragments, paths, registry keys). For each
step it also sees the SigmaHQ rule closest to it as an example of SigmaHQ's conventions.
"""

import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List

import yaml

from modules.logging_config import get_logger
from modules.rule_check import RuleCheck, check_rule

logger = get_logger("rule_writer")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ROOT, "Global_Sigma_Rules")
MAX_EXAMPLES = 8
MAX_STEPS = 40


@dataclass
class WrittenRules:
    yaml: str  # the rules that passed, multi-document
    checks: List[dict] = field(default_factory=list)  # [{title, steps, ok, errors, warnings, grounded, values, fixed}]


# ─── prompt pieces ────────────────────────────────────────────────────────


def _steps_text(steps) -> str:
    lines = []
    for s in steps[:MAX_STEPS]:
        techs = ", ".join(t["id"] for t in s.techniques) or "none"
        lines.append(f"Step {s.order} [{s.tactic}, {s.platform}] {s.behavior}")
        lines.append(f"  techniques: {techs}")
        lines.append(f"  report: \"{s.evidence}\"")
        for c in s.commands[:6]:
            lines.append(f"  command: {c}")
        for o in s.observables[:12]:
            lines.append(f"  {o['field']}: {o['value']}")
    return "\n".join(lines)


def _example_rules(steps) -> str:
    """For each step, the SigmaHQ rule for its techniques whose detection values share most with the step."""
    from modules.sigma_matcher import get_corpus

    corpus = get_corpus(CORPUS)
    if corpus is None:
        return "(SigmaHQ corpus not available)"
    picked: List[int] = []
    for s in steps:
        words = set(re.findall(r"[a-z0-9_.\-\\]{3,}", " ".join(
            s.commands + [o["value"] for o in s.observables] + [s.evidence]).lower()))
        best, best_score = None, 0.0
        for t in s.techniques:
            for i in corpus.by_technique.get(t["id"], [])[:300]:
                r = corpus.rules[i]
                score = len(words & r.vtokens) + (0.5 if t["id"] in r.techniques else 0)
                if score > best_score and i not in picked:
                    best, best_score = i, score
        if best is not None and best_score >= 1:
            picked.append(best)
        if len(picked) >= MAX_EXAMPLES:
            break
    out = []
    for i in picked:
        r = corpus.rules[i]
        try:
            doc = next(yaml.safe_load_all(open(os.path.join(CORPUS, r.path), encoding="utf-8")))
        except Exception:
            continue
        keep = {k: doc[k] for k in ("title", "logsource", "detection", "falsepositives", "level", "tags") if k in doc}
        out.append(f"# {r.path}\n" + yaml.safe_dump(keep, sort_keys=False, allow_unicode=True).strip())
    return "\n---\n".join(out) if out else "(no close SigmaHQ rule)"


# ─── finishing a rule ─────────────────────────────────────────────────────


def _strip_fences(text: str) -> str:
    return "\n".join(ln for ln in text.strip().splitlines() if not ln.strip().startswith("```")).strip().strip("-").strip()


def _finish(doc: dict, steps_by_order: Dict[int, object], step_ids: List[int], source_url: str) -> str:
    """Metadata PERSEPTOR owns: id, status, author, date, reference, and the steps' ATT&CK tags."""
    out = {"title": doc.get("title") or "Untitled rule", "id": str(uuid.uuid4()), "status": "experimental"}
    out["description"] = doc.get("description") or ""
    if source_url and source_url.startswith("http"):
        out["references"] = [source_url]
    out["author"] = "PERSEPTOR"
    out["date"] = datetime.now().strftime("%Y-%m-%d")
    tags = [str(t).lower() for t in doc.get("tags") or []]
    for n in step_ids:
        s = steps_by_order.get(n)
        for t in getattr(s, "techniques", []):
            for tag in (f"attack.{t['tactic']}", f"attack.{t['id'].lower()}"):
                if tag not in tags:
                    tags.append(tag)
    out["tags"] = tags
    for k in ("logsource", "detection", "falsepositives", "level"):
        if k in doc:
            out[k] = doc[k]
    return yaml.safe_dump(out, sort_keys=False, allow_unicode=True, width=200).strip()


# ─── writing ──────────────────────────────────────────────────────────────


def write_rules(graph, document, engine, source_url: str = "") -> WrittenRules:
    from modules.ai_engine import fix_rules, rules_for_steps

    steps = [s for s in graph.steps if s.verified and (s.commands or s.observables)]
    if not steps:
        return WrittenRules(yaml="", checks=[])
    report = document.text
    drafts = rules_for_steps(_steps_text(steps), _example_rules(steps), engine)

    by_order = {s.order: s for s in steps}
    results: List[dict] = []
    failed = []
    for d in drafts.rules:
        text = _strip_fences(d.rule_yaml)
        check = check_rule(text, report)
        entry = {"steps": d.steps, "yaml": text, "check": check, "fixed": False}
        results.append(entry)
        if not check.ok:
            failed.append(entry)

    if failed:
        fixes = fix_rules(
            "\n\n".join(
                f"RULE {n}\n{e['yaml']}\nPROBLEMS:\n" + "\n".join(f"- {x}" for x in e["check"].errors)
                for n, e in enumerate(failed, start=1)
            ),
            _steps_text([by_order[s] for e in failed for s in e["steps"] if s in by_order]),
            engine,
        )
        for e, fixed in zip(failed, fixes.rules):
            text = _strip_fences(fixed.rule_yaml)
            check = check_rule(text, report)
            e.update(yaml=text, check=check, fixed=True)

    kept, checks = [], []
    for e in results:
        c: RuleCheck = e["check"]
        title = (c.doc or {}).get("title") or "Untitled rule"
        checks.append({
            "title": title, "steps": e["steps"], "ok": c.ok, "errors": c.errors, "warnings": c.warnings,
            "grounded": c.grounded, "values": c.values, "fixed": e["fixed"],
        })
        if c.ok and c.doc:
            kept.append(_finish(c.doc, by_order, e["steps"], source_url))
    logger.info(
        f"Rules: {len(kept)} of {len(results)} passed their checks "
        f"({sum(1 for e in results if e['fixed'])} sent back once)"
    )
    return WrittenRules(yaml="\n---\n".join(kept), checks=checks)
