"""
Checking a drafted Sigma rule before anyone sees it.

    result = check_rule(rule_yaml, report_text)
    result.ok, result.errors, result.warnings

1. It is YAML and pySigma parses it, condition included, and converts it (pySigma's test backend).
2. pySigma's own validators: dangling detections, wildcards that should be modifiers, and so on.
3. The log source exists in SigmaHQ, and every field is one SigmaHQ rules use with that log source
   (the field taxonomy is read from the local SigmaHQ corpus, so it follows its updates).
4. ATT&CK tags exist in v20; revoked technique IDs are reported with their successor.
5. Every value a selection matches on is in the report, or is a value SigmaHQ rules commonly use
   ('\\rundll32.exe', ' -enc '). A rule built on values the report never mentions detects the model's
   idea of the attack, not this one. Filters (selections the condition negates) are exempt: what is
   legitimate comes from general knowledge, not from the report.

Errors make a rule fail and are sent back to the model once (modules/ai_engine.write_rules);
warnings are shown with the rule.
"""

import json
import os
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Dict, List, Optional, Tuple

import yaml

from modules import attack
from modules.indicators import refang
from modules.logging_config import get_logger

logger = get_logger("rule_check")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ROOT, "Global_Sigma_Rules")
COMMON_VALUE_RULES = 2  # a value used by at least this many SigmaHQ rules is general knowledge

# pySigma validators that judge the rule's logic. Metadata ones (ids, file names, references) are ours to fill in.
_VALIDATORS = (
    "all_of_them_condition", "control_character", "dangling_condition", "dangling_detection", "double_wildcard",
    "escaped_wildcard", "invalid_modifier_combinations", "number_as_string", "them_condition_with_single_detection",
    "wildcards_instead_of_modifiers",
)
_SEVERE = {"high", "critical"}


@dataclass
class RuleCheck:
    ok: bool
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    doc: Optional[dict] = None  # the parsed rule
    grounded: int = 0  # detection values found in the report or common in SigmaHQ
    values: int = 0


# ─── the SigmaHQ field taxonomy ───────────────────────────────────────────


def _logsource_key(ls: dict) -> Tuple[str, str, str]:
    ls = ls or {}
    return tuple(str(ls.get(k) or "").lower() for k in ("product", "category", "service"))


def _field_name(key: str) -> str:
    return key.split("|")[0]


def _walk_values(node):
    """(field, value) pairs of a detection item: maps, lists of maps, lists of keywords."""
    if isinstance(node, dict):
        for k, v in node.items():
            for item in v if isinstance(v, list) else [v]:
                if isinstance(item, (dict, list)):
                    yield from _walk_values(item)
                else:
                    yield k, item
    elif isinstance(node, list):
        for item in node:
            if isinstance(item, (dict, list)):
                yield from _walk_values(item)
            else:
                yield "", item  # keyword search


@lru_cache(maxsize=1)
def taxonomy() -> dict:
    """{"fields": {logsource: {field: n}}, "values": {value: n}} from the local SigmaHQ corpus, cached."""
    manifest_path = os.path.join(CORPUS, "_manifest.json")
    ref = json.load(open(manifest_path, encoding="utf-8")).get("ref", "") if os.path.exists(manifest_path) else ""
    cache = os.path.join(os.environ.get("SIGMA_INDEX_DIR", os.path.join(ROOT, "data")), "sigma_fields.json")
    if os.path.exists(cache):
        data = json.load(open(cache, encoding="utf-8"))
        if data.get("ref") == ref and data.get("version") == 2:
            return data
    fields: Dict[str, Counter] = defaultdict(Counter)
    values: Counter = Counter()
    for dirpath, _, files in os.walk(CORPUS):
        for name in files:
            if not name.endswith((".yml", ".yaml")):
                continue
            try:
                for doc in yaml.safe_load_all(open(os.path.join(dirpath, name), encoding="utf-8")):
                    if not isinstance(doc, dict) or not isinstance(doc.get("detection"), dict):
                        continue
                    key = "|".join(_logsource_key(doc.get("logsource")))
                    seen = set()
                    for ident, body in doc["detection"].items():
                        if ident == "condition":
                            continue
                        for k, v in _walk_values(body):
                            f = _field_name(k)
                            if f:
                                fields[key][f] += 1
                            norm = _norm_value(v)
                            if norm and norm not in seen:
                                seen.add(norm)
                                values[norm] += 1
            except Exception:
                continue
    data = {
        "ref": ref,
        "fields": {k: dict(v) for k, v in fields.items()},
        "values": {v: n for v, n in values.items() if n >= COMMON_VALUE_RULES},
        "version": 2,
    }
    try:
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        json.dump(data, open(cache, "w", encoding="utf-8"))
    except OSError as e:
        logger.warning(f"Could not cache the Sigma field taxonomy: {e}")
    logger.info(f"Sigma field taxonomy: {len(data['fields'])} log sources")
    return data


def logsource_fields(ls: dict) -> Optional[Dict[str, int]]:
    """Fields SigmaHQ uses with this log source; None when no SigmaHQ rule uses the log source."""
    return taxonomy()["fields"].get("|".join(_logsource_key(ls)))


def _norm_value(v) -> str:
    # In Sigma a doubled backslash is an escaped one: '\\wmic.exe' matches '\wmic.exe'.
    return str(v).strip().strip("*").replace("\\\\", "\\").lower() if v is not None else ""


# ─── grounding ────────────────────────────────────────────────────────────


def _flat(text: str) -> str:
    text = refang(text).translate(str.maketrans({"‘": "'", "’": "'", "“": '"', "”": '"'}))
    return re.sub(r"\s+", " ", text).lower()


def _grounded(field_name: str, value, report: str) -> bool:
    v = _norm_value(value)
    if not v or len(v) < 3:
        return True  # nothing to check ('1', '0x10' are flags, not claims)
    if v in taxonomy()["values"]:
        return True
    # The report writes paths with single backslashes; YAML values may double them. Wildcards split a value.
    pieces = [p.strip().replace("\\\\", "\\") for p in re.split(r"[*?]", v) if len(p.strip()) >= 3]
    flat = _flat(report)
    return all(_flat(p).strip() in flat or _flat(p).strip(" \\/") in flat for p in pieces) if pieces else True


# ─── the check ────────────────────────────────────────────────────────────


def _pysigma(rule_yaml: str) -> Tuple[List[str], List[str]]:
    from sigma.backends.test import TextQueryTestBackend
    from sigma.collection import SigmaCollection
    from sigma.validation import SigmaValidator
    from sigma.validators.core import validators

    errors, warnings = [], []
    try:
        collection = SigmaCollection.from_yaml(rule_yaml, collect_errors=True)
    except Exception as e:
        return [f"pySigma could not read the rule: {e}"], []
    if not collection.rules:
        return ["pySigma found no rule in the text"], []
    rule = collection.rules[0]
    errors += [f"pySigma: {e}" for e in rule.errors]
    if errors:
        return errors, warnings
    try:
        for cond in rule.detection.parsed_condition:
            cond.parse()
    except Exception as e:
        return [f"condition: {e}"], warnings
    for issue in SigmaValidator([validators[v] for v in _VALIDATORS if v in validators]).validate_rule(rule):
        text = f"{issue.description}"
        (errors if issue.severity.name.lower() in _SEVERE else warnings).append(text)
    try:
        TextQueryTestBackend().convert(collection)
    except Exception as e:
        errors.append(f"pySigma cannot convert it: {str(e)[:200]}")
    return errors, warnings


def _negated(condition) -> set:
    """Detection names the condition negates: 'not filter', 'not 1 of filter_*', 'not all of them'."""
    text = " ".join(condition) if isinstance(condition, list) else str(condition or "")
    names = set(re.findall(r"\bnot\s+(?!\d+\s+of\b|all\s+of\b)([\w*]+)", text))
    names |= set(re.findall(r"\bnot\s+(?:\d+|all)\s+of\s+([\w*]+)", text))
    return names


def _is_negated(ident: str, negated: set) -> bool:
    return any(re.fullmatch(n.replace("*", ".*"), ident) for n in negated if n != "them")


def check_rule(rule_yaml: str, report: str) -> RuleCheck:
    try:
        doc = yaml.safe_load(rule_yaml)
    except yaml.YAMLError as e:
        return RuleCheck(ok=False, errors=[f"not valid YAML: {str(e).splitlines()[0]}"])
    if not isinstance(doc, dict) or not isinstance(doc.get("detection"), dict) or not doc.get("logsource"):
        return RuleCheck(ok=False, errors=["a Sigma rule needs title, logsource and detection"])

    errors, warnings = _pysigma(rule_yaml)

    ls = doc.get("logsource") or {}
    known = logsource_fields(ls)
    if known is None:
        errors.append(
            f"log source {dict((k, v) for k, v in ls.items() if v)} is not used by any SigmaHQ rule; use a standard "
            "one (e.g. product: windows, category: process_creation)"
        )

    grounded = total = 0
    negated = _negated(doc["detection"].get("condition"))
    for ident, body in doc["detection"].items():
        if ident == "condition":
            continue
        is_filter = _is_negated(ident, negated)
        for key, value in _walk_values(body):
            name = _field_name(key)
            if known is not None and name and name not in known:
                common = ", ".join(sorted(known, key=lambda f: -known[f])[:12])
                errors.append(f"field '{name}' is not used with this log source in SigmaHQ; known fields: {common}")
                known = {**known, name: 0}  # report each unknown field once
            if is_filter:
                continue
            total += 1
            if _grounded(name, value, report):
                grounded += 1
            else:
                errors.append(f"value {value!r} ({name or 'keyword'}) is not in the report")

    for tag in doc.get("tags") or []:
        tag = str(tag)
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", tag, re.IGNORECASE)
        if m:
            r = attack.resolve(m.group(1))
            if r.id is None:
                errors.append(f"tag {tag}: {r.note}")
            elif r.id != m.group(1).upper():
                warnings.append(f"tag {tag}: {r.note}")
        elif tag.startswith("attack.") and not re.fullmatch(r"attack\.[gs]\d{4}", tag):
            tactic = tag.split(".", 1)[1].replace("_", "-")
            if tactic not in {t["shortname"] for t in attack.tactics()}:
                warnings.append(f"tag {tag} is not an ATT&CK v20 tactic")

    return RuleCheck(ok=not errors, errors=list(dict.fromkeys(errors)), warnings=warnings, doc=doc,
                     grounded=grounded, values=total)
