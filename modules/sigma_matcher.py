"""
PERSEPTOR — Sigma match engine.

Answers two questions for every analysis, against the local SigmaHQ corpus:

1. For each drafted rule: does the community already have a rule with the same
   detection logic? Matching compares the rules' detection blocks, not the report
   text: every selection is broken into (field family, value) atoms, atoms are
   weighted by how rare they are across the corpus (``mshta.exe`` matters, ``.exe``
   does not), and the overlap is measured in both directions. ATT&CK tags, log
   source and title/description text refine the score. Each match explains itself
   (the shared conditions) and lists what the upstream rule would add to the draft
   (filters, extra values, false-positive notes).

2. For each technique in the report: which community rules could be deployed for
   it today, ranked by technique fit, rule maturity and overlap with the report's
   indicators. These fill the gaps the drafts leave.

The corpus index is built once per process and cached on disk next to the
database, keyed by the corpus manifest, so restarts are fast.
"""

from __future__ import annotations

import math
import os
import pickle
import re
import threading
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

import yaml

from modules.logging_config import get_logger

logger = get_logger("sigma_matcher")

try:
    from yaml import CSafeLoader as _Loader
except ImportError:  # pragma: no cover
    from yaml import SafeLoader as _Loader

SIGMAHQ_BLOB = os.environ.get("SIGMAHQ_BASE_URL", "https://github.com/SigmaHQ/sigma/blob/master")
ENGINE_VERSION = "perseptor-sigma-match/2"
_INDEX_FORMAT = 3

# ─── Field normalization ──────────────────────────────────────────────────

# Different log sources name the same thing differently; compare by family.
_FIELD_FAMILY = {
    "image": "process", "newprocessname": "process", "originalfilename": "process", "processname": "process",
    "process.executable": "process", "process.name": "process", "description": "process_desc", "product": "process_desc",
    "company": "process_desc",
    "parentimage": "parent", "parentprocessname": "parent", "process.parent.executable": "parent",
    "commandline": "cmdline", "processcommandline": "cmdline", "process.command_line": "cmdline",
    "parentcommandline": "parent_cmdline",
    "targetfilename": "file", "filename": "file", "sourcefilename": "file", "file.path": "file", "objectname": "file",
    "imageloaded": "module", "sourceimage": "source_process", "targetimage": "target_process",
    "targetobject": "registry", "details": "registry_value", "newname": "registry",
    "queryname": "dns", "query": "dns", "destinationhostname": "host", "cs-host": "host", "r-dns": "host",
    "c-uri": "url", "cs-uri": "url", "url": "url", "c-uri-query": "url", "c-useragent": "useragent",
    "destinationip": "ip", "dst_ip": "ip", "sourceip": "src_ip", "src_ip": "src_ip",
    "destinationport": "port", "dst_port": "port",
    "scriptblocktext": "script", "payload": "script", "hostapplication": "script_host", "contextinfo": "script_host",
    "hashes": "hash", "sha256": "hash", "sha1": "hash", "md5": "hash", "imphash": "hash",
    "pipename": "pipe", "servicename": "service", "imagepath": "service_path", "servicefilename": "service_path",
    "eventid": "eventid", "logontype": "logontype", "user": "user", "targetusername": "user", "subjectusername": "user",
    "grantedaccess": "access", "calltrace": "calltrace",
}
# Values that carry almost no signal on their own.
_TRIVIAL = {"", "*", "\\", "/", ".exe", ".dll", "exe", "dll", "true", "false", "-", "0", "1", "null", "none"}

_MOD_WORDS = {"contains": "contains", "endswith": "ends with", "startswith": "starts with", "re": "matches", "cidr": "in"}


def _family(field_name: str) -> str:
    f = field_name.strip().lower()
    return _FIELD_FAMILY.get(f, f)


def _norm_value(v) -> List[str]:
    """One Sigma value → one or more comparable tokens."""
    if v is None:
        return []
    if isinstance(v, bool):
        return [str(v).lower()]
    if isinstance(v, (int, float)):
        return [str(v)]
    s = str(v).strip().lower().replace("/", "\\")
    s = s.strip("*").strip()
    if s in _TRIVIAL or len(s) < 2:
        return []
    out = [s]
    if "\\" in s:
        base = s.rstrip("\\").rsplit("\\", 1)[-1].strip("*")
        if base and base != s and base not in _TRIVIAL and len(base) > 2:
            out.append(base)
    return out


@dataclass
class Atom:
    family: str
    value: str
    shown: str  # human-readable condition, e.g. "Image ends with \\mshta.exe"


@dataclass
class ParsedRule:
    key: str
    title: str
    description: str = ""
    level: str = ""
    status: str = ""
    path: str = ""
    category: str = ""
    product: str = ""
    service: str = ""
    techniques: Set[str] = field(default_factory=set)
    tactics: Set[str] = field(default_factory=set)
    pos: Dict[str, Atom] = field(default_factory=dict)  # "family=value" → atom
    neg: Dict[str, Atom] = field(default_factory=dict)  # atoms in filters
    values: Set[str] = field(default_factory=set)  # value-only view of pos
    vtokens: Set[str] = field(default_factory=set)  # words inside the detection values (for evidence matching)
    text: Counter = field(default_factory=Counter)
    falsepositives: List[str] = field(default_factory=list)
    cves: Set[str] = field(default_factory=set)
    modified: str = ""


_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_.\-]{2,}")
_CVE_RE = re.compile(r"cve-\d{4}-\d{4,7}", re.IGNORECASE)
_STOP = {
    "the", "and", "for", "with", "from", "that", "this", "via", "use", "used", "using", "detects", "detect", "detection",
    "possible", "potential", "suspicious", "activity", "windows", "process", "file", "files", "rule", "rules", "when",
    "which", "are", "has", "can", "may", "been", "into", "such", "other", "attempt", "attempts", "based", "related",
}


def _text_tokens(*parts: str) -> Counter:
    c: Counter = Counter()
    for p in parts:
        for t in _TOKEN_RE.findall((p or "").lower()):
            if t not in _STOP:
                c[t] += 1
    return c


def _iter_selections(detection: dict):
    """Yield (selection_name, is_filter, field_map) for every selection in a detection block."""
    if not isinstance(detection, dict):
        return
    condition = str(detection.get("condition", "")).lower()
    for name, body in detection.items():
        if name in ("condition", "timeframe", "fields"):
            continue
        lname = str(name).lower()
        is_filter = lname.startswith("filter") or f"not {lname}" in condition or f"not 1 of {lname}" in condition
        maps = body if isinstance(body, list) else [body]
        for m in maps:
            if isinstance(m, dict):
                yield lname, is_filter, m
            elif isinstance(m, (str, int)):
                yield lname, is_filter, {"keywords": m}


def parse_rule(doc: dict, key: str, path: str = "") -> Optional[ParsedRule]:
    if not isinstance(doc, dict) or not doc.get("title"):
        return None
    ls = doc.get("logsource") or {}
    tags = [str(t).lower() for t in (doc.get("tags") or [])]
    r = ParsedRule(
        key=key,
        title=str(doc.get("title")),
        description=str(doc.get("description") or ""),
        level=str(doc.get("level") or ""),
        status=str(doc.get("status") or ""),
        path=path,
        category=str(ls.get("category") or "").lower(),
        product=str(ls.get("product") or "").lower(),
        service=str(ls.get("service") or "").lower(),
        falsepositives=[str(f) for f in (doc.get("falsepositives") or []) if f],
        modified=str(doc.get("modified") or doc.get("date") or ""),
    )
    for t in tags:
        if t.startswith("cve."):
            r.cves.add("CVE-" + t[4:].upper())
        if not t.startswith("attack."):
            continue
        tail = t[7:]
        if re.match(r"t\d{4}", tail):
            r.techniques.add(tail.upper())
        else:
            r.tactics.add(tail.replace("-", "_"))
    for _, is_filter, fmap in _iter_selections(doc.get("detection") or {}):
        for raw_field, raw_values in fmap.items():
            parts = str(raw_field).split("|")
            fam = _family(parts[0])
            mod = next((p for p in parts[1:] if p in _MOD_WORDS), "")
            vals = raw_values if isinstance(raw_values, list) else [raw_values]
            for v in vals:
                for tok in _norm_value(v):
                    k = f"{fam}={tok}"
                    shown = f"{parts[0]} {_MOD_WORDS.get(mod, 'is')} {v}"
                    target = r.neg if is_filter else r.pos
                    if k not in target:
                        target[k] = Atom(fam, tok, shown)
    r.values = {a.value for a in r.pos.values()}
    r.vtokens = set(_text_tokens(*r.values))
    r.text = _text_tokens(r.title, r.description)
    r.cves |= {m.upper() for m in _CVE_RE.findall(f"{r.title} {r.description}")}
    return r


# ─── Corpus index ─────────────────────────────────────────────────────────


class SigmaCorpus:
    def __init__(self, rules: List[ParsedRule], manifest: dict):
        self.rules = rules
        self.manifest = manifest
        n = len(rules)
        atom_df: Counter = Counter()
        value_df: Counter = Counter()
        text_df: Counter = Counter()
        vtoken_df: Counter = Counter()
        self.by_atom: Dict[str, List[int]] = defaultdict(list)
        self.by_value: Dict[str, List[int]] = defaultdict(list)
        self.by_technique: Dict[str, List[int]] = defaultdict(list)
        self.by_cve: Dict[str, List[int]] = defaultdict(list)
        for i, r in enumerate(rules):
            for t in r.vtokens:
                vtoken_df[t] += 1
            for cve in r.cves:
                self.by_cve[cve].append(i)
            for k in r.pos:
                atom_df[k] += 1
                self.by_atom[k].append(i)
            for v in r.values:
                value_df[v] += 1
                self.by_value[v].append(i)
            for t in r.text:
                text_df[t] += 1
            for t in r.techniques:
                self.by_technique[t].append(i)
                if "." in t:
                    self.by_technique[t.split(".")[0]].append(i)
        self.atom_idf = {k: math.log((n + 1) / (df + 1)) + 1 for k, df in atom_df.items()}
        self.value_idf = {k: math.log((n + 1) / (df + 1)) + 1 for k, df in value_df.items()}
        self.text_idf = {k: math.log((n + 1) / (df + 1)) + 1 for k, df in text_df.items()}
        self.vtoken_idf = {k: math.log((n + 1) / (df + 1)) + 1 for k, df in vtoken_df.items()}
        self.max_idf = math.log(n + 1) + 1

    def aidf(self, k: str) -> float:
        return self.atom_idf.get(k, self.max_idf)

    def vidf(self, v: str) -> float:
        return self.value_idf.get(v, self.max_idf)


def _load_corpus(root: str) -> List[ParsedRule]:
    rules: List[ParsedRule] = []
    for dirpath, _, files in os.walk(root):
        for fn in files:
            if not fn.endswith((".yml", ".yaml")):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace("\\", "/")
            try:
                with open(full, "r", encoding="utf-8", errors="ignore") as f:
                    docs = list(yaml.load_all(f, Loader=_Loader))
            except Exception:
                continue
            base: dict = {}
            for j, doc in enumerate(docs):
                if not isinstance(doc, dict):
                    continue
                # Multi-document rules: later docs extend the first.
                merged = {**base, **doc} if base else doc
                if j == 0:
                    base = doc
                pr = parse_rule(merged, key=f"{rel}#{j}" if j else rel, path=rel)
                if pr and pr.pos:
                    rules.append(pr)
    return rules


_lock = threading.Lock()
_corpus: Optional[SigmaCorpus] = None
_corpus_root: Optional[str] = None


def _cache_path(root: str) -> str:
    if os.environ.get("SIGMA_INDEX_PATH"):
        return os.environ["SIGMA_INDEX_PATH"]
    data_dir = os.environ.get("DATABASE_PATH", "./data/perseptor.db")
    return os.path.join(os.path.dirname(os.path.abspath(data_dir)) or ".", "sigma_index.pickle")


def get_corpus(root: str) -> Optional[SigmaCorpus]:
    """Load (or build and cache) the corpus index for `root`."""
    global _corpus, _corpus_root
    with _lock:
        if _corpus is not None and _corpus_root == root:
            return _corpus
        if not os.path.isdir(root):
            logger.warning(f"Sigma corpus not found at {root}")
            return None
        manifest = {}
        mpath = os.path.join(root, "_manifest.json")
        if os.path.exists(mpath):
            import json

            with open(mpath, "r", encoding="utf-8") as f:
                manifest = json.load(f)
        stamp = (_INDEX_FORMAT, manifest.get("updated_at"), manifest.get("total_rules"))
        cache = _cache_path(root)
        if os.path.exists(cache):
            try:
                with open(cache, "rb") as f:
                    saved_stamp, saved = pickle.load(f)
                if saved_stamp == stamp:
                    _corpus, _corpus_root = saved, root
                    logger.info(f"Sigma index loaded from cache ({len(saved.rules)} rules)")
                    return _corpus
            except Exception as e:
                logger.warning(f"Ignoring unreadable Sigma index cache: {e}")
        rules = _load_corpus(root)
        _corpus, _corpus_root = SigmaCorpus(rules, manifest), root
        try:
            os.makedirs(os.path.dirname(cache), exist_ok=True)
            with open(cache, "wb") as f:
                pickle.dump((stamp, _corpus), f, protocol=pickle.HIGHEST_PROTOCOL)
        except Exception as e:
            logger.warning(f"Could not write Sigma index cache: {e}")
        logger.info(f"Sigma index built: {len(rules)} rules")
        return _corpus


def warm_up(root: str) -> None:
    """Build the index in the background so the first analysis doesn't pay for it."""
    threading.Thread(target=get_corpus, args=(root,), daemon=True, name="sigma-index").start()


# ─── Scoring ──────────────────────────────────────────────────────────────

_RELATED_CATEGORIES = [
    {"process_creation", "ps_script", "ps_module", "ps_classic_start", "ps_classic_provider_start"},
    {"file_event", "file_access", "file_change", "file_delete", "file_rename"},
    {"registry_set", "registry_add", "registry_event", "registry_delete"},
    {"network_connection", "firewall", "dns_query", "dns", "proxy"},
]
_STATUS_WEIGHT = {"stable": 1.0, "test": 0.85, "experimental": 0.65}
_LEVEL_WEIGHT = {"critical": 1.0, "high": 0.9, "medium": 0.7, "low": 0.5, "informational": 0.3}


def _logsource_score(a: ParsedRule, b: ParsedRule) -> float:
    if a.category and b.category:
        if a.category == b.category:
            return 1.0 if (not a.product or not b.product or a.product == b.product) else 0.7
        if any(a.category in g and b.category in g for g in _RELATED_CATEGORIES):
            return 0.5
        return 0.0
    if a.service and a.service == b.service:
        return 1.0
    if a.product and a.product == b.product:
        return 0.5
    return 0.3


def _attack_score(a: ParsedRule, b: ParsedRule) -> Tuple[float, List[str]]:
    shared = sorted(a.techniques & b.techniques)
    if shared:
        return 1.0, shared
    parents_a = {t.split(".")[0] for t in a.techniques}
    parents_b = {t.split(".")[0] for t in b.techniques}
    shared_parent = sorted(parents_a & parents_b)
    if shared_parent:
        return 0.6, shared_parent
    if a.tactics & b.tactics:
        return 0.2, []
    return 0.0, []


def _text_score(c: SigmaCorpus, a: Counter, b: Counter) -> float:
    if not a or not b:
        return 0.0
    dot = sum(c.text_idf.get(t, c.max_idf) ** 2 for t in set(a) & set(b))
    na = math.sqrt(sum(c.text_idf.get(t, c.max_idf) ** 2 for t in a))
    nb = math.sqrt(sum(c.text_idf.get(t, c.max_idf) ** 2 for t in b))
    return dot / (na * nb) if na and nb else 0.0


_INDICATOR_RE = re.compile(
    r"^(?:[\w\-. ]+\.(?:exe|dll|sys|ps1|psm1|bat|cmd|vbs|vbe|js|jse|hta|lnk|msi|scr|cpl|ocx|jar|py|sh|elf)"  # tool / file names
    r"|(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|cc|me|co|us|uk|de|su|tk|ml|ga|cf|gq|pw|online|site|live|app|dev|cloud|link|club|ir|kp|in|to|ws|onion)"  # domains
    r"|\d{1,3}(?:\.\d{1,3}){3}"  # IPv4
    r"|[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}"  # hashes
    r"|\\\\\.\\pipe\\[\w\-.]+)$"  # named pipes
)


def _is_indicator(value: str) -> bool:
    """True for values that name a specific artifact (tool, domain, hash…), not a generic fragment."""
    return bool(_INDICATOR_RE.match(value.strip().strip("\\")))


def _verdict(score: float, mode: str = "logic") -> str:
    if mode == "indicator":
        return "indicator"
    if score >= 75:
        return "duplicate"
    if score >= 50:
        return "overlap"
    return "related"


def _enrichment(c: SigmaCorpus, draft: ParsedRule, up: ParsedRule, shared_keys: Set[str]) -> List[dict]:
    """What the upstream rule checks that the draft does not."""
    tips: List[dict] = []
    draft_families = {a.family for a in draft.pos.values()}
    matched_shown = {up.pos[k].shown for k in shared_keys}
    for k, atom in up.neg.items():
        if k not in draft.neg:
            tips.append({"kind": "filter", "text": f"Excludes {atom.shown}", "weight": c.aidf(k)})
    for k, atom in up.pos.items():
        # Skip what already matched (a path and its basename are two atoms of one condition).
        if k in shared_keys or k in draft.pos or atom.shown in matched_shown:
            continue
        if atom.family in draft_families:
            tips.append({"kind": "value", "text": f"Also matches {atom.shown}", "weight": c.aidf(k) * 0.8})
    draft_fps = {f.lower() for f in draft.falsepositives}
    for fp in up.falsepositives:
        if fp.lower() not in draft_fps and fp.lower() not in ("unknown", "unlikely"):
            tips.append({"kind": "falsepositive", "text": f"Known false positive: {fp}", "weight": 0.5})
    tips.sort(key=lambda t: -t["weight"])
    seen: Set[str] = set()
    out = []
    for t in tips:
        if t["text"] in seen:
            continue
        seen.add(t["text"])
        out.append({"kind": t["kind"], "text": t["text"]})
        if len(out) >= 5:
            break
    return out


def _link(rule: ParsedRule) -> str:
    return f"{SIGMAHQ_BLOB}/{rule.path}" if rule.path else ""


def _rule_id(rule: ParsedRule) -> str:
    return rule.path.rsplit("/", 1)[-1].rsplit(".", 1)[0] if rule.path else rule.key


def _summary(rule: ParsedRule) -> dict:
    return {
        "id": _rule_id(rule),
        "title": rule.title,
        "description": rule.description[:400],
        "level": rule.level,
        "status": rule.status,
        "path": rule.path,
        "github_link": _link(rule),
        "logsource": {"category": rule.category, "product": rule.product, "service": rule.service},
        "techniques": sorted(rule.techniques),
    }


_TARGET_FAMILIES = ("process", "parent", "module", "source_process", "target_process")


def _targets_differ(a: ParsedRule, b: ParsedRule) -> bool:
    """True when both rules pin the process/module they watch and share none of them."""
    for fam in _TARGET_FAMILIES:
        va = {x.value for x in a.pos.values() if x.family == fam}
        vb = {x.value for x in b.pos.values() if x.family == fam}
        if va and vb and not (va & vb):
            return True
    return False


def score_pair(c: SigmaCorpus, draft: ParsedRule, up: ParsedRule) -> Optional[dict]:
    """Similarity of a drafted rule to one corpus rule, with the evidence."""
    shared_keys = set(draft.pos) & set(up.pos)
    w_shared = sum(c.aidf(k) for k in shared_keys)
    w_draft = sum(c.aidf(k) for k in draft.pos) or 1.0
    w_up = sum(c.aidf(k) for k in up.pos) or 1.0
    containment = w_shared / w_draft  # how much of the draft upstream already checks
    coverage = w_shared / w_up  # how much of upstream the draft reproduces

    # Value-level overlap regardless of field: catches Image vs OriginalFileName and the like.
    all_shared_values = draft.values & up.values
    shared_values = all_shared_values - {draft.pos[k].value for k in shared_keys}
    if not shared_keys and not shared_values:
        return None
    values = min(1.0, sum(c.vidf(v) for v in all_shared_values) / (sum(c.vidf(v) for v in draft.values) or 1.0))

    detection = 0.6 * containment + 0.4 * coverage
    attack, shared_tech = _attack_score(draft, up)
    logsrc = _logsource_score(draft, up)
    text = _text_score(c, draft.text, up.text)

    weights = {"detection": 0.55, "values": 0.12, "attack": 0.15, "logsource": 0.10, "text": 0.08}
    if not draft.techniques or not up.techniques:
        weights.pop("attack")  # an untagged rule says nothing either way about ATT&CK
    parts = {"detection": detection, "values": values, "attack": attack, "logsource": logsrc, "text": text}
    score = 100 * sum(parts[k] * w for k, w in weights.items()) / sum(weights.values())
    if logsrc == 0.0:
        score *= 0.45  # same strings, different telemetry: rarely the same detection
    if _targets_differ(draft, up):
        score *= 0.55  # both name the binary they watch, and it is not the same one

    # Indicator mode: a draft that lists independent indicators (rubeus.exe, rsocx.exe, …)
    # is not "similar" to a rule that catches one of them, but that rule still detects
    # the indicator. A single rare shared value is strong evidence on its own.
    mode = "logic"
    # Same field family only: a tool name under Image is not the same signal as under TargetFilename.
    indicator_vals = [draft.pos[k].value for k in shared_keys if _is_indicator(draft.pos[k].value)]
    if indicator_vals and logsrc > 0:
        strength = max(c.vidf(v) for v in indicator_vals) / c.max_idf
        if strength >= 0.75:
            indicator = min(72.0, 100 * (0.45 * strength + 0.25 * logsrc + 0.15 * attack + 0.15 * text))
            if indicator > score + 5:
                score, mode = indicator, "indicator"
    # Rarest (most telling) shared conditions first; one line per condition.
    shared_shown: List[str] = []
    for k in sorted(shared_keys, key=lambda k: -c.aidf(k)):
        if up.pos[k].shown not in shared_shown:
            shared_shown.append(up.pos[k].shown)
    shown_values = {draft.pos[k].value for k in shared_keys}
    for v in sorted(shared_values, key=lambda v: -c.vidf(v)):
        if not any(v in s.lower() or s.lower().endswith(v) for s in shared_shown) and not any(v.endswith(x) for x in shown_values):
            shared_shown.append(f"{v} (in a different field)")
    return {
        **_summary(up),
        "score": round(min(100.0, score), 1),
        "verdict": _verdict(score, mode),
        "why": {
            "shared_conditions": shared_shown[:6],
            "shared_techniques": shared_tech,
            "same_logsource": logsrc >= 0.7,
            "breakdown": {
                "detection": round(100 * detection, 1),
                "values": round(100 * values, 1),
                "attack": round(100 * attack, 1),
                "logsource": round(100 * logsrc, 1),
                "text": round(100 * text, 1),
            },
        },
        "enrich": _enrichment(c, draft, up, shared_keys),
    }


def _candidates(c: SigmaCorpus, draft: ParsedRule, limit: int = 250) -> List[int]:
    weight: Dict[int, float] = defaultdict(float)
    for k in draft.pos:
        idf = c.aidf(k)
        for i in c.by_atom.get(k, ()):
            weight[i] += idf
    for v in draft.values:
        idf = c.vidf(v) * 0.5
        for i in c.by_value.get(v, ()):
            weight[i] += idf
    return [i for i, _ in sorted(weight.items(), key=lambda kv: -kv[1])[:limit]]


def match_draft(c: SigmaCorpus, draft: ParsedRule, top: int = 3, min_score: float = 30.0) -> List[dict]:
    scored = [m for m in (score_pair(c, draft, c.rules[i]) for i in _candidates(c, draft)) if m and m["score"] >= min_score]
    scored.sort(key=lambda m: -m["score"])
    out, seen = [], set()
    for m in scored:
        if m["title"] in seen:
            continue
        seen.add(m["title"])
        out.append(m)
        if len(out) >= top:
            break
    return out


_TREE_WEIGHT = {"rules": 1.0, "rules-threat-hunting": 0.75, "rules-dfir": 0.75, "rules-emerging-threats": 0.55, "rules-compliance": 0.5}
_TREE_LABEL = {
    "rules": "core rule",
    "rules-threat-hunting": "threat-hunting rule (broad, expect noise)",
    "rules-dfir": "DFIR rule",
    "rules-emerging-threats": "emerging-threat rule (campaign-specific)",
    "rules-compliance": "compliance rule",
}


@dataclass
class StepContext:
    """What the report says about one technique, used to judge a community rule's fit."""

    text: Counter  # words of the technique name and its evidence sentence
    terms: Dict[str, str]  # distinctive single-word names/artifacts → where they came from
    cves: Set[str]
    ioc_values: Set[str]
    platforms: Set[str]  # products the drafts target (windows, linux, …); empty = unknown
    phrases: Dict[str, str] = field(default_factory=dict)  # multi-word names ("cobalt strike") → where from


_ARTIFACT_RE = re.compile(
    r"[\w\-.]+\.(?:exe|dll|sys|ps1|psm1|bat|cmd|vbs|js|hta|lnk|msi|scr|cpl|jar|py|sh|iso|zip|rar|7z|dat|tmp)\b"  # files
    r"|(?:^|\s)[-/][a-z]{2,}[\w-]*"  # command-line flags (-enc, /create)
    r"|[a-z]:\\[\w\\\-. $]+"  # windows paths
    r"|/(?:usr|etc|tmp|var|opt|bin|dev)/[\w/\-.]+",  # unix paths
    re.IGNORECASE,
)
_NAME_RE = re.compile(r"(?<![.!?]\s)(?<!^)\b([A-Z][a-z]+[A-Z][\w]*|[A-Z]{3,}[a-z]*|[A-Z][a-z]{3,})\b")
_NOT_NAMES = {
    "the", "this", "that", "these", "those", "evidence", "mapped", "multiple", "adversaries", "attackers", "threat", "actor",
    "actors", "report", "group", "campaign", "campaigns", "windows", "microsoft", "mitre", "attack", "used", "using", "observed",
    "described", "notably", "including", "however", "additionally", "after", "before", "during", "when", "where", "while",
    "user", "users", "file", "files", "system", "systems", "data", "network", "server", "servers", "domain", "admin",
    "http", "https", "html", "json", "xml", "api", "cve", "rce", "apt", "ioc", "iocs", "ttp", "ttps", "url", "urls",
    "ransomware", "malware", "backdoor", "loader", "stealer", "wiper", "trojan", "tool", "tools", "implant", "payload",
    "pid", "exe", "dll",
}


def _evidence_terms(text: str) -> Set[str]:
    """Artifacts and proper names from an evidence sentence: tool names, files, flags, paths, acronyms."""
    out: Set[str] = set()
    for m in _ARTIFACT_RE.findall(text or ""):
        for tok in _text_tokens(m.strip()):
            out.add(tok)
    for m in _NAME_RE.findall(text or ""):
        t = m.lower()
        if t not in _NOT_NAMES and len(t) >= 3:
            out.add(t)
    return out


_EXPLOIT_TECHNIQUES = {"T1190", "T1203", "T1210", "T1211", "T1212", "T1068", "T1133", "T1195"}


def _watches(r: ParsedRule, n: int = 3) -> List[str]:
    """The rule's most distinctive conditions, so the user sees what it actually looks for."""
    seen, out = set(), []
    for atom in sorted(r.pos.values(), key=lambda a: -len(a.value)):
        if atom.shown in seen:
            continue
        seen.add(atom.shown)
        out.append(atom.shown)
    return out[:n]


def rules_for_technique(c: SigmaCorpus, technique: str, ctx: StepContext, top: int = 3) -> List[dict]:
    """
    Community rules for `technique`, kept only when the report gives a reason to use them:

    - the rule targets a CVE the report names, or
    - the rule fires on one of the report's indicators, or
    - the rule's detection values contain distinctive words from the step's evidence
      or the report's tools (e.g. rubeus, w3wp.exe), or
    - the rule's title/description describe the same behavior as the evidence.

    A rule that only shares the ATT&CK tag is not suggested.
    """
    technique = technique.upper()
    exact = set(c.by_technique.get(technique, ()))
    parent = set(c.by_technique.get(technique.split(".")[0], ()))
    by_cve = {i for cve in ctx.cves for i in c.by_cve.get(cve, ())}
    ranked = []
    for i in exact | parent | by_cve:
        r = c.rules[i]
        cve_hits = sorted(ctx.cves & r.cves)
        # Report indicators count when this step talks about them, or when they are rare enough
        # to be specific on their own (extracted IoC lists often include svchost.exe and friends).
        ioc_hits = sorted(
            (
                v
                for v in r.values
                if v in ctx.ioc_values
                and _is_indicator(v)
                and c.vidf(v) >= 0.5 * c.max_idf
                and (v in ctx.terms or v.rsplit(".", 1)[0] in ctx.terms or c.vidf(v) >= 0.8 * c.max_idf)
            ),
            key=lambda v: -c.vidf(v),
        )
        # Distinctive shared words: rare across the corpus, so a hit means something.
        term_hits = []
        title_tokens = _text_tokens(r.title)
        for t, source in ctx.terms.items():
            idf = c.vtoken_idf.get(t) if t in r.vtokens else c.text_idf.get(t) if t in title_tokens else None
            if idf and idf >= 0.6 * c.max_idf:
                term_hits.append((idf, t, source))
        if ctx.phrases:
            haystack = " ".join([r.title, r.description, *r.values]).lower()
            for phrase, source in ctx.phrases.items():
                if phrase in haystack:
                    term_hits.append((c.max_idf, phrase, source))
        term_hits.sort(reverse=True)
        relevance = min(1.0, 2 * _text_score(c, ctx.text, r.text))

        if ctx.platforms and r.product and r.product not in ctx.platforms and not (cve_hits or ioc_hits):
            continue  # a linux rule for a windows intrusion, etc.
        if cve_hits:
            evidence = 1.0
        else:
            ioc_strength = max((c.vidf(v) for v in ioc_hits), default=0.0) / c.max_idf
            term_strength = min(1.0, sum(x[0] for x in term_hits) / (1.5 * c.max_idf))
            evidence = max(ioc_strength, term_strength)
        if evidence == 0 and relevance < 0.3:
            continue  # only the tag in common: not a reason to deploy it

        fit = 1.0 if i in exact else 0.8 if i in by_cve else 0.55
        focus = 1.0 / max(1, len(r.techniques)) ** 0.5
        maturity = _STATUS_WEIGHT.get(r.status, 0.6) * 0.6 + _LEVEL_WEIGHT.get(r.level, 0.6) * 0.4
        tree_name = r.path.split("/", 1)[0]
        tree = 1.0 if (cve_hits or ioc_hits) else _TREE_WEIGHT.get(tree_name, 0.8)
        score = 100 * tree * (0.25 * fit + 0.10 * focus + 0.10 * maturity + 0.40 * evidence + 0.15 * relevance)
        if evidence == 0 and score < 55:
            continue  # wording alone has to be a strong match to count

        matches = [f"Targets {x}, which this report names" for x in cve_hits]
        matches += [f"Fires on {x}, an indicator from this report" for x in ioc_hits[:3]]
        shown = {x.lower() for x in ioc_hits}
        for _, t, src in term_hits:
            if t not in shown and len(matches) < 5:
                shown.add(t)
                matches.append(f"Looks for {t}, {src}")
        if relevance >= 0.3:
            matches.append("Describes the same behavior as this step")
        tag = technique if i in exact else technique.split(".")[0] + " (parent technique)" if i in parent else "no ATT&CK tag for this step"
        logsrc = " · ".join(x for x in (r.category or r.service, r.product) if x) or "any log source"
        evidence_block = {
            "matches_report": matches,
            "watches": _watches(r),
            "needs": logsrc,
            "tagged": tag,
            "focus": "only tags this technique" if len(r.techniques) <= 1 else f"tags {len(r.techniques)} techniques",
            "maturity": " · ".join(x for x in (r.status, r.level, f"updated {r.modified}" if r.modified else "") if x),
            "kind": _TREE_LABEL.get(tree_name, tree_name),
            "falsepositives": [f for f in r.falsepositives if f.lower() not in ("unknown", "unlikely")][:2],
        }
        why = [f"tagged {tag}"] + matches[:2] + ([f"status {r.status}"] if r.status else [])
        ranked.append({**_summary(r), "score": round(score, 1), "why": why, "evidence": evidence_block})
    ranked.sort(key=lambda m: -m["score"])
    return [m for m in ranked if m["score"] >= 45][:top]


# ─── Report-level entry point ─────────────────────────────────────────────


def _parse_drafts(drafts_yaml: str) -> List[ParsedRule]:
    out: List[ParsedRule] = []
    if not drafts_yaml or not drafts_yaml.strip():
        return out
    chunks = re.split(r"\n-{3,}\s*\n", drafts_yaml)
    for n, chunk in enumerate(chunks):
        try:
            for j, doc in enumerate(yaml.load_all(chunk, Loader=_Loader)):
                pr = parse_rule(doc, key=f"draft-{n}-{j}")
                if pr and pr.pos:
                    out.append(pr)
        except Exception:
            continue
    return out


def _ioc_values(iocs: dict) -> Set[str]:
    vals: Set[str] = set()
    for values in (iocs or {}).values():
        if isinstance(values, list):
            for v in values:
                vals.update(_norm_value(str(v).replace("[.]", ".").replace("hxxp", "http")))
    return vals


def match_report(
    root: str,
    drafts_yaml: str,
    techniques: Iterable[dict] = (),
    iocs: Optional[dict] = None,
    context_terms: Iterable[str] = (),
    per_rule: int = 3,
    per_technique: int = 3,
) -> dict:
    """
    Match every drafted rule and every report technique against the corpus.
    `techniques` are dicts with `mitre_id` and optionally `technique_name` and
    `description` (the evidence sentence), as produced by IoC/TTP extraction.
    `context_terms` are report-wide names (tools, malware, actors).
    """
    c = get_corpus(root)
    if c is None:
        return {"engine": ENGINE_VERSION, "corpus": None, "by_rule": [], "by_technique": {}}
    drafts = _parse_drafts(drafts_yaml)
    by_rule = [{"draft_title": d.title, "matches": match_draft(c, d, top=per_rule)} for d in drafts]

    techniques = [t for t in techniques if isinstance(t, dict)]
    ioc_vals = _ioc_values(iocs or {})
    platforms = {d.product for d in drafts if d.product}
    all_text = " ".join(str(t.get("description") or "") for t in techniques)
    report_cves = {m.upper() for m in _CVE_RE.findall(all_text)}
    report_cves |= {str(v).upper() for v in ((iocs or {}).get("cves") or []) if _CVE_RE.fullmatch(str(v))}
    report_terms: Dict[str, str] = {}
    report_phrases: Dict[str, str] = {}
    for name in context_terms or ():
        words = [w for w in re.split(r"[\s/(),]+", str(name).lower()) if w]
        if len(words) > 1:
            report_phrases[" ".join(words)] = "a tool or actor in this report"
        elif words and words[0] not in _NOT_NAMES and len(words[0]) >= 3:
            report_terms.setdefault(words[0], "a tool or actor in this report")

    by_technique: Dict[str, List[dict]] = {}
    for t in techniques:
        tid = str(t.get("mitre_id") or "").upper()
        if not re.match(r"T\d{4}", tid) or tid in by_technique:
            continue
        evidence = str(t.get("description") or "")
        terms = dict(report_terms)
        for tok in _evidence_terms(evidence):
            terms[tok] = "which this step's evidence names"
        step_cves = {m.upper() for m in _CVE_RE.findall(evidence)}
        if not step_cves and tid.split(".")[0] in _EXPLOIT_TECHNIQUES:
            step_cves = report_cves
        ctx = StepContext(
            text=_text_tokens(str(t.get("technique_name") or ""), evidence),
            terms=terms,
            phrases=report_phrases,
            cves=step_cves,
            ioc_values=ioc_vals,
            platforms=platforms,
        )
        found = rules_for_technique(c, tid, ctx, top=per_technique)
        if found:
            by_technique[tid] = found

    ref = (c.manifest.get("ref") or {}).get("ref")
    return {
        "engine": ENGINE_VERSION,
        "corpus": {"rules": len(c.rules), "ref": ref, "updated_at": c.manifest.get("updated_at")},
        "by_rule": by_rule,
        "by_technique": by_technique,
    }


def flatten_matches(result: dict, limit: int = 15) -> List[dict]:
    """Legacy `sigma_matches` list: best match per corpus rule across all drafts."""
    best: Dict[str, dict] = {}
    for entry in result.get("by_rule", []):
        for m in entry["matches"]:
            if m["id"] not in best or m["score"] > best[m["id"]]["combined_score"]:
                best[m["id"]] = {
                    **m,
                    "for_rule": entry["draft_title"],
                    "combined_score": m["score"],
                    "match_ratio": m["score"],
                    "matched_keywords": m["why"]["shared_conditions"],
                    "mitre_matched": m["why"]["shared_techniques"],
                    "tags": [f"attack.{t.lower()}" for t in m["techniques"]],
                }
    return sorted(best.values(), key=lambda m: -m["combined_score"])[:limit]
