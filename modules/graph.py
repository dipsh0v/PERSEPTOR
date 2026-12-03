"""
The attack graph: what the attacker did, step by step, each step tied to a quote from the report.

    result = build_graph(document, engine, source_url)

1. Indicators and command lines are found by pattern (modules/indicators.py, modules/commands.py):
   complete and with offsets.
2. ATT&CK techniques likely for the text are looked up (modules/attack.search) as hints.
3. One model call per chunk of the report returns steps, indicator and command roles, names
   (modules/llm/schemas.AttackGraph). Long reports are split along block boundaries.
4. Everything the model says is checked against the report: each step's quote must be found in
   the text, technique IDs must exist in ATT&CK v20 (revoked ones are replaced), commands, artifacts,
   observables and names must appear in the text. What fails is dropped or marked unverified.

The pipeline's `analysis_data` (indicators, TTPs, names) is derived from the verified graph.
"""

import re
import secrets
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

from modules import attack
from modules.commands import CommandCandidate, find_commands, implied_techniques
from modules.indicators import HASH_KINDS, Indicator, RESULT_FIELDS, find_indicators, grouped, refang
from modules.llm import Engine
from modules.llm.schemas import AttackGraph
from modules.logging_config import get_logger
from modules.reading import Document

logger = get_logger("graph")

CHUNK_CHARS = 120_000  # ~30k tokens: one call for nearly every report, several for books
MAX_CANDIDATES = 400  # per chunk; more would crowd out the report
HINTS = 30


@dataclass
class VerifiedStep:
    order: int
    tactic: str
    behavior: str
    evidence: str
    start: Optional[int]  # where the quote is in the text; None when it was not found
    end: Optional[int]
    techniques: List[dict]  # [{id, name, tactic, note}]
    platform: str
    commands: List[str]
    artifacts: List[str]
    indicators: List[str]
    verified: bool
    observables: List[dict] = field(default_factory=list)  # [{field, value}], each value found in the text
    notes: List[str] = field(default_factory=list)


@dataclass
class GraphResult:
    steps: List[VerifiedStep]
    indicators: List[Indicator]
    names: Dict[str, List[str]]  # actors, malware, tools, campaigns
    context: str
    confidence: str
    stats: dict
    commands: List[CommandCandidate] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "steps": [asdict(s) for s in self.steps],
            "indicators": [
                {"id": i.id, "kind": i.kind, "value": i.value, "role": i.role, "start": i.start, "end": i.end,
                 "defanged": i.defanged, "note": i.note}
                for i in self.indicators
            ],
            "commands": [asdict(c) for c in self.commands],
            "names": self.names,
            "context": self.context,
            "confidence": self.confidence,
            "stats": self.stats,
            "attack_version": attack.version(),
        }

    def analysis_data(self) -> dict:
        """The shape the rest of the pipeline and the UI read."""
        iocs = grouped(self.indicators)
        verified = [s for s in self.steps if s.verified]
        iocs["malicious_commands"] = list(dict.fromkeys(
            [c.text for c in self.commands if c.role == "attacker"] + [c for s in verified for c in s.commands]
        ))
        iocs["process_names"] = list(dict.fromkeys(
            a for s in verified for a in s.artifacts if re.fullmatch(r"[\w\-. ]+\.exe", a, re.IGNORECASE)
        ))
        ttps, seen = [], set()
        for s in verified:
            for t in s.techniques:
                if t["id"] in seen:
                    continue
                seen.add(t["id"])
                ttps.append({
                    "mitre_id": t["id"], "technique_name": t["name"], "tactic": t["tactic"],
                    "description": f"{s.behavior} Evidence: \"{s.evidence}\"",
                    "evidence": s.evidence, "evidence_start": s.start, "evidence_end": s.end,
                })
        return {
            "indicators_of_compromise": iocs,
            "ttps": ttps,
            "tools_or_malware": self.names["malware"] + self.names["tools"],
            "threat_actors": self.names["actors"],
            "campaigns": self.names["campaigns"],
            "confidence_level": self.confidence,
        }


# ─── prompt pieces ────────────────────────────────────────────────────────


def _candidates(indicators: List[Indicator]) -> str:
    if not indicators:
        return "(no candidates were found)"
    return "\n".join(f"{i.id} {i.kind}: {i.raw}" for i in indicators[:MAX_CANDIDATES])


def _commands(commands: List[CommandCandidate]) -> str:
    if not commands:
        return "(no command lines were found)"
    return "\n".join(f"{c.id} [{c.source}] {c.text}" for c in commands)


def _hints(text: str) -> str:
    """Techniques a text search ranks highest across the report's paragraphs."""
    scores: Dict[str, float] = {}
    for para in [p for p in text.split("\n\n") if len(p) > 80]:
        for rank, (tid, _) in enumerate(attack.search(para, k=3)):
            scores[tid] = scores.get(tid, 0) + (3 - rank)
    best = sorted(scores.items(), key=lambda x: -x[1])[:HINTS]
    return "\n".join(f"{tid} {attack.technique(tid)['name']}" for tid, _ in best) or "(none)"


def _markers() -> tuple:
    tag = secrets.token_hex(4)
    return f"<<<REPORT {tag}>>>", f"<<<END OF REPORT {tag}>>>"


# ─── checking the model's graph against the report ────────────────────────


def _locate(doc: Document, quote: str):
    """(start, end) of a quote, allowing "..." between fragments; None if any fragment is missing."""
    parts = [p.strip() for p in re.split(r"\.\.\.|…", quote) if p.strip()]
    if not parts:
        return None
    spans = [doc.locate(p) or doc.locate(refang(p)) for p in parts]
    if any(s is None for s in spans):
        return None
    return spans[0][0], spans[-1][1]


def _in_text(doc: Document, value: str) -> bool:
    return bool(value.strip()) and (doc.locate(value) is not None or doc.locate(refang(value)) is not None)


def _techniques(ids: List[str], step_tactic: str, notes: List[str]) -> List[dict]:
    out = []
    for raw in ids:
        r = attack.resolve(raw)
        if r.note:
            notes.append(r.note)
        if not r.id or any(t["id"] == r.id for t in out):
            continue
        t = attack.technique(r.id)
        out.append({"id": r.id, "name": t["name"], "tactic": attack.tactic_for(r.id, step_tactic), "note": r.note})
    return out


def verify(doc: Document, graph: AttackGraph, indicators: List[Indicator], commands: Optional[List[CommandCandidate]] = None) -> GraphResult:
    commands = commands or []
    by_id = {i.id: i for i in indicators}
    cmd_by_id = {c.id: c for c in commands}
    stats = {"steps": len(graph.steps), "steps_unverified": 0, "techniques_dropped": 0, "techniques_replaced": 0,
             "roles_missing": 0, "extra_indicators": 0, "names_dropped": 0, "observables_dropped": 0,
             "techniques_from_commands": 0}
    for label in graph.commands:
        cmd = cmd_by_id.get(label.id.strip().upper())
        if cmd:
            cmd.role = label.role

    for label in graph.indicators:
        ind = by_id.get(label.id.strip().upper())
        if ind:
            ind.role = label.role
    stats["roles_missing"] = sum(1 for i in indicators if i.role == "unclassified")

    steps: List[VerifiedStep] = []
    for n, s in enumerate(graph.steps, start=1):
        notes: List[str] = []
        span = _locate(doc, s.evidence)
        techniques = _techniques(s.techniques, s.tactic, notes)
        stats["techniques_dropped"] += sum(1 for x in notes if "does not exist" in x or "deprecated" in x or "not an ATT&CK" in x)
        stats["techniques_replaced"] += sum(1 for x in notes if "revoked" in x or "kept as its parent" in x)
        ran = [cmd_by_id[i] for i in (x.strip().upper() for x in s.command_ids) if i in cmd_by_id]
        for cmd in ran:
            cmd.step = cmd.step or n
            if cmd.role in ("unclassified", "unclear"):
                cmd.role = "attacker"  # a step says it ran
        own = [c for c in s.commands if _in_text(doc, c)]
        step_commands = list(dict.fromkeys([c.text for c in ran] + own))
        # A command the report quotes shows some techniques by itself (schtasks, vssadmin delete shadows).
        if span is not None:
            for tid in dict.fromkeys(t for c in step_commands for t in implied_techniques(c)):
                if not any(x["id"] == tid for x in techniques):
                    t = attack.technique(tid)
                    techniques.append({"id": tid, "name": t["name"], "tactic": attack.tactic_for(tid, s.tactic),
                                       "note": "shown by the step's command"})
                    stats["techniques_from_commands"] += 1
        artifacts = [a for a in s.artifacts if _in_text(doc, a)]
        observables = [{"field": o.field, "value": o.value} for o in s.observables if _in_text(doc, o.value)]
        stats["observables_dropped"] += len(s.observables) - len(observables)
        if len(own) < len(s.commands) or len(artifacts) < len(s.artifacts):
            notes.append(f"dropped {len(s.commands) - len(own) + len(s.artifacts) - len(artifacts)} values not in the report")
        if span is None:
            notes.append("evidence quote not found in the report")
            stats["steps_unverified"] += 1
        steps.append(VerifiedStep(
            order=n, tactic=s.tactic, behavior=s.behavior, evidence=s.evidence,
            start=span[0] if span else None, end=span[1] if span else None,
            techniques=techniques, platform=s.platform, commands=step_commands, artifacts=artifacts,
            indicators=[i for i in (x.strip().upper() for x in s.indicators) if i in by_id],
            verified=span is not None, observables=observables, notes=notes,
        ))

    # Indicators the step list relies on but the role list skipped are the attacker's by implication.
    # A hash the model could not place is reported: reports list hashes to be blocked, and the clean
    # hashes they also give (a vendor's original installer) are labeled benign, not unclear.
    used = {i for s in steps if s.verified for i in s.indicators}
    for ind in indicators:
        if ind.role in ("unclassified", "unclear") and ind.id in used:
            ind.role, ind.note = "malicious", "role implied by a verified step"
        elif ind.role in ("unclassified", "unclear") and ind.kind in HASH_KINDS:
            ind.role, ind.note = "malicious", "hash with no stated role; reported"

    # Extra indicators: kept only when both the value and its quote are in the report.
    known = {(i.kind, i.value.lower()) for i in indicators}
    for extra in graph.extra_indicators:
        value = refang(extra.value).strip()
        if extra.kind in ("domain", "md5", "sha1", "sha256"):
            value = value.lower()
        if (extra.kind, value.lower()) in known or not _in_text(doc, extra.value) or _locate(doc, extra.evidence) is None:
            continue
        loc = doc.locate(extra.value) or doc.locate(value) or (0, 0)
        indicators.append(Indicator(
            id=f"X{len(indicators) + 1}", kind=extra.kind, value=value, raw=extra.value, start=loc[0], end=loc[1],
            role="malicious", note="added by the model", mentions=[loc[0]],
        ))
        known.add((extra.kind, value.lower()))
        stats["extra_indicators"] += 1

    names: Dict[str, List[str]] = {"actors": [], "malware": [], "tools": [], "campaigns": []}
    bucket = {"actor": "actors", "malware": "malware", "tool": "tools", "campaign": "campaigns"}
    for item in graph.names:
        name = item.name.strip()
        if not name or not _in_text(doc, name):
            stats["names_dropped"] += 1
            continue
        target = names[bucket[item.kind]]
        if name.lower() not in {x.lower() for x in target}:
            target.append(name)

    stats["commands_attacker"] = sum(1 for c in commands if c.role == "attacker")
    return GraphResult(steps=steps, indicators=indicators, names=names, context=graph.context.strip(),
                       confidence=graph.confidence, stats=stats, commands=commands)


# ─── building ─────────────────────────────────────────────────────────────


def build_graph(doc: Document, engine: Engine, source_url: str = "") -> GraphResult:
    from modules.ai_engine import attack_graph

    indicators = find_indicators(doc.text, source_url)
    commands = find_commands(doc)
    spans = doc.chunks(CHUNK_CHARS)
    parts: List[AttackGraph] = []
    for start, end in spans:
        text = doc.text[start:end]
        local = [i for i in indicators if start <= i.start < end]
        local_cmds = [c for c in commands if start <= c.start < end]
        begin, finish = _markers()
        parts.append(attack_graph(text, _candidates(local), _commands(local_cmds), _hints(text), begin, finish, engine))
    merged = _merge(parts)
    result = verify(doc, merged, indicators, commands)
    result.stats.update({"chunks": len(spans), "candidates": len(indicators), "command_candidates": len(commands)})
    logger.info(
        f"Attack graph: {len(result.steps)} steps ({result.stats['steps_unverified']} unverified), "
        f"{sum(1 for i in result.indicators if i.role in ('malicious', 'attacker_used'))} of {len(indicators)} "
        f"candidate indicators reported, {result.stats['commands_attacker']} of {len(commands)} command lines the "
        f"attacker's, {result.stats['techniques_replaced']} technique IDs replaced, "
        f"{result.stats['techniques_dropped']} dropped"
    )
    return result


def _merge(parts: List[AttackGraph]) -> AttackGraph:
    if len(parts) == 1:
        return parts[0]
    order = {"high": 0, "medium": 1, "low": 2}
    return AttackGraph(
        steps=[s for p in parts for s in p.steps],
        indicators=[i for p in parts for i in p.indicators],
        commands=[c for p in parts for c in p.commands],
        extra_indicators=[e for p in parts for e in p.extra_indicators],
        names=[n for p in parts for n in p.names],
        context=" ".join(dict.fromkeys(p.context for p in parts if p.context and p.context != "Not stated")) or "Not stated",
        confidence=max((p.confidence for p in parts), key=lambda c: order[c]),
    )


def digest(result: GraphResult) -> str:
    """The graph as text, for steps that need the story but not the whole report (the summary)."""
    lines = [f"Context: {result.context}"]
    for kind in ("actors", "malware", "tools", "campaigns"):
        if result.names[kind]:
            lines.append(f"{kind.capitalize()}: {', '.join(result.names[kind])}")
    cves = [i.value for i in result.indicators if i.kind == "cve" and i.role in ("malicious", "attacker_used")]
    if cves:
        lines.append(f"Exploited: {', '.join(cves)}")
    lines.append("Attack steps:")
    for s in result.steps:
        if not s.verified:
            continue
        techs = ", ".join(f"{t['id']} {t['name']}" for t in s.techniques)
        lines.append(f"{s.order}. [{s.tactic}] {s.behavior} ({techs}) Report: \"{s.evidence}\"")
    counts = {}
    for i in result.indicators:
        if i.role in ("malicious", "attacker_used"):
            field_name = RESULT_FIELDS[i.kind]
            counts[field_name] = counts.get(field_name, 0) + 1
    if counts:
        lines.append("Indicators: " + ", ".join(f"{n} {k}" for k, n in counts.items()))
    return "\n".join(lines)
