"""
The tools the agent (modules/agent/agents.py) and the MCP server (modules/mcp_server.py) share.

    box = Toolbox(report_id="…")         # or Toolbox() for a rule without a report
    box.search_sigmahq("rundll32 comsvcs minidump")
    box.validate_rule(rule_yaml)

Every tool is local and read-only: the SigmaHQ corpus, ATT&CK, a saved report, the rule checks, the
validation data and the pySigma backends. The one exception is `enrich_indicator`, which sends an
indicator to VirusTotal, OTX or ThreatFox; it is offered only when the user allowed it for this run and
has a key, and every value it sends is recorded in `outbound`.

Results are small JSON-able dicts: the agent pays for every token it reads.
"""

import os
import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional


from modules import attack
from modules.logging_config import get_logger

logger = get_logger("agent.tools")

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CORPUS = os.path.join(ROOT, "Global_Sigma_Rules")
MAX_READ = 4000  # characters of the report one read returns
MAX_HITS = 8


class ToolError(Exception):
    """A tool was used wrongly; the message goes back to the model so it can correct the call."""


def _words(text: str) -> List[str]:
    return re.findall(r"[a-z0-9][a-z0-9_.\-]{2,}", (text or "").lower())


@dataclass
class Toolbox:
    report_id: Optional[str] = None
    allow_enrichment: bool = False
    on_event: Optional[Callable[[dict], None]] = None  # told about every tool call
    outbound: List[dict] = field(default_factory=list)  # what enrich_indicator sent, and where
    calls: int = 0
    _report: Optional[dict] = None
    _text: Optional[str] = None

    # ─── the report ───────────────────────────────────────────────────────

    def _load(self) -> dict:
        if not self.report_id:
            raise ToolError("No report is attached to this run.")
        if self._report is None:
            from modules.database import ReportRepository

            report = ReportRepository.get_by_id(self.report_id)
            if not report:
                raise ToolError(f"Report {self.report_id} not found.")
            self._report = report
            self._text = ReportRepository.get_source(self.report_id) or ""
        return self._report

    @property
    def report_text(self) -> str:
        if not self.report_id:
            return ""
        self._load()
        return self._text or ""

    def steps(self) -> List:
        from modules.validation.run import _steps

        if not self.report_id:
            return []
        return list(_steps(self._load().get("attack_graph") or {}).values())

    def report_overview(self) -> dict:
        """The report: source, summary opening, attack steps with their evidence, and the rules delivered for it."""
        r = self._load()
        rules = [x for x in re.split(r"\n-{3,}\s*\n", r.get("generated_sigma_rules") or "") if x.strip()]
        return {
            "source": r.get("url", ""),
            "summary": (r.get("threat_summary") or "")[:1500],
            "steps": [
                {"order": s.order, "tactic": s.tactic, "behavior": s.behavior, "evidence": s.evidence[:300],
                 "techniques": [t["id"] for t in s.techniques], "commands": s.commands[:5],
                 "observables": [f"{o['field']}: {o['value']}" for o in s.observables[:8]]}
                for s in self.steps()
            ],
            "rules": [_title(x) for x in rules],
            "report_chars": len(self.report_text),
        }

    def search_report(self, text: str) -> dict:
        """Where `text` occurs in the report (case-insensitive): offsets with the surrounding sentence."""
        body = self.report_text
        if not text.strip():
            raise ToolError("Give some text to look for.")
        hits = []
        for m in re.finditer(re.escape(text.strip()), body, re.IGNORECASE):
            a, b = max(0, m.start() - 160), min(len(body), m.end() + 160)
            hits.append({"offset": m.start(), "context": body[a:b].replace("\n", " ")})
            if len(hits) >= MAX_HITS:
                break
        return {"query": text, "hits": hits, "total_chars": len(body)}

    def read_report(self, offset: int = 0, length: int = 2000) -> dict:
        """A span of the report's text, at most 4000 characters."""
        body = self.report_text
        offset = max(0, int(offset))
        length = max(1, min(int(length), MAX_READ))
        return {"offset": offset, "text": body[offset:offset + length], "total_chars": len(body)}

    def report_rule(self, title: str) -> dict:
        """One delivered rule of the report, with its validation results."""
        r = self._load()
        rules = [x.strip() for x in re.split(r"\n-{3,}\s*\n", r.get("generated_sigma_rules") or "") if x.strip()]
        for x in rules:
            if _title(x).lower() == title.strip().lower():
                v = next((v for v in r.get("validation") or [] if v.get("title", "").lower() == title.strip().lower()), {})
                return {"rule_yaml": x, "validation": _short_validation(v)}
        raise ToolError(f"No rule titled {title!r}; the report's rules are: {[_title(x) for x in rules]}")

    # ─── SigmaHQ ──────────────────────────────────────────────────────────

    def search_sigmahq(self, query: str, technique: str = "") -> dict:
        """SigmaHQ rules whose title, description or detection values match the words of `query`,
        optionally only those tagged with an ATT&CK technique (e.g. T1218.011)."""
        from modules.sigma_matcher import get_corpus

        corpus = get_corpus(CORPUS)
        if corpus is None:
            raise ToolError("The SigmaHQ corpus is not available.")
        words = set(_words(query))
        pool = range(len(corpus.rules))
        if technique.strip():
            pool = corpus.by_technique.get(technique.strip().upper(), [])
        scored = []
        for i in pool:
            r = corpus.rules[i]
            s = sum(corpus.text_idf.get(w, 0) for w in words if w in r.text) + sum(
                corpus.vtoken_idf.get(w, 0) for w in words if w in r.vtokens)
            if s > 0 or (technique and not words):
                scored.append((s, i))
        scored.sort(reverse=True)
        return {"rules": [
            {"path": corpus.rules[i].path, "title": corpus.rules[i].title, "level": corpus.rules[i].level,
             "logsource": "/".join(x for x in (corpus.rules[i].product, corpus.rules[i].category, corpus.rules[i].service) if x),
             "techniques": sorted(corpus.rules[i].techniques)}
            for _, i in scored[:MAX_HITS]
        ]}

    def get_sigmahq_rule(self, path: str) -> dict:
        """A SigmaHQ rule's YAML, by the path search_sigmahq returned."""
        full = os.path.realpath(os.path.join(CORPUS, path))
        if not full.startswith(os.path.realpath(CORPUS) + os.sep) or not full.endswith((".yml", ".yaml")):
            raise ToolError("Not a rule path inside the SigmaHQ corpus.")
        if not os.path.isfile(full):
            raise ToolError(f"No SigmaHQ rule at {path}.")
        return {"path": path, "rule_yaml": open(full, encoding="utf-8").read()[:6000]}

    def logsource_fields(self, category: str = "", product: str = "", service: str = "") -> dict:
        """The fields SigmaHQ rules use with a log source, most used first."""
        from modules.rule_check import logsource_fields

        known = logsource_fields({k: v for k, v in (("category", category), ("product", product), ("service", service)) if v})
        if known is None:
            raise ToolError("No SigmaHQ rule uses this log source.")
        return {"fields": sorted(known, key=lambda f: -known[f])[:40]}

    # ─── ATT&CK ───────────────────────────────────────────────────────────

    def attack_technique(self, technique_id: str) -> dict:
        """An ATT&CK v20 technique: name, tactics, platforms, description; revoked IDs point to their successor."""
        r = attack.resolve(technique_id.strip())
        if r.id is None:
            raise ToolError(r.note or f"{technique_id} is not an ATT&CK technique.")
        t = attack.technique(r.id) or {}
        return {"id": r.id, "note": r.note, "name": t.get("name"), "tactics": t.get("tactics"),
                "platforms": t.get("platforms"), "description": (t.get("description") or "")[:1200]}

    def attack_search(self, text: str) -> dict:
        """ATT&CK techniques whose description matches the words of `text`."""
        out = []
        for tid, score in attack.search(text, k=MAX_HITS):
            t = attack.technique(tid) or {}
            out.append({"id": tid, "name": t.get("name"), "tactics": t.get("tactics"), "score": round(score, 2)})
        return {"techniques": out}

    # ─── rules ────────────────────────────────────────────────────────────

    def check_rule(self, rule_yaml: str) -> dict:
        """PERSEPTOR's rule checks: pySigma parse and validators, SigmaHQ fields for the log source, ATT&CK
        tags, and (with a report) that every matched value comes from the report or is common in SigmaHQ."""
        from modules.rule_check import check_rule

        c = check_rule(rule_yaml, self.report_text)
        errors = c.errors
        if not self.report_id:  # nothing to ground values in
            errors = [e for e in errors if "is not in the report" not in e]
        return {"ok": not errors, "errors": errors[:10], "warnings": c.warnings[:6]}

    def validate_rule(self, rule_yaml: str) -> dict:
        """Run the rule over the clean Windows baseline (false positives, with examples), over events built
        from the report's steps it is tied to, over SigmaHQ's sample for its closest rule, and through
        the official Atomic Red Team tests of its technique."""
        from modules.validation.checks import validate

        try:
            v = validate(rule_yaml, self._steps_for(rule_yaml), None)
        except Exception as e:
            raise ToolError(f"The rule could not be run: {e}")
        return _short_validation(v)

    def _steps_for(self, rule_yaml: str) -> List:
        steps = self.steps()
        if not steps:
            return []
        tags = {t.lower() for t in re.findall(r"attack\.(t\d{4}(?:\.\d{3})?)", rule_yaml, re.I)}
        tied = [s for s in steps if {t["id"].lower() for t in s.techniques} & tags]
        return tied or steps

    def convert_rule(self, rule_yaml: str) -> dict:
        """The rule in Splunk SPL, Elastic Lucene, Sentinel KQL and QRadar AQL (pySigma backends)."""
        from modules.siem import convert_rule

        return {p: (v["query"] or f"not converted: {v['error']}") for p, v in convert_rule(rule_yaml).items()}

    # ─── outside (opt-in) ─────────────────────────────────────────────────

    def enrich_indicator(self, value: str) -> dict:
        """Look an indicator (IP, domain, URL or hash) up on VirusTotal, OTX and ThreatFox. The value
        leaves this machine; it is listed to the user."""
        from modules import enrichment

        if not self.allow_enrichment:
            raise ToolError("Lookups outside this machine are not allowed for this run.")
        try:
            result = enrichment.lookup(value)
        except enrichment.NotSent as e:
            raise ToolError(str(e))
        self.outbound.append({"value": value, "kind": result.get("kind"), "sent_to": result.get("sent_to", [])})
        return result

    # ─── the agent's view ─────────────────────────────────────────────────

    def functions(self, for_report: Optional[bool] = None) -> List[Callable]:
        """The tools to give a model, each reporting its call through on_event."""
        names = ["search_sigmahq", "get_sigmahq_rule", "logsource_fields", "attack_technique", "attack_search",
                 "check_rule", "validate_rule", "convert_rule"]
        if self.report_id if for_report is None else for_report:
            names += ["report_overview", "search_report", "read_report", "report_rule"]
        if self.allow_enrichment:
            from modules import enrichment

            if enrichment.configured():
                names.append("enrich_indicator")
        return [self._traced(n) for n in names]

    def _traced(self, name: str) -> Callable:
        fn = getattr(self, name)

        def call(*args, **kwargs):
            self.calls += 1
            shown = {k: (v if len(str(v)) < 120 else str(v)[:117] + "…") for k, v in kwargs.items()}
            self._emit({"stage": "tool", "message": f"{name}", "data": {"tool": name, "args": shown}})
            try:
                out = fn(*args, **kwargs)
            except ToolError as e:
                self._emit({"stage": "tool_done", "message": f"{name}: {e}", "data": {"tool": name, "error": str(e)}})
                from pydantic_ai import ModelRetry

                raise ModelRetry(str(e))
            self._emit({"stage": "tool_done", "message": _brief(name, out), "data": {"tool": name}})
            return out

        call.__name__ = name
        call.__doc__ = fn.__doc__
        call.__signature__ = __import__("inspect").signature(fn)
        call.__annotations__ = {k: v for k, v in fn.__annotations__.items()}
        return call

    def _emit(self, e: dict) -> None:
        if self.on_event:
            try:
                self.on_event(e)
            except Exception as err:  # a listener must never break a tool
                logger.debug(f"event listener failed: {err}")


def _title(rule_yaml: str) -> str:
    m = re.search(r"^title:\s*(.+)$", rule_yaml or "", re.M)
    return m.group(1).strip().strip("'\"") if m else ""


def _short_validation(v: dict) -> dict:
    if not v:
        return {}
    if "error" in v:
        return {"error": v["error"]}
    fp, tp, sample, at = (v.get(k) or {} for k in ("fp", "tp", "sample", "atomics"))
    return {
        "clean_logs": {k: fp[k] for k in ("status", "hits", "events", "reason") if k in fp}
        | ({"examples": fp["examples"][:4]} if fp.get("examples") else {}),
        "report_step": {k: tp[k] for k in ("status", "reason", "event", "events") if k in tp},
        "sigmahq_sample": {k: sample[k] for k in ("status", "reason", "rule") if k in sample},
        "atomic_red_team": {"status": at.get("status"), "firing": at.get("firing"), "total": at.get("total"),
                            "firing_tests": [t["name"] for t in at.get("tests", []) if t.get("fires")][:5]},
    }


def _brief(name: str, out: dict) -> str:
    """One line for the progress view."""
    if name == "search_sigmahq":
        return f"{len(out.get('rules', []))} SigmaHQ rules"
    if name == "check_rule":
        return "passes the checks" if out.get("ok") else f"{len(out.get('errors', []))} check errors"
    if name == "validate_rule":
        c = out.get("clean_logs", {})
        hits = f"{c.get('hits')} of {c.get('events')} clean events" if "hits" in c else c.get("status", "")
        return f"clean logs: {hits}; report step: {out.get('report_step', {}).get('status', 'n/a')}"
    if name == "search_report":
        return f"{len(out.get('hits', []))} places in the report"
    if name == "enrich_indicator":
        return f"looked up on {', '.join(out.get('sent_to', [])) or 'nothing'}"
    return name.replace("_", " ")


__all__ = ["Toolbox", "ToolError"]
