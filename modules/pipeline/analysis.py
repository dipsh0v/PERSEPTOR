"""
The analysis pipeline, shared by URL and PDF runs.

A run is a generator of progress events ({stage, progress, message, data?}).
Only the first step differs by source: `acquire_url` / `acquire_pdf` read the
report and hand back a `Source`; everything after that is the same.

    source = yield from acquire_url(url, engine)    # or acquire_pdf(...)
    yield from analyze(source, engine, corpus_dir)

The HTTP layer runs this as a job (modules/jobs.py) and streams the events; nothing here knows about HTTP.
Model calls go through the run's Engine; its ledger holds what they cost, and cancelling it
(when the client goes away) stops the remaining calls.
"""

import json
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Generator, List, Optional

from modules.ai_engine import (
    hunting_queries,
    summarize_threat_report,
    translate_to_siem,
)
from modules.database import ReportRepository, TokenUsageRepository
from modules.llm import Engine
from modules.logging_config import get_logger
from modules.graph import build_graph, digest
from modules.rule_writer import write_rules
from modules.validation.run import summary as validation_summary, validate_rules
from modules.pipeline.fetch import FetchError, fetch_report, keep_source
from modules.reading import Block, Document, read_pdf
from modules.reading.images import image_mode, ocr_available, read_images
from modules.security import sanitize_for_json
from modules.sigma_matcher import flatten_matches, match_report

logger = get_logger("pipeline.analysis")

Event = Dict[str, object]
MIN_TEXT_CHARS = 50
SIEM_PLATFORMS = ("splunk", "qradar", "elastic", "sentinel")
AI_TIMEOUT = 960  # seconds per model step (the call itself times out at 900)
LOCAL_TIMEOUT = 120


class SourceError(Exception):
    """The report could not be read; the message is shown to the user."""


class Cancelled(Exception):
    """The run was cancelled; nothing more is done and nothing is saved."""


@dataclass
class Source:
    """A report as read. Give a Document, or just text (tests, older callers)."""

    label: str  # the URL, or pdf://<filename>
    text: str = ""  # article text (no OCR); filled from the document when one is given
    ocr_text: str = ""
    document: Optional[Document] = None
    final_url: str = ""  # after redirects
    sha256: str = ""  # of the raw bytes, kept under data/sources

    def __post_init__(self):
        if self.document is None:
            self.document = Document(blocks=[Block("paragraph", self.text)], source=self.label)
        self.text = self.document.text

    @property
    def full_document(self) -> Document:
        """The document plus the text read from figures, as one quotable text."""
        blocks = [Block(b.kind, b.text, b.page) for b in self.document.blocks]
        if self.ocr_text:
            blocks.append(Block("figure", "Text read from the report's figures:\n" + self.ocr_text))
        return Document(blocks=blocks, source=self.document.source, title=self.document.title, reader=self.document.reader)

    @property
    def combined(self) -> str:
        return self.text + ("\n\n[IMAGE_OCR_SECTION]\n" + self.ocr_text if self.ocr_text else "")


def event(stage: str, progress: int, message: str, data=None) -> Event:
    e: Event = {"stage": stage, "progress": progress, "message": message}
    if data is not None:
        e["data"] = data
    return e


# ─── Step 1: read the report ──────────────────────────────────────────────


def acquire_url(url: str, engine: Optional[Engine] = None) -> Generator[Event, None, Source]:
    yield event("fetching", 5, "Fetching URL content...")
    try:
        got = fetch_report(url)
    except FetchError as e:
        raise SourceError(str(e))
    except Exception as e:
        raise SourceError(f"Error fetching URL: {e}")
    doc = got.document
    how = "rendered in a browser" if got.rendered else ("PDF" if doc.reader.startswith("pdf") else "static HTML")
    yield event("fetched", 10, f"Read {len(doc.text):,} chars ({how}, {len(doc.blocks)} blocks)")

    ocr_text = ""
    mode = image_mode()
    if doc.images and (mode == "model" or (mode == "ocr" and ocr_available())):
        yield event("ocr", 12, f"Reading {len(doc.images)} figures ({'model' if mode == 'model' else 'OCR'})...")
        try:
            ocr_text = read_images(doc.images, engine, mode)
        except Exception as e:
            logger.error(f"Reading figures failed: {e}")

    source = Source(label=url, document=doc, ocr_text=ocr_text, final_url=got.final_url, sha256=got.sha256)
    if len(source.combined.strip()) < MIN_TEXT_CHARS:
        raise SourceError(
            f"Could not extract sufficient text from URL ({len(source.combined.strip())} chars). "
            "The page may require a login or may be blocking automated access."
        )
    if ocr_text:
        yield event("ocr_done", 20, f"Figures read ({len(ocr_text):,} chars of text)")
    elif mode == "off":
        yield event("ocr_done", 20, "Figures skipped (READ_IMAGES=off)")
    elif not doc.images:
        yield event("ocr_done", 20, "No figures in the article")
    else:
        yield event("ocr_done", 20, "No OCR engine installed; figures skipped")
    return source


def acquire_pdf(pdf_bytes: bytes, filename: str) -> Generator[Event, None, Source]:
    yield event("fetching", 5, f"Extracting text from PDF: {filename}...")
    try:
        doc = read_pdf(pdf_bytes, filename)
    except Exception as e:
        raise SourceError(f"Error reading PDF: {e}")
    if len(doc.text.strip()) < MIN_TEXT_CHARS:
        raise SourceError(
            f"Could not extract sufficient text from PDF ({len(doc.text.strip())} chars). "
            "The PDF may be scanned images; install an OCR engine to read those."
        )
    sha = keep_source(pdf_bytes, "pdf")
    tables = sum(1 for b in doc.blocks if b.kind == "table")
    yield event("fetched", 15, f"Read {len(doc.text):,} chars from the PDF ({tables} tables)")
    yield event("ocr_done", 20, "PDF read")
    return Source(label=f"pdf://{filename}", document=doc, sha256=sha)


# ─── Steps 2–6: analyze ───────────────────────────────────────────────────


def _public_analysis(analysis_data: dict) -> dict:
    return {
        "indicators_of_compromise": analysis_data.get("indicators_of_compromise", {}),
        "ttps": analysis_data.get("ttps", []),
        "threat_actors": analysis_data.get("threat_actors", []),
        "tools_or_malware": analysis_data.get("tools_or_malware", []),
        "campaigns": analysis_data.get("campaigns", []),
    }


def _hunting_inputs(analysis_data: dict) -> tuple:
    ttps = "; ".join(
        f"{t.get('mitre_id', '')} {t.get('technique_name', '')}" if isinstance(t, dict) else str(t)
        for t in analysis_data.get("ttps", [])[:15]
    )
    iocs = "; ".join(
        f"{k}: {', '.join(str(x) for x in v[:5])}"
        for k, v in analysis_data.get("indicators_of_compromise", {}).items()
        if isinstance(v, list) and v
    )
    return ttps, iocs


def _siem_from_ai(ai_siem) -> dict:
    queries = {p: {"description": "", "query": "", "notes": ""} for p in SIEM_PLATFORMS}
    if isinstance(ai_siem, dict):
        for p in SIEM_PLATFORMS:
            if p in ai_siem:
                q = ai_siem[p].get("query", "")
                q = json.dumps(q, indent=2) if isinstance(q, dict) else q if isinstance(q, str) else str(q)
                queries[p] = {"description": ai_siem[p].get("description", ""), "query": q, "notes": ai_siem[p].get("notes", "")}
    return queries


@dataclass
class _Run:
    """Everything a run produces, filled in step by step."""

    threat_summary: str = "Could not generate threat summary"
    analysis_data: dict = field(default_factory=dict)
    attack_graph: dict = field(default_factory=dict)
    ai_sigma: str = ""
    rule_checks: list = field(default_factory=list)  # every drafted rule and what its checks found
    validation: list = field(default_factory=list)  # per delivered rule: clean logs, the report's step, samples, ART
    mitre_techniques: list = field(default_factory=list)
    mitre_tags: list = field(default_factory=list)
    tactic_summary: dict = field(default_factory=dict)
    sigma_match: dict = field(default_factory=dict)
    sigma_matches: list = field(default_factory=list)
    siem_queries: dict = field(default_factory=lambda: _siem_from_ai(None))
    hunting_queries: dict = field(default_factory=dict)
    atomic_tests: list = field(default_factory=list)
    errors: Dict[str, str] = field(default_factory=dict)  # step → why it produced nothing

    def fail(self, step: str, e: Exception) -> str:
        """Record a failed step; returns a short reason for the progress message."""
        reason = str(e) or type(e).__name__
        self.errors[step] = reason
        logger.error(f"{step} failed: {reason}")
        return reason[:160]

    @property
    def all_sigma(self) -> str:
        """The behavioral drafts. Indicators are a list to load into the SIEM, not rules."""
        return self.ai_sigma


def _read_with_ai(source: Source, engine: Engine, run: _Run) -> Generator[Event, None, None]:
    """The attack graph, then the briefing and the Sigma rules written from it, in parallel."""
    yield event("ai_parallel", 22, "Starting AI analysis...")
    doc = source.full_document
    yield event("ioc_extraction", 25, "AI building the attack graph: steps, evidence, indicators, commands...")
    try:
        graph = build_graph(doc, engine, source.final_url or source.label)
    except Exception as e:
        yield event("ioc_done", 40, f"Attack graph failed: {run.fail('attack_graph', e)}")
        return
    run.analysis_data = graph.analysis_data()
    run.attack_graph = graph.to_dict()
    iocs = sum(len(v) for k, v in run.analysis_data["indicators_of_compromise"].items()
               if k not in ("malicious_commands", "process_names"))
    st = graph.stats
    note = f", {st['steps_unverified']} without evidence dropped" if st["steps_unverified"] else ""
    yield event(
        "ioc_done", 40,
        f"Attack graph: {len(graph.steps)} steps{note}, {len(run.analysis_data['ttps'])} techniques, "
        f"{iocs} indicators of {st['candidates']} found",
        {"analysis_data": _public_analysis(run.analysis_data), "attack_graph": run.attack_graph},
    )

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_summary = pool.submit(summarize_threat_report, digest(graph), engine)
        f_rules = pool.submit(write_rules, graph, doc, engine, source.final_url or source.label)
        yield event("threat_summary", 42, "AI writing the briefing...")
        yield event("ai_sigma", 42, "AI writing Sigma rules from the attack steps...")
        try:
            run.threat_summary = f_summary.result(timeout=AI_TIMEOUT)
            yield event("threat_summary_done", 50, "Threat summary complete", {"threat_summary": run.threat_summary})
        except Exception as e:
            yield event("threat_summary_done", 50, f"Threat summary failed: {run.fail('summary', e)}")
        try:
            written = f_rules.result(timeout=AI_TIMEOUT * 2)
            run.ai_sigma, run.rule_checks = written.yaml, written.checks
            passed = sum(1 for c in written.checks if c["ok"])
            yield event("ai_sigma_done", 52, f"{passed} of {len(written.checks)} Sigma rules passed their checks",
                        {"rule_checks": run.rule_checks})
        except Exception as e:
            yield event("ai_sigma_done", 52, f"Sigma drafting failed: {run.fail('sigma', e)}")


def mitre_mapping(analysis_data: dict) -> dict:
    """ATT&CK view of the verified techniques: [{technique_id, ...}], counts per tactic, Sigma tags."""
    techniques = [
        {
            "technique_id": t["mitre_id"], "technique_name": t["technique_name"], "tactic": t["tactic"],
            "confidence": 1.0, "source": "attack_graph", "description": t.get("evidence") or t.get("description", ""),
        }
        for t in analysis_data.get("ttps", [])
    ]
    summary: Dict[str, int] = {}
    for t in techniques:
        summary[t["tactic"]] = summary.get(t["tactic"], 0) + 1
    tags = sorted({f"attack.{t['tactic']}" for t in techniques if t["tactic"]} | {f"attack.{t['technique_id'].lower()}" for t in techniques})
    return {"techniques": techniques, "tactic_summary": summary, "tags": tags}


def _map_and_write(source: Source, run: _Run) -> Generator[Event, None, None]:
    """The ATT&CK view of the verified techniques (local, no model calls)."""
    yield event("rules", 55, "Mapping techniques...")
    try:
        m = mitre_mapping(run.analysis_data)
        run.mitre_techniques, run.mitre_tags, run.tactic_summary = m["techniques"], m["tags"], m["tactic_summary"]
        yield event(
            "mitre_done", 68, f"Mapped {len(run.mitre_techniques)} MITRE techniques",
            {"mitre_mapping": {"techniques": run.mitre_techniques, "tactic_summary": run.tactic_summary, "tags": run.mitre_tags}},
        )
    except Exception as e:
        yield event("mitre_done", 68, f"MITRE mapping failed: {run.fail('mitre', e)}")
    drafts = len([d for d in run.ai_sigma.split("\n---\n") if d.strip()]) if run.ai_sigma else 0
    yield event("sigma_done", 75, f"{drafts} behavioral Sigma drafts")


def report_techniques(analysis_data: dict, mitre_techniques: list) -> List[dict]:
    """Techniques from TTP extraction and from the keyword mapper, in one shape."""
    out = [t for t in (analysis_data.get("ttps") or []) if isinstance(t, dict)]
    out += [
        {"mitre_id": t.get("technique_id"), "technique_name": t.get("technique_name"), "description": t.get("description", "")}
        for t in (mitre_techniques or [])
        if isinstance(t, dict)
    ]
    return out


def match_with_sigmahq(corpus_dir: str, drafts_yaml: str, analysis_data: dict, mitre_techniques: list) -> dict:
    return match_report(
        corpus_dir,
        drafts_yaml=drafts_yaml,
        techniques=report_techniques(analysis_data, mitre_techniques),
        iocs=analysis_data.get("indicators_of_compromise", {}),
        context_terms=list(analysis_data.get("tools_or_malware") or []) + list(analysis_data.get("threat_actors") or []),
    )


def _compare(corpus_dir: str, run: _Run) -> Generator[Event, None, None]:
    yield event("sigma_match", 76, "Comparing drafts with SigmaHQ...")
    try:
        run.sigma_match = match_with_sigmahq(corpus_dir, run.all_sigma, run.analysis_data, run.mitre_techniques)
        run.sigma_matches = flatten_matches(run.sigma_match)
        yield event(
            "sigma_match_done", 80,
            f"{len(run.sigma_matches)} SigmaHQ rules overlap your drafts; "
            f"{len(run.sigma_match.get('by_technique', {}))} techniques have community rules",
            {"sigma_match": run.sigma_match, "sigma_matches": run.sigma_matches},
        )
    except Exception as e:
        yield event("sigma_match_done", 80, f"SigmaHQ comparison failed: {run.fail('sigma_match', e)}")


def _queries(engine: Engine, run: _Run) -> Generator[Event, None, None]:
    """SIEM translations of the drafts and hunting queries, in parallel."""
    yield event("siem", 86, "Generating SIEM detection & hunting queries...")
    drafts = run.all_sigma
    ttps, iocs = _hunting_inputs(run.analysis_data)
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_siem = pool.submit(translate_to_siem, drafts, engine) if len(drafts.strip()) >= 20 else None
        f_hunt = pool.submit(hunting_queries, run.threat_summary, ttps, iocs, engine)
        if f_siem is None:
            yield event("siem_done", 91, "No Sigma drafts to translate")
        else:
            try:
                run.siem_queries = _siem_from_ai(f_siem.result(timeout=AI_TIMEOUT))
                yield event("siem_done", 91, "SIEM detection queries ready")
            except Exception as e:
                yield event("siem_done", 91, f"SIEM translation failed: {run.fail('siem', e)}")
        try:
            run.hunting_queries = f_hunt.result(timeout=AI_TIMEOUT) or {}
            yield event("hunting_done", 95, "Threat hunting queries ready", {"hunting_queries": run.hunting_queries})
        except Exception as e:
            run.hunting_queries = {}
            yield event("hunting_done", 95, f"Hunting queries failed: {run.fail('hunting', e)}")


def _validate(source: Source, engine: Engine, run: _Run) -> Generator[Event, None, None]:
    """Each rule against clean logs, the report's own step, SigmaHQ's sample and Atomic Red Team. No model call
    unless a rule fires on clean logs: then one round asks for a filter."""
    if not run.ai_sigma.strip():
        return
    yield event("atomic_tests", 82, "Validating rules: clean Windows logs, the report's steps, SigmaHQ samples, Atomic Red Team...")
    try:
        out = validate_rules(run.ai_sigma, run.rule_checks, run.attack_graph, run.sigma_match, source.text, engine)
        run.ai_sigma, run.validation, run.atomic_tests = out.rules_yaml, out.results, out.atomic_tests
        s = validation_summary(out.results)
        fixed = f", {out.fp_fixed} given a filter" if out.fp_fixed else ""
        yield event(
            "atomic_tests_done", 84,
            f"{s['fp_clean']} of {s['rules']} rules quiet on clean logs{fixed}; {s['tp_detects']} detect the report's own "
            f"step; {s['atomics_firing']} fired by an official Atomic Red Team test",
            {"validation": run.validation, "atomic_tests": run.atomic_tests},
        )
    except Exception as e:
        yield event("atomic_tests_done", 84, f"Rule validation failed: {run.fail('validation', e)}")


def _result(run: _Run, engine: Engine) -> dict:
    return sanitize_for_json({
        "threat_summary": run.threat_summary,
        "analysis_data": _public_analysis(run.analysis_data),
        "attack_graph": run.attack_graph,
        "rule_checks": run.rule_checks,
        "validation": run.validation,
        "mitre_mapping": {"techniques": run.mitre_techniques, "tactic_summary": run.tactic_summary, "tags": run.mitre_tags},
        "sigma_match": run.sigma_match,
        "generated_sigma_rules": run.all_sigma,
        "siem_queries": run.siem_queries,
        "hunting_queries": run.hunting_queries,
        "atomic_tests": run.atomic_tests,
        "sigma_matches": run.sigma_matches,
        "errors": run.errors,
        "usage": engine.ledger.summary(),
    })


def _save(source: Source, engine: Engine, result: dict) -> Optional[str]:
    try:
        report_id = str(uuid.uuid4())
        ReportRepository.create({
            "id": report_id,
            "url": source.label,
            "timestamp": datetime.now().isoformat(),
            "provider": engine.provider,
            "model": engine.model,
            "source_text": source.combined,
            "source_sha256": source.sha256,
            "source_final_url": source.final_url,
            "source_reader": source.document.reader,
            **result,
        })
        logger.info(f"Saved report {report_id} ({source.label})")
        return report_id
    except Exception as e:
        logger.error(f"Error saving report: {e}")
        return None


def analyze(source: Source, engine: Engine, corpus_dir: str) -> Generator[Event, None, None]:
    """Steps 2–6 for a report that has been read."""
    run = _Run()
    steps = (
        lambda: _read_with_ai(source, engine, run),
        lambda: _map_and_write(source, run),
        lambda: _compare(corpus_dir, run),
        lambda: _validate(source, engine, run),
        lambda: _queries(engine, run),
    )
    for step in steps:
        if engine.ledger.cancelled:
            raise Cancelled()
        yield from step()
    if engine.ledger.cancelled:
        raise Cancelled()

    yield event("finalizing", 98, "Compiling final report...")
    result = _result(run, engine)
    report_id = _save(source, engine, result)
    if report_id:
        result["id"] = report_id
    cost = result["usage"]["cost_usd"]
    if cost:
        logger.info(f"Run {engine.ledger.run_id}: {result['usage']['calls']} model calls, ${cost:.4f}")
    done = "Analysis complete" if not run.errors else f"Analysis complete with {len(run.errors)} failed step(s): {', '.join(run.errors)}"
    yield event("complete", 100, done, result)


def execute(acquire: Generator[Event, None, Source], engine: Engine, corpus_dir: str) -> Generator[Event, None, None]:
    """A full run: read the report, then analyze it. Failures end the stream with an error event."""
    try:
        source = yield from acquire
        if engine.ledger.cancelled:
            raise Cancelled()
        yield from analyze(source, engine, corpus_dir)
    except Cancelled:
        yield event("cancelled", 0, "Analysis cancelled; nothing was saved")
    except GeneratorExit:
        engine.ledger.cancel()  # the client went away: no more model calls for this run
        raise
    except SourceError as e:
        yield event("error", 0, str(e))
    except Exception as e:
        logger.error(f"Analysis error: {e}\n{traceback.format_exc()}")
        yield event("error", 0, str(e))
    finally:
        _record_usage(engine)


def _record_usage(engine: Engine) -> None:
    try:
        TokenUsageRepository.record_run(engine.provider, engine.ledger.summary(), "analysis")
    except Exception as e:
        logger.error(f"Could not store model usage: {e}")
