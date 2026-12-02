"""
The analysis pipeline, shared by URL and PDF runs.

A run is a generator of progress events ({stage, progress, message, data?}).
Only the first step differs by source: `acquire_url` / `acquire_pdf` read the
report and hand back a `Source`; everything after that is the same.

    source = yield from acquire_url(url)        # or acquire_pdf(...)
    yield from analyze(source, engine, corpus_dir)

The HTTP layer turns events into Server-Sent Events; nothing here knows about Flask.
"""

import json
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Generator, List, Optional

from modules.ai_engine import (
    convert_sigma_to_siem_queries,
    extract_iocs_ttps_gpt,
    generate_atomic_tests_from_sigma,
    generate_more_sigma_rules_from_article,
    generate_threat_hunting_queries,
    safe_json_parse,
    summarize_threat_report,
)
from modules.content_fetcher import (
    extract_image_urls_static,
    extract_text_from_images,
    extract_text_from_pdf_bytes,
    get_dynamic_image_urls,
    ocr_available,
)
from modules.database import ReportRepository
from modules.logging_config import get_logger
from modules.mitre_mapping import get_mitre_tags, get_tactic_summary, map_iocs_to_mitre
from modules.pipeline.fetch import fetch_article
from modules.pipeline.output_validator import OutputValidator
from modules.security import sanitize_for_json
from modules.sigma_generator import generate_sigma_rules_for_analysis, sigma_rules_to_yaml
from modules.sigma_matcher import flatten_matches, match_report

logger = get_logger("pipeline.analysis")

Event = Dict[str, object]
MIN_TEXT_CHARS = 50
SIEM_PLATFORMS = ("splunk", "qradar", "elastic", "sentinel")
AI_TIMEOUT = 900  # seconds per model step
LOCAL_TIMEOUT = 120


class SourceError(Exception):
    """The report could not be read; the message is shown to the user."""


@dataclass
class Source:
    label: str  # the URL, or pdf://<filename>
    text: str  # article text (no OCR)
    ocr_text: str = ""

    @property
    def combined(self) -> str:
        return self.text + ("\n\n[IMAGE_OCR_SECTION]\n" + self.ocr_text if self.ocr_text else "")


@dataclass
class Engine:
    api_key: str
    provider: str
    model: Optional[str]

    @property
    def kwargs(self) -> dict:
        return {"api_key": self.api_key, "provider_name": self.provider, "model_name": self.model}


def event(stage: str, progress: int, message: str, data=None) -> Event:
    e: Event = {"stage": stage, "progress": progress, "message": message}
    if data is not None:
        e["data"] = data
    return e


# ─── Step 1: read the report ──────────────────────────────────────────────


def acquire_url(url: str) -> Generator[Event, None, Source]:
    yield event("fetching", 5, "Fetching URL content...")
    try:
        text, soup, used_playwright = fetch_article(url)
    except Exception as e:
        raise SourceError(f"Error fetching URL: {e}")
    yield event("fetched", 10, f"Fetched {len(text)} chars via {'Playwright (JS-rendered)' if used_playwright else 'static HTML'}")

    ocr_text = ""
    if ocr_available():
        yield event("ocr", 12, "Extracting images and running OCR...")
        try:
            images = list(set(extract_image_urls_static(soup, url) + get_dynamic_image_urls(url)))
            if images:
                ocr_text = extract_text_from_images(images)
        except Exception as e:
            logger.error(f"OCR error: {e}")

    source = Source(label=url, text=text, ocr_text=ocr_text)
    if len(source.combined.strip()) < MIN_TEXT_CHARS:
        raise SourceError(
            f"Could not extract sufficient text from URL ({len(source.combined.strip())} chars). "
            "The page may require JavaScript rendering or may be blocking automated access."
        )
    if ocr_available():
        yield event("ocr_done", 20, f"OCR complete ({len(ocr_text)} chars from images)")
    else:
        yield event("ocr_done", 20, "No OCR engine installed; images skipped")
    return source


def acquire_pdf(pdf_bytes: bytes, filename: str) -> Generator[Event, None, Source]:
    yield event("fetching", 5, f"Extracting text from PDF: {filename}...")
    try:
        text = extract_text_from_pdf_bytes(pdf_bytes)
    except Exception as e:
        raise SourceError(f"Error reading PDF: {e}")
    if not text or len(text.strip()) < MIN_TEXT_CHARS:
        raise SourceError(
            f"Could not extract sufficient text from PDF ({len((text or '').strip())} chars). "
            "The PDF may be image-based or contain very little text."
        )
    yield event("fetched", 15, f"Extracted {len(text)} chars from PDF")
    yield event("ocr_done", 20, "PDF text extraction complete")
    return Source(label=f"pdf://{filename}", text=text)


# ─── Steps 2–6: analyze ───────────────────────────────────────────────────


def _parse_ai_sigma(raw: str) -> str:
    """Keep only the YAML of the model's Sigma answer, one document per rule."""
    if not raw or raw.startswith("Error"):
        return ""
    chatter = ("–––––––", "These rules can be further tuned", "Below are two Sigma rules", "This rule detects", "This query searches")
    rules: List[str] = []
    current: List[str] = []
    for line in raw.split("\n"):
        if line.strip().startswith("```"):
            continue  # markdown code fences around the YAML
        if line.strip().startswith("title:"):
            if current:
                rules.append("\n".join(current))
            current = [line]
        elif not any(c in line for c in chatter) and (current or line.strip()):
            current.append(line)
    if current:
        rules.append("\n".join(current))
    return "\n\n".join(rules)


def _extract_iocs(source: Source, engine: Engine) -> dict:
    raw = extract_iocs_ttps_gpt(source.combined, **engine.kwargs)
    ok, parsed = OutputValidator.validate_json(raw)
    return parsed if ok and isinstance(parsed, dict) else safe_json_parse(raw)


def _public_analysis(analysis_data: dict) -> dict:
    return {
        "indicators_of_compromise": analysis_data.get("indicators_of_compromise", {}),
        "ttps": analysis_data.get("ttps", []),
        "threat_actors": analysis_data.get("threat_actors", []),
        "tools_or_malware": analysis_data.get("tools_or_malware", []),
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
    ai_sigma: str = ""
    mitre_techniques: list = field(default_factory=list)
    mitre_tags: list = field(default_factory=list)
    tactic_summary: dict = field(default_factory=dict)
    ioc_sigma_rules: list = field(default_factory=list)
    ioc_sigma_yaml: str = ""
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
        if self.ioc_sigma_yaml and self.ai_sigma:
            return self.ioc_sigma_yaml + "\n---\n" + self.ai_sigma
        return self.ioc_sigma_yaml or self.ai_sigma


def _read_with_ai(source: Source, engine: Engine, run: _Run) -> Generator[Event, None, None]:
    """Summary, IoC/TTP extraction and AI Sigma drafts, in parallel."""
    yield event("ai_parallel", 22, "Starting parallel AI analysis...")
    with ThreadPoolExecutor(max_workers=3) as pool:
        f_summary = pool.submit(summarize_threat_report, text=source.combined, **engine.kwargs)
        f_iocs = pool.submit(_extract_iocs, source, engine)
        f_sigma = pool.submit(
            generate_more_sigma_rules_from_article, article_text=source.text, images_ocr_text=source.ocr_text, **engine.kwargs
        )
        yield event("threat_summary", 25, "AI analyzing threat landscape...")
        yield event("ioc_extraction", 25, "AI extracting IoCs and TTPs...")
        yield event("ai_sigma", 25, "AI generating Sigma rules...")

        try:
            run.threat_summary = f_summary.result(timeout=AI_TIMEOUT)
            yield event("threat_summary_done", 40, "Threat summary complete", {"threat_summary": run.threat_summary})
        except Exception as e:
            yield event("threat_summary_done", 40, f"Threat summary failed: {run.fail('summary', e)}")

        try:
            run.analysis_data = f_iocs.result(timeout=AI_TIMEOUT)
            count = sum(len(v) for v in run.analysis_data.get("indicators_of_compromise", {}).values() if isinstance(v, list))
            yield event("ioc_done", 50, f"Extracted {count} IoCs", {"analysis_data": _public_analysis(run.analysis_data)})
        except Exception as e:
            run.analysis_data = {}
            yield event("ioc_done", 50, f"IoC extraction failed: {run.fail('iocs', e)}")

        try:
            run.ai_sigma = _parse_ai_sigma(f_sigma.result(timeout=AI_TIMEOUT))
        except Exception as e:
            yield event("ai_sigma_done", 52, f"Sigma drafting failed: {run.fail('sigma', e)}")


def _map_and_write(source: Source, run: _Run) -> Generator[Event, None, None]:
    """ATT&CK mapping and IoC-based Sigma rules (local, no model calls)."""
    yield event("rules", 55, "Generating detection rules...")

    def mitre():
        techs = map_iocs_to_mitre(run.analysis_data)
        return techs, get_mitre_tags(techs), get_tactic_summary(techs)

    def ioc_sigma():
        rules = generate_sigma_rules_for_analysis(run.analysis_data, article_url=source.label)
        return rules, sigma_rules_to_yaml(rules)

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_mitre, f_sigma = pool.submit(mitre), pool.submit(ioc_sigma)
        try:
            run.mitre_techniques, run.mitre_tags, run.tactic_summary = f_mitre.result(timeout=LOCAL_TIMEOUT)
            yield event(
                "mitre_done", 68, f"Mapped {len(run.mitre_techniques)} MITRE techniques",
                {"mitre_mapping": {"techniques": run.mitre_techniques, "tactic_summary": run.tactic_summary, "tags": run.mitre_tags}},
            )
        except Exception as e:
            yield event("mitre_done", 68, f"MITRE mapping failed: {run.fail('mitre', e)}")
        try:
            run.ioc_sigma_rules, run.ioc_sigma_yaml = f_sigma.result(timeout=LOCAL_TIMEOUT)
            yield event("sigma_done", 75, f"Generated {len(run.ioc_sigma_rules)} indicator rules")
        except Exception as e:
            yield event("sigma_done", 75, f"IoC rule generation failed: {run.fail('ioc_rules', e)}")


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
    yield event("siem", 82, "Generating SIEM detection & hunting queries...")
    drafts = run.all_sigma
    ttps, iocs = _hunting_inputs(run.analysis_data)
    with ThreadPoolExecutor(max_workers=2) as pool:
        f_siem = pool.submit(convert_sigma_to_siem_queries, sigma_rules=drafts, **engine.kwargs) if len(drafts.strip()) >= 20 else None
        f_hunt = pool.submit(
            generate_threat_hunting_queries, threat_summary=run.threat_summary, ttps_summary=ttps, iocs_summary=iocs, **engine.kwargs
        )
        if f_siem is None:
            yield event("siem_done", 88, "No Sigma drafts to translate")
        else:
            try:
                run.siem_queries = _siem_from_ai(f_siem.result(timeout=AI_TIMEOUT))
                yield event("siem_done", 88, "SIEM detection queries ready")
            except Exception as e:
                yield event("siem_done", 88, f"SIEM translation failed: {run.fail('siem', e)}")
        try:
            run.hunting_queries = f_hunt.result(timeout=AI_TIMEOUT) or {}
            yield event("hunting_done", 91, "Threat hunting queries ready", {"hunting_queries": run.hunting_queries})
        except Exception as e:
            run.hunting_queries = {}
            yield event("hunting_done", 91, f"Hunting queries failed: {run.fail('hunting', e)}")


def _tests(engine: Engine, run: _Run) -> Generator[Event, None, None]:
    drafts = run.all_sigma
    if len(drafts.strip()) <= 20:
        return
    yield event("atomic_tests", 93, "Generating Atomic Red Team test scenarios...")
    try:
        run.atomic_tests = generate_atomic_tests_from_sigma(sigma_rules=drafts, threat_context=run.threat_summary, **engine.kwargs)
        yield event("atomic_tests_done", 97, f"Generated {len(run.atomic_tests)} atomic test scenarios", {"atomic_tests": run.atomic_tests})
    except Exception as e:
        yield event("atomic_tests_done", 97, f"Atomic tests failed: {run.fail('atomic_tests', e)}", {"atomic_tests": []})


def _result(run: _Run) -> dict:
    return sanitize_for_json({
        "threat_summary": run.threat_summary,
        "analysis_data": _public_analysis(run.analysis_data),
        "mitre_mapping": {"techniques": run.mitre_techniques, "tactic_summary": run.tactic_summary, "tags": run.mitre_tags},
        "sigma_match": run.sigma_match,
        "ioc_sigma_rules": run.ioc_sigma_rules,
        "generated_sigma_rules": run.all_sigma,
        "siem_queries": run.siem_queries,
        "hunting_queries": run.hunting_queries,
        "atomic_tests": run.atomic_tests,
        "sigma_matches": run.sigma_matches,
        "errors": run.errors,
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
    yield from _read_with_ai(source, engine, run)
    yield from _map_and_write(source, run)
    yield from _compare(corpus_dir, run)
    yield from _queries(engine, run)
    yield from _tests(engine, run)

    yield event("finalizing", 98, "Compiling final report...")
    result = _result(run)
    report_id = _save(source, engine, result)
    if report_id:
        result["id"] = report_id
    done = "Analysis complete" if not run.errors else f"Analysis complete with {len(run.errors)} failed step(s): {', '.join(run.errors)}"
    yield event("complete", 100, done, result)


def execute(acquire: Generator[Event, None, Source], engine: Engine, corpus_dir: str) -> Generator[Event, None, None]:
    """A full run: read the report, then analyze it. Failures end the stream with an error event."""
    try:
        source = yield from acquire
        yield from analyze(source, engine, corpus_dir)
    except SourceError as e:
        yield event("error", 0, str(e))
    except Exception as e:
        logger.error(f"Analysis error: {e}\n{traceback.format_exc()}")
        yield event("error", 0, str(e))
