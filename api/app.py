from flask import Flask, request, jsonify
from flask_cors import CORS
import sys
import os
import requests
from bs4 import BeautifulSoup
from datetime import datetime
import traceback

# Import PERSEPTOR modules
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
sys.path.insert(0, parent_dir)

# PERSEPTOR v2.0 - Config and Logging
from modules.config import config
from modules.logging_config import (
    setup_logging,
    get_logger,
    create_flask_request_logger,
)

# Initialize structured logging
setup_logging(
    level=config.logging.level,
    log_format=config.logging.format,
    file_path=config.logging.file_path,
)
logger = get_logger("api")

from modules.quality_analyzer import create_qa_system
from modules.ai_engine import (
    summarize_threat_report,
    extract_iocs_ttps_gpt,
    safe_json_parse,
    generate_more_sigma_rules_from_article,
    convert_sigma_to_siem_queries,
    generate_atomic_tests_from_sigma,
    generate_threat_hunting_queries,
)
from modules.content_fetcher import (
    get_dynamic_image_urls,
    extract_image_urls_static,
    extract_text_from_images,
    fetch_page_content,
    extract_text_from_pdf_bytes,
)

# ─── Smart URL Fetcher ────────────────────────────────────────────────────────

_FETCH_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate",
}

def _smart_fetch_url(url: str) -> tuple:
    """
    Fetch URL content with fallback strategy:
    1. requests + BeautifulSoup with proper headers
    2. If text is too short (<200 chars) or HTTP fails, use Playwright for JS-rendered pages
    Returns (text_content, soup, used_playwright)
    """
    soup = None
    text_content = ""
    http_failed = False

    # Step 1: Try standard HTTP fetch with proper headers
    try:
        session = requests.Session()
        session.headers.update(_FETCH_HEADERS)
        resp = session.get(url, timeout=30, allow_redirects=True)
        resp.raise_for_status()
        soup = BeautifulSoup(resp.content, "html.parser")
    except requests.exceptions.RequestException as e:
        # Retry once with SSL verification disabled (some sites have cert issues)
        logger.warning(f"HTTP fetch failed for {url}: {e} — retrying with verify=False")
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            resp = requests.get(url, timeout=30, headers=_FETCH_HEADERS,
                                allow_redirects=True, verify=False)
            resp.raise_for_status()
            soup = BeautifulSoup(resp.content, "html.parser")
        except requests.exceptions.RequestException as e2:
            logger.warning(f"HTTP retry also failed for {url}: {e2} — will try Playwright")
            http_failed = True

    if soup is None:
        soup = BeautifulSoup("", "html.parser")

    # Remove script/style/nav/footer noise before extracting text
    if not http_failed:
        for tag in soup(["script", "style", "nav", "footer", "header", "noscript", "aside"]):
            tag.decompose()

    import re as _re

    # Try multiple strategies to find the main content area (best match wins)
    best_text = ""

    # Strategy 1: Common article body class names
    _content_classes = [
        "articlebody", "article-body", "article-content",
        "entry-content", "post-body", "post-content",
        "story-body", "content-body", "blog-content",
        "article__body", "articleBody",
    ]
    for cls_name in _content_classes:
        el = soup.find(class_=lambda x: x and cls_name in str(x).lower())
        if el:
            candidate = el.get_text(separator="\n", strip=True)
            if len(candidate) > len(best_text):
                best_text = candidate

    # Strategy 2: <article> or <main> tags
    if len(best_text) < 200:
        for tag_name in ["article", "main"]:
            el = soup.find(tag_name)
            if el:
                candidate = el.get_text(separator="\n", strip=True)
                if len(candidate) > len(best_text):
                    best_text = candidate

    # Strategy 3: Largest <div> with significant text (heuristic)
    if len(best_text) < 200:
        for div in soup.find_all("div"):
            div_text = div.get_text(separator="\n", strip=True)
            if len(div_text) > len(best_text) and len(div_text) > 300:
                # Avoid huge wrapper divs — check text density
                html_len = len(str(div))
                if html_len > 0 and len(div_text) / html_len > 0.15:
                    best_text = div_text

    # Strategy 4: Full page text as last resort
    if len(best_text) < 200:
        best_text = soup.get_text(separator="\n", strip=True)

    text_content = _re.sub(r'\n{3,}', '\n\n', best_text).strip()

    # Step 1b: Extract structured data from HTML tables (IoC tables, hash tables)
    # Tables often contain hashes/filenames that get broken across lines with get_text()
    if not http_failed and soup:
        table_sections = []
        for table in soup.find_all("table"):
            rows = table.find_all("tr")
            if not rows:
                continue
            # Extract header
            headers_row = rows[0].find_all(["th", "td"])
            col_headers = [h.get_text(strip=True) for h in headers_row]
            # Extract data rows
            data_rows = []
            for row in rows[1:]:
                cells = row.find_all(["td", "th"])
                cell_texts = [c.get_text(separator=" ", strip=True) for c in cells]
                if any(cell_texts):
                    data_rows.append(cell_texts)
            if data_rows:
                table_text = "\n[TABLE: " + " | ".join(col_headers) + "]\n"
                for dr in data_rows:
                    table_text += " | ".join(dr) + "\n"
                table_sections.append(table_text)
        if table_sections:
            text_content += "\n\n[STRUCTURED_TABLES]\n" + "\n".join(table_sections)
            logger.info(f"Extracted {len(table_sections)} structured tables from HTML")

    # Step 1c: Reconstruct hex hashes broken across lines
    # SHA-1 (40 chars) and SHA-256 (64 chars) often split across 2 lines in table text
    def _reconstruct_hashes(text):
        lines = text.split('\n')
        reconstructed = []
        i = 0
        while i < len(lines):
            line = lines[i].strip()
            # Check if this line is purely hex chars (potential broken hash)
            if _re.match(r'^[a-fA-F0-9]{16,32}$', line) and i + 1 < len(lines):
                next_line = lines[i + 1].strip()
                if _re.match(r'^[a-fA-F0-9]{16,32}$', next_line):
                    combined = line + next_line
                    if len(combined) in (32, 40, 64):  # MD5, SHA-1, SHA-256
                        reconstructed.append(f"[HASH-{len(combined)}] {combined}")
                        i += 2
                        continue
            reconstructed.append(lines[i])
            i += 1
        return '\n'.join(reconstructed)

    text_content = _reconstruct_hashes(text_content)

    # Step 2: If HTTP failed or text is too short, try Playwright for JS-rendered content
    if http_failed or len(text_content) < 200:
        reason = "HTTP failed" if http_failed else f"only {len(text_content)} chars"
        logger.info(f"Static fetch insufficient ({reason}), trying Playwright...")
        try:
            pw_result = fetch_page_content(url, wait_time=12)
            pw_text = pw_result.get("text", "")
            if len(pw_text) > len(text_content):
                logger.info(f"Playwright got {len(pw_text)} chars (vs {len(text_content)} static)")
                text_content = pw_text
                return text_content, soup, True
        except Exception as e:
            logger.warning(f"Playwright fallback failed: {e}")

    return text_content, soup, False
from modules.sigma_generator import (
    generate_sigma_rules_for_analysis,
    sigma_rules_to_yaml,
    generate_sigma_rules_for_commands,
)
from modules.siem_query_generator import generate_siem_queries, siem_queries_to_flat
from modules.mitre_mapping import map_iocs_to_mitre, get_mitre_tags, get_tactic_summary
from modules.sigma_matcher import match_report, flatten_matches, warm_up as warm_sigma_index
from modules.ai.provider_factory import get_provider, get_available_providers
from modules.database import init_db, ReportRepository, RuleRepository, TokenUsageRepository
from modules.session_manager import session_manager
from modules.middleware import rate_limit, validate_json_content_type
from modules.security import (
    validate_url,
    validate_api_key,
    validate_prompt,
    sanitize_for_json,
    apply_security_headers,
)
import json
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
import time

app = Flask(__name__)

# CORS with configurable origins
CORS(app, resources={r"/api/*": {"origins": config.security.cors_origins}}, supports_credentials=True)

# Request/response logging middleware
create_flask_request_logger(app)

# Security headers on all responses
@app.after_request
def add_security_headers(response):
    return apply_security_headers(response)

# Initialize database
init_db()

SIGMA_CORPUS_DIR = os.path.join(parent_dir, "Global_Sigma_Rules")
warm_sigma_index(SIGMA_CORPUS_DIR)
logger.info("Database initialized")

# Initialize QA system
qa_system = None

def get_qa_system(openai_api_key="", provider_name="openai", model_name=None):
    """Get or create QA system with multi-provider support."""
    global qa_system
    # Always recreate if provider changed
    qa_system = create_qa_system(
        openai_api_key=openai_api_key,
        model_name=model_name or config.default_model,
        provider_name=provider_name,
    )
    return qa_system


def _extract_provider_params(data):
    """
    Extract provider parameters from request data OR session token.
    Priority: session token > request body > defaults.
    """
    api_key = ''
    provider_name = data.get('provider', 'openai')
    model_name = data.get('model', None)

    # 1) Try session token first (from X-Session-Token header)
    session_token = request.headers.get('X-Session-Token')
    if session_token:
        session_data = session_manager.validate_session(session_token)
        if session_data:
            api_key = session_data['api_key']
            # Session provider/model override request body if not explicitly set
            if not data.get('provider'):
                provider_name = session_data.get('provider', 'openai')
            if not data.get('model') and session_data.get('model_preference'):
                model_name = session_data['model_preference']
            logger.info(f"API key resolved from session token (provider: {provider_name})")
        else:
            logger.warning("Invalid or expired session token provided")

    # 2) Fallback to request body
    if not api_key:
        api_key = data.get('api_key') or data.get('openai_api_key', '')

    # Auto-detect provider from key prefix if not specified
    if provider_name == 'openai' and api_key:
        if api_key.startswith('sk-ant-'):
            provider_name = 'anthropic'
        elif api_key.startswith('AIza'):
            provider_name = 'google'

    return api_key, provider_name, model_name

@app.route('/api/analyze/stream', methods=['POST', 'OPTIONS'])
def analyze_url_stream():
    """SSE streaming analysis with parallel AI calls for maximum speed."""
    if request.method == 'OPTIONS':
        return jsonify({'status': 'ok'})

    try:
        data = request.json
        if not data:
            raise ValueError("No JSON data received")

        url = data.get('url')
        if not url:
            raise ValueError("URL is required")

        url_valid, url_error = validate_url(url)
        if not url_valid:
            return jsonify({"error": url_error}), 400

        api_key, provider_name, model_name = _extract_provider_params(data)
        if not api_key:
            raise ValueError("API key is required")

        key_valid, key_error = validate_api_key(api_key)
        if not key_valid:
            return jsonify({"error": key_error}), 400

        openai_api_key = api_key

    except Exception as e:
        return jsonify({"error": str(e)}), 400

    def generate():
        import json as _json

        def sse(stage, progress, message, data=None):
            payload = {"stage": stage, "progress": progress, "message": message}
            if data is not None:
                payload["data"] = data
            return f"data: {_json.dumps(payload, default=str)}\n\n"

        try:
            # ── Stage 1: Fetch URL ────────────────────────────────────
            yield sse("fetching", 5, "Fetching URL content...")

            try:
                text_content, soup, used_pw = _smart_fetch_url(url)
            except Exception as e:
                yield sse("error", 0, f"Error fetching URL: {str(e)}")
                return

            method_label = "Playwright (JS-rendered)" if used_pw else "static HTML"
            yield sse("fetched", 10, f"Fetched {len(text_content)} chars via {method_label}")

            # ── Stage 2a: OCR (must finish before AI calls) ───────────
            yield sse("ocr", 12, "Extracting images and running OCR...")

            images_ocr_text = ""
            try:
                static_imgs = extract_image_urls_static(soup, url)
                dynamic_imgs = get_dynamic_image_urls(url)
                all_imgs = list(set(static_imgs + dynamic_imgs))
                if all_imgs:
                    images_ocr_text = extract_text_from_images(all_imgs)
            except Exception as e:
                logger.error(f"OCR error: {e}")

            combined_text = text_content
            if images_ocr_text:
                combined_text = text_content + "\n\n[IMAGE_OCR_SECTION]\n" + images_ocr_text

            # Validate extracted text
            if not combined_text or len(combined_text.strip()) < 50:
                yield sse("error", 0,
                    f"Could not extract sufficient text from URL ({len(combined_text.strip())} chars). "
                    "The page may require JavaScript rendering or may be blocking automated access.")
                return

            yield sse("ocr_done", 20, f"OCR complete ({len(images_ocr_text)} chars from images)")

            # ── Stage 2b: Parallel AI calls ───────────────────────────
            yield sse("ai_parallel", 22, "Starting parallel AI analysis...")

            threat_summary = "Could not generate threat summary"
            analysis_data = {}
            more_sigma_rules = ""

            def _do_threat_summary():
                return summarize_threat_report(
                    text=combined_text,
                    openai_api_key=openai_api_key,
                    provider_name=provider_name,
                    model_name=model_name,
                )

            def _do_ioc_extraction():
                from modules.pipeline.output_validator import OutputValidator as OV
                gpt_json_str = extract_iocs_ttps_gpt(
                    combined_text,
                    openai_api_key=openai_api_key,
                    provider_name=provider_name,
                    model_name=model_name,
                )
                is_valid, parsed = OV.validate_json(gpt_json_str)
                if is_valid and isinstance(parsed, dict):
                    return parsed
                return safe_json_parse(gpt_json_str)

            def _do_ai_sigma():
                return generate_more_sigma_rules_from_article(
                    article_text=text_content,
                    images_ocr_text=images_ocr_text,
                    openai_api_key=openai_api_key,
                    provider_name=provider_name,
                    model_name=model_name,
                )

            with ThreadPoolExecutor(max_workers=3) as executor:
                future_summary = executor.submit(_do_threat_summary)
                future_ioc = executor.submit(_do_ioc_extraction)
                future_ai_sigma = executor.submit(_do_ai_sigma)

                yield sse("threat_summary", 25, "AI analyzing threat landscape...")
                yield sse("ioc_extraction", 25, "AI extracting IoCs and TTPs...")
                yield sse("ai_sigma", 25, "AI generating Sigma rules...")

                # Wait for threat summary
                try:
                    threat_summary = future_summary.result(timeout=300)
                    yield sse("threat_summary_done", 40, "Threat summary complete",
                             {"threat_summary": threat_summary})
                except Exception as e:
                    logger.error(f"Threat summary error: {e}")
                    yield sse("threat_summary_done", 40, f"Threat summary failed: {str(e)[:100]}")

                # Wait for IoC extraction
                try:
                    analysis_data = future_ioc.result(timeout=300)
                    ioc_count = sum(
                        len(v) for v in analysis_data.get("indicators_of_compromise", {}).values()
                        if isinstance(v, list)
                    )
                    yield sse("ioc_done", 50, f"Extracted {ioc_count} IoCs",
                             {"analysis_data": {
                                 "indicators_of_compromise": analysis_data.get("indicators_of_compromise", {}),
                                 "ttps": analysis_data.get("ttps", []),
                                 "threat_actors": analysis_data.get("threat_actors", []),
                                 "tools_or_malware": analysis_data.get("tools_or_malware", []),
                             }})
                except Exception as e:
                    logger.error(f"IoC extraction error: {e}")
                    analysis_data = {}
                    yield sse("ioc_done", 50, f"IoC extraction failed: {str(e)[:100]}")

                # Wait for AI Sigma
                try:
                    raw_sigma = future_ai_sigma.result(timeout=300)
                    if raw_sigma and not raw_sigma.startswith("Error"):
                        rules = []
                        current_rule = []
                        for line in raw_sigma.split('\n'):
                            if line.strip().startswith('title:'):
                                if current_rule:
                                    rules.append('\n'.join(current_rule))
                                current_rule = [line]
                            elif not any(skip in line for skip in [
                                '–––––––', 'These rules can be further tuned',
                                'Below are two Sigma rules', 'This rule detects',
                                'This query searches'
                            ]):
                                if current_rule or line.strip():
                                    current_rule.append(line)
                        if current_rule:
                            rules.append('\n'.join(current_rule))
                        more_sigma_rules = '\n\n'.join(rules)
                except Exception as e:
                    logger.error(f"AI Sigma error: {e}")
                    more_sigma_rules = ""

            # ── Stage 3: Parallel rule generation ─────────────────────
            yield sse("rules", 55, "Generating detection rules...")

            mitre_techniques = []
            mitre_tags = []
            tactic_summary = {}
            ioc_sigma_rules = []
            ioc_sigma_yaml = ""
            sigma_matches = []

            def _do_mitre():
                techs = map_iocs_to_mitre(analysis_data)
                tags = get_mitre_tags(techs)
                tac_sum = get_tactic_summary(techs)
                return techs, tags, tac_sum

            def _do_ioc_sigma():
                rules = generate_sigma_rules_for_analysis(analysis_data, article_url=url)
                yaml_str = sigma_rules_to_yaml(rules)
                return rules, yaml_str


            mitre_techniques = []
            with ThreadPoolExecutor(max_workers=3) as executor:
                future_mitre = executor.submit(_do_mitre)
                future_ioc_sigma = executor.submit(_do_ioc_sigma)

                try:
                    mitre_techniques, mitre_tags, tactic_summary = future_mitre.result(timeout=120)
                    yield sse("mitre_done", 68, f"Mapped {len(mitre_techniques)} MITRE techniques",
                             {"mitre_mapping": {
                                 "techniques": mitre_techniques,
                                 "tactic_summary": tactic_summary,
                                 "tags": mitre_tags,
                             }})
                except Exception as e:
                    logger.error(f"MITRE error: {e}")
                    yield sse("mitre_done", 68, "MITRE mapping failed")

                try:
                    ioc_sigma_rules, ioc_sigma_yaml = future_ioc_sigma.result(timeout=120)
                    yield sse("sigma_done", 75, f"Generated {len(ioc_sigma_rules)} Sigma rules")
                except Exception as e:
                    logger.error(f"IoC Sigma error: {e}")
                    yield sse("sigma_done", 75, "Sigma generation failed")

            # ── Combine all Sigma drafts ─────────────────────────────
            all_sigma_yaml = ioc_sigma_yaml
            if more_sigma_rules:
                all_sigma_yaml = (all_sigma_yaml + "\n---\n" + more_sigma_rules) if all_sigma_yaml else more_sigma_rules

            # ── Compare drafts and techniques with the SigmaHQ corpus ──
            yield sse("sigma_match", 76, "Comparing drafts with SigmaHQ...")
            sigma_match = {}
            sigma_matches = []
            try:
                techniques = list(analysis_data.get("ttps", []) or []) + [
                    {"mitre_id": t.get("technique_id"), "technique_name": t.get("technique_name"), "description": t.get("description", "")}
                    for t in (mitre_techniques or []) if isinstance(t, dict)
                ]
                sigma_match = match_report(
                    SIGMA_CORPUS_DIR,
                    drafts_yaml=all_sigma_yaml,
                    techniques=[t for t in techniques if isinstance(t, dict)],
                    iocs=analysis_data.get("indicators_of_compromise", {}),
                    context_terms=list(analysis_data.get("tools_or_malware", []) or []) + list(analysis_data.get("threat_actors", []) or []),
                )
                sigma_matches = flatten_matches(sigma_match)
                yield sse("sigma_match_done", 80,
                          f"{len(sigma_matches)} SigmaHQ rules overlap your drafts; "
                          f"{len(sigma_match.get('by_technique', {}))} techniques have community rules",
                          {"sigma_match": sigma_match, "sigma_matches": sigma_matches})
            except Exception as e:
                logger.error(f"SigmaHQ matching error: {e}")
                yield sse("sigma_match_done", 80, "SigmaHQ comparison failed")

            # ── Stage 4: SIEM + Hunting queries (parallel) ───────────
            yield sse("siem", 82, "Generating SIEM detection & hunting queries...")

            siem_queries = {
                "splunk": {"description": "", "query": "", "notes": ""},
                "qradar": {"description": "", "query": "", "notes": ""},
                "elastic": {"description": "", "query": "", "notes": ""},
                "sentinel": {"description": "", "query": "", "notes": ""},
            }
            hunting_queries = {}

            def _do_siem_ai():
                if not all_sigma_yaml or len(all_sigma_yaml.strip()) < 20:
                    return None
                return convert_sigma_to_siem_queries(
                    sigma_rules=all_sigma_yaml,
                    openai_api_key=openai_api_key,
                    provider_name=provider_name,
                    model_name=model_name,
                )

            def _do_hunting():
                # Build context summaries for hunting
                ttps_list = analysis_data.get("ttps", [])
                ttps_str = "; ".join(
                    f"{t.get('mitre_id', '')} {t.get('technique_name', '')}" if isinstance(t, dict) else str(t)
                    for t in ttps_list[:15]
                )
                iocs = analysis_data.get("indicators_of_compromise", {})
                iocs_parts = []
                for k, v in iocs.items():
                    if isinstance(v, list) and v:
                        iocs_parts.append(f"{k}: {', '.join(str(x) for x in v[:5])}")
                iocs_str = "; ".join(iocs_parts)
                return generate_threat_hunting_queries(
                    threat_summary=threat_summary,
                    ttps_summary=ttps_str,
                    iocs_summary=iocs_str,
                    openai_api_key=openai_api_key,
                    provider_name=provider_name,
                    model_name=model_name,
                )

            with ThreadPoolExecutor(max_workers=2) as executor:
                future_siem_ai = executor.submit(_do_siem_ai)
                future_hunting = executor.submit(_do_hunting)

                try:
                    ai_siem = future_siem_ai.result(timeout=300)
                    if isinstance(ai_siem, dict):
                        for platform in ("splunk", "qradar", "elastic", "sentinel"):
                            if platform in ai_siem:
                                q = ai_siem[platform].get("query", "")
                                if isinstance(q, dict):
                                    q = json.dumps(q, indent=2)
                                elif not isinstance(q, str):
                                    q = str(q)
                                siem_queries[platform] = {
                                    "description": ai_siem[platform].get("description", ""),
                                    "query": q,
                                    "notes": ai_siem[platform].get("notes", ""),
                                }
                    yield sse("siem_done", 88, "SIEM detection queries ready")
                except Exception as e:
                    logger.error(f"SIEM AI error: {e}")
                    yield sse("siem_done", 88, "SIEM query generation failed")

                try:
                    hunting_queries = future_hunting.result(timeout=300)
                    if hunting_queries:
                        yield sse("hunting_done", 91, "Threat hunting queries ready",
                                 {"hunting_queries": hunting_queries})
                    else:
                        yield sse("hunting_done", 91, "Hunting query generation returned empty")
                except Exception as e:
                    logger.error(f"Hunting query error: {e}")
                    hunting_queries = {}
                    yield sse("hunting_done", 91, "Hunting query generation failed")

            # ── Stage 5: Atomic Red Team Test Scenarios ──────────────
            atomic_tests = []
            if all_sigma_yaml and len(all_sigma_yaml.strip()) > 20:
                yield sse("atomic_tests", 93, "Generating Atomic Red Team test scenarios...")
                try:
                    atomic_tests = generate_atomic_tests_from_sigma(
                        sigma_rules=all_sigma_yaml,
                        threat_context=threat_summary,
                        openai_api_key=openai_api_key,
                        provider_name=provider_name,
                        model_name=model_name,
                    )
                    yield sse("atomic_tests_done", 97, f"Generated {len(atomic_tests)} atomic test scenarios",
                             {"atomic_tests": atomic_tests})
                except Exception as e:
                    logger.error(f"Atomic test generation error: {e}")
                    yield sse("atomic_tests_done", 97, "Atomic test generation failed", {"atomic_tests": []})

            # ── Final result ──────────────────────────────────────────
            yield sse("finalizing", 98, "Compiling final report...")

            response = {
                "threat_summary": threat_summary,
                "analysis_data": {
                    "indicators_of_compromise": analysis_data.get("indicators_of_compromise", {}),
                    "ttps": analysis_data.get("ttps", []),
                    "threat_actors": analysis_data.get("threat_actors", []),
                    "tools_or_malware": analysis_data.get("tools_or_malware", []),
                },
                "mitre_mapping": {
                    "techniques": mitre_techniques,
                    "tactic_summary": tactic_summary,
                    "tags": mitre_tags,
                },
                "sigma_match": sigma_match,
                "ioc_sigma_rules": ioc_sigma_rules,
                "generated_sigma_rules": all_sigma_yaml,
                "siem_queries": siem_queries,
                "hunting_queries": hunting_queries,
                "atomic_tests": atomic_tests,
                "sigma_matches": sigma_matches,
            }

            response = sanitize_for_json(response)

            # Save to database
            try:
                report_data = {
                    'id': str(uuid.uuid4()),
                    'url': url,
                    'timestamp': datetime.now().isoformat(),
                    'provider': provider_name,
                    'model': model_name,
                    **response
                }
                ReportRepository.create(report_data)
                response['id'] = report_data['id']
                logger.info(f"Saved report with ID: {report_data['id']}")
            except Exception as e:
                logger.error(f"Error saving report: {e}")

            yield sse("complete", 100, "Analysis complete!", response)

        except Exception as e:
            logger.error(f"Stream analysis error: {e}")
            logger.error(traceback.format_exc())
            yield sse("error", 0, str(e))

    return app.response_class(
        generate(),
        mimetype='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no',
            'Connection': 'keep-alive',
        }
    )


@app.route('/api/analyze/pdf/stream', methods=['POST', 'OPTIONS'])
def analyze_pdf_stream():
    """SSE streaming analysis for uploaded PDF files."""
    if request.method == 'OPTIONS':
        return jsonify({'status': 'ok'})

    try:
        # Validate PDF file presence
        if 'pdf' not in request.files:
            raise ValueError("No PDF file provided")

        pdf_file = request.files['pdf']
        if pdf_file.filename == '':
            raise ValueError("No file selected")

        if not pdf_file.filename.lower().endswith('.pdf'):
            raise ValueError("Only PDF files are accepted")

        # Read PDF bytes (check size: max 20MB)
        pdf_bytes = pdf_file.read()
        if len(pdf_bytes) > 20 * 1024 * 1024:
            raise ValueError("PDF file exceeds 20MB limit")

        if len(pdf_bytes) == 0:
            raise ValueError("PDF file is empty")

        pdf_filename = pdf_file.filename

        # Extract provider params from form data
        form_data = {
            'provider': request.form.get('provider', 'openai'),
            'model': request.form.get('model', None),
            'openai_api_key': request.form.get('openai_api_key', ''),
            'api_key': request.form.get('api_key', ''),
        }
        api_key, provider_name, model_name = _extract_provider_params(form_data)
        if not api_key:
            raise ValueError("API key is required")

        key_valid, key_error = validate_api_key(api_key)
        if not key_valid:
            return jsonify({"error": key_error}), 400

        openai_api_key = api_key

    except Exception as e:
        return jsonify({"error": str(e)}), 400

    def generate():
        import json as _json

        def sse(stage, progress, message, data=None):
            payload = {"stage": stage, "progress": progress, "message": message}
            if data is not None:
                payload["data"] = data
            return f"data: {_json.dumps(payload, default=str)}\n\n"

        try:
            # ── Stage 1: Extract text from PDF ─────────────────────────
            yield sse("fetching", 5, f"Extracting text from PDF: {pdf_filename}...")

            try:
                combined_text = extract_text_from_pdf_bytes(pdf_bytes)
            except Exception as e:
                yield sse("error", 0, f"Error reading PDF: {str(e)}")
                return

            if not combined_text or len(combined_text.strip()) < 50:
                yield sse("error", 0,
                    f"Could not extract sufficient text from PDF ({len(combined_text.strip())} chars). "
                    "The PDF may be image-based or contain very little text.")
                return

            text_content = combined_text
            images_ocr_text = ""  # No image OCR for PDF uploads

            yield sse("fetched", 15, f"Extracted {len(combined_text)} chars from PDF")
            yield sse("ocr_done", 20, "PDF text extraction complete")

            # ── Stage 2: Parallel AI calls ─────────────────────────────
            yield sse("ai_parallel", 22, "Starting parallel AI analysis...")

            threat_summary = "Could not generate threat summary"
            analysis_data = {}
            more_sigma_rules = ""

            def _do_threat_summary():
                return summarize_threat_report(
                    text=combined_text,
                    openai_api_key=openai_api_key,
                    provider_name=provider_name,
                    model_name=model_name,
                )

            def _do_ioc_extraction():
                from modules.pipeline.output_validator import OutputValidator as OV
                gpt_json_str = extract_iocs_ttps_gpt(
                    combined_text,
                    openai_api_key=openai_api_key,
                    provider_name=provider_name,
                    model_name=model_name,
                )
                is_valid, parsed = OV.validate_json(gpt_json_str)
                if is_valid and isinstance(parsed, dict):
                    return parsed
                return safe_json_parse(gpt_json_str)

            def _do_ai_sigma():
                return generate_more_sigma_rules_from_article(
                    article_text=text_content,
                    images_ocr_text=images_ocr_text,
                    openai_api_key=openai_api_key,
                    provider_name=provider_name,
                    model_name=model_name,
                )

            with ThreadPoolExecutor(max_workers=3) as executor:
                future_summary = executor.submit(_do_threat_summary)
                future_ioc = executor.submit(_do_ioc_extraction)
                future_ai_sigma = executor.submit(_do_ai_sigma)

                yield sse("threat_summary", 25, "AI analyzing threat landscape...")
                yield sse("ioc_extraction", 25, "AI extracting IoCs and TTPs...")
                yield sse("ai_sigma", 25, "AI generating Sigma rules...")

                try:
                    threat_summary = future_summary.result(timeout=300)
                    yield sse("threat_summary_done", 40, "Threat summary complete",
                             {"threat_summary": threat_summary})
                except Exception as e:
                    logger.error(f"Threat summary error: {e}")
                    yield sse("threat_summary_done", 40, f"Threat summary failed: {str(e)[:100]}")

                try:
                    analysis_data = future_ioc.result(timeout=300)
                    ioc_count = sum(
                        len(v) for v in analysis_data.get("indicators_of_compromise", {}).values()
                        if isinstance(v, list)
                    )
                    yield sse("ioc_done", 50, f"Extracted {ioc_count} IoCs",
                             {"analysis_data": {
                                 "indicators_of_compromise": analysis_data.get("indicators_of_compromise", {}),
                                 "ttps": analysis_data.get("ttps", []),
                                 "threat_actors": analysis_data.get("threat_actors", []),
                                 "tools_or_malware": analysis_data.get("tools_or_malware", []),
                             }})
                except Exception as e:
                    logger.error(f"IoC extraction error: {e}")
                    analysis_data = {}
                    yield sse("ioc_done", 50, f"IoC extraction failed: {str(e)[:100]}")

                try:
                    raw_sigma = future_ai_sigma.result(timeout=300)
                    if raw_sigma and not raw_sigma.startswith("Error"):
                        rules = []
                        current_rule = []
                        for line in raw_sigma.split('\n'):
                            if line.strip().startswith('title:'):
                                if current_rule:
                                    rules.append('\n'.join(current_rule))
                                current_rule = [line]
                            elif not any(skip in line for skip in [
                                '–––––––', 'These rules can be further tuned',
                                'Below are two Sigma rules', 'This rule detects',
                                'This query searches'
                            ]):
                                if current_rule or line.strip():
                                    current_rule.append(line)
                        if current_rule:
                            rules.append('\n'.join(current_rule))
                        more_sigma_rules = '\n\n'.join(rules)
                except Exception as e:
                    logger.error(f"AI Sigma error: {e}")
                    more_sigma_rules = ""

            # ── Stage 3: Parallel rule generation ─────────────────────
            yield sse("rules", 55, "Generating detection rules...")

            mitre_techniques = []
            mitre_tags = []
            tactic_summary = {}
            ioc_sigma_rules = []
            ioc_sigma_yaml = ""
            sigma_matches = []

            def _do_mitre():
                techs = map_iocs_to_mitre(analysis_data)
                tags = get_mitre_tags(techs)
                tac_sum = get_tactic_summary(techs)
                return techs, tags, tac_sum

            def _do_ioc_sigma():
                rules = generate_sigma_rules_for_analysis(analysis_data, article_url=f"pdf://{pdf_filename}")
                yaml_str = sigma_rules_to_yaml(rules)
                return rules, yaml_str

            mitre_techniques = []
            with ThreadPoolExecutor(max_workers=3) as executor:
                future_mitre = executor.submit(_do_mitre)
                future_ioc_sigma = executor.submit(_do_ioc_sigma)

                try:
                    mitre_techniques, mitre_tags, tactic_summary = future_mitre.result(timeout=120)
                    yield sse("mitre_done", 68, f"Mapped {len(mitre_techniques)} MITRE techniques",
                             {"mitre_mapping": {
                                 "techniques": mitre_techniques,
                                 "tactic_summary": tactic_summary,
                                 "tags": mitre_tags,
                             }})
                except Exception as e:
                    logger.error(f"MITRE error: {e}")
                    yield sse("mitre_done", 68, "MITRE mapping failed")

                try:
                    ioc_sigma_rules, ioc_sigma_yaml = future_ioc_sigma.result(timeout=120)
                    yield sse("sigma_done", 75, f"Generated {len(ioc_sigma_rules)} Sigma rules")
                except Exception as e:
                    logger.error(f"IoC Sigma error: {e}")
                    yield sse("sigma_done", 75, "Sigma generation failed")

            # ── Combine all Sigma drafts ─────────────────────────────
            all_sigma_yaml = ioc_sigma_yaml
            if more_sigma_rules:
                all_sigma_yaml = (all_sigma_yaml + "\n---\n" + more_sigma_rules) if all_sigma_yaml else more_sigma_rules

            # ── Compare drafts and techniques with the SigmaHQ corpus ──
            yield sse("sigma_match", 76, "Comparing drafts with SigmaHQ...")
            sigma_match = {}
            sigma_matches = []
            try:
                techniques = list(analysis_data.get("ttps", []) or []) + [
                    {"mitre_id": t.get("technique_id"), "technique_name": t.get("technique_name"), "description": t.get("description", "")}
                    for t in (mitre_techniques or []) if isinstance(t, dict)
                ]
                sigma_match = match_report(
                    SIGMA_CORPUS_DIR,
                    drafts_yaml=all_sigma_yaml,
                    techniques=[t for t in techniques if isinstance(t, dict)],
                    iocs=analysis_data.get("indicators_of_compromise", {}),
                    context_terms=list(analysis_data.get("tools_or_malware", []) or []) + list(analysis_data.get("threat_actors", []) or []),
                )
                sigma_matches = flatten_matches(sigma_match)
                yield sse("sigma_match_done", 80,
                          f"{len(sigma_matches)} SigmaHQ rules overlap your drafts; "
                          f"{len(sigma_match.get('by_technique', {}))} techniques have community rules",
                          {"sigma_match": sigma_match, "sigma_matches": sigma_matches})
            except Exception as e:
                logger.error(f"SigmaHQ matching error: {e}")
                yield sse("sigma_match_done", 80, "SigmaHQ comparison failed")

            # ── Stage 4: SIEM + Hunting queries (parallel) ───────────
            yield sse("siem", 82, "Generating SIEM detection & hunting queries...")

            siem_queries = {
                "splunk": {"description": "", "query": "", "notes": ""},
                "qradar": {"description": "", "query": "", "notes": ""},
                "elastic": {"description": "", "query": "", "notes": ""},
                "sentinel": {"description": "", "query": "", "notes": ""},
            }
            hunting_queries = {}

            def _do_siem_ai():
                if not all_sigma_yaml or len(all_sigma_yaml.strip()) < 20:
                    return None
                return convert_sigma_to_siem_queries(
                    sigma_rules=all_sigma_yaml,
                    openai_api_key=openai_api_key,
                    provider_name=provider_name,
                    model_name=model_name,
                )

            def _do_hunting():
                ttps_list = analysis_data.get("ttps", [])
                ttps_str = "; ".join(
                    f"{t.get('mitre_id', '')} {t.get('technique_name', '')}" if isinstance(t, dict) else str(t)
                    for t in ttps_list[:15]
                )
                iocs = analysis_data.get("indicators_of_compromise", {})
                iocs_parts = []
                for k, v in iocs.items():
                    if isinstance(v, list) and v:
                        iocs_parts.append(f"{k}: {', '.join(str(x) for x in v[:5])}")
                iocs_str = "; ".join(iocs_parts)
                return generate_threat_hunting_queries(
                    threat_summary=threat_summary,
                    ttps_summary=ttps_str,
                    iocs_summary=iocs_str,
                    openai_api_key=openai_api_key,
                    provider_name=provider_name,
                    model_name=model_name,
                )

            with ThreadPoolExecutor(max_workers=2) as executor:
                future_siem_ai = executor.submit(_do_siem_ai)
                future_hunting = executor.submit(_do_hunting)

                try:
                    ai_siem = future_siem_ai.result(timeout=300)
                    if isinstance(ai_siem, dict):
                        for platform in ("splunk", "qradar", "elastic", "sentinel"):
                            if platform in ai_siem:
                                q = ai_siem[platform].get("query", "")
                                if isinstance(q, dict):
                                    q = json.dumps(q, indent=2)
                                elif not isinstance(q, str):
                                    q = str(q)
                                siem_queries[platform] = {
                                    "description": ai_siem[platform].get("description", ""),
                                    "query": q,
                                    "notes": ai_siem[platform].get("notes", ""),
                                }
                    yield sse("siem_done", 88, "SIEM detection queries ready")
                except Exception as e:
                    logger.error(f"SIEM AI error: {e}")
                    yield sse("siem_done", 88, "SIEM query generation failed")

                try:
                    hunting_queries = future_hunting.result(timeout=300)
                    if hunting_queries:
                        yield sse("hunting_done", 91, "Threat hunting queries ready",
                                 {"hunting_queries": hunting_queries})
                    else:
                        yield sse("hunting_done", 91, "Hunting query generation returned empty")
                except Exception as e:
                    logger.error(f"Hunting query error: {e}")
                    hunting_queries = {}
                    yield sse("hunting_done", 91, "Hunting query generation failed")

            # ── Stage 5: Atomic Red Team ──────────────────────────────
            atomic_tests = []
            if all_sigma_yaml and len(all_sigma_yaml.strip()) > 20:
                yield sse("atomic_tests", 93, "Generating Atomic Red Team test scenarios...")
                try:
                    atomic_tests = generate_atomic_tests_from_sigma(
                        sigma_rules=all_sigma_yaml,
                        threat_context=threat_summary,
                        openai_api_key=openai_api_key,
                        provider_name=provider_name,
                        model_name=model_name,
                    )
                    yield sse("atomic_tests_done", 97, f"Generated {len(atomic_tests)} atomic test scenarios",
                             {"atomic_tests": atomic_tests})
                except Exception as e:
                    logger.error(f"Atomic test generation error: {e}")
                    yield sse("atomic_tests_done", 97, "Atomic test generation failed", {"atomic_tests": []})

            # ── Final result ──────────────────────────────────────────
            yield sse("finalizing", 98, "Compiling final report...")

            response = {
                "threat_summary": threat_summary,
                "analysis_data": {
                    "indicators_of_compromise": analysis_data.get("indicators_of_compromise", {}),
                    "ttps": analysis_data.get("ttps", []),
                    "threat_actors": analysis_data.get("threat_actors", []),
                    "tools_or_malware": analysis_data.get("tools_or_malware", []),
                },
                "mitre_mapping": {
                    "techniques": mitre_techniques,
                    "tactic_summary": tactic_summary,
                    "tags": mitre_tags,
                },
                "sigma_match": sigma_match,
                "ioc_sigma_rules": ioc_sigma_rules,
                "generated_sigma_rules": all_sigma_yaml,
                "siem_queries": siem_queries,
                "hunting_queries": hunting_queries,
                "atomic_tests": atomic_tests,
                "sigma_matches": sigma_matches,
            }

            response = sanitize_for_json(response)

            # Save to database
            try:
                report_data = {
                    'id': str(uuid.uuid4()),
                    'url': f"pdf://{pdf_filename}",
                    'timestamp': datetime.now().isoformat(),
                    'provider': provider_name,
                    'model': model_name,
                    **response
                }
                ReportRepository.create(report_data)
                response['id'] = report_data['id']
                logger.info(f"Saved PDF report with ID: {report_data['id']}")
            except Exception as e:
                logger.error(f"Error saving report: {e}")

            yield sse("complete", 100, "Analysis complete!", response)

        except Exception as e:
            logger.error(f"PDF stream analysis error: {e}")
            logger.error(traceback.format_exc())
            yield sse("error", 0, str(e))

    return app.response_class(
        generate(),
        mimetype='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no',
            'Connection': 'keep-alive',
        }
    )


@app.route('/api/generate_rule', methods=['POST', 'OPTIONS'])
def generate_rule():
    logger.info(f"generate_rule called with method: {request.method}")
    
    if request.method == 'OPTIONS':
        logger.info("Handling OPTIONS request")
        return '', 204
        
    try:
        logger.info("Processing POST request to generate_rule")
        data = request.get_json()
        logger.info(f"Received data: {data}")
        
        prompt = data.get('prompt')
        api_key, provider_name, model_name = _extract_provider_params(data)

        logger.info(f"Provider: {provider_name}, API Key provided: {bool(api_key)}")

        if not prompt or not api_key:
            logger.error("Missing required parameters")
            return jsonify({'error': 'Missing required parameters (prompt + api_key/openai_api_key)'}), 400

        # Validate prompt
        prompt_valid, prompt_error = validate_prompt(prompt)
        if not prompt_valid:
            return jsonify({'error': prompt_error}), 400

        # Validate API key
        key_valid, key_error = validate_api_key(api_key)
        if not key_valid:
            return jsonify({'error': key_error}), 400

        # Get QA system instance with multi-provider support
        qa = get_qa_system(api_key, provider_name, model_name)
        
        # Generate rule using QA system
        result = qa._generate_response(prompt, "sigma")
        
        if not result or "rule" not in result:
            return jsonify({'error': 'Failed to generate rule'}), 500

        # Calculate confidence score
        confidence_result = qa.confidence_calculator.calculate_confidence(result["rule"], result.get("test_cases", []))

        # Ensure author is set to PERSEPTOR
        if "rule" in result and isinstance(result["rule"], dict):
            result["rule"]["author"] = "PERSEPTOR"
            result["rule"]["date"] = datetime.now().strftime('%Y/%m/%d')

        # Save the rule to storage
        rule_data = {
            'id': str(uuid.uuid4()),
            'title': result["rule"].get("title", "Untitled Rule"),
            'description': result["rule"].get("description", ""),
            'author': result["rule"].get("author", "PERSEPTOR"),
            'date': result["rule"].get("date", datetime.now().strftime('%Y/%m/%d')),
            'product': 'sigma',
            'confidence_score': confidence_result["overall_score"],
            'mitre_techniques': result.get("mitre_techniques", []),
            'test_cases': result.get("test_cases", []),
            'recommendations': result.get("recommendations", []),
            'references': result.get("references", []),
            'rule_content': result["rule"],
            'created_at': datetime.now().isoformat()
        }
        
        RuleRepository.create(rule_data)

        return jsonify({
            'rule': result["rule"],
            'explanation': result.get("explanation", ""),
            'test_cases': result.get("test_cases", []),
            'mitre_techniques': result.get("mitre_techniques", []),
            'recommendations': result.get("recommendations", []),
            'references': result.get("references", []),
            'confidence_score': confidence_result["overall_score"],
            'component_scores': confidence_result["component_scores"],
            'explanations': confidence_result.get("explanations", {}),
            'weights': confidence_result.get("weights", {}),
            'maturity': confidence_result.get("maturity", {}),
            'status': 'success'
        })
        
    except Exception as e:
        print(f"Error in generate_rule: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/rules', methods=['GET'])
@rate_limit("read")
def get_rules():
    """Get all created rules from database"""
    try:
        rules = RuleRepository.list_all()
        return jsonify({
            'rules': rules,
            'count': len(rules)
        })
    except Exception as e:
        logger.error(f"Error fetching rules: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/rules/<rule_id>', methods=['DELETE'])
def delete_rule(rule_id):
    """Delete a specific rule from database"""
    try:
        deleted = RuleRepository.delete(rule_id)
        if not deleted:
            return jsonify({'error': 'Rule not found'}), 404
        return jsonify({'message': 'Rule deleted successfully'})
    except Exception as e:
        logger.error(f"Error deleting rule: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/rules/<rule_id>/download', methods=['GET'])
def download_rule(rule_id):
    """Download a specific rule as YAML file"""
    try:
        rule = RuleRepository.get_by_id(rule_id)
        if not rule:
            return jsonify({'error': 'Rule not found'}), 404

        import yaml
        from flask import Response

        yaml_content = yaml.dump(rule['rule_content'], default_flow_style=False, allow_unicode=True)
        safe_title = rule["title"].replace(" ", "_").replace("/", "_")

        return Response(
            yaml_content,
            mimetype='text/yaml',
            headers={'Content-Disposition': f'attachment; filename="{safe_title}.yaml"'}
        )
    except Exception as e:
        logger.error(f"Error downloading rule: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/reports', methods=['GET'])
@rate_limit("read")
def get_reports():
    """Get all analyzed reports from database"""
    try:
        reports = ReportRepository.list_all()
        return jsonify({
            'reports': reports,
            'count': len(reports)
        })
    except Exception as e:
        logger.error(f"Error fetching reports: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/reports/<report_id>/sigma-match', methods=['GET'])
@rate_limit("read")
def report_sigma_match(report_id):
    """Compare a stored report's drafts and techniques with the current SigmaHQ corpus."""
    report = ReportRepository.get_by_id(report_id)
    if not report:
        return jsonify({'error': 'Report not found'}), 404
    analysis = report.get('analysis_data') or {}
    techniques = [t for t in (analysis.get('ttps') or []) if isinstance(t, dict)]
    techniques += [
        {"mitre_id": t.get("technique_id"), "technique_name": t.get("technique_name"), "description": t.get("description", "")}
        for t in ((report.get('mitre_mapping') or {}).get('techniques') or []) if isinstance(t, dict)
    ]
    result = match_report(
        SIGMA_CORPUS_DIR,
        drafts_yaml=report.get('generated_sigma_rules') or '',
        techniques=techniques,
        iocs=analysis.get('indicators_of_compromise', {}),
        context_terms=list(analysis.get('tools_or_malware') or []) + list(analysis.get('threat_actors') or []),
    )
    return jsonify(sanitize_for_json(result))


@app.route('/api/reports/<report_id>', methods=['DELETE'])
def delete_report(report_id):
    """Delete a specific report from database"""
    try:
        deleted = ReportRepository.delete(report_id)
        if not deleted:
            return jsonify({'error': 'Report not found'}), 404

        logger.info(f"Deleted report with ID: {report_id}")
        return jsonify({'message': 'Report deleted successfully'})
    except Exception as e:
        logger.error(f"Error deleting report: {str(e)}")
        return jsonify({'error': str(e)}), 500

# --- Session Management Endpoints ---

@app.route('/api/session', methods=['POST'])
@validate_json_content_type
def create_session():
    """Create a new session with encrypted API key storage."""
    try:
        data = request.get_json()
        api_key = data.get('api_key', '')
        provider = data.get('provider', 'openai')
        model = data.get('model')

        if not api_key:
            return jsonify({'error': 'api_key is required'}), 400

        result = session_manager.create_session(api_key, provider, model)
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error creating session: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/session', methods=['DELETE'])
def destroy_session():
    """Destroy the current session."""
    try:
        token = request.headers.get('X-Session-Token')
        if not token:
            return jsonify({'error': 'X-Session-Token header required'}), 400

        session_manager.destroy_session(token)
        return jsonify({'message': 'Session destroyed'})
    except Exception as e:
        logger.error(f"Error destroying session: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/session/usage', methods=['GET'])
def get_usage():
    """Get token usage statistics matching frontend TokenUsage interface."""
    try:
        # Resolve session to get session_id for scoped usage
        session_token = request.headers.get('X-Session-Token')
        session_id = None
        if session_token:
            session_data = session_manager.validate_session(session_token)
            if session_data:
                session_id = session_data.get('session_id')

        # Always show total usage across all sessions (session_id filtering
        # only useful if per-session tracking is implemented in AI calls)
        summary = TokenUsageRepository.get_usage_summary(None)

        # Estimate cost based on tokens (rough average: $0.002/1K input, $0.008/1K output)
        prompt_tokens = summary.get('total_prompt_tokens', 0)
        completion_tokens = summary.get('total_completion_tokens', 0)
        estimated_cost = (prompt_tokens / 1000 * 0.002) + (completion_tokens / 1000 * 0.008)

        # Return flat object matching frontend TokenUsage interface
        return jsonify({
            'total_prompt_tokens': prompt_tokens,
            'total_completion_tokens': completion_tokens,
            'total_cost': round(estimated_cost, 6),
            'request_count': summary.get('total_requests', 0),
        })
    except Exception as e:
        logger.error(f"Error fetching usage: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint with system status."""
    sigma_count = 0
    sigma_ref = None
    manifest_path = os.path.join(SIGMA_CORPUS_DIR, "_manifest.json")
    if os.path.exists(manifest_path):
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)
        sigma_count = manifest.get("total_rules", 0)
        sigma_ref = manifest.get("ref")

    return jsonify({
        "status": "ok",
        "version": config.version,
        "app_name": config.app_name,
        "debug": config.debug,
        "default_provider": config.default_provider,
        "default_model": config.default_model,
        "sigma_rules_loaded": sigma_count,
        "sigma_corpus": sigma_ref,
        "available_providers": list(config.ai_providers.keys()),
        "timestamp": datetime.now().isoformat(),
    })


@app.route('/api/models', methods=['GET'])
def get_models():
    """Get available AI models organized by provider with detailed info.
    If a session token is sent, its API key is used to fetch that provider's
    live model list. Pass ?refresh=1 to bypass the model list cache.
    """
    api_keys = {}
    session_token = request.headers.get('X-Session-Token')
    if session_token:
        session_data = session_manager.validate_session(session_token)
        if session_data:
            api_keys[session_data.get('provider', 'openai')] = session_data['api_key']
    force_refresh = request.args.get('refresh') in ('1', 'true')
    return jsonify({
        "providers": get_available_providers(api_keys, force_refresh=force_refresh),
        "default_provider": config.default_provider,
        "default_model": config.default_model,
    })


if __name__ == '__main__':
    logger.info(f"Starting {config.app_name} v{config.version}")
    logger.info(f"Default AI provider: {config.default_provider}, model: {config.default_model}")

    # The Werkzeug debugger runs arbitrary code from the browser, so it is only
    # allowed when the server listens on loopback.
    debug = config.debug
    if debug and config.host not in ("127.0.0.1", "localhost", "::1"):
        logger.warning(f"FLASK_DEBUG ignored: the debugger is never exposed on {config.host}")
        debug = False

    # The reloader stays off: file-watch events during long analyses restart
    # Flask mid-request and drop the frontend's stream.
    app.run(
        host=config.host,
        debug=debug,
        port=config.port,
        use_reloader=False,
    )