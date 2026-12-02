"""
Model calls for each analysis step.

Every function either returns a usable result or raises: a cut-off, refused, empty or
unparseable answer is a ModelOutputError with the reason, never a silent default.
"""

import json
import logging
import os
import re
from typing import Optional
from modules.ai.base_provider import AIProvider, AIResponse, Message, ModelOutputError
from modules.ai.provider_factory import get_provider
from modules.ai.retry_handler import with_retry
from modules.prompts.templates import PromptTemplates
from modules.prompts.few_shot import FewShotExamples
from modules.pipeline.output_validator import OutputValidator
from modules.pipeline.cache import get_cache, ResponseCache
from modules.logging_config import get_logger

logger = get_logger("ai_engine")

# Prompt version — increment when prompts change to invalidate cached results
PROMPT_VERSION = "v2.2"


################################################################################
# Token Usage Tracking
################################################################################

def _track_usage(response, endpoint: str = "unknown"):
    """Record AI token usage to the database for the Usage dashboard."""
    try:
        from modules.database import TokenUsageRepository
        if response and hasattr(response, 'usage') and response.usage:
            TokenUsageRepository.record({
                "session_id": None,  # will be enriched if session context available
                "provider": getattr(response, 'provider', 'unknown'),
                "model": getattr(response, 'model', 'unknown'),
                "prompt_tokens": response.usage.prompt_tokens,
                "completion_tokens": response.usage.completion_tokens,
                "total_tokens": response.usage.total_tokens,
                "endpoint": endpoint,
                "latency_ms": getattr(response, 'latency_ms', 0),
            })
    except Exception as e:
        logger.debug(f"Token usage tracking failed (non-critical): {e}")


################################################################################
# Calling the model
################################################################################

# How hard the model thinks per step. Reading and formatting need little; writing rules more.
EFFORT = {
    "summarize": "low",
    "ioc_extract": "medium",
    "sigma": "medium",
    "siem": "low",
    "hunting": "low",
    "atomic": "low",
}


# Output budget per call, thinking included. Big enough that adaptive thinking doesn't crowd out the answer.
MAX_OUTPUT_TOKENS = 32000


def _cache_key(op: str, provider_name: str, model_name, *inputs: str) -> str:
    """The whole input goes into the key: two reports that share a page header must not share results."""
    return ResponseCache._make_key(op, PROMPT_VERSION, provider_name, model_name or "", *inputs)


def _call(ai: AIProvider, messages, endpoint: str, effort: str, temperature: float = 0.1) -> AIResponse:
    try:
        response = ai.generate(messages, temperature=temperature, effort=effort, max_tokens=MAX_OUTPUT_TOKENS)
    except ModelOutputError as e:
        _track_usage(e.response, endpoint)  # a cut-off answer still cost tokens
        raise
    _track_usage(response, endpoint)
    return response


def _parse_json(response: AIResponse, expect: type, what: str):
    """JSON of the expected shape from the answer, or a ModelOutputError saying it was not."""
    ok, parsed = OutputValidator.validate_json(extract_json_from_response(response.content))
    if not ok or not isinstance(parsed, expect):
        ok, parsed = OutputValidator.validate_json(response.content)
    if ok and isinstance(parsed, expect):
        return parsed
    if ok and expect is list and isinstance(parsed, dict):
        return [parsed]
    raise ModelOutputError(
        "invalid_json",
        f"{response.model} did not return valid {what} (first 120 chars: {response.content[:120]!r})",
        response.provider, response.model, response,
    )


################################################################################
# Utility Functions
################################################################################

def safe_json_parse(json_str: str) -> dict:
    """Safely parse a JSON string, returning a dictionary or empty {} on error."""
    try:
        return json.loads(json_str)
    except Exception as e:
        logger.warning(f"JSON parse error: {e}")
        return {}


def extract_json_from_response(text: str) -> str:
    """Extract JSON from an AI response that may contain markdown code blocks."""
    text = text.strip()

    # Handle ```json or ```JSON (case-insensitive) with optional whitespace
    fence_match = re.search(r'```\s*[jJ][sS][oO][nN]\s*\n', text)
    if fence_match:
        start = fence_match.end()
        end = text.find("```", start)
        if end != -1:
            return text[start:end].strip()
        return text[start:].strip()

    # Handle generic ``` code blocks
    if "```" in text:
        start = text.find("```") + 3
        # Skip language identifier on the same line (e.g., ```python)
        newline_pos = text.find("\n", start)
        if newline_pos != -1 and newline_pos - start < 20:
            start = newline_pos + 1
        end = text.find("```", start)
        if end != -1:
            return text[start:end].strip()
        return text[start:].strip()

    # Try to find JSON object
    json_start = text.find("{")
    json_end = text.rfind("}") + 1
    if json_start != -1 and json_end > json_start:
        return text[json_start:json_end]

    # Try to find JSON array
    arr_start = text.find("[")
    arr_end = text.rfind("]") + 1
    if arr_start != -1 and arr_end > arr_start:
        return text[arr_start:arr_end]

    return text


################################################################################
# Provider Resolution (backward compatibility)
################################################################################

def _resolve_provider(
    provider: Optional[AIProvider] = None,
    api_key: str = "",
    provider_name: str = "openai",
    model_name: Optional[str] = None,
) -> AIProvider:
    """Resolve an AIProvider from various input patterns."""
    if provider is not None:
        return provider

    if api_key:
        if api_key.startswith("sk-ant-"):
            provider_name = "anthropic"
        elif api_key.startswith("AIza"):
            provider_name = "google"
        else:
            provider_name = "openai"

    return get_provider(
        provider_name=provider_name,
        api_key=api_key,
        model=model_name,
    )


################################################################################
# Summarize Threat Report (CoT)
################################################################################

@with_retry(max_retries=2, base_delay=2.0)
def summarize_threat_report(
    text: str,
    api_key: str = "",
    model_name: str = None,
    provider: Optional[AIProvider] = None,
    provider_name: str = "openai",
) -> str:
    """Structured intelligence briefing of the report."""
    cache = get_cache()
    cache_key = _cache_key("summarize", provider_name, model_name, text)
    cached = cache.get(cache_key)
    if cached:
        logger.info("Returning cached threat summary")
        return cached

    ai = _resolve_provider(provider, api_key, provider_name, model_name)
    messages = [
        Message(role="system", content=PromptTemplates.THREAT_ANALYST_SYSTEM),
        Message(role="user", content=PromptTemplates.THREAT_SUMMARY_COT.format(text=text)),
    ]
    logger.info(f"Generating threat summary using {ai.provider_name}")
    result = _call(ai, messages, "summarize_threat_report", EFFORT["summarize"]).content.strip()
    cache.set(cache_key, result)
    return result


################################################################################
# Extract IoCs and TTPs (CoT + Few-Shot + Validation)
################################################################################

@with_retry(max_retries=2, base_delay=2.0)
def extract_iocs_ttps_gpt(
    text: str,
    api_key: str = "",
    model_name: str = None,
    provider: Optional[AIProvider] = None,
    provider_name: str = "openai",
):
    """Extract IoCs and TTPs, then drop items the report does not contain."""
    cache = get_cache()
    cache_key = _cache_key("ioc_extract", provider_name, model_name, text)
    cached = cache.get(cache_key)
    if cached:
        logger.info("Returning cached IoC extraction")
        return cached

    ai = _resolve_provider(provider, api_key, provider_name, model_name)
    messages = [
        Message(role="system", content=PromptTemplates.IOC_EXTRACTOR_SYSTEM),
        Message(role="user", content=PromptTemplates.IOC_EXTRACTION_COT.format(text=text)),
    ]
    logger.info(f"Extracting IoCs/TTPs using {ai.provider_name}")
    response = _call(ai, messages, "extract_iocs_ttps", EFFORT["ioc_extract"])
    if logger.isEnabledFor(logging.DEBUG):
        try:
            debug_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs", "ioc_raw_response.txt")
            with open(debug_path, "w", encoding="utf-8") as f:
                f.write(response.content)
        except Exception as dump_err:
            logger.debug(f"Failed to dump raw response: {dump_err}")

    parsed = _parse_json(response, dict, "IoC JSON")
    _, validated, warnings = OutputValidator.validate_ioc_response(parsed)
    if warnings:
        logger.warning(f"IoC validation warnings: {warnings}")
    result = json.dumps(validated)
    parsed_ok = True

    # ── Anti-hallucination: cross-check extracted data against source text ──
    if parsed_ok:
        try:
            parsed_result = json.loads(result) if isinstance(result, str) else result
            text_lower = text.lower()
            hallucination_warnings = []

            # Cross-check threat_actors FIRST (needed for tools dedup)
            original_actors = parsed_result.get("threat_actors", [])
            verified_actors = []
            for actor in original_actors:
                actor_str = str(actor).strip()
                if actor_str.lower() in text_lower:
                    verified_actors.append(actor_str)
                else:
                    hallucination_warnings.append(f"threat_actor '{actor_str}' NOT in source text — removed")
            parsed_result["threat_actors"] = verified_actors
            actors_lower = {a.lower() for a in verified_actors}

            # Cross-check tools_or_malware — each must appear in source text
            # AND must NOT be a threat actor name (AI often confuses the two)
            original_tools = parsed_result.get("tools_or_malware", [])
            verified_tools = []
            for tool in original_tools:
                tool_str = str(tool).strip()
                if tool_str.lower() in actors_lower:
                    hallucination_warnings.append(f"tools_or_malware '{tool_str}' is a threat actor — removed")
                    continue
                if tool_str.lower() in text_lower:
                    verified_tools.append(tool_str)
                else:
                    hallucination_warnings.append(f"tools_or_malware '{tool_str}' NOT in source text — removed")
            parsed_result["tools_or_malware"] = verified_tools

            # Cross-check file_hashes — each must appear in source text
            ioc = parsed_result.get("indicators_of_compromise", {})
            original_hashes = ioc.get("file_hashes", [])
            verified_hashes = []
            for h in original_hashes:
                h_str = str(h).strip()
                if h_str.lower() in text_lower:
                    verified_hashes.append(h_str)
                else:
                    hallucination_warnings.append(f"file_hash '{h_str[:20]}...' NOT in source text — removed")
            ioc["file_hashes"] = verified_hashes

            # Cross-check domains — each must appear in source text
            original_domains = ioc.get("domains", [])
            verified_domains = []
            for d in original_domains:
                d_str = str(d).strip()
                if d_str.lower() in text_lower:
                    verified_domains.append(d_str)
                else:
                    hallucination_warnings.append(f"domain '{d_str}' NOT in source text — removed")
            ioc["domains"] = verified_domains

            # Cross-check IPs
            original_ips = ioc.get("ips", [])
            verified_ips = []
            for ip in original_ips:
                ip_str = str(ip).strip()
                # Also check defanged versions
                if ip_str in text or ip_str.replace('.', '[.]') in text:
                    verified_ips.append(ip_str)
                else:
                    hallucination_warnings.append(f"ip '{ip_str}' NOT in source text — removed")
            ioc["ips"] = verified_ips

            # Cross-check URLs
            original_urls = ioc.get("urls", [])
            verified_urls = []
            for u in original_urls:
                u_str = str(u).strip()
                # Check both original and defanged forms
                u_check = u_str.replace('http://', '').replace('https://', '').split('/')[0]
                if u_check.lower() in text_lower or u_str.lower() in text_lower:
                    verified_urls.append(u_str)
                else:
                    hallucination_warnings.append(f"url '{u_str}' NOT in source text — removed")
            ioc["urls"] = verified_urls

            parsed_result["indicators_of_compromise"] = ioc

            if hallucination_warnings:
                logger.warning(
                    f"Anti-hallucination filter removed {len(hallucination_warnings)} items: "
                    + "; ".join(hallucination_warnings[:10])
                )

            # ── Auto-extract tools_or_malware if AI missed them ──────────
            # Scan the source text for common malware/tool patterns
            if not parsed_result.get("tools_or_malware"):
                logger.info("tools_or_malware empty — running text-based extraction fallback")
                # Known malware/tool naming patterns: CamelCase words, words with "Loader",
                # "Backdoor", "RAT", "Dropper", "Stealer" suffixes, etc.
                import re as _re
                # Extract capitalized compound words that look like malware names
                # Pattern: Words like ShadowPad, CobaltStrike, SpyderLoader, RPipeCommander
                candidates = set()

                # Pattern 1: CamelCase or compound names (2+ capital letters in a word)
                for m in _re.finditer(r'\b([A-Z][a-z]+(?:[A-Z][a-z]+)+)\b', text):
                    candidates.add(m.group(1))

                # Pattern 2: Known suffixes for tools/malware
                tool_suffixes = [
                    r'(?:Loader|Backdoor|RAT|Dropper|Stealer|Implant|Beacon|Agent|'
                    r'Commander|Injector|Downloader|Rootkit|Wiper|Ransomware|Trojan|'
                    r'Keylogger|Exploit|Payload|Shell|Miner|Botnet|Proxy|Tunnel)'
                ]
                for suffix_pat in tool_suffixes:
                    for m in _re.finditer(r'\b(\w+' + suffix_pat + r')\b', text):
                        candidates.add(m.group(1))

                # Pattern 3: Known malware names commonly seen in threat reports
                known_malware = [
                    'ShadowPad', 'Cobalt Strike', 'Mimikatz', 'Metasploit',
                    'PlugX', 'Spyder', 'RPipeCommander', 'ScatterBee',
                    'NightDoor', 'Brute Ratel', 'Sliver', 'SodaMaster',
                    'IcedID', 'QakBot', 'Emotet', 'TrickBot', 'BazarLoader',
                    'Beacon', 'Meterpreter', 'BloodHound', 'Rubeus',
                    'SharpHound', 'LaZagne', 'PsExec', 'WinPEAS',
                    'LinPEAS', 'Chisel', 'Ngrok', 'Impacket',
                    'DynoWiper', 'PromptSpy', 'MiniDump',
                ]
                for name in known_malware:
                    if name.lower() in text_lower:
                        candidates.add(name)

                # Filter: must appear at least twice in text (reduces noise)
                # and must not be a known threat actor group name
                known_actors_lower = {a.lower() for a in parsed_result.get("threat_actors", [])}
                # Also exclude campaign names (they go in "campaigns", not tools)
                known_campaigns_lower = {c.lower() for c in parsed_result.get("campaigns", [])}
                # Common non-malware words and security vendor names to exclude
                exclude_lower = {
                    # Generic words
                    'microsoft', 'windows', 'linux', 'google', 'facebook',
                    'twitter', 'github', 'figure', 'table', 'overview',
                    'appendix', 'references', 'conclusion', 'background',
                    'however', 'moreover', 'furthermore', 'therefore',
                    'indicators', 'compromise', 'research', 'attribution',
                    'javascript', 'powershell', 'typescript', 'dockerfile',
                    # Abbreviations that aren't tools
                    'iocs', 'ttps', 'cves', 'apts',
                    # Security vendors (not malware)
                    'sentinelone', 'crowdstrike', 'mandiant', 'fireeye',
                    'kaspersky', 'symantec', 'mcafee', 'trendmicro',
                    'paloalto', 'fortinet', 'checkpoint', 'sophos',
                    'bitdefender', 'carbonblack', 'cylance', 'webroot',
                    'malwarebytes', 'avast', 'norton', 'eset',
                    # Common non-tool CamelCase words
                    'youtube', 'linkedin', 'facebook', 'stackoverflow',
                    'wordpress', 'outlook', 'onedrive', 'sharepoint',
                    'virustotal', 'hybridanalysis', 'anyrun',
                }

                extracted_tools = []
                for candidate in candidates:
                    c_lower = candidate.lower()
                    if c_lower in known_actors_lower:
                        continue
                    if c_lower in known_campaigns_lower:
                        continue
                    if c_lower in exclude_lower:
                        continue
                    if len(candidate) < 3:
                        continue
                    # Must appear in text (already guaranteed by regex, but double-check)
                    occurrences = text_lower.count(c_lower)
                    if occurrences >= 2:
                        extracted_tools.append(candidate)

                if extracted_tools:
                    parsed_result["tools_or_malware"] = extracted_tools
                    logger.info(f"Text-based extraction found {len(extracted_tools)} tools/malware: {extracted_tools}")

            result = json.dumps(parsed_result)
        except Exception as halluc_err:
            logger.warning(f"Anti-hallucination check failed (non-critical): {halluc_err}")

    # ── Sparse result retry ───────────────────────────────────────
    # If the AI returned very few IoCs despite a long article, retry
    # with a simplified, extraction-focused prompt (no restrictive rules)
    if parsed_ok and len(text) > 2000:
        try:
            parsed_result = json.loads(result) if isinstance(result, str) else result
            ioc = parsed_result.get("indicators_of_compromise", {})
            total_iocs = sum(len(v) for v in ioc.values() if isinstance(v, list))
            total_ttps = len(parsed_result.get("ttps", []))

            if total_iocs + total_ttps < 5:
                logger.warning(
                    f"Sparse IoC result ({total_iocs} IoCs, {total_ttps} TTPs) from "
                    f"{len(text)} char article. Retrying with simplified extraction prompt."
                )
                # Use a DIFFERENT, simpler prompt — no few-shot, no restrictive rules
                retry_prompt = (
                    "Extract EVERY indicator of compromise and MITRE ATT&CK technique from this threat report.\n"
                    "Be exhaustive. Include ALL: IP addresses, domains, URLs, email addresses, "
                    "file hashes (MD5/SHA1/SHA256), filenames, file paths, registry keys, "
                    "process names, command-line strings, and behavioral TTPs.\n"
                    "Include tools/malware names, threat actor names, CVEs, and campaigns.\n"
                    "For TTPs, map EVERY observed behavior to the most specific MITRE technique.\n\n"
                    "Return ONLY valid JSON with this structure:\n"
                    '{"sigma_title":"...","sigma_description":"...",'
                    '"indicators_of_compromise":{"ips":[],"domains":[],"urls":[],"email_addresses":[],'
                    '"file_hashes":[],"filenames":[],"registry_keys":[],"process_names":[],"malicious_commands":[]},'
                    '"ttps":[{"mitre_id":"TXXXX.XXX","technique_name":"","tactic":"","description":""}],'
                    '"suspicious_patterns":[],"process_chains":[],"cves":[],'
                    '"tools_or_malware":[],"threat_actors":[],"campaigns":[],'
                    '"malicious_execution_chains":[],"image_based_indicators":[],'
                    '"obfuscations_refanged":[],"confidence_level":"high/medium/low","notes":""}\n\n'
                    "THREAT REPORT:\n" + text
                )
                retry_messages = [
                    Message(role="system", content=(
                        "You are a threat intelligence IoC extraction engine. "
                        "Extract ALL indicators exhaustively. Output valid JSON only."
                    )),
                    Message(role="user", content=retry_prompt),
                ]
                retry_response = _call(ai, retry_messages, "extract_iocs_ttps_retry", EFFORT["ioc_extract"], temperature=0.2)

                retry_cleaned = extract_json_from_response(retry_response.content)
                retry_valid, retry_parsed = OutputValidator.validate_json(retry_cleaned)
                if retry_valid and isinstance(retry_parsed, dict):
                    retry_ioc = retry_parsed.get("indicators_of_compromise", {})
                    retry_total = sum(len(v) for v in retry_ioc.values() if isinstance(v, list))
                    retry_ttps = len(retry_parsed.get("ttps", []))

                    if retry_total + retry_ttps > total_iocs + total_ttps:
                        _, retry_validated, _ = OutputValidator.validate_ioc_response(retry_parsed)
                        result = json.dumps(retry_validated)
                        logger.info(
                            f"Retry improved results: {retry_total} IoCs, {retry_ttps} TTPs "
                            f"(was {total_iocs} IoCs, {total_ttps} TTPs)"
                        )
                    else:
                        logger.info("Retry did not improve results, keeping original")
        except Exception as retry_err:
            logger.warning(f"Sparse result retry failed (non-critical): {retry_err}")

    cache.set(cache_key, result)
    logger.info(
        "IoC/TTP extraction complete",
        extra={"provider": ai.provider_name, "model": response.model, "tokens": response.usage.total_tokens},
    )
    return result


################################################################################
# Refine Sigma Queries
################################################################################

@with_retry(max_retries=2, base_delay=2.0)
def generate_more_sigma_rules_from_article(
    article_text: str,
    images_ocr_text: str,
    api_key: str = "",
    model_name: str = None,
    provider: Optional[AIProvider] = None,
    provider_name: str = "openai",
) -> str:
    """Behavior-based Sigma drafts for the report, as multi-document YAML."""
    ai = _resolve_provider(provider, api_key, provider_name, model_name)
    messages = [
        Message(role="system", content=PromptTemplates.DETECTION_ENGINEER_SYSTEM),
        Message(role="user", content="Generate a Sigma rule for PowerShell download-and-execute behavior"),
        Message(role="assistant", content=FewShotExamples.SIGMA_RULE_EXAMPLE),
        Message(role="user", content=PromptTemplates.SIGMA_GENERATION_COT.format(
            article_text=article_text,
            images_ocr_text=images_ocr_text,
        )),
    ]
    logger.info(f"Generating Sigma rules from article using {ai.provider_name}")
    result = _call(ai, messages, "generate_sigma_rules", EFFORT["sigma"]).content.strip()
    _, warnings = OutputValidator.validate_sigma_yaml(result)
    if warnings:
        logger.warning(f"Sigma validation warnings: {warnings}")
    return result


################################################################################
# Convert Sigma to SIEM Queries (CoT + Few-Shot + Validation)
################################################################################

@with_retry(max_retries=2, base_delay=2.0)
def convert_sigma_to_siem_queries(
    sigma_rules: str,
    api_key: str = "",
    model_name: str = None,
    provider: Optional[AIProvider] = None,
    provider_name: str = "openai",
) -> dict:
    """Splunk, QRadar, Elastic and Sentinel versions of the drafts."""
    cache = get_cache()
    cache_key = _cache_key("siem_convert", provider_name, model_name, sigma_rules)
    cached = cache.get(cache_key)
    if cached:
        logger.info("Returning cached SIEM queries")
        return cached

    ai = _resolve_provider(provider, api_key, provider_name, model_name)
    messages = [
        Message(role="system", content=PromptTemplates.SIEM_SPECIALIST_SYSTEM),
        Message(role="user", content="Convert this Sigma rule to SIEM queries: PowerShell download and execute detection"),
        Message(role="assistant", content=FewShotExamples.SIEM_QUERY_EXAMPLE),
        Message(role="user", content=PromptTemplates.SIEM_CONVERSION_COT.format(sigma_rules=sigma_rules)),
    ]
    response = _call(ai, messages, "convert_siem_queries", EFFORT["siem"])
    _, siem_queries, warnings = OutputValidator.validate_siem_response(_parse_json(response, dict, "SIEM query JSON"))
    if warnings:
        logger.warning(f"SIEM validation warnings: {warnings}")
    cache.set(cache_key, siem_queries)
    return siem_queries


################################################################################
# Generate Atomic Red Team Test Scenarios
################################################################################

@with_retry(max_retries=2, base_delay=2.0)
def generate_atomic_tests_from_sigma(
    sigma_rules: str,
    threat_context: str = "",
    api_key: str = "",
    model_name: str = None,
    provider: Optional[AIProvider] = None,
    provider_name: str = "openai",
) -> list:
    """Atomic Red Team-style test scenarios for the drafts."""
    ctx = threat_context[:3000] if threat_context else "No additional threat context available."
    cache = get_cache()
    cache_key = _cache_key("atomic_tests", provider_name, model_name, sigma_rules, ctx)
    cached = cache.get(cache_key)
    if cached:
        logger.info("Returning cached atomic tests")
        return cached

    ai = _resolve_provider(provider, api_key, provider_name, model_name)
    messages = [
        Message(role="system", content=PromptTemplates.ATOMIC_TEST_ENGINEER_SYSTEM),
        Message(role="user", content="Generate an atomic test scenario for a Sigma rule detecting PowerShell download and execute behavior"),
        Message(role="assistant", content=FewShotExamples.ATOMIC_TEST_EXAMPLE),
        Message(role="user", content=PromptTemplates.ATOMIC_TEST_GENERATION_COT.format(sigma_rules=sigma_rules, threat_context=ctx)),
    ]
    logger.info(f"Generating atomic test scenarios using {ai.provider_name}")
    response = _call(ai, messages, "generate_atomic_tests", EFFORT["atomic"])
    try:
        tests = _parse_json(response, list, "atomic test JSON")
    except ModelOutputError:
        # Models sometimes return several arrays back to back: take the first complete one.
        tests = _first_json_array(response.content)
        if tests is None:
            raise
    cache.set(cache_key, tests)
    logger.info(f"Generated {len(tests)} atomic test scenarios")
    return tests


def _first_json_array(text: str):
    start = text.find("[")
    if start < 0:
        return None
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "[":
            depth += 1
        elif text[i] == "]":
            depth -= 1
            if depth == 0:
                try:
                    found = json.loads(re.sub(r",\s*([}\]])", r"\1", text[start:i + 1]))
                except json.JSONDecodeError:
                    return None
                return found if isinstance(found, list) else None
    return None


################################################################################
# Generate Threat Hunting Queries
################################################################################

@with_retry(max_retries=2, base_delay=2.0)
def generate_threat_hunting_queries(
    threat_summary: str,
    ttps_summary: str,
    iocs_summary: str,
    api_key: str = "",
    model_name: str = None,
    provider: Optional[AIProvider] = None,
    provider_name: str = "openai",
) -> dict:
    """One behavior-based hunting query per SIEM platform."""
    cache = get_cache()
    cache_key = _cache_key("hunting", provider_name, model_name, threat_summary, ttps_summary, iocs_summary)
    cached = cache.get(cache_key)
    if cached:
        logger.info("Returning cached hunting queries")
        return cached

    ai = _resolve_provider(provider, api_key, provider_name, model_name)
    messages = [
        Message(role="system", content=PromptTemplates.THREAT_HUNTING_SYSTEM),
        Message(role="user", content=PromptTemplates.THREAT_HUNTING_GENERATION_COT.format(
            threat_summary=threat_summary[:2000],
            ttps_summary=ttps_summary[:1500],
            iocs_summary=iocs_summary[:1500],
        )),
    ]
    logger.info(f"Generating threat hunting queries using {ai.provider_name}")
    parsed = _parse_json(_call(ai, messages, "generate_hunting_queries", EFFORT["hunting"]), dict, "hunting query JSON")
    cache.set(cache_key, parsed)
    return parsed
