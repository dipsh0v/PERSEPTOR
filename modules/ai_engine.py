"""
Model steps of an analysis. Each takes the run's Engine and returns typed output or raises LLMError.

Output formats come from modules/llm/schemas.py (validated, provider-constrained where possible);
the prompts describe the task only. Results are cached in memory per full input and model.
"""

import re
from datetime import datetime

from modules.indicators import refang
from modules.llm import Engine, run
from modules.llm.schemas import AtomicTests, Extraction, HuntingQueries, SiemQueries, SigmaDrafts
from modules.logging_config import get_logger
from modules.pipeline.cache import ResponseCache, get_cache
from modules.prompts.few_shot import FewShotExamples
from modules.prompts.templates import PromptTemplates

logger = get_logger("ai_engine")

# Increment when prompts or schemas change so cached results are not reused.
PROMPT_VERSION = "v3.0"

# How hard the model thinks per step. Reading and reformatting need little; writing detections more.
EFFORT = {
    "summary": "low",
    "extraction": "medium",
    "sigma": "medium",
    "siem": "low",
    "hunting": "low",
    "atomic_tests": "low",
}


def _cached(op: str, engine: Engine, *inputs: str):
    """(cache, key, hit) for this step, model and exact input."""
    cache = get_cache()
    key = ResponseCache._make_key(op, PROMPT_VERSION, engine.provider, engine.model, *inputs)
    return cache, key, cache.get(key)


# ─── Summary ──────────────────────────────────────────────────────────────


def summarize_threat_report(text: str, engine: Engine) -> str:
    cache, key, hit = _cached("summary", engine, text)
    if hit:
        return hit
    summary = run(
        engine, "summary", str, PromptTemplates.THREAT_ANALYST_SYSTEM,
        PromptTemplates.THREAT_SUMMARY_COT.format(text=text), effort=EFFORT["summary"],
    ).strip()
    cache.set(key, summary)
    return summary


# ─── IoC and TTP extraction ───────────────────────────────────────────────


def extract_iocs_ttps(text: str, engine: Engine) -> dict:
    """Indicators, techniques, tools and actors, with items the text does not contain removed."""
    cache, key, hit = _cached("extraction", engine, text)
    if hit:
        return hit
    found = run(
        engine, "extraction", Extraction, PromptTemplates.IOC_EXTRACTOR_SYSTEM,
        PromptTemplates.IOC_EXTRACTION_COT.format(text=text), effort=EFFORT["extraction"],
    )
    data = found.model_dump()
    _drop_unsupported(data, text)
    if not data["tools_or_malware"]:
        data["tools_or_malware"] = _tool_names_from_text(text, data)
    cache.set(key, data)
    return data


def _drop_unsupported(data: dict, text: str) -> None:
    """
    Remove actors, tools, hashes, domains, IPs and URLs that do not appear in the source text.
    The model refangs indicators (example[.]com becomes example.com), so they are looked for in the
    refanged text too.
    """
    low = text.lower() + "\n" + refang(text).lower()
    removed = []

    def keep(kind, values, present):
        kept = []
        for v in values:
            s = str(v).strip()
            if present(s):
                kept.append(s)
            else:
                removed.append(f"{kind} '{s[:40]}'")
        return kept

    data["threat_actors"] = keep("actor", data.get("threat_actors", []), lambda s: s.lower() in low)
    actors = {a.lower() for a in data["threat_actors"]}
    data["tools_or_malware"] = keep(
        "tool", data.get("tools_or_malware", []), lambda s: s.lower() not in actors and s.lower() in low
    )
    ioc = data["indicators_of_compromise"]
    ioc["file_hashes"] = keep("hash", ioc.get("file_hashes", []), lambda s: s.lower() in low)
    ioc["domains"] = keep("domain", ioc.get("domains", []), lambda s: s.lower() in low)
    ioc["ips"] = keep("ip", ioc.get("ips", []), lambda s: s in low)
    ioc["urls"] = keep(
        "url", ioc.get("urls", []),
        lambda s: s.lower() in low or s.replace("http://", "").replace("https://", "").split("/")[0].lower() in low,
    )
    if removed:
        logger.warning(f"Removed {len(removed)} items not found in the source text: " + "; ".join(removed[:10]))


_TOOL_SUFFIX = re.compile(
    r"\b(\w+(?:Loader|Backdoor|RAT|Dropper|Stealer|Implant|Beacon|Agent|Commander|Injector|Downloader|"
    r"Rootkit|Wiper|Ransomware|Trojan|Keylogger|Exploit|Payload|Shell|Miner|Botnet|Proxy|Tunnel))\b"
)
_CAMEL = re.compile(r"\b([A-Z][a-z]+(?:[A-Z][a-z]+)+)\b")
_KNOWN_TOOLS = [
    "ShadowPad", "Cobalt Strike", "Mimikatz", "Metasploit", "PlugX", "Spyder", "RPipeCommander", "ScatterBee",
    "NightDoor", "Brute Ratel", "Sliver", "SodaMaster", "IcedID", "QakBot", "Emotet", "TrickBot", "BazarLoader",
    "Beacon", "Meterpreter", "BloodHound", "Rubeus", "SharpHound", "LaZagne", "PsExec", "WinPEAS", "LinPEAS",
    "Chisel", "Ngrok", "Impacket", "DynoWiper", "PromptSpy", "MiniDump",
]
_NOT_TOOLS = {
    "microsoft", "windows", "linux", "google", "facebook", "twitter", "github", "figure", "table", "overview",
    "appendix", "references", "conclusion", "background", "however", "moreover", "furthermore", "therefore",
    "indicators", "compromise", "research", "attribution", "javascript", "powershell", "typescript", "dockerfile",
    "iocs", "ttps", "cves", "apts", "sentinelone", "crowdstrike", "mandiant", "fireeye", "kaspersky", "symantec",
    "mcafee", "trendmicro", "paloalto", "fortinet", "checkpoint", "sophos", "bitdefender", "carbonblack", "cylance",
    "webroot", "malwarebytes", "avast", "norton", "eset", "youtube", "linkedin", "stackoverflow", "wordpress",
    "outlook", "onedrive", "sharepoint", "virustotal", "hybridanalysis", "anyrun",
}


def _tool_names_from_text(text: str, data: dict) -> list:
    """When the model named no tools: CamelCase names, tool-like suffixes and known tools seen at least twice."""
    low = text.lower()
    candidates = {m.group(1) for m in _CAMEL.finditer(text)} | {m.group(1) for m in _TOOL_SUFFIX.finditer(text)}
    candidates |= {n for n in _KNOWN_TOOLS if n.lower() in low}
    skip = {a.lower() for a in data.get("threat_actors", [])} | {c.lower() for c in data.get("campaigns", [])} | _NOT_TOOLS
    found = sorted(c for c in candidates if c.lower() not in skip and len(c) >= 3 and low.count(c.lower()) >= 2)
    if found:
        logger.info(f"Tool names taken from the text: {found}")
    return found


# ─── Detections ───────────────────────────────────────────────────────────


def draft_sigma_rules(article_text: str, ocr_text: str, engine: Engine) -> str:
    """Behavior-based Sigma drafts as multi-document YAML."""
    prompt = PromptTemplates.SIGMA_GENERATION_COT.format(
        article_text=article_text, images_ocr_text=ocr_text, today=datetime.now().strftime("%Y/%m/%d"),
        example=FewShotExamples.SIGMA_RULE_EXAMPLE.strip().strip("-").strip(),
    )
    drafts = run(engine, "sigma", SigmaDrafts, PromptTemplates.DETECTION_ENGINEER_SYSTEM, prompt, effort=EFFORT["sigma"])
    rules = [_strip_fences(r) for r in drafts.rules if r.strip()]
    return "\n---\n".join(r for r in rules if r)


def _strip_fences(rule: str) -> str:
    lines = [ln for ln in rule.strip().splitlines() if not ln.strip().startswith("```") and ln.strip() != "---"]
    return "\n".join(lines).strip()


def translate_to_siem(sigma_rules: str, engine: Engine) -> dict:
    cache, key, hit = _cached("siem", engine, sigma_rules)
    if hit:
        return hit
    queries = run(
        engine, "siem", SiemQueries, PromptTemplates.SIEM_SPECIALIST_SYSTEM,
        PromptTemplates.SIEM_CONVERSION_COT.format(sigma_rules=sigma_rules), effort=EFFORT["siem"],
    ).model_dump()
    cache.set(key, queries)
    return queries


def hunting_queries(threat_summary: str, ttps_summary: str, iocs_summary: str, engine: Engine) -> dict:
    cache, key, hit = _cached("hunting", engine, threat_summary, ttps_summary, iocs_summary)
    if hit:
        return hit
    prompt = PromptTemplates.THREAT_HUNTING_GENERATION_COT.format(
        threat_summary=threat_summary[:2000], ttps_summary=ttps_summary[:1500], iocs_summary=iocs_summary[:1500]
    )
    queries = run(engine, "hunting", HuntingQueries, PromptTemplates.THREAT_HUNTING_SYSTEM, prompt, effort=EFFORT["hunting"]).model_dump()
    cache.set(key, queries)
    return queries


def atomic_tests(sigma_rules: str, threat_context: str, engine: Engine) -> list:
    """Lab test scenarios for the drafts. `key_fields` comes back as {field: expected} for the UI."""
    ctx = threat_context[:3000] if threat_context else "No additional threat context available."
    cache, key, hit = _cached("atomic_tests", engine, sigma_rules, ctx)
    if hit:
        return hit
    result = run(
        engine, "atomic_tests", AtomicTests, PromptTemplates.ATOMIC_TEST_ENGINEER_SYSTEM,
        PromptTemplates.ATOMIC_TEST_GENERATION_COT.format(sigma_rules=sigma_rules, threat_context=ctx),
        effort=EFFORT["atomic_tests"],
    )
    tests = []
    for t in result.tests:
        d = t.model_dump()
        pairs = d["expected_detection"]["key_fields"]
        d["expected_detection"]["key_fields"] = {
            (p.split(" ", 1)[0] if " " in p else p): (p.split(" ", 1)[1] if " " in p else "") for p in pairs
        }
        d["real_world_reference"]["atomic_red_team_id"] = d["real_world_reference"]["atomic_red_team_id"] or None
        tests.append(d)
    cache.set(key, tests)
    return tests
