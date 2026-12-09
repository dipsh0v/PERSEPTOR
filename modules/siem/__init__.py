"""
Sigma rules converted to SIEM queries with pySigma backends, without a model.

    convert_rule(rule_yaml)    # {"splunk": {"query": ..., "error": ""}, "elastic": ..., "sentinel": ..., "qradar": ...}
    convert_rules(rules_yaml)  # per platform: description, notes, every rule's query, and the rules it could not convert

Platforms and the pipelines that map Sigma's Windows fields onto each one:
    splunk    SPL, Sysmon / Windows event log sources (pysigma-backend-splunk, pysigma-pipeline-sysmon)
    elastic   Lucene on Elastic Common Schema fields (pysigma-backend-elasticsearch, ecs_windows)
    sentinel  KQL on the Microsoft Defender XDR tables, which Sentinel shares; ASIM when XDR has no table
    qradar    AQL on QRadar properties (modules/siem/qradar.py, ported from IBM's backend)
"""

import re
from typing import Callable, Dict, List, Tuple

import yaml
from sigma.backends.elasticsearch import LuceneBackend
from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.azuremonitor import azure_monitor_pipeline
from sigma.pipelines.elasticsearch import ecs_windows
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
from sigma.pipelines.sentinelasim import sentinel_asim_pipeline
from sigma.pipelines.splunk import splunk_windows_pipeline
from sigma.pipelines.sysmon.sysmon import sysmon_generic_logsource_eventid_mapping
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import AddConditionTransformation, ChangeLogsourceTransformation

from modules.siem.qradar import QRadarAQLBackend, qradar_pipeline

PLATFORMS = ("splunk", "elastic", "sentinel", "qradar")

Backend = Callable[[dict], object]


class NotConvertible(Exception):
    """The platform cannot hold this rule; the message says why, and replaces the backends' errors."""


def _windows(ls: dict) -> bool:
    return str(ls.get("product") or "").lower() == "windows"


def _sysmon() -> ProcessingPipeline:
    """pysigma-pipeline-sysmon's pipeline, built here from its own mapping. Its `sysmon_pipeline` is wrapped in
    pySigma's `Pipeline` decorator, a singleton every decorated function shares: once pySigma's test pipeline is
    imported (rule checks use the test backend), calling `sysmon_pipeline()` returns the test pipeline instead."""
    items = []
    for category, event_id in sysmon_generic_logsource_eventid_mapping.items():
        when = [LogsourceCondition(category=category, product="windows")]
        items += [
            ProcessingItem(identifier=f"sysmon_{category}_eventid", transformation=AddConditionTransformation({"EventID": event_id}),
                           rule_conditions=when),
            ProcessingItem(identifier=f"sysmon_{category}_logsource", rule_conditions=[LogsourceCondition(category=category, product="windows")],
                           transformation=ChangeLogsourceTransformation(product="windows", service="sysmon", category=category)),
        ]
    return ProcessingPipeline(name="Generic Log Sources to Sysmon Transformation", priority=10, items=items)


def _splunk(ls: dict):
    return SplunkBackend(_sysmon() + splunk_windows_pipeline()) if _windows(ls) else SplunkBackend()


def _elastic(ls: dict):
    return LuceneBackend(ecs_windows()) if _windows(ls) else LuceneBackend()


def _sentinel_xdr(ls: dict):
    return KustoBackend(microsoft_xdr_pipeline())


def _sentinel_asim(ls: dict):
    return KustoBackend(sentinel_asim_pipeline())


def _sentinel_security(ls: dict):
    """The Windows Security log is the SecurityEvent table, with its event fields as columns."""
    if ls.get("service") != "security":
        raise NotConvertible(SENTINEL_EVENT_TABLE)
    return KustoBackend(azure_monitor_pipeline(query_table="SecurityEvent"))


def _qradar(ls: dict):
    return QRadarAQLBackend(qradar_pipeline())


SENTINEL_EVENT_TABLE = (
    "Sentinel keeps this Windows log in the Event table, where the fields sit inside the EventData XML; "
    "no pySigma pipeline maps them, so write it by hand or collect the log through Defender XDR"
)

# Each platform tries its backends in order and keeps the first query.
BACKENDS: Dict[str, List[Tuple[str, Backend]]] = {
    "splunk": [("Splunk SPL", _splunk)],
    "elastic": [("Elastic Lucene (ECS)", _elastic)],
    "sentinel": [("Defender XDR tables", _sentinel_xdr), ("ASIM", _sentinel_asim), ("SecurityEvent", _sentinel_security)],
    "qradar": [("QRadar AQL", _qradar)],
}

DESCRIPTIONS = {
    "splunk": "SPL from pySigma's Splunk backend. Windows rules read the Sysmon and Windows event log sources.",
    "elastic": "Lucene query on Elastic Common Schema fields (Winlogbeat / Elastic Agent).",
    "sentinel": "KQL on the Defender XDR tables (DeviceProcessEvents and others), also available in Sentinel; ASIM where XDR has no table.",
    "qradar": "AQL on QRadar's Windows and Linux properties; fields QRadar has no property for are searched in the payload.",
}

COMMENT = {"splunk": "``` {} ```", "sentinel": "// {}", "qradar": "/* {} */", "elastic": "# {}"}


def _clean(message: str) -> str:
    """The first sentence of a backend error, without the field lists some pipelines append."""
    message = re.split(r"\s*\(while converting rule|\s+Please use valid fields|\s+The query table is determined", str(message))[0]
    return re.sub(r"\s+", " ", message).strip()[:240]


# These backends accept `|cased` but write a query that matches any case (Splunk's search, Elastic's
# .caseless fields, KQL's endswith), so a case-sensitive rule would fire on every spelling.
IGNORES_CASED = ("splunk", "elastic", "sentinel")
CASED_NOTE = ("the rule matches case-sensitively ('|cased') and this backend's query would match any case, "
              "so it would fire on every spelling; write this one by hand")


def _uses_cased(node) -> bool:
    if isinstance(node, dict):
        return any(("|cased" in str(k)) or _uses_cased(v) for k, v in node.items())
    if isinstance(node, list):
        return any(_uses_cased(v) for v in node)
    return False


def convert_rule(rule_yaml: str) -> Dict[str, dict]:
    """One rule in every platform: {"query", "backend", "error"}."""
    try:
        doc = yaml.safe_load(rule_yaml) or {}
        SigmaCollection.from_yaml(rule_yaml)
    except Exception as e:
        return {p: {"query": "", "backend": "", "error": f"not a valid Sigma rule: {_clean(e)}"} for p in PLATFORMS}
    ls = (doc.get("logsource") or {}) if isinstance(doc, dict) else {}
    cased = isinstance(doc, dict) and _uses_cased(doc.get("detection"))
    out = {}
    for platform in PLATFORMS:
        if cased and platform in IGNORES_CASED:
            out[platform] = {"query": "", "backend": "", "error": CASED_NOTE}
            continue
        errors = []
        for name, make in BACKENDS[platform]:
            try:
                # Pipelines rewrite the parsed rule in place, so every backend gets a fresh parse.
                queries = make(ls).convert(SigmaCollection.from_yaml(rule_yaml))
                query = "\n".join(str(q) for q in queries if q).strip()
                if query:
                    out[platform] = {"query": query, "backend": name, "error": ""}
                    break
                errors.append(f"{name}: empty query")
            except NotConvertible as e:
                errors = [str(e)]
                break
            except Exception as e:
                errors.append(f"{name}: {_clean(e)}")
        if platform not in out:
            out[platform] = {"query": "", "backend": "", "error": "; ".join(errors)}
    return out


def _title(rule_yaml: str) -> str:
    m = re.search(r"^title:\s*(.+)$", rule_yaml, re.M)
    return m.group(1).strip().strip("'\"") if m else ""


def convert_rules(rules_yaml: str) -> Dict[str, dict]:
    """Every delivered rule in every platform, in the shape the report stores as siem_queries."""
    rules = [r for r in re.split(r"\n-{3,}\s*\n", rules_yaml or "") if r.strip()]
    out = {p: {"description": DESCRIPTIONS[p], "query": "", "notes": "", "rules": [], "failed": []} for p in PLATFORMS}
    for rule_yaml in rules:
        title = _title(rule_yaml)
        for platform, result in convert_rule(rule_yaml).items():
            if result["query"]:
                out[platform]["rules"].append({"title": title, "query": result["query"], "backend": result["backend"]})
            else:
                out[platform]["failed"].append({"title": title, "error": result["error"]})
    for platform, entry in out.items():
        entry["query"] = "\n\n".join(f"{COMMENT[platform].format(r['title'])}\n{r['query']}" for r in entry["rules"])
        done, failed = len(entry["rules"]), len(entry["failed"])
        entry["notes"] = f"{done} of {done + failed} rules converted." + (
            " Not converted: " + "; ".join(f"{f['title']} ({f['error']})" for f in entry["failed"]) if failed else "")
    return out
