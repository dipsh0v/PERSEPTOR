"""
Evaluating a Sigma rule against log events, in Python.

    rule = compile_rule(rule_yaml)
    rule.applies(event)   # does the event come from the rule's log source?
    rule.matches(event)   # does the detection fire on it?

pySigma parses the rule and resolves the condition into a tree of AND / OR / NOT over
`field = value` comparisons, with modifiers already applied (contains becomes *value*, windash and
base64offset become alternatives). This module only walks that tree. Strings compare without case,
as in Sigma.

An event is a flat dict of field → value, plus "EventID", "Channel" and "Provider_Name". The
log-source table maps Sigma's log sources to the Windows channels and event IDs that carry them
(Sysmon first, the Security log for process creation too).
"""

import ipaddress
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Callable, Dict, List, Optional, Tuple

from sigma.collection import SigmaCollection
from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR, ConditionValueExpression
from sigma.types import (
    SigmaBool, SigmaCasedString, SigmaCIDRExpression, SigmaCompareExpression, SigmaExists, SigmaExpansion, SigmaFieldReference, SigmaNull,
    SigmaNumber, SigmaRegularExpression, SigmaRegularExpressionFlag, SigmaString, SpecialChars,
)

SYSMON = "Microsoft-Windows-Sysmon/Operational"
PS_OPERATIONAL = "Microsoft-Windows-PowerShell/Operational"

# Sigma category → (channel, event IDs). Windows only: the baseline and most samples are Windows logs.
CATEGORIES: Dict[str, List[Tuple[str, Tuple[int, ...]]]] = {
    "process_creation": [(SYSMON, (1,)), ("Security", (4688,))],
    "file_change": [(SYSMON, (2,))],
    "network_connection": [(SYSMON, (3,))],
    "sysmon_status": [(SYSMON, (4, 16))],
    "process_termination": [(SYSMON, (5,))],
    "driver_load": [(SYSMON, (6,))],
    "image_load": [(SYSMON, (7,))],
    "create_remote_thread": [(SYSMON, (8,))],
    "raw_access_thread": [(SYSMON, (9,))],
    "process_access": [(SYSMON, (10,))],
    "file_event": [(SYSMON, (11,))],
    "registry_add": [(SYSMON, (12,))],
    "registry_delete": [(SYSMON, (12,))],
    "registry_set": [(SYSMON, (13,))],
    "registry_rename": [(SYSMON, (14,))],
    "registry_event": [(SYSMON, (12, 13, 14))],
    "create_stream_hash": [(SYSMON, (15,))],
    "pipe_created": [(SYSMON, (17, 18))],
    "wmi_event": [(SYSMON, (19, 20, 21))],
    "dns_query": [(SYSMON, (22,))],
    "file_delete": [(SYSMON, (23, 26))],
    "clipboard_capture": [(SYSMON, (24,))],
    "process_tampering": [(SYSMON, (25,))],
    "file_executable_detected": [(SYSMON, (29,))],
    "ps_module": [(PS_OPERATIONAL, (4103,))],
    "ps_script": [(PS_OPERATIONAL, (4104,))],
    "ps_classic_start": [("Windows PowerShell", (400,))],
    "ps_classic_provider_start": [("Windows PowerShell", (600,))],
}
# Sigma service → channel, for rules written against a log rather than a category.
SERVICES = {
    "security": "Security", "system": "System", "application": "Application", "sysmon": SYSMON,
    "powershell": PS_OPERATIONAL, "powershell-classic": "Windows PowerShell",
    "taskscheduler": "Microsoft-Windows-TaskScheduler/Operational", "wmi": "Microsoft-Windows-WMI-Activity/Operational",
    "windefend": "Microsoft-Windows-Windows Defender/Operational", "dns-client": "Microsoft-Windows-DNS-Client/Operational",
    "bits-client": "Microsoft-Windows-Bits-Client/Operational", "codeintegrity-operational": "Microsoft-Windows-CodeIntegrity/Operational",
    "firewall-as": "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "appxdeployment-server": "Microsoft-Windows-AppXDeploymentServer/Operational",
}
# The Security log names process-creation fields differently.
SECURITY_4688 = {"Image": "NewProcessName", "ParentImage": "ParentProcessName"}


class EvaluationError(Exception):
    """The rule uses something the evaluator does not support."""


@dataclass
class CompiledRule:
    title: str
    product: str
    category: str
    service: str
    tree: object

    def applies(self, event: dict) -> bool:
        """Whether the event comes from the rule's log source (Windows only)."""
        if self.product and self.product != "windows":
            return False
        channel, eid = event.get("Channel", ""), event.get("EventID")
        if self.category:
            return any(channel == ch and eid in ids for ch, ids in CATEGORIES.get(self.category, []))
        if self.service:
            return channel == SERVICES.get(self.service, "") or channel.lower().endswith(self.service.lower())
        return True

    def matches(self, event: dict) -> bool:
        return _eval(self.tree, _view(event))


def _key(name: str) -> str:
    # Some logs write field names with spaces ("New Value" in Defender's log, NewValue in Sigma).
    return name.lower().replace(" ", "")


def _view(event: dict) -> Callable[[str], object]:
    """Field lookup: exact, then without case or spaces; Security 4688 field names for process creation."""
    lower = {_key(k): v for k, v in event.items()}
    is_4688 = event.get("Channel") == "Security" and event.get("EventID") == 4688

    def get(name: str):
        if is_4688 and name in SECURITY_4688:
            name = SECURITY_4688[name]
        if name in event:
            return event[name]
        return lower.get(_key(name))

    get.event = event  # keyword search reads every value
    return get


def compile_rule(rule_yaml: str) -> CompiledRule:
    collection = SigmaCollection.from_yaml(rule_yaml)
    if not collection.rules:
        raise EvaluationError("no rule in the text")
    rule = collection.rules[0]
    conditions = rule.detection.parsed_condition
    tree = conditions[0].parsed
    for extra in conditions[1:]:  # several conditions: any of them
        tree = ConditionOR([tree, extra.parsed])
    ls = rule.logsource
    return CompiledRule(
        title=rule.title, product=(ls.product or "").lower(), category=(ls.category or "").lower(),
        service=(ls.service or "").lower(), tree=tree,
    )


# ─── walking the tree ─────────────────────────────────────────────────────


def _eval(node, get) -> bool:
    if isinstance(node, ConditionAND):
        return all(_eval(a, get) for a in node.args)
    if isinstance(node, ConditionOR):
        return any(_eval(a, get) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not _eval(node.args[0], get)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _field_matches(get(node.field), node.value, get)
    if isinstance(node, ConditionValueExpression):  # keyword: anywhere in the event
        return any(_value_matches(v, node.value, search=True) for v in get.event.values() if v is not None)
    raise EvaluationError(f"unsupported condition element {type(node).__name__}")


def _field_matches(actual, expected, get) -> bool:
    if isinstance(expected, SigmaExpansion):
        return any(_field_matches(actual, v, get) for v in expected.values)
    if isinstance(expected, SigmaNull):
        return actual is None or actual == ""
    if isinstance(expected, SigmaExists):
        return (actual is not None) == bool(expected.exists)
    if actual is None:
        return False
    if isinstance(expected, SigmaFieldReference):
        other = get(expected.field)
        return other is not None and str(other).lower() == str(actual).lower()
    return _value_matches(actual, expected)


def _value_matches(actual, expected, search: bool = False) -> bool:
    if isinstance(actual, list):
        return any(_value_matches(a, expected, search) for a in actual)
    text = str(actual)
    if isinstance(expected, SigmaString):
        if not expected.contains_special():
            plain = str(expected).lower()
            return plain in text.lower() if search else text.lower() == plain
        pattern = _pattern(expected)
        return bool(pattern.search(text) if search else pattern.fullmatch(text))
    if isinstance(expected, SigmaRegularExpression):
        flags = 0
        for f in expected.flags:
            flags |= {SigmaRegularExpressionFlag.IGNORECASE: re.IGNORECASE, SigmaRegularExpressionFlag.MULTILINE: re.MULTILINE,
                      SigmaRegularExpressionFlag.DOTALL: re.DOTALL}.get(f, 0)
        return re.search(str(expected.regexp), text, flags) is not None
    if isinstance(expected, SigmaNumber):
        try:
            return float(text) == float(expected.number)
        except ValueError:
            return text == str(expected.number)
    if isinstance(expected, SigmaBool):
        return text.lower() == str(expected.boolean).lower()
    if isinstance(expected, SigmaCIDRExpression):
        try:
            return ipaddress.ip_address(text.split("%")[0]) in expected.network
        except ValueError:
            return False
    if isinstance(expected, SigmaCompareExpression):
        try:
            n, m = float(text), float(expected.number.number)
        except ValueError:
            return False
        op = expected.op.name.lower()
        return {"lt": n < m, "lte": n <= m, "gt": n > m, "gte": n >= m}[op]
    raise EvaluationError(f"unsupported value type {type(expected).__name__}")


@lru_cache(maxsize=4096)
def _pattern_for(parts: tuple, cased: bool = False) -> re.Pattern:
    out = []
    for p in parts:
        if p == SpecialChars.WILDCARD_MULTI:
            out.append(".*")
        elif p == SpecialChars.WILDCARD_SINGLE:
            out.append(".")
        elif isinstance(p, str):
            out.append(re.escape(p))
        else:  # a placeholder: matches anything
            out.append(".*")
    return re.compile("".join(out), re.DOTALL if cased else re.IGNORECASE | re.DOTALL)


def _pattern(s: SigmaString) -> re.Pattern:
    """Sigma strings match in any case, unless the rule says `|cased`."""
    return _pattern_for(tuple(p if isinstance(p, (str, SpecialChars)) else None for p in s.s), isinstance(s, SigmaCasedString))


def evaluate(rule: CompiledRule, events, limit: Optional[int] = None) -> List[dict]:
    """Events from the rule's log source that it fires on (at most `limit`)."""
    hits = []
    for e in events:
        if rule.applies(e) and rule.matches(e):
            hits.append(e)
            if limit and len(hits) >= limit:
                break
    return hits
