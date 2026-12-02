"""
Sigma rules built from a report's indicators, one per indicator type.

Each type goes to the log source and field where Sysmon/Windows actually records it, with
the modifier that matches how the value appears there.
"""

import yaml
import uuid
import re
from datetime import datetime
from typing import List
from modules.logging_config import get_logger

logger = get_logger("sigma_generator")

# MITRE ATT&CK Tactic-to-Tag Mapping
MITRE_TACTIC_MAP = {
    "initial_access": "attack.initial_access",
    "execution": "attack.execution",
    "persistence": "attack.persistence",
    "privilege_escalation": "attack.privilege_escalation",
    "defense_evasion": "attack.defense_evasion",
    "credential_access": "attack.credential_access",
    "discovery": "attack.discovery",
    "lateral_movement": "attack.lateral_movement",
    "collection": "attack.collection",
    "command_and_control": "attack.command_and_control",
    "exfiltration": "attack.exfiltration",
    "impact": "attack.impact",
}

# IoC Category to Sigma Logsource Mapping
LOGSOURCE_MAP = {
    "process": {"category": "process_creation", "product": "windows"},
    "hash": {"category": "process_creation", "product": "windows"},
    "network": {"category": "network_connection", "product": "windows"},
    "proxy": {"category": "proxy"},
    "dns": {"category": "dns_query", "product": "windows"},
    "file": {"category": "file_event", "product": "windows"},
    "registry": {"category": "registry_set", "product": "windows"},
    "image_load": {"category": "image_load", "product": "windows"},
}

# IoC type to detection category mapping
IOC_CATEGORY_MAP = {
    "malicious_commands": "process",
    "process_names": "process",
    "filenames": "file",
    "registry_keys": "registry",
    "ips": "network",
    "domains": "dns",
    "urls": "proxy",
    "file_hashes": "hash",
}

# Field and modifier per indicator type.
# - Sysmon writes all hashes into one field ("SHA256=...,MD5=..."), so hashes need |contains.
# - Images are full paths: match the file name at the end of the path.
# - Domains: |endswith also catches subdomains.
# - Registry keys: |contains on the path below the hive, since hives are written several ways.
IOC_FIELD_MAP = {
    "malicious_commands": ("CommandLine", "contains"),
    "process_names": ("Image", "endswith"),
    "filenames": ("TargetFilename", "endswith"),
    "registry_keys": ("TargetObject", "contains"),
    "ips": ("DestinationIp", ""),
    "domains": ("QueryName", "endswith"),
    "urls": ("c-uri", "contains"),
    "file_hashes": ("Hashes", "contains"),
}

# Binaries every Windows machine runs. A rule that fires on them alone is noise, so they are
# left out of indicator rules (the behavior rules still use them with context).
COMMON_BINARIES = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe",
    "svchost.exe", "explorer.exe", "conhost.exe", "services.exe", "lsass.exe", "winlogon.exe", "taskhostw.exe",
    "schtasks.exe", "msiexec.exe", "wmic.exe", "net.exe", "net1.exe", "reg.exe", "sc.exe", "certutil.exe", "bitsadmin.exe",
    "python.exe", "pythonw.exe", "java.exe", "javaw.exe", "node.exe", "curl.exe", "wget.exe", "tar.exe", "7z.exe", "7zr.exe",
    "notepad.exe", "chrome.exe", "msedge.exe", "firefox.exe", "outlook.exe", "winword.exe", "excel.exe", "dllhost.exe",
    "werfault.exe", "ping.exe", "whoami.exe", "ipconfig.exe", "systeminfo.exe", "tasklist.exe", "nslookup.exe",
}

_HIVES = (
    "hkey_local_machine\\", "hklm\\", "hkey_current_user\\", "hkcu\\", "hkey_users\\", "hku\\",
    "hkey_classes_root\\", "hkcr\\", "\\registry\\machine\\", "\\registry\\user\\",
)


def _clean_values(ioc_type: str, indicators: list) -> list:
    """Normalize values for their field; drop ones that would only make noise."""
    out = []
    for raw in indicators:
        v = str(raw).strip().strip('"').strip("'")
        if not v:
            continue
        low = v.lower()
        if ioc_type == "process_names":
            name = low.replace("/", "\\").rsplit("\\", 1)[-1]
            if name in COMMON_BINARIES:
                continue
            v = "\\" + v.replace("/", "\\").rsplit("\\", 1)[-1]
        elif ioc_type == "filenames":
            v = v.replace("/", "\\")
            if "\\" not in v:
                v = "\\" + v
        elif ioc_type == "registry_keys":
            for hive in _HIVES:
                if low.startswith(hive):
                    v = v[len(hive):]
                    break
        elif ioc_type == "domains":
            v = low.strip(".")
        elif ioc_type == "file_hashes":
            v = low
        if v and v not in out:
            out.append(v)
    return out


def _sanitize_title(title: str) -> str:
    """Sanitize a string for use in Sigma rule title."""
    sanitized = re.sub(r'[^\w\s\-\.]', '', title)
    return sanitized[:80].strip()


def _detect_tactics(ioc_type: str, indicators: list) -> List[str]:
    """Detect MITRE ATT&CK tactics based on IoC type and content."""
    tactics = set()

    tactic_keywords = {
        "execution": ["cmd", "powershell", "wscript", "cscript", "mshta", "rundll32", "regsvr32"],
        "persistence": ["registry", "scheduled", "startup", "service", "run\\"],
        "defense_evasion": ["bypass", "hidden", "encoded", "base64", "-enc", "-w hidden"],
        "credential_access": ["mimikatz", "lsass", "sam", "credential", "password", "ntds"],
        "discovery": ["whoami", "ipconfig", "netstat", "systeminfo", "tasklist", "net user"],
        "lateral_movement": ["psexec", "wmic", "winrm", "rdp", "smb"],
        "command_and_control": ["beacon", "callback", "c2", "tunnel"],
        "exfiltration": ["upload", "exfil", "compress", "archive"],
    }

    # Default tactics by IoC type
    type_tactics = {
        "malicious_commands": ["execution"],
        "process_names": ["execution"],
        "filenames": ["persistence"],
        "registry_keys": ["persistence"],
        "ips": ["command_and_control"],
        "domains": ["command_and_control"],
        "urls": ["command_and_control"],
        "file_hashes": ["execution"],
    }

    if ioc_type in type_tactics:
        for t in type_tactics[ioc_type]:
            tactics.add(t)

    # Keyword-based tactic detection
    all_text = " ".join(str(i).lower() for i in indicators)
    for tactic, keywords in tactic_keywords.items():
        if any(kw in all_text for kw in keywords):
            tactics.add(tactic)

    return [MITRE_TACTIC_MAP.get(t, f"attack.{t}") for t in tactics]


def _build_detection(field: str, modifier: str, indicators: list) -> dict:
    """Build Sigma detection block from indicators."""
    if not indicators:
        return {}
    key = f"{field}|{modifier}" if modifier else field
    return {"selection": {key: indicators[0] if len(indicators) == 1 else indicators}, "condition": "selection"}


def _determine_level(ioc_type: str, count: int) -> str:
    """Determine Sigma rule severity level."""
    high_types = {"malicious_commands", "file_hashes"}
    medium_types = {"process_names", "registry_keys", "ips"}

    if ioc_type in high_types:
        return "high" if count <= 5 else "critical"
    if ioc_type in medium_types:
        return "medium"
    return "low"


def _fields_for_category(category: str) -> list:
    """Get relevant output fields for a detection category."""
    fields_map = {
        "process": ["CommandLine", "ParentCommandLine", "ParentImage", "User", "IntegrityLevel"],
        "network": ["Image", "DestinationIp", "DestinationPort", "DestinationHostname"],
        "proxy": ["c-uri", "cs-host", "c-useragent"],
        "hash": ["Image", "Hashes", "CommandLine", "ParentImage"],
        "dns": ["QueryName", "QueryType", "QueryResults"],
        "file": ["TargetFilename", "Image", "CreationUtcTime"],
        "registry": ["TargetObject", "Details", "Image"],
        "image_load": ["ImageLoaded", "Image", "Signed", "SignatureStatus"],
    }
    return fields_map.get(category, [])


def generate_sigma_rules_for_analysis(
    analysis_data: dict,
    article_url: str = "",
    gpt_title: str = "",
    gpt_description: str = "",
) -> List[dict]:
    """
    Generate structured Sigma rules from analysis data.

    Returns a list of dicts, each with keys: title, rule_yaml, category, level, tags.
    """
    rules = []
    iocs = analysis_data.get("indicators_of_compromise", {})
    current_date = datetime.now().strftime("%Y/%m/%d")

    for ioc_type, indicators in iocs.items():
        if not indicators or ioc_type not in IOC_CATEGORY_MAP:
            continue

        # Limit indicators per rule to keep rules manageable
        indicators = _clean_values(ioc_type, indicators)[:50]
        if not indicators:
            continue

        category = IOC_CATEGORY_MAP[ioc_type]
        field, modifier = IOC_FIELD_MAP[ioc_type]
        logsource = LOGSOURCE_MAP.get(category, {"category": "process_creation", "product": "windows"})
        tactics = _detect_tactics(ioc_type, indicators)
        level = _determine_level(ioc_type, len(indicators))

        detection = _build_detection(field, modifier, indicators)
        if not detection:
            continue

        title = _sanitize_title(
            gpt_title if gpt_title else f"PERSEPTOR - Suspicious {ioc_type.replace('_', ' ').title()} Detection"
        )

        rule_doc = {
            "title": title,
            "id": str(uuid.uuid4()),
            "status": "experimental",
            "description": gpt_description if gpt_description else (
                f"Detects suspicious {ioc_type.replace('_', ' ')} indicators "
                f"identified by PERSEPTOR AI analysis."
            ),
            "references": [article_url] if article_url else [],
            "author": "PERSEPTOR - Aytek AYTEMUR",
            "date": current_date,
            "tags": tactics,
            "logsource": logsource,
            "detection": detection,
            "fields": _fields_for_category(category),
            "falsepositives": [
                "Legitimate administrative activity",
                "Security tools using similar patterns",
            ],
            "level": level,
        }

        rule_yaml = yaml.dump(rule_doc, default_flow_style=False, sort_keys=False, allow_unicode=True)

        rules.append({
            "title": title,
            "rule_yaml": rule_yaml,
            "category": category,
            "level": level,
            "tags": tactics,
            "ioc_type": ioc_type,
            "ioc_count": len(indicators),
        })

        logger.info(
            f"Generated Sigma rule: {title}",
            extra={"category": category, "level": level, "ioc_count": len(indicators)},
        )

    logger.info(f"Total Sigma rules generated: {len(rules)}")
    return rules


def sigma_rules_to_yaml(rules: List[dict]) -> str:
    """Combine multiple Sigma rule dicts into a multi-document YAML string."""
    yaml_parts = []
    for r in rules:
        yaml_parts.append(r["rule_yaml"])
    return "\n---\n".join(yaml_parts)


