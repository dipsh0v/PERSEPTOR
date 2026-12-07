"""
Four checks for a delivered rule, none of which calls a model.

  fp       the rule runs over clean Windows logs (NextronSystems/evtx-baseline). Hits there are
           false positives waiting to happen.
  tp       events are built from the report's own step (its verbatim commands and observables) in
           the rule's log source; the rule should fire on one. Built from the report, not from the
           rule, so it shows the rule detects what the report describes. It does not show the rule
           will see it in a real environment.
  sample   for the SigmaHQ rule the draft overlaps most, SigmaHQ's real log sample of that
           behavior; a draft that detects the same thing should fire on it too.
  atomics  the official Atomic Red Team tests for the rule's techniques, and which of them would
           fire it (their command lines run through the same event builder).

    report = validate(rule_yaml, steps, community_rule_path)
"""

import ntpath
import re
from typing import Dict, List, Optional

import yaml

from modules import attack
from modules.logging_config import get_logger
from modules.validation import data
from modules.validation.engine import (
    CATEGORIES, PS_OPERATIONAL, SERVICES, SYSMON, CompiledRule, EvaluationError, compile_rule,
)

logger = get_logger("validation")

MAX_FP_EXAMPLES = 3
# Fields of a clean event that say nothing about why it is legitimate (ids, times, hashes).
_NOISE_FIELDS = re.compile(r"guid|^utctime$|^ruleName$|processid$|threadid$|^logonid$|^hashes$|^sequencenumber$|^Channel$|^Provider_Name$", re.I)


def _example(event: dict) -> dict:
    """A clean event the rule fired on, with the fields a filter could use."""
    return {k: str(v)[:300] for k, v in event.items() if v not in (None, "", "-") and not _NOISE_FIELDS.search(k)}


# ─── false positives on clean logs ────────────────────────────────────────


def fp_check(rule: CompiledRule) -> dict:
    if rule.product and rule.product != "windows":
        return {"status": "n/a", "reason": f"the clean logs are Windows; this rule is for {rule.product}"}
    if not data.available()["baseline"]:
        return {"status": "n/a", "reason": "no baseline downloaded (scripts/update_validation_data.py)"}
    if rule.category:
        if rule.category not in CATEGORIES:
            return {"status": "n/a", "reason": f"no clean logs for log source '{rule.category}'"}
        events = data.baseline_events(CATEGORIES[rule.category])
    elif rule.service in SERVICES:
        events = data.baseline_channel_events(SERVICES[rule.service])
    else:
        return {"status": "n/a", "reason": f"no clean logs for service '{rule.service}'"}
    checked, hits, examples = 0, 0, []
    for e in events:
        if not rule.applies(e):
            continue
        checked += 1
        if rule.matches(e):
            hits += 1
            if len(examples) < MAX_FP_EXAMPLES:
                examples.append(_example(e))
    if not checked:
        return {"status": "n/a", "reason": "the clean logs have no events of this log source"}
    return {"status": "clean" if not hits else "hits", "hits": hits, "events": checked, "examples": examples}


# ─── events built from the report ─────────────────────────────────────────

_EXE = re.compile(r"^\s*(\"[^\"]+\"|'[^']+'|\S+)")
_REG_ADD = re.compile(
    r"\breg(?:\.exe)?\s+add\s+(\"[^\"]+\"|\S+)(?:.*?\s/v\s+(\"[^\"]+\"|\S+))?(?:.*?\s/d\s+(\"(?:[^\"\\]|\\.)*\"|\S+))?",
    re.IGNORECASE,
)
_SC_CREATE = re.compile(r"\bsc(?:\.exe)?\s+(?:\\\\\S+\s+)?create\s+(\S+).*?binpath=\s*(\"[^\"]+\"|\S+)", re.IGNORECASE)
_RUNNABLE = (".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".scr", ".msi", ".dll", ".sys", ".lnk")
ASSUMED_DIR = "C:\\Users\\Public\\"  # where a file the report names without a folder is placed in a built event
SYSTEM_DIR = "C:\\Windows\\System32\\"


def _executable(command: str) -> str:
    m = _EXE.match(command or "")
    return m.group(1).strip("\"'") if m else ""


def _windows_path(name: str, default_dir: str = "") -> str:
    """A full path for a bare name so `endswith '\\x.exe'` can match: System32 for Windows binaries, else a user folder."""
    if not name or "\\" in name or "/" in name:
        return name
    if "." not in name:
        name += ".exe"
    from modules.indicators import SYSTEM_BINARIES

    folder = default_dir or (SYSTEM_DIR if name.lower() in SYSTEM_BINARIES else ASSUMED_DIR)
    return folder + name


def events_for_command(command: str, platform: str = "windows", parent: str = "") -> List[dict]:
    """The log events running `command` would leave, roughly: the process start, a PowerShell script block, a registry write, a service."""
    exe = _executable(command)
    if platform != "windows":
        image = exe if exe.startswith("/") else f"/usr/bin/{exe}"
        return [{"Image": image, "CommandLine": command, "ParentImage": parent or "/bin/bash", "EventID": 1, "Channel": "linux"}]
    image = _windows_path(exe, SYSTEM_DIR if "." not in exe or exe.lower().endswith(".exe") and "\\" not in exe else "")
    base = ntpath.basename(image)
    events = [{
        "Image": image, "OriginalFileName": base, "CommandLine": command, "ParentImage": parent or "C:\\Windows\\explorer.exe",
        "EventID": 1, "Channel": SYSMON,
    }]
    if base.lower() in ("powershell.exe", "pwsh.exe"):
        events.append({"ScriptBlockText": command, "EventID": 4104, "Channel": PS_OPERATIONAL})
    m = _REG_ADD.search(command)
    if m:
        key = m.group(1).strip('"')
        name = (m.group(2) or "").strip('"')
        value = (m.group(3) or "").strip('"').replace('\\"', '"')
        events.append({"TargetObject": f"{key}\\{name}" if name else key, "Details": value, "EventType": "SetValue",
                       "Image": image, "EventID": 13, "Channel": SYSMON})
    m = _SC_CREATE.search(command)
    if m:
        events.append({"ServiceName": m.group(1), "ImagePath": m.group(2).strip('"'), "EventID": 7045, "Channel": "System",
                       "Provider_Name": "Service Control Manager"})
    return events


def _run_event(path: str, fragments: List[str], parent: str) -> dict:
    """A process start for a file the report says ran: `msiexec /i` for an installer."""
    if path.lower().endswith(".msi"):
        return {"Image": SYSTEM_DIR + "msiexec.exe", "OriginalFileName": "msiexec.exe",
                "CommandLine": f'"{SYSTEM_DIR}msiexec.exe" /i "{path}"', "ParentImage": parent or "C:\\Windows\\explorer.exe"}
    return {"Image": path, "OriginalFileName": ntpath.basename(path),
            "CommandLine": " ".join([f'"{path}"'] + fragments), "ParentImage": parent or "C:\\Windows\\explorer.exe"}


def events_for_step(step, platform: str = "windows") -> List[dict]:
    """Events the report's step would leave: one per command, and some from its observables."""
    obs: Dict[str, List[str]] = {}
    for o in getattr(step, "observables", None) or []:
        obs.setdefault(o["field"], []).append(o["value"])
    win = platform == "windows"
    parent = _windows_path((obs.get("parent_process") or [""])[0]) if win else (obs.get("parent_process") or [""])[0]
    events = []
    for command in getattr(step, "commands", None) or []:
        events += events_for_command(command, platform, parent)

    # Processes the step names, with the command-line fragments it gives.
    fragments = obs.get("command_line", [])
    files = [f for f in obs.get("file_name", []) + obs.get("file_path", []) if f.lower().endswith(_RUNNABLE)]
    runnable = list(dict.fromkeys(obs.get("process", []) + files))
    for name in runnable:
        path = _windows_path(name) if win else name
        events.append(_run_event(path, fragments, parent))
    for frag in fragments:
        if _executable(frag).lower().endswith((".exe",)) or not runnable:
            events += events_for_command(frag, platform, parent)

    image = _windows_path(runnable[0]) if runnable and win else (runnable[0] if runnable else "")
    common = {"Image": image} if image else {}
    for key in obs.get("registry_key", []):
        values = obs.get("registry_value", []) or [""]
        for value in values:
            events.append({**common, "TargetObject": key, "Details": value, "EventType": "SetValue"})
            if value and "\\" not in value and len(value) < 80:  # a value name: Sysmon puts it at the end of TargetObject
                events.append({**common, "TargetObject": f"{key}\\{value}", "EventType": "SetValue"})
    for f in obs.get("file_path", []) + obs.get("file_name", []):
        path = _windows_path(f, ASSUMED_DIR) if win else f
        events.append({**common, "TargetFilename": path})
        if f.lower().endswith((".dll", ".sys", ".ocx", ".cpl")):
            events.append({**common, "ImageLoaded": path})
    for m in obs.get("module", []):
        events.append({**common, "ImageLoaded": _windows_path(m, ASSUMED_DIR) if win else m})
    for dest in obs.get("network_destination", []):
        ports = obs.get("port", []) or [""]
        for port in ports:
            events.append({**common, "DestinationHostname": dest, "DestinationIp": dest, "QueryName": dest,
                           "DestinationPort": port, "Initiated": "true"})
    if obs.get("port") and not obs.get("network_destination"):
        events += [{**common, "DestinationPort": p, "Initiated": "true"} for p in obs["port"]]
    for s in obs.get("service", []):
        events.append({"ServiceName": s, "ImagePath": image or "", "EventID": 7045, "Channel": "System",
                       "Provider_Name": "Service Control Manager"})
    for t in obs.get("scheduled_task", []):
        events.append({"TaskName": t, "EventID": 4698, "Channel": "Security"})
    for p in obs.get("named_pipe", []):
        events.append({**common, "PipeName": p})
    return events


def tp_check(rule: CompiledRule, steps) -> dict:
    platform = {"linux": "linux", "macos": "macos"}.get(rule.product, "windows")
    events = [e for s in steps for e in events_for_step(s, platform)]
    if not events:
        return {"status": "n/a", "reason": "the steps give no command or observable to build an event from"}
    for e in events:
        try:
            if rule.matches(e):
                return {"status": "detects", "event": {k: str(v)[:300] for k, v in e.items() if k not in ("EventID", "Channel")}}
        except EvaluationError:
            continue
    return {"status": "misses", "events": len(events)}


# ─── SigmaHQ's sample ─────────────────────────────────────────────────────


def sample_check(rule: CompiledRule, community_path: Optional[str]) -> dict:
    if not community_path:
        return {"status": "n/a", "reason": "no SigmaHQ rule overlaps this draft"}
    events = data.regression_sample(community_path)
    if not events:
        return {"status": "n/a", "reason": "SigmaHQ has no sample for the closest rule", "rule": community_path}
    fired = any(rule.matches(e) for e in events)
    return {"status": "detects" if fired else "misses", "rule": community_path, "events": len(events)}


# ─── Atomic Red Team ──────────────────────────────────────────────────────


def _fill(command: str, inputs: Dict[str, str]) -> str:
    return re.sub(r"#\{(\w+)\}", lambda m: inputs.get(m.group(1), m.group(0)), command or "")


def _platform(rule: CompiledRule) -> str:
    return {"linux": "linux", "macos": "macos"}.get(rule.product, "windows")


def atomic_check(rule: CompiledRule, techniques: List[str]) -> dict:
    index = data.atomics()
    if not index:
        return {"status": "n/a", "reason": "no Atomic Red Team index downloaded", "tests": []}
    platform = _platform(rule)
    tests, scope = [], "technique"
    for tid in techniques:
        tests += [dict(t, for_technique=tid) for t in index.get(tid, [])]
    if not tests:  # fall back to the parent technique
        for tid in {t.split(".")[0] for t in techniques}:
            tests += [dict(t, for_technique=tid) for t in index.get(tid, [])]
        scope = "parent technique"
    tests = [t for t in tests if platform in t.get("platforms", [])]
    out = []
    for t in tests:
        command = _fill(t["command"], t.get("inputs") or {})
        fires = False
        for line in [ln.strip() for ln in command.splitlines() if ln.strip() and not ln.strip().startswith(("#", "REM ", "::"))]:
            wrappers = {"command_prompt": f"cmd.exe /c {line}", "powershell": f"powershell.exe -Command {line}",
                        "sh": f"sh -c {line}", "bash": f"bash -c {line}"}
            for candidate in (wrappers.get(t.get("executor"), line), line):
                try:
                    if any(rule.matches(e) for e in events_for_command(candidate, platform)):
                        fires = True
                        break
                except EvaluationError:
                    continue
            if fires:
                break
        out.append({"guid": t["guid"], "name": t["name"], "technique": t["for_technique"], "executor": t.get("executor"),
                    "elevation": t.get("elevation", False), "fires": fires, "command": command[:1500],
                    "cleanup": _fill(t.get("cleanup", ""), t.get("inputs") or {})[:800]})
    out.sort(key=lambda x: not x["fires"])
    fired = sum(1 for x in out if x["fires"])
    status = "n/a" if not out else ("fires" if fired else "none_fire")
    return {"status": status, "scope": scope, "tests": out[:12], "total": len(out), "firing": fired}


# ─── all of them ──────────────────────────────────────────────────────────


def validate(rule_yaml: str, steps, community_path: Optional[str] = None) -> dict:
    """The four checks for one rule. Techniques come from its ATT&CK tags."""
    try:
        rule = compile_rule(rule_yaml)
    except Exception as e:
        return {"error": f"cannot evaluate: {e}"}
    techniques = []
    for tag in (yaml.safe_load(rule_yaml) or {}).get("tags") or []:
        m = re.fullmatch(r"attack\.(t\d{4}(?:\.\d{3})?)", str(tag), re.IGNORECASE)
        if m:
            current = attack.resolve(m.group(1)).id
            if current and current not in techniques:
                techniques.append(current)
    out = {"title": rule.title}
    for name, check in (("fp", lambda: fp_check(rule)), ("tp", lambda: tp_check(rule, steps)),
                        ("sample", lambda: sample_check(rule, community_path)), ("atomics", lambda: atomic_check(rule, techniques))):
        try:
            out[name] = check()
        except EvaluationError as e:
            out[name] = {"status": "n/a", "reason": str(e)}
    return out
