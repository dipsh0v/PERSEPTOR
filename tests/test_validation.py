"""Rule validation: the Sigma evaluator, events built from the report, clean logs, Atomic Red Team, the FP round."""

import gzip
import json

import pytest

from modules.graph import VerifiedStep
from modules.validation import data
from modules.validation.checks import atomic_check, events_for_command, events_for_step, fp_check, tp_check
from modules.validation.engine import SYSMON, compile_rule

LSASS = r"""title: LSASS dump through comsvcs MiniDump
logsource: {category: process_creation, product: windows}
detection:
  selection_img:
    - Image|endswith: '\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_cli:
    CommandLine|contains|all: ['comsvcs', 'minidump']
  filter:
    ParentImage|startswith: 'C:\Program Files\Backup\'
  condition: all of selection_* and not filter
tags: [attack.credential-access, attack.t1003.001]
"""


def _proc(image, cmd, parent="C:\\Windows\\explorer.exe"):
    return {"Image": image, "CommandLine": cmd, "ParentImage": parent, "EventID": 1, "Channel": SYSMON}


# ─── the evaluator ────────────────────────────────────────────────────────


def test_modifiers_case_and_filters():
    rule = compile_rule(LSASS)
    hit = _proc("C:\\Windows\\System32\\RUNDLL32.EXE", "rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 624 x full")
    assert rule.applies(hit) and rule.matches(hit)
    assert not rule.matches({**hit, "ParentImage": "C:\\Program Files\\Backup\\agent.exe"})  # filtered
    assert not rule.matches({**hit, "CommandLine": "rundll32.exe comsvcs.dll"})  # 'all' needs both values


@pytest.mark.parametrize(
    "detection, event, fires",
    [
        ("sel: {CommandLine|re: '-[eE]nc\\s+[A-Za-z0-9+/=]{20,}'}\n  condition: sel", {"CommandLine": "powershell -enc SQBFAFgAKABOAGUAdwAtAE8AYgBqAGUAYwB0"}, True),
        ("sel: {DestinationIp|cidr: '10.0.0.0/8'}\n  condition: sel", {"DestinationIp": "10.1.2.3"}, True),
        ("sel: {DestinationIp|cidr: '10.0.0.0/8'}\n  condition: sel", {"DestinationIp": "8.8.8.8"}, False),
        ("sel: {ParentImage: null}\n  condition: sel", {"Image": "x"}, True),
        ("keywords: ['mimikatz']\n  condition: keywords", {"Message": "sekurlsa via Mimikatz"}, True),
        ("sel: {EventID: 7045, ServiceName|contains: 'GoTo'}\n  condition: sel", {"EventID": 7045, "ServiceName": "GoToResolve_x"}, True),
        ("sel: {NewValue|contains: 'Exclusions'}\n  condition: sel", {"New Value": "HKLM\\...\\Exclusions\\Paths"}, True),
        ("a: {Image|endswith: '\\x.exe'}\n  b: {Image|endswith: '\\y.exe'}\n  condition: 1 of a or b", {"Image": "C:\\y.exe"}, True),
    ],
)
def test_detection_forms(detection, event, fires):
    rule = compile_rule(f"title: t\nlogsource: {{product: windows, service: system}}\ndetection:\n  {detection}\n")
    assert rule.matches(event) is fires


def test_security_4688_names_are_mapped():
    rule = compile_rule(LSASS)
    event = {"NewProcessName": "C:\\Windows\\System32\\rundll32.exe", "CommandLine": "rundll32 comsvcs.dll MiniDump",
             "ParentProcessName": "C:\\Windows\\cmd.exe", "EventID": 4688, "Channel": "Security"}
    assert rule.applies(event) and rule.matches(event)


# ─── events from the report ───────────────────────────────────────────────


def _step(commands=(), observables=(), platform="windows"):
    return VerifiedStep(order=1, tactic="persistence", behavior="", evidence="", start=0, end=1, techniques=[],
                        platform=platform, commands=list(commands), artifacts=[], indicators=[], verified=True,
                        observables=[{"field": f, "value": v} for f, v in observables])


def test_reg_add_becomes_a_registry_event():
    events = events_for_command('reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v AppResolver /d "conhost --headless node.exe" /f')
    reg = next(e for e in events if "TargetObject" in e)
    assert reg["TargetObject"].endswith("\\CurrentVersion\\Run\\AppResolver") and "conhost --headless" in reg["Details"]


def test_installers_and_fragments():
    events = events_for_step(_step(observables=[("file_name", "Setup.msi"), ("process", "psql.exe"), ("command_line", "-d VeeamBackup -c")]))
    assert any(e.get("Image", "").endswith("msiexec.exe") and "Setup.msi" in e["CommandLine"] for e in events)
    assert any(e.get("Image", "").endswith("psql.exe") and "-d VeeamBackup -c" in e.get("CommandLine", "") for e in events)


def test_tp_detects_or_is_not_confirmed():
    rule = compile_rule(LSASS)
    step = _step(commands=["rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Windows\\Temp\\x.txt full"])
    assert tp_check(rule, [step])["status"] == "detects"
    assert tp_check(rule, [_step(commands=["whoami /all"])])["status"] == "misses"
    assert tp_check(rule, [_step()])["status"] == "n/a"


# ─── clean logs and Atomic Red Team, from small fixtures ──────────────────


@pytest.fixture
def validation_data(tmp_path, monkeypatch):
    base = tmp_path / "baseline"
    base.mkdir()
    rows = [
        {"ch": SYSMON, "id": 1, "p": "", "d": {"Image": "C:\\Windows\\System32\\rundll32.exe", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL", "ParentImage": "C:\\Windows\\explorer.exe"}},
        {"ch": SYSMON, "id": 1, "p": "", "d": {"Image": "C:\\Windows\\System32\\rundll32.exe", "CommandLine": "rundll32.exe comsvcs.dll MiniDump 1 x full", "ParentImage": "C:\\Program Files\\Backup\\agent.exe"}},
        {"ch": SYSMON, "id": 13, "p": "", "d": {"TargetObject": "HKLM\\x"}},
    ]
    with gzip.open(base / "test.jsonl.gz", "wt", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    (tmp_path / "manifest.json").write_text(json.dumps({"baseline": {"events": 3}}))
    (tmp_path / "atomics.json").write_text(json.dumps({"T1003.001": [
        {"guid": "g1", "name": "Dump LSASS with comsvcs", "platforms": ["windows"], "executor": "powershell", "elevation": True,
         "command": "rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump #{pid} #{out} full", "cleanup": "del #{out}",
         "inputs": {"pid": "624", "out": "C:\\Temp\\l.dmp"}},
        {"guid": "g2", "name": "Mimikatz", "platforms": ["windows"], "executor": "command_prompt", "elevation": True,
         "command": "mimikatz.exe sekurlsa::logonpasswords", "cleanup": "", "inputs": {}},
    ]}))
    monkeypatch.setattr(data, "DATA", str(tmp_path))
    data._load_split.cache_clear()
    data.atomics.cache_clear()
    yield tmp_path
    data._load_split.cache_clear()
    data.atomics.cache_clear()


def test_fp_on_clean_logs(validation_data):
    rule = compile_rule(LSASS)
    result = fp_check(rule)
    assert result["status"] == "clean" and result["events"] == 2  # the backup agent's dump is filtered
    noisy = compile_rule(LSASS.replace("CommandLine|contains|all: ['comsvcs', 'minidump']", "CommandLine|contains: 'rundll32'")
                         .replace("  condition: all of selection_* and not filter", "  condition: all of selection_*"))
    hits = fp_check(noisy)
    assert hits["status"] == "hits" and hits["hits"] == 2 and hits["examples"]


def test_official_atomic_tests(validation_data):
    result = atomic_check(compile_rule(LSASS), ["T1003.001"])
    assert result["total"] == 2 and result["firing"] == 1
    first = result["tests"][0]
    assert first["guid"] == "g1" and first["fires"] and "624" in first["command"] and "#{" not in first["command"]


def test_noisy_rule_gets_one_filter_round(validation_data, monkeypatch):
    from modules import ai_engine
    from modules.llm.schemas import FixedRule, FixedRules
    from modules.validation.run import validate_rules

    noisy = (LSASS.replace("CommandLine|contains|all: ['comsvcs', 'minidump']", "CommandLine|contains: 'rundll32'")
             .replace("  filter:\n    ParentImage|startswith: 'C:\\Program Files\\Backup\\'\n", "")
             .replace("  condition: all of selection_* and not filter", "  condition: all of selection_*"))
    assert "filter" not in noisy
    fixed =noisy.replace("  condition: all of selection_*", "  filter_cpl:\n    CommandLine|contains: 'Control_RunDLL'\n  filter_backup:\n    ParentImage|startswith: 'C:\\Program Files\\Backup\\'\n  condition: all of selection_* and not 1 of filter_*")
    monkeypatch.setattr(ai_engine, "fix_false_positives", lambda problems, engine: FixedRules(rules=[FixedRule(number=1, rule_yaml=fixed)]))
    out = validate_rules(noisy, [], {}, {}, report_text="rundll32 was used", engine=object())
    assert out.fp_fixed == 1
    assert out.results[0]["fp"]["status"] == "clean" and out.results[0]["fp_fixed_from"] == 2
    assert "filter_cpl" in out.rules_yaml
