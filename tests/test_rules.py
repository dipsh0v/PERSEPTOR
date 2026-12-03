"""Sigma rules from the attack graph: checked by pySigma, SigmaHQ's taxonomy and the report itself."""

import yaml

from modules import ai_engine
from modules.graph import GraphResult, VerifiedStep
from modules.llm.schemas import FixedRule, FixedRules, RuleDraft, RuleDrafts
from modules.reading import Block, Document
from modules.rule_check import check_rule, logsource_fields
from modules.rule_writer import write_rules

REPORT = (
    "On day three the operators ran rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 624 "
    "C:\\Windows\\Temp\\im4.txt full to dump LSASS. They then deleted shadow copies with "
    "powershell.exe -Command \"Get-WmiObject Win32_Shadowcopy | Remove-WmiObject\"."
)

GOOD = r"""title: LSASS dump through comsvcs MiniDump
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\rundll32.exe'
    CommandLine|contains|all: ['comsvcs.dll', 'MiniDump']
  condition: selection
falsepositives: [Unknown]
level: high
"""


def test_a_grounded_rule_passes():
    c = check_rule(GOOD, REPORT)
    assert c.ok, c.errors
    assert c.grounded == c.values == 3


def test_problems_are_named():
    bad = r"""title: Bad
logsource: {category: process_creation, product: windows}
detection:
  selection:
    ProcessName|endswith: '\procdump64.exe'
    CommandLine|contains: '-ma lsass'
  condition: selection and filter
tags: [attack.t1562.001, attack.defense-evasion]
"""
    c = check_rule(bad, REPORT)
    text = " ".join(c.errors)
    assert not c.ok
    assert "'filter' not defined" in text
    assert "field 'ProcessName'" in text
    assert "'-ma lsass'" in text and "not in the report" in text
    assert any("revoked in favour of T1685" in w for w in c.warnings)


def test_common_sigmahq_values_need_no_quote():
    rule = GOOD.replace("CommandLine|contains|all: ['comsvcs.dll', 'MiniDump']", "OriginalFileName: 'RUNDLL32.EXE'")
    assert check_rule(rule, "rundll32 was used").ok


def test_unknown_log_source():
    rule = GOOD.replace("category: process_creation", "category: made_up_events")
    c = check_rule(rule, REPORT)
    assert not c.ok and "log source" in c.errors[0]


def test_not_yaml():
    assert not check_rule("title: [unclosed", REPORT).ok


def test_taxonomy_comes_from_sigmahq():
    fields = logsource_fields({"product": "windows", "category": "process_creation"})
    assert {"Image", "CommandLine", "ParentImage"} <= set(fields)


# ─── writing ──────────────────────────────────────────────────────────────


def _graph():
    step = VerifiedStep(
        order=1, tactic="credential-access", behavior="Dumped LSASS with comsvcs.dll", evidence="ran rundll32.exe",
        start=0, end=10, techniques=[{"id": "T1003.001", "name": "LSASS Memory", "tactic": "credential-access", "note": ""}],
        platform="windows", commands=["rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Windows\\Temp\\im4.txt full"],
        artifacts=[], indicators=[], verified=True, observables=[{"field": "process", "value": "rundll32.exe"}],
    )
    return GraphResult(steps=[step], indicators=[], names={"actors": [], "malware": [], "tools": [], "campaigns": []},
                       context="", confidence="high", stats={})


def test_rules_are_checked_fixed_once_and_finished(monkeypatch):
    invented = GOOD.replace("'MiniDump'", "'-full-dump'")
    seen = {}

    def write(steps, examples, engine):
        seen["steps"] = steps
        return RuleDrafts(rules=[RuleDraft(steps=[1], rule_yaml="```yaml\n" + invented + "```")])

    def fix(problems, steps, engine):
        seen["problems"] = problems
        return FixedRules(rules=[FixedRule(number=1, rule_yaml=GOOD)])

    monkeypatch.setattr(ai_engine, "rules_for_steps", write)
    monkeypatch.setattr(ai_engine, "fix_rules", fix)
    doc = Document(blocks=[Block("paragraph", REPORT)])
    written = write_rules(_graph(), doc, engine=None, source_url="https://vendor.example/report")

    assert "comsvcs.dll, MiniDump" in seen["steps"]  # the model saw the step's command
    assert "'-full-dump'" in seen["problems"] and "not in the report" in seen["problems"]
    assert written.checks[0]["ok"] and written.checks[0]["fixed"]
    rule = yaml.safe_load(written.yaml)
    assert rule["author"] == "PERSEPTOR" and rule["status"] == "experimental" and rule["id"]
    assert rule["references"] == ["https://vendor.example/report"]
    assert "attack.t1003.001" in rule["tags"] and "attack.credential-access" in rule["tags"]


def test_a_rule_that_stays_broken_is_not_kept(monkeypatch):
    broken = GOOD.replace("condition: selection", "condition: selection and nothing")
    monkeypatch.setattr(ai_engine, "rules_for_steps", lambda s, e, engine: RuleDrafts(rules=[RuleDraft(steps=[1], rule_yaml=broken)]))
    monkeypatch.setattr(ai_engine, "fix_rules", lambda p, s, engine: FixedRules(rules=[FixedRule(number=1, rule_yaml=broken)]))
    written = write_rules(_graph(), Document(blocks=[Block("paragraph", REPORT)]), engine=None)
    assert written.yaml == "" and not written.checks[0]["ok"] and written.checks[0]["errors"]


def test_no_steps_no_call(monkeypatch):
    def fail(*a, **kw):
        raise AssertionError("no rules can be written without verified steps")

    monkeypatch.setattr(ai_engine, "rules_for_steps", fail)
    g = _graph()
    g.steps[0].verified = False
    assert write_rules(g, Document(blocks=[Block("paragraph", REPORT)]), engine=None).checks == []


def test_watchlist_has_the_attackers_indicators_only():
    from modules.indicators import watchlist_csv

    csv_text = watchlist_csv([
        {"kind": "domain", "value": "evil.example", "role": "malicious", "note": ""},
        {"kind": "sha256", "value": "a" * 64, "role": "benign", "note": "clean installer"},
        {"kind": "filename", "value": "rundll32.exe", "role": "attacker_used", "note": ""},
        {"kind": "filename", "value": "7zr.exe", "role": "attacker_used", "note": ""},
    ])
    assert csv_text.splitlines() == ["type,value,role,note", "domains,evil.example,malicious,", "filenames,7zr.exe,attacker_used,"]
