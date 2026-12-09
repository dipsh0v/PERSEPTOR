"""SIEM queries from pySigma backends (QRadar through the ported backend), and the hunting rules."""

import pytest

from modules import hunting
from modules.siem import convert_rule, convert_rules

PROC = r"""title: LSASS dump through comsvcs MiniDump
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\rundll32.exe'
    CommandLine|contains|all: ['comsvcs', 'MiniDump']
  filter:
    ParentImage|startswith: 'C:\Program Files\Backup\'
  condition: selection and not filter
"""


def _rule(logsource: str, detection: str) -> str:
    return f"title: t\nlogsource: {logsource}\ndetection:\n{detection}\n"


def test_process_rule_in_every_platform():
    out = convert_rule(PROC)
    assert all(v["query"] and not v["error"] for v in out.values()), out
    assert 'EventCode=1' in out["splunk"]["query"] and 'Image="*\\\\rundll32.exe"' in out["splunk"]["query"]
    assert "process.executable.caseless:*" in out["elastic"]["query"] and "NOT process.parent.executable" in out["elastic"]["query"]
    assert out["sentinel"]["query"].startswith("DeviceProcessEvents") and out["sentinel"]["backend"] == "Defender XDR tables"
    q = out["qradar"]["query"]
    assert q.startswith("SELECT * FROM events WHERE devicetype=12 AND ")
    assert 'LOWER("Process Path") LIKE ' in q and "LOWER(Command) LIKE '%comsvcs%'" in q
    assert 'NOT(LOWER("Parent Process Path") LIKE ' in q


def test_every_backend_gets_its_own_parse():
    """Pipelines rewrite the parsed rule in place; a shared parse leaked Splunk's fields into QRadar."""
    q = convert_rule(PROC)["qradar"]["query"]
    assert "sysmon" not in q.lower() and "eventcode" not in q.lower()


def test_qradar_values_lists_cidr_and_payload():
    rule = _rule("{category: network_connection, product: windows}", """  selection:
    DestinationIp|cidr: 10.0.0.0/8
    DestinationPort: [4444, 8443]
    Initiated: 'true'
  keywords: ['beacon']
  condition: selection or keywords""")
    q = convert_rule(rule)["qradar"]["query"]
    assert "INCIDR('10.0.0.0/8', destinationip)" in q
    assert "destinationport IN('4444', '8443')" in q
    assert "LOWER(UTF8(payload)) LIKE '%beacon%'" in q
    assert q.startswith("SELECT * FROM events WHERE devicetype=12 AND (")  # a top-level OR is grouped


def test_qradar_searches_unmapped_fields_in_the_payload():
    rule = _rule("{category: pipe_created, product: windows}", "  selection:\n    PipeName|contains: 'msagent_'\n  condition: selection")
    assert convert_rule(rule)["qradar"]["query"] == "SELECT * FROM events WHERE devicetype=12 AND LOWER(\"Pipe Name\") LIKE '%msagent_%'"
    rule = _rule("{category: process_creation, product: windows}", "  selection:\n    Company: 'Evil Corp'\n  condition: selection")
    assert "LOWER(UTF8(payload)) LIKE '%evil corp%'" in convert_rule(rule)["qradar"]["query"]


def test_sentinel_security_log_and_logs_it_cannot_query():
    security = _rule("{product: windows, service: security}", "  selection:\n    EventID: 4720\n  condition: selection")
    out = convert_rule(security)["sentinel"]
    assert out["query"].startswith("SecurityEvent") and out["backend"] == "SecurityEvent"

    system = _rule("{product: windows, service: system}",
                   "  selection:\n    EventID: 7045\n    ImagePath|contains: 'PSEXESVC'\n  condition: selection")
    out = convert_rule(system)
    assert not out["sentinel"]["query"] and "Event table" in out["sentinel"]["error"]
    assert out["splunk"]["query"] and out["qradar"]["query"]


def test_invalid_rule_and_report_shape():
    out = convert_rule("title: x\ndetection: {condition: nothing}")
    assert all(not v["query"] and v["error"] for v in out.values())

    report = convert_rules(PROC + "\n---\n" + _rule("{product: windows, service: system}",
                                                    "  selection:\n    EventID: 7045\n  condition: selection"))
    assert [r["title"] for r in report["splunk"]["rules"]] == ["LSASS dump through comsvcs MiniDump", "t"]
    assert report["sentinel"]["notes"].startswith("1 of 2 rules converted.") and report["sentinel"]["failed"][0]["title"] == "t"
    assert report["splunk"]["query"].startswith("``` LSASS dump through comsvcs MiniDump ```")
    assert report["qradar"]["description"]


# ─── hunting ──────────────────────────────────────────────────────────────

REPORT = "The actor dumped LSASS with rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Temp\\l.dmp full."

GRAPH = {"steps": [{
    "order": 1, "tactic": "credential-access", "behavior": "LSASS dumped", "evidence": "dumped LSASS", "start": 0, "end": 10,
    "techniques": [{"id": "T1003.001", "name": "LSASS Memory", "tactic": "credential-access"}], "platform": "windows",
    "commands": ["rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Temp\\l.dmp full"],
    "artifacts": [], "indicators": [], "verified": True, "observables": [],
}]}

HUNT = r"""title: Rundll32 Loading Comsvcs
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\rundll32.exe'
    CommandLine|contains: 'comsvcs'
  condition: selection
level: low
"""


@pytest.fixture
def fake_hunting_model(monkeypatch):
    from modules import ai_engine
    from modules.llm.schemas import HuntingRules, RuleDraft

    invented = HUNT.replace("comsvcs'", "procdump64'").replace("Rundll32 Loading Comsvcs", "Invented")
    answer = HuntingRules(hypothesis="The actor dumps credentials with built-in DLLs.",
                          rules=[RuleDraft(steps=[1], rule_yaml=HUNT), RuleDraft(steps=[1], rule_yaml=invented)])
    monkeypatch.setattr(ai_engine, "hunting_rules", lambda steps, detections, engine: answer)
    monkeypatch.setattr(hunting, "community_hunts", lambda: ())


def test_hunting_rules_are_checked_run_and_converted(fake_hunting_model, corpus):
    out = hunting.hunt(GRAPH, REPORT, PROC, engine=object(), source_url="https://example.com/r")
    assert out["hypothesis"].startswith("The actor dumps")
    assert [r["title"] for r in out["rules"]] == ["Rundll32 Loading Comsvcs"]
    rule = out["rules"][0]
    assert rule["source"] == "perseptor" and rule["finds_steps"] == [1]
    assert set(rule["queries"]) == {"splunk", "elastic", "sentinel", "qradar"}
    assert "author: PERSEPTOR" in rule["yaml"] and "attack.t1003.001" in rule["yaml"]
    assert out["rejected"][0]["title"] == "Invented" and "not in the report" in out["rejected"][0]["errors"][0]


def test_sigmahq_hunting_rules_that_fire_on_the_steps(corpus):
    graph = {"steps": [{**GRAPH["steps"][0], "commands": ["net user /domain", "net group \"domain admins\" /domain"],
                        "techniques": [{"id": "T1087.002", "name": "Domain Account", "tactic": "discovery"}]}]}
    out = hunting.hunt(graph, "net user /domain", "", engine=None)
    titles = [r["title"] for r in out["rules"]]
    assert "Net.EXE Execution" in titles and all(r["source"] == "sigmahq" for r in out["rules"])
    net = out["rules"][titles.index("Net.EXE Execution")]
    assert net["path"].startswith("rules-threat-hunting/") and net["finds_steps"] == [1] and net["queries"]["splunk"]


def test_no_verified_steps_no_hunt():
    assert hunting.hunt({"steps": []}, "", "", engine=object()) == {"hypothesis": "", "rules": [], "rejected": []}


def test_case_sensitive_rules_are_not_given_a_case_blind_query():
    rule = _rule("{category: process_creation, product: windows}", "  selection:\n    Image|endswith|cased: '\\CmD.eXe'\n  condition: selection")
    out = convert_rule(rule)
    for platform in ("splunk", "elastic", "sentinel"):
        assert not out[platform]["query"] and "|cased" in out[platform]["error"]
    assert "Case-sensitive" in out["qradar"]["error"]
