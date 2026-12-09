"""Agent mode: the shared tools, outside lookups, the two agents (on a scripted model) and their API."""

import json

import pytest
from pydantic_ai.messages import ModelResponse, ToolCallPart
from pydantic_ai.models.function import FunctionModel

from modules import enrichment
from modules.agent import Toolbox, ask, improve_rule
from modules.agent.agents import verdict
from modules.database import ReportRepository
from modules.llm import Engine, Ledger

NOISY = r"""title: Rundll32 Execution
logsource: {category: process_creation, product: windows}
detection:
  selection:
    Image|endswith: '\rundll32.exe'
  condition: selection
tags: [attack.defense-evasion, attack.t1218.011]
level: medium
"""

QUIET = NOISY.replace("  condition: selection", "  filter:\n    CommandLine|contains: 'shell32.dll'\n  condition: selection and not filter")

REPORT = "The actor ran rundll32.exe C:\\Users\\Public\\x.dll,Start to load the beacon. It then dumped LSASS."


def _scripted(*turns):
    """A model that plays the given turns in order: each is a list of (tool, args); the last returns output."""
    state = {"n": 0}

    def fn(messages, info):
        i = state["n"]
        state["n"] += 1
        calls = turns[min(i, len(turns) - 1)]
        return ModelResponse(parts=[ToolCallPart(name, args, tool_call_id=f"c{i}-{k}") for k, (name, args) in enumerate(calls)])

    return FunctionModel(fn)


def _engine(model):
    return Engine(provider="openai", model="test-model", override=model, ledger=Ledger())


@pytest.fixture
def report():
    return ReportRepository.create({
        "url": "https://example.com/r", "threat_summary": "An actor loaded a DLL with rundll32.",
        "generated_sigma_rules": NOISY, "source_text": REPORT,
        "attack_graph": {"steps": [{
            "order": 1, "tactic": "defense-evasion", "behavior": "DLL run with rundll32", "evidence": "ran rundll32.exe",
            "start": 0, "end": 20, "techniques": [{"id": "T1218.011", "name": "Rundll32", "tactic": "defense-evasion"}],
            "platform": "windows", "commands": ["rundll32.exe C:\\Users\\Public\\x.dll,Start"], "artifacts": [],
            "indicators": [], "verified": True, "observables": [],
        }]},
    })


# ─── tools ────────────────────────────────────────────────────────────────


def test_sigmahq_tools(corpus):
    box = Toolbox()
    hits = box.search_sigmahq("rundll32 comsvcs minidump", technique="T1003.001")["rules"]
    assert hits and "comsvcs" in hits[0]["title"].lower()
    rule = box.get_sigmahq_rule(hits[0]["path"])
    assert "detection:" in rule["rule_yaml"]
    from modules.agent import ToolError

    with pytest.raises(ToolError):
        box.get_sigmahq_rule("../../pyproject.toml")
    assert "CommandLine" in box.logsource_fields("process_creation", "windows")["fields"]


def test_attack_and_rule_tools(corpus):
    box = Toolbox()
    assert box.attack_technique("T1003.001")["name"] == "LSASS Memory"
    assert any(t["id"].startswith("T1003") for t in box.attack_search("dump lsass process memory credentials")["techniques"])
    assert box.check_rule(NOISY)["ok"], "without a report, values are not checked against one"
    assert set(box.convert_rule(NOISY)) == {"splunk", "elastic", "sentinel", "qradar"}


def test_report_tools(report, corpus):
    box = Toolbox(report_id=report)
    overview = box.report_overview()
    assert overview["steps"][0]["techniques"] == ["T1218.011"] and overview["rules"] == ["Rundll32 Execution"]
    hit = box.search_report("dumped lsass")["hits"][0]
    assert box.read_report(hit["offset"], 12)["text"] == "dumped LSASS"
    assert box.report_rule("Rundll32 Execution")["rule_yaml"].startswith("title: Rundll32 Execution")
    v = box.validate_rule(NOISY)
    assert v["report_step"]["status"] == "detects"


def test_tool_calls_are_reported_and_errors_go_back_to_the_model():
    from pydantic_ai import ModelRetry

    events = []
    box = Toolbox(on_event=events.append)
    names = [f.__name__ for f in box.functions()]
    assert "read_report" not in names and "enrich_indicator" not in names
    search = next(f for f in box.functions() if f.__name__ == "get_sigmahq_rule")
    with pytest.raises(ModelRetry):
        search(path="../x.yml")
    assert [e["stage"] for e in events] == ["tool", "tool_done"] and "error" in events[1]["data"]


# ─── outside lookups ──────────────────────────────────────────────────────


def test_enrichment_sends_only_public_indicators(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    monkeypatch.delenv("THREATFOX_AUTH_KEY", raising=False)
    with pytest.raises(enrichment.NotSent):
        enrichment.lookup("8.8.8.8")  # no key
    monkeypatch.setenv("OTX_API_KEY", "test")
    for private in ("10.1.2.3", "192.168.0[.]5", "127.0.0.1"):
        with pytest.raises(enrichment.NotSent):
            enrichment.lookup(private)
    assert enrichment.kind_of("evil[.]example[.]com") == "domain"
    assert enrichment.kind_of("hxxps://evil.example.com/a") == "url"
    assert enrichment.kind_of("d41d8cd98f00b204e9800998ecf8427e") == "hash"

    sent = []

    class Resp:
        status_code = 200

        def raise_for_status(self):
            pass

        def json(self):
            return {"pulse_info": {"count": 2, "pulses": [{"name": "Campaign A"}, {"name": "Campaign B"}]}}

    monkeypatch.setattr(enrichment.requests, "get", lambda url, **kw: sent.append(url) or Resp())
    enrichment._cache.clear()
    out = enrichment.lookup("185.220.101[.]4")
    assert out["sent_to"] == ["otx"] and out["results"]["otx"]["pulses"] == 2
    assert sent == ["https://otx.alienvault.com/api/v1/indicators/IPv4/185.220.101.4/general"]


def test_enrichment_tool_needs_permission(monkeypatch):
    from modules.agent import ToolError

    monkeypatch.setenv("OTX_API_KEY", "test")
    assert "enrich_indicator" not in [f.__name__ for f in Toolbox().functions()]
    assert "enrich_indicator" in [f.__name__ for f in Toolbox(allow_enrichment=True).functions()]
    with pytest.raises(ToolError):
        Toolbox().enrich_indicator("8.8.8.8")


# ─── the agents ───────────────────────────────────────────────────────────


def test_improve_rule_is_measured_before_and_after(validation_data, corpus):
    final = {"rule_yaml": QUIET, "summary": "Filtered the Control Panel applets.", "changes": ["filter on shell32.dll"]}
    model = _scripted([("validate_rule", {"rule_yaml": NOISY})], [("final_result", final)])
    events = []
    box = Toolbox(on_event=events.append)
    out = improve_rule(NOISY, "", box, _engine(model))
    assert out["before"]["validation"]["clean_logs"]["hits"] == 2
    assert out["after"]["validation"]["clean_logs"]["hits"] == 1
    assert out["verdict"] == {"better": True, "reason": "clean-log hits 2 → 1"}
    assert out["changes"] == ["filter on shell32.dll"] and out["tool_calls"] == 1
    assert [e["data"]["tool"] for e in events if e["stage"] == "tool"] == ["validate_rule"]


def test_verdict_refuses_a_worse_rule():
    ok = {"ok": True, "errors": []}
    before = {"check": ok, "validation": {"clean_logs": {"hits": 0, "events": 5}, "report_step": {"status": "detects"}}}
    lost = {"check": ok, "validation": {"clean_logs": {"hits": 0, "events": 5}, "report_step": {"status": "misses"}}}
    assert verdict(before, lost)["reason"] == "the new version no longer detects the report's step"
    noisier = {"check": ok, "validation": {"clean_logs": {"hits": 3, "events": 5}, "report_step": {"status": "detects"}}}
    assert not verdict(before, noisier)["better"]
    broken = {"check": {"ok": False, "errors": ["x"]}, "validation": {}}
    assert verdict(before, broken)["reason"] == "the new version fails the rule checks"


def test_ask_checks_quotes_against_the_report(report):
    answer = {"answer": "It loaded the beacon with rundll32, then dumped LSASS.",
              "quotes": ["It then  dumped LSASS.", "The actor encrypted every share."]}
    model = _scripted([("search_report", {"text": "lsass"})], [("final_result", answer)])
    out = ask("What did the actor do?", Toolbox(report_id=report), _engine(model))
    assert [q["found"] for q in out["quotes"]] == [True, False]
    assert out["tool_calls"] == 1


def test_agent_stops_at_its_step_limit(corpus):
    from modules.llm import LLMError

    model = _scripted([("attack_technique", {"technique_id": "T1003"})])  # never answers
    with pytest.raises(LLMError) as e:
        improve_rule(NOISY, "", Toolbox(), _engine(model), max_steps=3)
    assert e.value.reason == "steps"


# ─── the API ──────────────────────────────────────────────────────────────


def _events(body: str) -> list:
    return [json.loads(line[6:]) for line in body.splitlines() if line.startswith("data: ")]


def test_agent_endpoint_streams_tool_calls(client, monkeypatch, report):
    from routes import agent as route

    def fake_improve(rule, goal, box, engine):
        box._traced("attack_technique")(technique_id="T1218.011")
        return {"rule_yaml": rule, "summary": "ok", "changes": [], "verdict": {"better": False, "reason": "no measured change"}}

    monkeypatch.setattr(route, "improve_rule", fake_improve)
    monkeypatch.setattr(route, "_engine", lambda data, request: _engine(None))
    r = client.post("/api/agent/improve", json={"rule_yaml": NOISY, "report_id": report})
    events = _events(r.text)
    stages = [e["stage"] for e in events]
    assert stages == ["agent", "tool", "tool_done", "complete"], stages
    assert events[-1]["data"]["summary"] == "ok" and "usage" in events[-1]["data"]

    assert client.post("/api/agent/ask", json={"question": "x"}).status_code == 400  # no report
    assert client.post("/api/agent/improve", json={"rule_yaml": NOISY, "report_id": "nope"}).status_code == 404
