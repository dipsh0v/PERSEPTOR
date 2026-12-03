"""Evidence-grounded extraction: indicators by pattern, the model's graph checked against the report."""

import pytest
from pydantic_ai.models.test import TestModel

from modules import attack
from modules.graph import build_graph, digest, verify
from modules.indicators import find_indicators, refang
from modules.llm import Engine, Ledger
from modules.llm.schemas import AttackGraph, ExtraIndicator, IndicatorRole, Named, Step
from modules.reading import Block, Document

REPORT = (
    "The actor sent ISO attachments named Invoice_8841.iso to finance staff. "
    "Opening the shortcut ran mshta.exe hxxp://update-check.example-cdn[.]net/i.hta, which dropped svcupd.dll. "
    "Persistence came from a scheduled task named “OneDrive Sync Health”. "
    "The implant beaconed to 198.51.100[.]23 over HTTPS. "
    "SHA256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08. "
    "The clean installer hash is 2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae. "
    "Read more at https://research.vendor.example/blog/ and https://attack.mitre.org/techniques/T1218/005/ ."
)


def _doc(text=REPORT):
    return Document(blocks=[Block("paragraph", text)], source="https://research.vendor.example/blog/report")


# ─── indicators by pattern ────────────────────────────────────────────────


def _kinds(found):
    return {(i.kind, i.value) for i in found}


def test_finds_and_refangs():
    found = _kinds(find_indicators(REPORT, "https://research.vendor.example/blog/report"))
    assert ("domain", "update-check.example-cdn.net") in found
    assert ("url", "http://update-check.example-cdn.net/i.hta") in found
    assert ("ip", "198.51.100.23") in found
    assert ("filename", "Invoice_8841.iso") in found and ("filename", "svcupd.dll") in found
    assert ("sha256", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08") in found


def test_publisher_and_reference_sites_are_dropped():
    values = {i.value for i in find_indicators(REPORT, "https://research.vendor.example/blog/report")}
    assert not any("vendor.example" in v or "mitre.org" in v for v in values)


@pytest.mark.parametrize(
    "text, kind, value, present",
    [
        ("C2 at 10.0.0.5 and 192.168.1.10", "ip", "10.0.0.5", False),
        ("Installer version 12.85.0.0 was replaced", "ip", "12.85.0.0", False),
        ("The archive invoice.zip held the loader", "domain", "invoice.zip", False),
        ("The archive invoice.zip held the loader", "filename", "invoice.zip", True),
        # Defanged and ending in a file extension: some reports defang file names too (proxy_server[.]py).
        ("staged at files-update[.]zip", "filename", "files-update.zip", True),
        ("contract 0x5953f27F044779a3AFCd2BF56a4B712583Dd2E4e on chain", "eth_address", "0x5953f27f044779a3afcd2bf56a4b712583dd2e4e", True),
        ("contract 0x5953f27F044779a3AFCd2BF56a4B712583Dd2E4e on chain", "sha1", "5953f27f044779a3afcd2bf56a4b712583dd2e4e", False),
        ("hostname WIN-3IUUOFVTQAR logged in", "hostname", "WIN-3IUUOFVTQAR", True),
        ("loaded /root/kernel5x_new/vl_stealth.ko at boot", "file_path", "/root/kernel5x_new/vl_stealth.ko", True),
        ("- proxy_server[.]py", "filename", "proxy_server.py", True),
        ("Initial ZIP archive (verify_pkg.zip)", "filename", "verify_pkg.zip", True),
        ("https[:]//mail[.]c1a2[.]top/dl/dsv2_py39_agent[.]7z", "filename", "dsv2_py39_agent.7z", True),
        ("placeholder 00000000000000000000000000000000", "md5", "00000000000000000000000000000000", False),
    ],
)
def test_patterns(text, kind, value, present):
    assert ((kind, value) in _kinds(find_indicators(text))) is present


def test_refang():
    assert refang("hxxps://a[.]b(.)c/x user[at]d[.]e") == "https://a.b.c/x user@d.e"


# ─── checking the graph ───────────────────────────────────────────────────


def _graph(**kw) -> AttackGraph:
    base = dict(steps=[], indicators=[], extra_indicators=[], names=[], context="Finance staff.", confidence="high")
    base.update(kw)
    return AttackGraph(**base)


def _step(evidence, techniques, tactic="execution", **kw):
    return Step(tactic=tactic, behavior="did something", evidence=evidence, techniques=techniques, platform="windows", **kw)


def test_steps_need_their_quote_in_the_report():
    doc = _doc()
    found = find_indicators(doc.text, doc.source)
    g = _graph(steps=[
        _step("Opening the shortcut ran mshta.exe hxxp://update-check.example-cdn[.]net/i.hta", ["T1218.005"]),
        _step("The actor deployed Cobalt Strike to every host", ["T1059"]),
    ])
    result = verify(doc, g, found)
    ok, missing = result.steps
    assert ok.verified and doc.text[ok.start:ok.end].startswith("Opening the shortcut")
    assert not missing.verified and result.stats["steps_unverified"] == 1
    assert [t["mitre_id"] for t in result.analysis_data()["ttps"]] == ["T1218.005"]


def test_quotes_survive_curly_quotes_and_ellipses():
    doc = _doc()
    result = verify(doc, _graph(steps=[
        _step('a scheduled task named "OneDrive Sync Health"', ["T1053.005"], tactic="persistence"),
        _step("The actor sent ISO attachments ... to finance staff", ["T1566.001"], tactic="initial-access"),
    ]), [])
    assert all(s.verified for s in result.steps)
    assert result.steps[0].techniques[0]["tactic"] == "persistence"


def test_technique_ids_are_checked_against_attack():
    result = verify(_doc(), _graph(steps=[
        _step("The implant beaconed to 198.51.100[.]23 over HTTPS", ["T1562.001", "T9999", "T1071.001", "T1071.001"]),
    ]), [])
    ids = [t["id"] for t in result.steps[0].techniques]
    assert ids == ["T1685", "T1071.001"]  # revoked ID replaced, unknown dropped, duplicate merged
    assert result.stats["techniques_replaced"] == 1 and result.stats["techniques_dropped"] == 1
    assert result.steps[0].techniques[1]["tactic"] == "command-and-control"


def test_roles_decide_what_is_reported():
    doc = _doc()
    found = find_indicators(doc.text, doc.source)
    ids = {i.value: i.id for i in found}
    clean = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
    bad = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    g = _graph(
        indicators=[IndicatorRole(id=ids[bad], role="malicious"), IndicatorRole(id=ids[clean], role="benign")],
        steps=[_step("The implant beaconed to 198.51.100[.]23 over HTTPS", ["T1071.001"], indicators=[ids["198.51.100.23"]])],
    )
    iocs = verify(doc, g, found).analysis_data()["indicators_of_compromise"]
    assert iocs["file_hashes"] == [bad]
    assert iocs["ips"] == ["198.51.100.23"]  # no role given, but a verified step relies on it


def test_extra_indicators_and_names_must_be_in_the_report():
    doc = _doc()
    g = _graph(
        extra_indicators=[
            ExtraIndicator(kind="filename", value="svcupd.dll", evidence="which dropped svcupd.dll"),  # already a candidate
            ExtraIndicator(kind="domain", value="invented.example", evidence="no such sentence"),
        ],
        names=[Named(name="OneDrive Sync Health", kind="campaign", evidence="x"), Named(name="Lazarus", kind="actor", evidence="x")],
    )
    result = verify(doc, g, find_indicators(doc.text, doc.source))
    assert result.stats["extra_indicators"] == 0
    assert result.names["campaigns"] == ["OneDrive Sync Health"] and result.names["actors"] == []


def test_build_graph_with_a_test_model():
    doc = _doc()
    found = find_indicators(doc.text, doc.source)
    answer = _graph(
        steps=[_step("ran mshta.exe hxxp://update-check.example-cdn[.]net/i.hta", ["T1218.005"])],
        indicators=[IndicatorRole(id=i.id, role="malicious") for i in found],
    )
    engine = Engine(provider="openai", model="test-model", override=TestModel(custom_output_args=answer.model_dump()), ledger=Ledger())
    result = build_graph(doc, engine, doc.source)
    assert result.stats["chunks"] == 1 and result.steps[0].verified
    assert "T1218.005" in digest(result) and "Finance staff." in digest(result)
    assert engine.ledger.summary()["calls"] == 1


def test_attack_catalog():
    assert attack.resolve("T1562.001").id == "T1685"
    assert attack.resolve("T1059.999").id == "T1059"
    assert attack.resolve("nonsense").id is None
    assert len(attack.tactics()) == 15
    assert attack.search("dumped LSASS memory with comsvcs.dll MiniDump", k=1)[0][0] == "T1003.001"


# ─── commands ─────────────────────────────────────────────────────────────


def _cmd_doc():
    return Document(blocks=[
        Block("paragraph", "The operators ran tasklist /fi \"Imagename eq lsass.exe\" and then dumped the process."),
        Block("code", "# collect\nwbadmin.exe start backup -backuptarget:\\\\127.0.0.1\\C$ -include:C:\\Windows\\NTDS\\ntds.dit\nnet user administrator"),
        Block("code", "DeviceProcessEvents\n| where FileName =~ \"cmd.exe\""),
        Block("table", "Command | Purpose\nnltest /domain_trusts | Trust discovery"),
    ])


def test_command_lines_are_found_with_offsets():
    from modules.commands import find_commands

    doc = _cmd_doc()
    found = {c.text: c for c in find_commands(doc)}
    assert 'tasklist /fi "Imagename eq lsass.exe' in " ".join(found)  # inside a sentence
    assert any(t.startswith("wbadmin.exe start backup") for t in found) and "net user administrator" in found
    assert "nltest /domain_trusts" in found
    assert not any(t.startswith(("#", "|", "DeviceProcessEvents")) for t in found)  # comments and hunting queries
    for c in found.values():
        assert doc.text[c.start:c.end] == c.text


def test_command_roles_and_observables():
    from modules.commands import find_commands
    from modules.llm.schemas import CommandRole, Observable

    doc = _cmd_doc()
    cmds = find_commands(doc)
    ids = {c.text: c.id for c in cmds}
    net = ids["net user administrator"]
    nltest = ids["nltest /domain_trusts"]
    g = _graph(
        commands=[CommandRole(id=nltest, role="defender")],
        steps=[_step("then dumped the process", ["T1003.001"], tactic="credential-access", command_ids=[net],
                     observables=[Observable(field="process", value="wbadmin.exe"), Observable(field="file_path", value="C:\\invented\\x.dll")])],
    )
    result = verify(doc, g, [], cmds)
    step = result.steps[0]
    assert "net user administrator" in step.commands
    assert step.observables == [{"field": "process", "value": "wbadmin.exe"}] and result.stats["observables_dropped"] == 1
    reported = result.analysis_data()["indicators_of_compromise"]["malicious_commands"]
    assert "net user administrator" in reported and "nltest /domain_trusts" not in reported
