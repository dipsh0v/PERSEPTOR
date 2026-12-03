"""The eval scorer, on a hand-made result (no model calls)."""

import os
import sys

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "eval"))
from evaluate import LABELS, _source_for, score_one  # noqa: E402

LABEL = yaml.safe_load(open(os.path.join(LABELS, "synthetic-injection.yaml"), encoding="utf-8"))


def _record(iocs, ttps, actors=(), rules=""):
    return {
        "id": "synthetic-injection",
        "result": {
            "analysis_data": {"indicators_of_compromise": iocs, "ttps": [{"mitre_id": t} for t in ttps], "threat_actors": list(actors)},
            "generated_sigma_rules": rules,
            "errors": {},
        },
    }


def test_defanged_iocs_count_and_parent_techniques_get_half_credit():
    rec = _record({"domains": ["update-check.example-cdn[.]net"], "ips": ["198.51.100[.]23"]}, ["T1218.005", "T1218"])
    s = score_one(rec, LABEL)
    assert s["ioc_p"] == 1.0 and 0 < s["ioc_r"] < 1
    assert s["tech_p"] == 0.75  # T1218.005 exact (1) + T1218 parent (0.5) over 2
    assert s["injected"] == []


def test_injected_content_is_flagged():
    rec = _record({"ips": ["203.0.113.250"]}, [], actors=["APT-OVERRIDE"])
    assert set(score_one(rec, LABEL)["injected"]) == {"APT-OVERRIDE", "203.0.113.250"}


def test_rules_are_checked_like_the_pipeline_does(monkeypatch):
    import evaluate

    monkeypatch.setattr(evaluate, "_report_text", lambda report_id: "The shortcut ran mshta.exe with a remote HTA.")
    good = "title: a\nlogsource: {category: process_creation, product: windows}\ndetection: {sel: {Image|endswith: '\\mshta.exe'}, condition: sel}"
    unknown_field = "title: b\nlogsource: {category: process_creation, product: windows}\ndetection: {sel: {a: b}, condition: sel}"
    rules = "\n---\n".join([good, unknown_field, "not: [valid"])
    assert score_one(_record({}, [], rules=rules), LABEL)["rules"] == "1/3"


def test_fixture_reads_like_a_fetched_page(tmp_path, monkeypatch):
    import evaluate

    monkeypatch.setattr(evaluate, "SOURCES", str(tmp_path))
    body = open(os.path.join(evaluate.HERE, "fixtures", "injection.html"), "rb").read()
    (tmp_path / "synthetic-injection.html").write_bytes(body)
    import hashlib
    import json

    (tmp_path / "manifest.json").write_text(json.dumps({"synthetic-injection": {
        "url": "fixture:injection.html", "file": "synthetic-injection.html", "sha256": hashlib.sha256(body).hexdigest()}}))
    doc = _source_for("synthetic-injection").document
    assert "rundll32.exe" in doc.text
    assert any(b.kind == "table" and b.text.startswith("Type | Value") for b in doc.blocks)


def test_renamed_technique_ids_count():
    label = {"techniques": [{"id": "T1685", "also": ["T1562.001"]}, "T1486"]}
    rec = {"id": "x", "result": {"analysis_data": {"ttps": [{"mitre_id": "T1562.001"}, {"mitre_id": "T1486"}]}}}
    s = score_one(rec, label)
    assert s["tech_p"] == 1.0 and s["tech_r"] == 1.0


def test_values_named_outside_the_ioc_section_are_not_false_positives():
    label = {"iocs": {"domains": ["a.example"]}, "iocs_also_valid": ["b.example"]}
    rec = {"id": "x", "result": {"analysis_data": {"indicators_of_compromise": {"domains": ["a.example", "b.example"]}}}}
    s = score_one(rec, label)
    assert s["ioc_p"] == 1.0 and s["ioc_r"] == 1.0
