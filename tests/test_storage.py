"""A saved report comes back with every part of the result."""

from modules.database import ReportRepository


def test_report_round_trip_keeps_all_parts():
    report = {
        "id": "rt-1",
        "url": "https://example.com/r",
        "threat_summary": "s",
        "analysis_data": {"ttps": []},
        "generated_sigma_rules": "title: x",
        "siem_queries": {"splunk": {"query": "q"}},
        "sigma_matches": [],
        "atomic_tests": [{"name": "t"}],
        "mitre_mapping": {"techniques": []},
        "sigma_match": {"by_rule": [], "by_technique": {"T1059": []}},
        "hunting_queries": {"splunk": {"query": "h"}},
        "attack_graph": {"steps": [{"evidence": "q"}], "indicators": []},
        "errors": {"atomic_tests": "cut off"},
    }
    ReportRepository.create(report)
    got = ReportRepository.get_by_id("rt-1")
    for key in ("sigma_match", "hunting_queries", "attack_graph", "errors", "atomic_tests"):
        assert got[key] == report[key], key
    assert "yara_rules" not in got


def test_older_report_without_new_parts():
    ReportRepository.create({"id": "rt-2", "url": "u", "threat_summary": "s"})
    got = ReportRepository.get_by_id("rt-2")
    assert got["sigma_match"] is None
    assert got["hunting_queries"] == {} and got["attack_graph"] is None and got["errors"] == {}


def test_source_text_is_kept_but_not_listed():
    ReportRepository.create({"id": "rt-3", "url": "u", "threat_summary": "s", "source_text": "the report text"})
    assert ReportRepository.get_source("rt-3") == "the report text"
    assert "source_text" not in ReportRepository.get_by_id("rt-3")
    assert ReportRepository.get_source("missing") is None
