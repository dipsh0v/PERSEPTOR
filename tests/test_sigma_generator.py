"""Indicator rules: each type lands in the field and log source where it can match."""

import yaml

from modules.sigma_generator import generate_sigma_rules_for_analysis


def _rules(**iocs):
    return {r["ioc_type"]: yaml.safe_load(r["rule_yaml"]) for r in generate_sigma_rules_for_analysis({"indicators_of_compromise": iocs})}


def test_hashes_use_contains_on_the_sysmon_hashes_field():
    rule = _rules(file_hashes=["ABCDEF0123456789ABCDEF0123456789"])["file_hashes"]
    assert rule["logsource"]["category"] == "process_creation"
    assert rule["detection"]["selection"] == {"Hashes|contains": "abcdef0123456789abcdef0123456789"}


def test_network_indicators_use_network_and_proxy_logs():
    rules = _rules(ips=["203.0.113.7"], urls=["http://evil.example/a.hta"], domains=["c1a2.top"])
    assert rules["ips"]["logsource"]["category"] == "network_connection"
    assert rules["urls"]["logsource"] == {"category": "proxy"}
    assert rules["urls"]["detection"]["selection"] == {"c-uri|contains": "http://evil.example/a.hta"}
    assert rules["domains"]["detection"]["selection"] == {"QueryName|endswith": "c1a2.top"}


def test_common_binaries_are_not_indicator_rules():
    rules = _rules(process_names=["python.exe", "cmd.exe", r"C:\Users\Public\agent.exe"])
    assert rules["process_names"]["detection"]["selection"] == {"Image|endswith": "\\agent.exe"}
    assert "process_names" not in _rules(process_names=["python.exe", "7zr.exe"])


def test_registry_hive_is_dropped_so_any_spelling_matches():
    rule = _rules(registry_keys=[r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\updater"])["registry_keys"]
    assert rule["detection"]["selection"] == {"TargetObject|contains": r"Software\Microsoft\Windows\CurrentVersion\Run\updater"}


def test_no_indicators_means_no_rules():
    assert generate_sigma_rules_for_analysis({"indicators_of_compromise": {}}) == []
