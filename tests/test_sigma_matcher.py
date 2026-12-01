"""
Quality checks for the SigmaHQ match engine against the real corpus.

The recall test degrades real SigmaHQ rules the way an analyst's draft differs
from the upstream rule (no title, no filters, some values missing) and checks
the engine still finds the original.
"""

import copy
import random

from modules import sigma_matcher as sm

CORPUS = "Global_Sigma_Rules"

MSHTA_DRAFT = r"""
title: Mshta Launched From Explorer With Remote URL
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    ParentImage|endswith: '\explorer.exe'
    Image|endswith: '\mshta.exe'
    CommandLine|contains:
      - 'http://'
      - 'https://'
  condition: selection
level: high
tags:
  - attack.defense-evasion
  - attack.t1218.005
"""


def _degrade(rule, keep):
    d = copy.copy(rule)
    d.title, d.description = "Draft rule", ""
    d.text = sm._text_tokens("Draft rule")
    keys = list(rule.pos)
    random.shuffle(keys)
    keys = keys[: max(1, int(len(keys) * keep))]
    d.pos = {k: rule.pos[k] for k in keys}
    d.neg = {}
    d.values = {a.value for a in d.pos.values()}
    return d


def test_finds_the_original_rule_from_a_partial_draft(corpus):
    random.seed(7)
    sample = random.sample(corpus.rules, 120)
    top1 = sum(
        1
        for r in sample
        if (m := sm.match_draft(corpus, _degrade(r, 0.6), top=1, min_score=0)) and m[0]["path"] == r.path
    )
    assert top1 / len(sample) >= 0.93


def test_exact_copy_is_called_a_duplicate(corpus):
    random.seed(11)
    for r in random.sample(corpus.rules, 40):
        best = sm.match_draft(corpus, _degrade(r, 1.0), top=1, min_score=0)[0]
        assert best["path"] == r.path and best["verdict"] == "duplicate"


def test_mshta_draft_matches_the_upstream_rule_and_explains_why(corpus):
    res = sm.match_report(CORPUS, MSHTA_DRAFT, [{"mitre_id": "T1218.005", "technique_name": "Mshta"}], {})
    best = res["by_rule"][0]["matches"][0]
    assert best["path"].endswith("proc_creation_win_mshta_http.yml")
    assert best["verdict"] == "duplicate"
    assert any("mshta.exe" in c.lower() for c in best["why"]["shared_conditions"])
    assert "T1218.005" in best["why"]["shared_techniques"]


def test_different_target_binary_is_not_an_overlap(corpus):
    res = sm.match_report(CORPUS, MSHTA_DRAFT, [], {})
    for m in res["by_rule"][0]["matches"]:
        # Rules for other binaries that only share the http:// strings must stay below "overlap".
        if "mshta" not in m["title"].lower() and "explorer" not in m["title"].lower():
            assert m["verdict"] == "related", m["title"]


def test_community_rule_needs_evidence_from_the_report(corpus):
    step = {
        "mitre_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "description": "Adversaries exploited CVE-2023-20198 in Cisco IOS XE web UI.",
    }
    picks = sm.match_report(CORPUS, "", [step], {})["by_technique"]["T1190"]
    assert "CVE-2023-20198" in picks[0]["title"]
    assert any("CVE-2023-20198" in m for m in picks[0]["evidence"]["matches_report"])


def test_tag_alone_is_not_a_reason_to_suggest_a_rule(corpus):
    step = {"mitre_id": "T1190", "technique_name": "Exploit Public-Facing Application", "description": "Initial access was not identified."}
    assert "T1190" not in sm.match_report(CORPUS, "", [step], {})["by_technique"]


def test_common_binaries_are_not_evidence_on_their_own(corpus):
    step = {"mitre_id": "T1059.003", "technique_name": "Windows Command Shell", "description": "The actor ran commands."}
    res = sm.match_report(CORPUS, "", [step], {"process_names": ["cmd.exe", "powershell.exe"]})
    assert "T1059.003" not in res["by_technique"]
