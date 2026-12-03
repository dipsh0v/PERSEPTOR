"""
Output types of each model step. The JSON schema (field names, types, descriptions) is what the
model is constrained to; the shapes match what the pipeline and the UI already read.
"""

from typing import List, Literal

from pydantic import BaseModel, Field


# ─── The attack graph: what happened, step by step, with the report's own words ─────


Role = Literal["malicious", "attacker_used", "benign", "reference", "unclear"]
Tactic = Literal[
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation",
    "stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement", "collection",
    "command-and-control", "exfiltration", "impact",
]
Platform = Literal["windows", "linux", "macos", "cloud", "saas", "network", "containers", "mobile", "other"]


class IndicatorRole(BaseModel):
    id: str = Field(description="The candidate's ID, e.g. I12")
    role: Role = Field(
        description="malicious: attacker infrastructure, payloads, malware. attacker_used: legitimate software or "
        "files the attacker used (AnyDesk, 7zr.exe, a renamed system tool). benign: legitimate files, hashes or sites "
        "of the victim or a vendor, including the clean version of a trojanized file. reference: the report's own "
        "links, research tools, documentation. unclear: the text does not say."
    )


class CommandRole(BaseModel):
    id: str = Field(description="The command candidate's ID, e.g. C4")
    role: Literal["attacker", "defender", "example", "unclear"] = Field(
        description="attacker: the attacker ran it (or its malware did). defender: the vendor's hunting query, "
        "detection logic or remediation script. example: an illustration, not something that ran. unclear: the "
        "text does not say."
    )


Observable_Field = Literal[
    "process", "parent_process", "command_line", "registry_key", "registry_value", "file_path", "file_name",
    "service", "scheduled_task", "network_destination", "port", "user_agent", "named_pipe", "module", "account", "other",
]


class Observable(BaseModel):
    field: Observable_Field
    value: str = Field(description="Verbatim from the report: an executable, a path, a key, a fragment of a command line")


class ExtraIndicator(BaseModel):
    kind: Literal["ip", "domain", "url", "email", "md5", "sha1", "sha256", "filename", "file_path", "registry_key", "hostname"]
    value: str = Field(description="Exactly as written in the report")
    evidence: str = Field(description="Verbatim sentence or table row from the report that contains it")


class Named(BaseModel):
    name: str = Field(description="Exactly as written in the report")
    kind: Literal["actor", "malware", "tool", "campaign"]
    evidence: str = Field(description="Verbatim words from the report that name it")


class Step(BaseModel):
    tactic: Tactic
    behavior: str = Field(description="What the attacker did in this step, one sentence in your words")
    evidence: str = Field(
        description="A verbatim quote from the report (one sentence or table row, at most 300 characters) that shows "
        "this behavior. Copy it character for character; it is checked against the report."
    )
    techniques: List[str] = Field(description="ATT&CK Enterprise v20 technique IDs this evidence shows, e.g. T1059.001")
    platform: Platform
    commands: List[str] = Field(default_factory=list, description="Command lines of this step, verbatim")
    artifacts: List[str] = Field(
        default_factory=list, description="Processes, files, paths, registry keys, services or tasks of this step, verbatim"
    )
    indicators: List[str] = Field(default_factory=list, description="IDs of the candidate indicators involved, e.g. I3")
    command_ids: List[str] = Field(default_factory=list, description="IDs of the candidate commands this step ran, e.g. C2")
    observables: List[Observable] = Field(
        default_factory=list,
        description="What a log would show of this step, each value verbatim from the report: the process that "
        "ran and its parent, telling fragments of its command line, the registry key and value, file paths, the "
        "service or task name, the network destination. The material a detection rule is written from.",
    )


class AttackGraph(BaseModel):
    steps: List[Step] = Field(description="The attack in the order it happened")
    indicators: List[IndicatorRole] = Field(description="A role for every candidate indicator listed in the prompt")
    commands: List[CommandRole] = Field(default_factory=list, description="A role for every candidate command listed in the prompt")
    extra_indicators: List[ExtraIndicator] = Field(
        default_factory=list, description="Malicious indicators in the report that the candidate list missed"
    )
    names: List[Named] = Field(default_factory=list, description="Threat actors, malware, tools and campaigns the report names")
    context: str = Field(
        description="Who was targeted (sectors, regions, organization types) and what the attacker was after, in at "
        "most three sentences; 'Not stated' for what the report does not say"
    )
    confidence: Literal["high", "medium", "low"]


# ─── Detections ───────────────────────────────────────────────────────────


class SigmaDrafts(BaseModel):
    rules: List[str] = Field(description="Each item is one complete Sigma rule as YAML text, without markdown fences")


class RuleDraft(BaseModel):
    steps: List[int] = Field(description="The attack-graph step numbers this rule detects")
    rule_yaml: str = Field(description="One complete Sigma rule as YAML text, without markdown fences")


class RuleDrafts(BaseModel):
    rules: List[RuleDraft]


class FixedRule(BaseModel):
    number: int = Field(description="The RULE number from the request")
    rule_yaml: str = Field(description="The corrected rule as YAML text, without markdown fences")


class FixedRules(BaseModel):
    rules: List[FixedRule]


class SiemQuery(BaseModel):
    description: str
    query: str
    notes: str


class SiemQueries(BaseModel):
    splunk: SiemQuery
    qradar: SiemQuery
    elastic: SiemQuery
    sentinel: SiemQuery


class HuntQuery(BaseModel):
    query: str
    description: str
    recommended_timerange: str
    expected_results: str


class HuntingQueries(BaseModel):
    hunting_hypothesis: str
    splunk: HuntQuery
    qradar: HuntQuery
    elastic: HuntQuery
    sentinel: HuntQuery


# ─── Lab tests ────────────────────────────────────────────────────────────


class Executor(BaseModel):
    type: Literal["powershell", "cmd", "bash", "sh", "manual"]
    steps: List[str]
    command: str
    elevation_required: bool


class ExpectedDetection(BaseModel):
    log_source: str
    event_ids: List[str]
    key_fields: List[str] = Field(description='Field and expected value pairs, e.g. "CommandLine contains IEX"')
    sigma_condition_match: str


class Cleanup(BaseModel):
    command: str
    description: str


class RealWorldReference(BaseModel):
    threat_actors: List[str]
    malware_families: List[str]
    mitre_url: str
    atomic_red_team_id: str = Field(description="Official Atomic Red Team test ID, or an empty string if none is known")


class AtomicTest(BaseModel):
    sigma_rule_title: str
    test_name: str
    description: str
    mitre_technique: str
    platforms: List[str]
    privilege_required: Literal["user", "admin", "SYSTEM"]
    prerequisites: List[str]
    executor: Executor
    expected_detection: ExpectedDetection
    cleanup: Cleanup
    real_world_reference: RealWorldReference
    safety_notes: str


class AtomicTests(BaseModel):
    tests: List[AtomicTest]


# ─── Rule Lab ─────────────────────────────────────────────────────────────


class RuleTestCase(BaseModel):
    name: str
    description: str
    expected_result: str


class RuleTechnique(BaseModel):
    id: str
    name: str
    description: str


class RuleReference(BaseModel):
    title: str
    url: str
    description: str


class RuleLabDraft(BaseModel):
    rule_yaml: str = Field(description="The complete Sigma rule as YAML text, without markdown fences")
    explanation: str
    test_cases: List[RuleTestCase]
    mitre_techniques: List[RuleTechnique]
    recommendations: List[str]
    references: List[RuleReference]
