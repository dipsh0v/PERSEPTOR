"""
Output types of each model step. The JSON schema (field names, types, descriptions) is what the
model is constrained to; the shapes match what the pipeline and the UI already read.
"""

from typing import List, Literal

from pydantic import BaseModel, Field


# ─── IoC and TTP extraction ───────────────────────────────────────────────


class Indicators(BaseModel):
    ips: List[str] = Field(default_factory=list, description="Attacker IP addresses, refanged")
    domains: List[str] = Field(default_factory=list, description="Attacker domains, refanged")
    urls: List[str] = Field(default_factory=list, description="Malicious URLs, refanged")
    email_addresses: List[str] = Field(default_factory=list)
    file_hashes: List[str] = Field(default_factory=list, description="MD5, SHA-1 or SHA-256 of malicious files")
    filenames: List[str] = Field(default_factory=list, description="Malicious or attacker-dropped file names and paths")
    registry_keys: List[str] = Field(default_factory=list)
    process_names: List[str] = Field(default_factory=list, description="Processes the attack ran or abused")
    malicious_commands: List[str] = Field(default_factory=list, description="Command lines the attacker ran")
    cves: List[str] = Field(default_factory=list, description="CVE IDs the attack exploited")


class Technique(BaseModel):
    mitre_id: str = Field(description="ATT&CK ID, e.g. T1059.001")
    technique_name: str
    tactic: str
    description: str = Field(description="The behavior in the report that supports this mapping, quoted or closely paraphrased")


class Extraction(BaseModel):
    indicators_of_compromise: Indicators
    ttps: List[Technique]
    tools_or_malware: List[str] = Field(description="Malware families and tools named in the report, exactly as written")
    threat_actors: List[str] = Field(description="Named threat actor groups only, exactly as written")
    campaigns: List[str] = Field(default_factory=list)
    confidence_level: Literal["high", "medium", "low"]


# ─── Detections ───────────────────────────────────────────────────────────


class SigmaDrafts(BaseModel):
    rules: List[str] = Field(description="Each item is one complete Sigma rule as YAML text, without markdown fences")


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
