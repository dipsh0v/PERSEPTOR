"""
Shared test setup: a throwaway database per run, the real SigmaHQ corpus,
and the Sigma index cache kept next to the real data so it is built once.
"""

import os
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ROOT, "Global_Sigma_Rules")


def pytest_configure(config):
    # Must be set before any module reads config (dotenv never overrides existing env vars).
    os.environ["DATABASE_PATH"] = os.path.join(tempfile.mkdtemp(prefix="perseptor-test-"), "test.db")
    os.environ.setdefault("SIGMA_INDEX_PATH", os.path.join(ROOT, "data", "sigma_index.pickle"))
    sys.path.insert(0, ROOT)
    sys.path.insert(0, os.path.join(ROOT, "api"))


@pytest.fixture(scope="session", autouse=True)
def database():
    """Create the schema in the throwaway database, whichever test runs first."""
    from modules.database import init_db

    init_db()


class FakeGraph:
    """Stands in for modules.graph.GraphResult when the model steps are replaced."""

    def __init__(self, analysis: dict):
        self._analysis = analysis
        self.steps = []
        self.stats = {"steps_unverified": 0, "candidates": 0}

    def analysis_data(self) -> dict:
        return self._analysis

    def to_dict(self) -> dict:
        return {"steps": [], "indicators": [], "stats": self.stats}


@pytest.fixture(scope="session")
def corpus():
    from modules import sigma_matcher

    c = sigma_matcher.get_corpus(CORPUS)
    assert c is not None and len(c.rules) > 3000, "SigmaHQ corpus missing; run scripts/update_sigma_rules.py"
    return c


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient

    import app as perseptor_app

    with TestClient(perseptor_app.app) as c:
        yield c


@pytest.fixture
def validation_data(tmp_path, monkeypatch):
    """A tiny clean baseline (two rundll32 starts, one registry write) and Atomic Red Team index."""
    import gzip
    import json

    from modules.validation import data
    from modules.validation.engine import SYSMON

    base = tmp_path / "baseline"
    base.mkdir()
    rows = [
        {"ch": SYSMON, "id": 1, "p": "", "d": {"Image": "C:\\Windows\\System32\\rundll32.exe", "CommandLine": "rundll32.exe shell32.dll,Control_RunDLL", "ParentImage": "C:\\Windows\\explorer.exe"}},
        {"ch": SYSMON, "id": 1, "p": "", "d": {"Image": "C:\\Windows\\System32\\rundll32.exe", "CommandLine": "rundll32.exe comsvcs.dll MiniDump 1 x full", "ParentImage": "C:\\Program Files\\Backup\\agent.exe"}},
        {"ch": SYSMON, "id": 13, "p": "", "d": {"TargetObject": "HKLM\\x"}},
    ]
    with gzip.open(base / "test.jsonl.gz", "wt", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    (tmp_path / "manifest.json").write_text(json.dumps({"baseline": {"events": 3}}))
    (tmp_path / "atomics.json").write_text(json.dumps({"T1003.001": [
        {"guid": "g1", "name": "Dump LSASS with comsvcs", "platforms": ["windows"], "executor": "powershell", "elevation": True,
         "command": "rundll32.exe C:\\windows\\System32\\comsvcs.dll, MiniDump #{pid} #{out} full", "cleanup": "del #{out}",
         "inputs": {"pid": "624", "out": "C:\\Temp\\l.dmp"}},
        {"guid": "g2", "name": "Mimikatz", "platforms": ["windows"], "executor": "command_prompt", "elevation": True,
         "command": "mimikatz.exe sekurlsa::logonpasswords", "cleanup": "", "inputs": {}},
    ]}))
    monkeypatch.setattr(data, "DATA", str(tmp_path))
    data._load_split.cache_clear()
    data.atomics.cache_clear()
    yield tmp_path
    data._load_split.cache_clear()
    data.atomics.cache_clear()
