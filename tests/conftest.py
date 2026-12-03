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
