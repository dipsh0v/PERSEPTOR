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
    os.environ["FLASK_DEBUG"] = "0"
    sys.path.insert(0, ROOT)
    sys.path.insert(0, os.path.join(ROOT, "api"))


@pytest.fixture(scope="session", autouse=True)
def database():
    """Create the schema in the throwaway database, whichever test runs first."""
    from modules.database import init_db

    init_db()


@pytest.fixture(scope="session")
def corpus():
    from modules import sigma_matcher

    c = sigma_matcher.get_corpus(CORPUS)
    assert c is not None and len(c.rules) > 3000, "SigmaHQ corpus missing; run scripts/update_sigma_rules.py"
    return c


@pytest.fixture(scope="session")
def client():
    import app as perseptor_app

    perseptor_app.app.config["TESTING"] = True
    with perseptor_app.app.test_client() as c:
        yield c
