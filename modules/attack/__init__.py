"""
MITRE ATT&CK Enterprise, from MITRE's own STIX data (data/enterprise-attack.json, refreshed by
scripts/update_attack.py).

    resolve("T1562.001")  → Resolved("T1685", note="revoked in favour of T1685")
    technique("T1059.001") → {"name": "PowerShell", "tactics": ["execution"], ...}
    search("dumped LSASS with comsvcs.dll MiniDump", k=5) → [("T1003.001", score), ...]

Model output is checked here: an ID that does not exist is dropped, a revoked one is replaced by
its successor, and tactics come from the data rather than from the model.
"""

import json
import math
import os
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, List, Optional, Tuple

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "enterprise-attack.json")
_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


@lru_cache(maxsize=1)
def _data() -> dict:
    with open(DATA, encoding="utf-8") as f:
        return json.load(f)


def version() -> str:
    return _data()["version"]


def tactics() -> List[dict]:
    """The 15 Enterprise tactics in matrix order: [{id, shortname, name}]."""
    return _data()["tactics"]


def technique(tid: str) -> Optional[dict]:
    return _data()["techniques"].get(tid.upper())


@dataclass
class Resolved:
    id: Optional[str]  # the current ID, or None when it does not exist
    note: str = ""  # why it differs from what was asked


def resolve(tid: str) -> Resolved:
    """The current ID for `tid`: itself, its successor if revoked, None if unknown or deprecated."""
    tid = (tid or "").strip().upper()
    if not _ID.match(tid):
        return Resolved(None, f"'{tid}' is not an ATT&CK technique ID")
    data = _data()
    if tid in data["techniques"]:
        return Resolved(tid)
    if tid in data["revoked"]:
        new = data["revoked"][tid]
        return Resolved(new, f"{tid} was revoked in favour of {new}")
    if tid in data["deprecated"]:
        return Resolved(None, f"{tid} is deprecated")
    if "." in tid and tid.split(".")[0] in data["techniques"]:
        parent = tid.split(".")[0]
        return Resolved(parent, f"{tid} does not exist; kept as its parent {parent}")
    return Resolved(None, f"{tid} does not exist in ATT&CK {data['version']}")


def tactic_for(tid: str, preferred: str = "") -> str:
    """The technique's tactic: `preferred` if the technique belongs to it, else its first."""
    t = technique(tid)
    if not t or not t["tactics"]:
        return ""
    want = _slug(preferred)
    return want if want in t["tactics"] else t["tactics"][0]


def _slug(name: str) -> str:
    return re.sub(r"[\s_]+", "-", (name or "").strip().lower())


# ─── search ───────────────────────────────────────────────────────────────

_WORD = re.compile(r"[a-z0-9][a-z0-9_.\-]*[a-z0-9]|[a-z0-9]")
_STOP = set(
    "a an and are as at be by can for from has have in into is it its may of on or that the their them they this "
    "to use used uses using via was were which with adversaries adversary such other these those also often".split()
)


def _words(text: str) -> List[str]:
    return [w for w in _WORD.findall(text.lower()) if w not in _STOP and len(w) > 1]


@lru_cache(maxsize=1)
def _index() -> Tuple[Dict[str, Counter], Dict[str, float], float]:
    docs = {}
    for tid, t in _data()["techniques"].items():
        # The name counts three times: it is the best summary of what the technique is.
        docs[tid] = Counter(_words(" ".join([t["name"]] * 3 + [t["description"]])))
    df = Counter(w for d in docs.values() for w in d)
    n = len(docs)
    idf = {w: math.log(1 + (n - c + 0.5) / (c + 0.5)) for w, c in df.items()}
    avg = sum(sum(d.values()) for d in docs.values()) / n
    return docs, idf, avg


def search(text: str, k: int = 10) -> List[Tuple[str, float]]:
    """Techniques whose name and description best match `text` (BM25), best first."""
    docs, idf, avg = _index()
    query = Counter(_words(text))
    k1, b = 1.4, 0.75
    scores = []
    for tid, d in docs.items():
        length = sum(d.values())
        s = 0.0
        for w, qn in query.items():
            f = d.get(w)
            if f:
                s += idf[w] * f * (k1 + 1) / (f + k1 * (1 - b + b * length / avg))
        if s > 0:
            scores.append((tid, s))
    scores.sort(key=lambda x: -x[1])
    return scores[:k]
