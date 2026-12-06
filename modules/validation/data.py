"""
The data rules are validated against, from data/validation/ (scripts/update_validation_data.py).

The baseline (clean Windows logs, ~780k events) is split once into one file per channel and event
ID, so a process-creation rule reads the ~2k process starts, not every registry write.
"""

import glob
import gzip
import hashlib
import json
import os
import threading
from functools import lru_cache
from typing import Dict, Iterator, List, Optional

from modules.logging_config import get_logger
from modules.validation.records import record_to_compact

logger = get_logger("validation.data")

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DATA = os.environ.get("VALIDATION_DATA_DIR", os.path.join(ROOT, "data", "validation"))
CORPUS = os.path.join(ROOT, "Global_Sigma_Rules")
_lock = threading.Lock()


def available() -> Dict[str, bool]:
    return {
        "baseline": bool(glob.glob(os.path.join(DATA, "baseline", "*.jsonl.gz"))),
        "regression": os.path.isdir(os.path.join(DATA, "sigma_regression")),
        "atomics": os.path.exists(os.path.join(DATA, "atomics.json")),
    }


def manifest() -> dict:
    path = os.path.join(DATA, "manifest.json")
    return json.load(open(path, encoding="utf-8")) if os.path.exists(path) else {}


def as_event(compact: dict) -> dict:
    """A converted log record ({ch, id, p, d}) as the flat event the evaluator reads."""
    return {**(compact.get("d") or {}), "EventID": compact.get("id"), "Channel": compact.get("ch", ""),
            "Provider_Name": compact.get("p", "")}


# ─── baseline ─────────────────────────────────────────────────────────────


def _split_dir() -> str:
    return os.path.join(DATA, "baseline", "split")


def _split_name(channel: str, eid) -> str:
    return f"{hashlib.sha1(channel.encode()).hexdigest()[:12]}-{eid}.jsonl.gz"


def _ensure_split() -> Optional[str]:
    """Split the baseline by channel and event ID once; returns the split folder (None without a baseline)."""
    sources = sorted(glob.glob(os.path.join(DATA, "baseline", "*.jsonl.gz")))
    if not sources:
        return None
    marker = os.path.join(_split_dir(), "_from.json")
    stamp = [(os.path.basename(p), os.path.getsize(p)) for p in sources]
    with _lock:
        if os.path.exists(marker) and json.load(open(marker)) == [list(s) for s in stamp]:
            return _split_dir()
        os.makedirs(_split_dir(), exist_ok=True)
        for old in glob.glob(os.path.join(_split_dir(), "*.jsonl.gz")):
            os.remove(old)
        writers = {}
        try:
            for src in sources:
                with gzip.open(src, "rt", encoding="utf-8") as f:
                    for line in f:
                        rec = json.loads(line)
                        key = _split_name(rec.get("ch", ""), rec.get("id"))
                        if key not in writers:
                            writers[key] = gzip.open(os.path.join(_split_dir(), key), "wt", encoding="utf-8")
                        writers[key].write(line)
        finally:
            for w in writers.values():
                w.close()
        json.dump(stamp, open(marker, "w"))
        logger.info(f"Baseline split into {len(writers)} files")
    return _split_dir()


@lru_cache(maxsize=64)
def _load_split(name: str) -> tuple:
    path = os.path.join(_split_dir(), name)
    if not os.path.exists(path):
        return ()
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return tuple(as_event(json.loads(line)) for line in f)


def baseline_events(sources: List[tuple]) -> Iterator[dict]:
    """Baseline events of the given (channel, event IDs) sources."""
    if _ensure_split() is None:
        return
    for channel, ids in sources:
        for eid in ids:
            yield from _load_split(_split_name(channel, eid))


def baseline_channel_events(channel: str) -> Iterator[dict]:
    """All baseline events of a channel (rules written against a service, not a category)."""
    if _ensure_split() is None:
        return
    prefix = hashlib.sha1(channel.encode()).hexdigest()[:12] + "-"
    for path in glob.glob(os.path.join(_split_dir(), prefix + "*.jsonl.gz")):
        yield from _load_split(os.path.basename(path))


def baseline_size() -> int:
    return int((manifest().get("baseline") or {}).get("events") or 0)


# ─── SigmaHQ regression samples ───────────────────────────────────────────


def _long(path: str) -> str:
    """Windows paths over 260 characters need the extended prefix."""
    path = os.path.abspath(path)
    return "\\\\?\\" + path if os.name == "nt" and not path.startswith("\\\\?\\") else path


def read_events(text: str) -> List[dict]:
    """Events from a sample file: one JSON record, or several written back to back."""
    decoder, pos, out = json.JSONDecoder(), 0, []
    while pos < len(text):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            break
        obj, pos = decoder.raw_decode(text, pos)
        out.append(as_event(record_to_compact(obj)))
    return out


def regression_sample(rule_path: str) -> Optional[List[dict]]:
    """Events of SigmaHQ's sample for a corpus rule (path relative to the corpus); None when it has none."""
    folder = os.path.join(DATA, "sigma_regression", os.path.splitext(rule_path)[0])
    files = glob.glob(os.path.join(folder, "*.json"))
    if not files:
        return None
    events = []
    for f in files:
        try:
            events += read_events(open(_long(f), encoding="utf-8").read())
        except OSError:
            # Antivirus may block a sample: they carry attack-tool strings on purpose.
            logger.info(f"Sample not readable (antivirus?): {os.path.basename(folder)}")
        except ValueError:
            continue
    return events or None


# ─── Atomic Red Team ──────────────────────────────────────────────────────


@lru_cache(maxsize=1)
def atomics() -> Dict[str, list]:
    """Official Atomic Red Team tests by current ATT&CK ID."""
    from modules import attack

    path = os.path.join(DATA, "atomics.json")
    if not os.path.exists(path):
        return {}
    out: Dict[str, list] = {}
    for tid, tests in json.load(open(path, encoding="utf-8")).items():
        current = attack.resolve(tid).id or tid
        out.setdefault(current, []).extend({**t, "technique": tid} for t in tests)
    return out
