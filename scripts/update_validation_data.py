#!/usr/bin/env python3
"""
PERSEPTOR: download the data rules are validated against, into data/validation/.

    python scripts/update_validation_data.py            # all three
    python scripts/update_validation_data.py --only atomics

baseline     NextronSystems/evtx-baseline: event logs of clean Windows installs (Sysmon included),
             converted once into a compact events file. A rule that fires on them is noisy.
             Apache-2.0.
regression   SigmaHQ's regression samples: for SigmaHQ rules, a real log of what they detect.
             Detection Rule License 1.1.
atomics      Atomic Red Team's test index: the official tests per ATT&CK technique. MIT.

No program from these sources is run: logs and YAML are only read.
"""

import argparse
import concurrent.futures
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile
import urllib.request
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from modules.validation.records import record_to_compact  # noqa: E402

OUT = os.path.join(ROOT, "data", "validation")
BASELINE = ("NextronSystems/evtx-baseline", "v0.8.5", "win10-client.tgz")
ATOMICS_INDEX = "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/Indexes/index.yaml"
SIGMA_REPO = "SigmaHQ/sigma"
REFRESH = False


def _get(url: str, timeout: int = 300) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "perseptor-validation-update"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def _manifest() -> dict:
    path = os.path.join(OUT, "manifest.json")
    return json.load(open(path, encoding="utf-8")) if os.path.exists(path) else {}


def _save_manifest(m: dict) -> None:
    json.dump(m, open(os.path.join(OUT, "manifest.json"), "w", encoding="utf-8"), indent=2)


# ─── baseline ─────────────────────────────────────────────────────────────


def update_baseline(manifest: dict) -> None:
    from evtx import PyEvtxParser

    repo, tag, name = BASELINE
    url = f"https://github.com/{repo}/releases/download/{tag}/{name}"
    os.makedirs(os.path.join(OUT, "baseline"), exist_ok=True)
    archive = os.path.join(OUT, "baseline", name)
    if os.path.exists(archive) and not REFRESH:
        print(f"baseline: converting the downloaded {name} again", flush=True)
        raw = open(archive, "rb").read()
    else:
        print(f"baseline: downloading {name} ({repo} {tag}) …", flush=True)
        raw = _get(url, timeout=900)
        with open(archive, "wb") as f:
            f.write(raw)
    sha = hashlib.sha256(raw).hexdigest()
    print(f"  {len(raw) / 1e6:.1f} MB, sha256 {sha[:16]}…")
    target = os.path.join(OUT, "baseline", name.replace(".tgz", ".jsonl.gz"))
    counts, files = {}, 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar, gzip.open(target, "wt", encoding="utf-8") as out:
        for member in tar:
            if not member.isfile() or not member.name.lower().endswith(".evtx"):
                continue
            data = tar.extractfile(member).read()
            files += 1
            try:
                for rec in PyEvtxParser(io.BytesIO(data), skip_errors=True).records_json():
                    ev = record_to_compact(json.loads(rec["data"]))
                    out.write(json.dumps(ev, ensure_ascii=False, separators=(",", ":")) + "\n")
                    counts[ev["ch"]] = counts.get(ev["ch"], 0) + 1
            except Exception as e:
                print(f"  skipped {member.name}: {e}")
    total = sum(counts.values())
    print(f"  {files} logs, {total:,} events → {os.path.relpath(target, ROOT)} ({os.path.getsize(target) / 1e6:.1f} MB)")
    for ch, n in sorted(counts.items(), key=lambda x: -x[1])[:8]:
        print(f"    {n:>8,}  {ch}")
    manifest["baseline"] = {"source": url, "sha256": sha, "events": total, "channels": counts, "file": os.path.basename(target)}


# ─── SigmaHQ regression samples ───────────────────────────────────────────


def update_regression(manifest: dict) -> None:
    tree = json.loads(_get(f"https://api.github.com/repos/{SIGMA_REPO}/git/trees/master?recursive=1"))
    commit = json.loads(_get(f"https://api.github.com/repos/{SIGMA_REPO}/commits/master"))["sha"]
    files = [x["path"] for x in tree["tree"] if x["type"] == "blob" and x["path"].startswith("regression_data/")
             and x["path"].endswith((".json", ".yml"))]
    print(f"regression: {len(files)} files from {SIGMA_REPO}@{commit[:10]} …", flush=True)
    base = os.path.join(OUT, "sigma_regression")

    def fetch(path):
        dest = os.path.join(base, *path.split("/")[1:])
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        data = _get(f"https://raw.githubusercontent.com/{SIGMA_REPO}/{commit}/{path}", timeout=120)
        with open(dest, "wb") as f:
            f.write(data)
        return len(data)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        size = sum(pool.map(fetch, files))
    print(f"  {size / 1e6:.1f} MB")
    manifest["regression"] = {"source": f"https://github.com/{SIGMA_REPO}/tree/{commit}/regression_data", "commit": commit,
                              "files": len(files)}


# ─── Atomic Red Team ──────────────────────────────────────────────────────


def update_atomics(manifest: dict) -> None:
    import yaml

    print("atomics: downloading the Atomic Red Team index …", flush=True)
    raw = _get(ATOMICS_INDEX)
    index = yaml.safe_load(raw)
    out = {}
    for tactic, techniques in (index or {}).items():
        for tid, entry in (techniques or {}).items():
            tests = []
            for t in (entry or {}).get("atomic_tests") or []:
                ex = t.get("executor") or {}
                tests.append({
                    "guid": t.get("auto_generated_guid", ""), "name": t.get("name", ""),
                    "description": (t.get("description") or "")[:400],
                    "platforms": t.get("supported_platforms") or [],
                    "executor": ex.get("name", ""), "elevation": bool(ex.get("elevation_required")),
                    "command": ex.get("command") or ex.get("steps") or "",
                    "cleanup": ex.get("cleanup_command") or "",
                    "inputs": {k: str((v or {}).get("default", "")) for k, v in (t.get("input_arguments") or {}).items()},
                })
            if tests:
                out.setdefault(tid.upper(), tests)
    target = os.path.join(OUT, "atomics.json")
    json.dump(out, open(target, "w", encoding="utf-8"), ensure_ascii=False)
    n = sum(len(v) for v in out.values())
    print(f"  {len(out)} techniques, {n} tests → {os.path.relpath(target, ROOT)}")
    manifest["atomics"] = {"source": ATOMICS_INDEX, "sha256": hashlib.sha256(raw).hexdigest(), "techniques": len(out), "tests": n}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", choices=["baseline", "regression", "atomics"])
    ap.add_argument("--refresh", action="store_true", help="download the baseline again instead of reusing the archive")
    args = ap.parse_args()
    global REFRESH
    REFRESH = args.refresh
    os.makedirs(OUT, exist_ok=True)
    manifest = _manifest()
    steps = {"atomics": update_atomics, "regression": update_regression, "baseline": update_baseline}
    for name, step in steps.items():
        if args.only and args.only != name:
            continue
        step(manifest)
        manifest[name]["fetched_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        _save_manifest(manifest)
    print("done")


if __name__ == "__main__":
    sys.exit(main())
