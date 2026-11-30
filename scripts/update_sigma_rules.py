#!/usr/bin/env python3
"""
PERSEPTOR — refresh the local SigmaHQ corpus used by the Sigma match engine.

Downloads the SigmaHQ repository (latest release by default) and copies every
rule from the maintained rule trees, keeping SigmaHQ's own folder layout so each
rule links back to its exact upstream path.

    python scripts/update_sigma_rules.py                 # latest release
    python scripts/update_sigma_rules.py --ref master    # bleeding edge

Rules are distributed under the Detection Rule License (DRL) 1.1, which is copied
next to the corpus. Attribution is preserved in each rule's `author` field.
"""

import argparse
import io
import json
import os
import shutil
import sys
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timezone

REPO = "SigmaHQ/sigma"
# Maintained rule trees. Deprecated and placeholder rules are left out on purpose.
RULE_TREES = ["rules", "rules-emerging-threats", "rules-threat-hunting", "rules-dfir", "rules-compliance"]
LICENSE_FILES = ["LICENSE"]


def _get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "perseptor-sigma-update"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def resolve_ref(ref: str) -> dict:
    if ref == "latest":
        rel = json.loads(_get(f"https://api.github.com/repos/{REPO}/releases/latest"))
        return {"ref": rel["tag_name"], "published_at": rel.get("published_at"), "kind": "release"}
    commit = json.loads(_get(f"https://api.github.com/repos/{REPO}/commits/{ref}"))
    return {"ref": commit["sha"], "published_at": commit["commit"]["committer"]["date"], "kind": "commit", "branch": ref}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ref", default="latest", help="'latest' release (default), a branch, tag or commit")
    ap.add_argument("--output-dir", default=os.path.join(os.path.dirname(__file__), "..", "Global_Sigma_Rules"))
    args = ap.parse_args()

    out = os.path.abspath(args.output_dir)
    info = resolve_ref(args.ref)
    print(f"SigmaHQ {info['kind']} {info['ref']} ({info.get('published_at')})")

    data = _get(f"https://codeload.github.com/{REPO}/zip/{info['ref']}")
    print(f"Downloaded {len(data) / 1e6:.1f} MB")

    staging = out + ".new"
    shutil.rmtree(staging, ignore_errors=True)
    os.makedirs(staging)

    per_tree: Counter = Counter()
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for name in zf.namelist():
            parts = name.split("/", 1)
            if len(parts) < 2 or not parts[1]:
                continue
            rel = parts[1]
            top = rel.split("/", 1)[0]
            if rel in LICENSE_FILES:
                with open(os.path.join(staging, rel), "wb") as f:
                    f.write(zf.read(name))
                continue
            if top not in RULE_TREES or not rel.endswith((".yml", ".yaml")):
                continue
            dest = os.path.join(staging, *rel.split("/"))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as f:
                f.write(zf.read(name))
            per_tree[top] += 1

    manifest = {
        "source": f"https://github.com/{REPO}",
        "ref": info,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "license": "Detection Rule License (DRL) 1.1 — see LICENSE",
        "total_rules": sum(per_tree.values()),
        "trees": dict(per_tree),
    }
    with open(os.path.join(staging, "_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    # Swap in atomically-ish: old corpus goes away only after the new one is complete.
    shutil.rmtree(out, ignore_errors=True)
    os.replace(staging, out)
    print(f"Wrote {manifest['total_rules']} rules to {out}")
    for k, v in sorted(per_tree.items()):
        print(f"  {k:<26} {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
