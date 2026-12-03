#!/usr/bin/env python3
"""
PERSEPTOR: refresh the local MITRE ATT&CK Enterprise data used to check and map techniques.

Downloads MITRE's official STIX bundle (attack-stix-data) and keeps only what PERSEPTOR uses:
techniques and sub-techniques (name, tactics, platforms, a short description, detection notes),
the tactic order, and which IDs were revoked or deprecated (and what replaced them).

    python scripts/update_attack.py                # latest release
    python scripts/update_attack.py --version 20.1

The result is modules/attack/data/enterprise-attack.json (a few MB, committed). ATT&CK is
© The MITRE Corporation and used under its terms of use; see modules/attack/data/NOTICE.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone

REPO = "mitre-attack/attack-stix-data"
OUT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modules", "attack", "data")
DESCRIPTION_CHARS = 700  # enough to tell techniques apart; the full text stays on attack.mitre.org


def _get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "perseptor-attack-update"})
    with urllib.request.urlopen(req, timeout=300) as r:
        return r.read()


def latest_version() -> str:
    listing = json.loads(_get(f"https://api.github.com/repos/{REPO}/contents/enterprise-attack"))
    versions = [m.group(1) for f in listing if (m := re.fullmatch(r"enterprise-attack-(\d+\.\d+)\.json", f["name"]))]
    return max(versions, key=lambda v: tuple(int(x) for x in v.split(".")))


def _clean(text: str) -> str:
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"<code>|</code>", "`", text)
    text = re.sub(r"\[([^\]]+)\]\(https?://[^)]+\)", r"\1", text)  # markdown links → their text
    return re.sub(r"\s+", " ", text).strip()


def _short(text: str, limit: int) -> str:
    text = _clean(text)
    if len(text) <= limit:
        return text
    cut = text.rfind(". ", 0, limit)
    return text[: cut + 1] if cut > limit // 2 else text[:limit].rsplit(" ", 1)[0] + "…"


def _attack_id(obj: dict) -> str:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return ""


def compact(bundle: dict, version: str) -> dict:
    objects = bundle["objects"]
    by_ref = {o["id"]: o for o in objects}

    tactics = {}
    for o in objects:
        if o["type"] == "x-mitre-tactic":
            tactics[o["id"]] = {"id": _attack_id(o), "shortname": o["x_mitre_shortname"], "name": o["name"]}
    matrix = next(o for o in objects if o["type"] == "x-mitre-matrix")
    tactic_order = [tactics[ref] for ref in matrix["tactic_refs"] if ref in tactics]

    techniques, revoked, deprecated = {}, {}, []
    for o in objects:
        if o["type"] != "attack-pattern":
            continue
        tid = _attack_id(o)
        if not tid:
            continue
        if o.get("revoked"):
            continue  # recorded below through its revoked-by relationship
        if o.get("x_mitre_deprecated"):
            deprecated.append(tid)
            continue
        techniques[tid] = {
            "name": o["name"],
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"],
            "platforms": o.get("x_mitre_platforms", []),
            "description": _short(o.get("description", ""), DESCRIPTION_CHARS),
        }
        if o.get("x_mitre_detection"):
            techniques[tid]["detection"] = _short(o["x_mitre_detection"], 400)

    for o in objects:
        if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by":
            old, new = by_ref.get(o["source_ref"]), by_ref.get(o["target_ref"])
            if old and new and _attack_id(old).startswith("T") and _attack_id(new).startswith("T"):
                revoked[_attack_id(old)] = _attack_id(new)

    # A revoked ID can point at one that was itself revoked later: follow the chain.
    for old in list(revoked):
        seen, new = {old}, revoked[old]
        while new in revoked and new not in seen:
            seen.add(new)
            new = revoked[new]
        revoked[old] = new

    return {
        "version": version,
        "source": f"https://github.com/{REPO}/blob/master/enterprise-attack/enterprise-attack-{version}.json",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tactics": tactic_order,
        "techniques": dict(sorted(techniques.items())),
        "revoked": dict(sorted(revoked.items())),
        "deprecated": sorted(deprecated),
    }


NOTICE = """MITRE ATT&CK(R) data, compacted by scripts/update_attack.py from
{source}

(c) The MITRE Corporation. This work is reproduced and distributed with the permission of
The MITRE Corporation, under the ATT&CK Terms of Use: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
"""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", default="latest")
    args = ap.parse_args()

    version = latest_version() if args.version == "latest" else args.version
    url = f"https://raw.githubusercontent.com/{REPO}/master/enterprise-attack/enterprise-attack-{version}.json"
    print(f"Downloading ATT&CK Enterprise {version} …", flush=True)
    raw = _get(url)
    print(f"  {len(raw) / 1e6:.1f} MB, sha256 {hashlib.sha256(raw).hexdigest()[:16]}…")
    data = compact(json.loads(raw), version)
    data["source_sha256"] = hashlib.sha256(raw).hexdigest()

    os.makedirs(OUT_DIR, exist_ok=True)
    path = os.path.join(OUT_DIR, "enterprise-attack.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=0, separators=(",", ":"))
    with open(os.path.join(OUT_DIR, "NOTICE"), "w", encoding="utf-8") as f:
        f.write(NOTICE.format(source=data["source"]))
    subs = sum(1 for t in data["techniques"] if "." in t)
    print(f"  {len(data['techniques']) - subs} techniques, {subs} sub-techniques, {len(data['tactics'])} tactics, "
          f"{len(data['revoked'])} revoked, {len(data['deprecated'])} deprecated")
    print(f"  wrote {path} ({os.path.getsize(path) / 1e6:.1f} MB)")


if __name__ == "__main__":
    sys.exit(main())
