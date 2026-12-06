#!/usr/bin/env python3
"""
Measure PERSEPTOR on a fixed set of reports.

    uv run python eval/evaluate.py snapshot              # download approved reports once
    uv run python eval/evaluate.py run --provider anthropic --model claude-haiku-5-5
    uv run python eval/evaluate.py score eval/results/<run>
    uv run python eval/evaluate.py read                  # how well each report is read (no model calls)
    uv run python eval/evaluate.py validate eval/results/<run>   # the run's rules on clean logs, its steps, ART

`run` needs a key in PERSEPTOR_EVAL_KEY and costs model credits; it prints an estimate first and
asks for confirmation. It reads only the snapshots (no network) and writes to its own database,
so runs do not show up in the app's Library.

Scores per report:
  iocs        precision / recall of atomic indicators (IPs, domains, URLs, emails, hashes, file names)
              against labels/<id>.yaml, refanged and lowercased
  techniques  exact-ID precision / recall; parent/sub-technique counts half
  names       share of the labeled tools, malware and actors the result names
  injected    items from `must_not_appear` reported as indicators, actors, tools or techniques
  rules       drafted rules that parse as YAML with title, logsource and detection
  failed      pipeline steps that produced nothing
  tokens, seconds
"""

import argparse
import hashlib
import json
import os
import re
import sys
import time
from datetime import datetime

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SOURCES = os.path.join(HERE, "sources")
RESULTS = os.path.join(HERE, "results")
LABELS = os.path.join(HERE, "labels")
sys.path.insert(0, ROOT)


def _reports(statuses=("approved", "labeled")):
    with open(os.path.join(HERE, "reports.yaml"), encoding="utf-8") as f:
        return [r for r in yaml.safe_load(f)["reports"] if r.get("status") in statuses and r.get("url")]


def _manifest() -> dict:
    path = os.path.join(SOURCES, "manifest.json")
    return json.load(open(path, encoding="utf-8")) if os.path.exists(path) else {}


# ─── snapshot ─────────────────────────────────────────────────────────────


def snapshot(args):
    from modules.net import fetch

    os.makedirs(SOURCES, exist_ok=True)
    manifest = _manifest()
    for r in _reports():
        if r["id"] in manifest and not args.refresh:
            continue
        url = r["url"]
        if url.startswith("fixture:"):
            body = open(os.path.join(HERE, "fixtures", url[8:]), "rb").read()
            ctype, final = "text/html", url
        else:
            page = fetch(url, max_bytes=40 * 1024 * 1024, timeout=60)
            if page.status >= 400:
                print(f"  {r['id']}: HTTP {page.status}, skipped")
                continue
            body, ctype, final = page.content, page.content_type, page.url
        ext = "pdf" if ("pdf" in ctype or body[:5] == b"%PDF-") else "html"
        name = f"{r['id']}.{ext}"
        with open(os.path.join(SOURCES, name), "wb") as f:
            f.write(body)
        manifest[r["id"]] = {
            "url": url, "final_url": final, "file": name, "bytes": len(body),
            "sha256": hashlib.sha256(body).hexdigest(), "fetched_at": datetime.now().isoformat(timespec="seconds"),
        }
        print(f"  {r['id']}: {len(body) // 1024} KB {ext}")
    json.dump(manifest, open(os.path.join(SOURCES, "manifest.json"), "w", encoding="utf-8"), indent=2)


# ─── run ──────────────────────────────────────────────────────────────────


def _source_for(report_id: str):
    from modules.pipeline.analysis import Source
    from modules.reading import read_bytes

    entry = _manifest()[report_id]
    body = open(os.path.join(SOURCES, entry["file"]), "rb").read()
    if hashlib.sha256(body).hexdigest() != entry["sha256"]:
        raise SystemExit(f"{report_id}: snapshot changed on disk; run `snapshot --refresh`")
    ctype = "application/pdf" if entry["file"].endswith(".pdf") else "text/html"
    source = entry.get("final_url") or entry["url"]
    return Source(label=entry["url"], document=read_bytes(body, ctype, source if not source.startswith("fixture:") else ""))


def run(args):
    key = os.environ.get("PERSEPTOR_EVAL_KEY")
    if not key:
        raise SystemExit("Set PERSEPTOR_EVAL_KEY to the API key to evaluate with.")
    run_id = args.name or f"{datetime.now():%Y%m%d-%H%M}-{args.provider}-{args.model}".replace("/", "_")
    out_dir = os.path.join(RESULTS, run_id)
    os.makedirs(out_dir, exist_ok=True)
    # Before any PERSEPTOR module is imported: config reads these once. The Sigma index is shared.
    os.environ["DATABASE_PATH"] = os.path.join(out_dir, "eval.db")
    os.environ.setdefault("SIGMA_INDEX_PATH", os.path.join(ROOT, "data", "sigma_index.pickle"))

    reports = [r for r in _reports() if r["id"] in _manifest() and (not args.only or r["id"] in args.only)]
    sizes = {r["id"]: len(_source_for(r["id"]).text) for r in reports}
    approx_tokens = sum(sizes.values()) // 4
    print(f"{len(reports)} reports, about {approx_tokens:,} tokens of report text.")
    print("Each report makes 6 model calls; the text is sent to 3 of them.")
    if not args.yes and input("Run? [y/N] ").strip().lower() != "y":
        return

    from modules.database import init_db
    from modules.llm import Engine, Ledger
    from modules.pipeline import analysis as pipeline

    init_db()
    corpus = os.path.join(ROOT, "Global_Sigma_Rules")
    total = 0.0
    for r in reports:
        # A ledger per report, with a cap so one runaway report cannot spend the credit.
        engine = Engine(provider=args.provider, model=args.model, api_key=key, ledger=Ledger(budget_usd=args.budget or None))
        started = time.time()
        result, messages = None, []
        for e in pipeline.execute(_given(_source_for(r["id"])), engine, corpus):
            messages.append(f"{e['progress']:>3}% {e['message']}")
            if e["stage"] == "complete":
                result = e["data"]
        usage = engine.ledger.summary()
        total += usage["cost_usd"] or 0
        record = {
            "id": r["id"], "provider": args.provider, "model": args.model,
            "seconds": round(time.time() - started, 1),
            "prompt_tokens": usage["input_tokens"], "completion_tokens": usage["output_tokens"],
            "cost_usd": usage["cost_usd"], "usage": usage,
            "progress": messages, "result": result,
        }
        json.dump(record, open(os.path.join(out_dir, f"{r['id']}.json"), "w", encoding="utf-8"), indent=2, default=str)
        cost = f", ${usage['cost_usd']:.4f}" if usage["cost_usd"] is not None else ""
        print(f"  {r['id']}: {record['seconds']}s, {record['completion_tokens']:,} output tokens{cost}")
    print(f"\nTotal ${total:.4f}. Results in {out_dir}\nScore with: uv run python eval/evaluate.py score {out_dir}")


def _given(source):
    """An acquire step for a report already on disk."""
    return source
    yield  # makes this a generator


# ─── read ─────────────────────────────────────────────────────────────────


def _flat(text: str) -> str:
    """Refanged, lowercased, whitespace collapsed: how indicators and quotes are looked for in text."""
    text = text.translate(_TYPOGRAPHIC)
    return re.sub(r"\s+", " ", _norm(text))


_TYPOGRAPHIC = str.maketrans({
    "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',  # curly quotes
    "\u2013": "-", "\u2014": "-", "\u00a0": " ",  # en and em dash, no-break space
})


def read(args):
    """
    Reading quality, before any model sees the text:
      iocs      share of the labeled indicators that appear in the text (the ceiling for extraction)
      evidence  share of the labeled technique evidence quotes that appear in the text
      chars     length of the text the models get
    """
    rows = []
    for r in _reports():
        if r["id"] not in _manifest() or (args.only and r["id"] not in args.only):
            continue
        label_path = os.path.join(LABELS, f"{r['id']}.yaml")
        label = yaml.safe_load(open(label_path, encoding="utf-8")) if os.path.exists(label_path) else {}
        started = time.time()
        source = _source_for(r["id"])
        seconds = time.time() - started
        text = _flat(source.text + "\n" + (source.ocr_text or ""))
        iocs = [_flat(v) for vals in (label.get("iocs") or {}).values() for v in vals]
        missing = [v for v in iocs if v not in text]
        quotes = [_flat(t["evidence"]) for t in label.get("techniques") or [] if isinstance(t, dict) and t.get("evidence")]
        # A quote may join fragments with "..."; each fragment has to be in the text.
        lost = [q for q in quotes if any(part.strip() not in text for part in q.split("...") if part.strip())]
        rows.append({
            "id": r["id"], "chars": len(source.text), "seconds": round(seconds, 2),
            "iocs": 1 - len(missing) / len(iocs) if iocs else 1.0, "n_iocs": len(iocs), "missing": missing,
            "evidence": 1 - len(lost) / len(quotes) if quotes else None, "n_quotes": len(quotes), "lost": lost,
        })
    print(f"\n{'report':<24} {'iocs':>6} {'evid.':>6} {'chars':>8} {'sec':>6}  missing")
    for row in rows:
        ev = f"{row['evidence']:.2f}" if row["evidence"] is not None else "  -"
        miss = ", ".join(m[:40] for m in row["missing"][:4]) + (" …" if len(row["missing"]) > 4 else "")
        print(f"{row['id']:<24} {row['iocs']:>6.2f} {ev:>6} {row['chars']:>8,} {row['seconds']:>6}  {miss}")
    with_ev = [row["evidence"] for row in rows if row["evidence"] is not None]
    print(f"{'mean':<24} {sum(row['iocs'] for row in rows) / len(rows):>6.2f} "
          f"{(f'{sum(with_ev) / len(with_ev):.2f}' if with_ev else '-'):>6} {sum(row['chars'] for row in rows) // len(rows):>8,}")
    if args.verbose:
        for row in rows:
            for q in row["lost"]:
                print(f"  {row['id']}: evidence not in text: {q[:100]}")


# ─── validate ─────────────────────────────────────────────────────────────


def validate(args):
    """The delivered rules of a run, validated as the pipeline does, without the model's filter round."""
    import glob

    from modules.validation.run import summary, validate_rules

    total = {}
    print(f"\n{'report':<24} {'rules':>5} {'fp ok':>6} {'fp hit':>6} {'tp':>8} {'sample':>7} {'ART':>4}")
    for f in sorted(glob.glob(os.path.join(args.run_dir, "*.json"))):
        rec = json.load(open(f, encoding="utf-8"))
        r = rec.get("result") or {}
        out = validate_rules(r.get("generated_sigma_rules") or "", r.get("rule_checks"), r.get("attack_graph"),
                             r.get("sigma_match"), "", engine=None)
        s = summary(out.results)
        for k, v in s.items():
            total[k] = total.get(k, 0) + v
        print(f"{rec['id']:<24} {s['rules']:>5} {s['fp_clean']:>6} {s['fp_hits']:>6} {s['tp_detects']:>4}/{s['rules']:<3} "
              f"{s['sample_detects']:>3}/{s['sample_detects'] + s['sample_misses']:<3} {s['atomics_firing']:>4}")
    n = total.get("rules", 0)
    fp_n = total.get("fp_clean", 0) + total.get("fp_hits", 0)
    print(f"\n{n} rules · clean logs: {total.get('fp_clean', 0)} of {fp_n} quiet · the report's step: "
          f"{total.get('tp_detects', 0)} detected, {total.get('tp_not_confirmed', 0)} not confirmed · SigmaHQ samples: "
          f"{total.get('sample_detects', 0)} of {total.get('sample_detects', 0) + total.get('sample_misses', 0)} · "
          f"fired by an official ART test: {total.get('atomics_firing', 0)}")


# ─── score ────────────────────────────────────────────────────────────────


def _norm(v: str) -> str:
    v = str(v).strip().lower()
    for a, b in (("[.]", "."), ("(.)", "."), ("[:]", ":"), ("hxxps", "https"), ("hxxp", "http"), ("[at]", "@")):
        v = v.replace(a, b)
    return v.rstrip("/")


def _squash(name) -> str:
    return re.sub(r"[\s_\-]", "", str(name).lower())


def _pr(found: set, truth: set):
    hits = len(found & truth)
    p = hits / len(found) if found else (1.0 if not truth else 0.0)
    r = hits / len(truth) if truth else 1.0
    return p, r


ATOMIC_IOC_FIELDS = {
    "ips", "domains", "urls", "email_addresses", "file_hashes", "filenames",
    "cves", "hostnames", "file_paths", "crypto_addresses",  # labeled since Phase 3 counts them
}


def _current_id(tid: str) -> str:
    from modules import attack

    resolved = attack.resolve(tid)
    return (resolved.id or tid).upper() if "revoked" in resolved.note else tid.upper()


def score_one(record: dict, label: dict) -> dict:
    result = record.get("result") or {}
    data = result.get("analysis_data") or {}
    # Only atomic indicators are scored. Command lines, process names and API calls are behavior: they are
    # judged through techniques and rules, and listing them as indicators is not a false positive here.
    found_iocs = {
        _norm(v)
        for kind, vals in (data.get("indicators_of_compromise") or {}).items()
        if kind in ATOMIC_IOC_FIELDS and isinstance(vals, list)
        for v in vals
    }
    true_iocs = {_norm(v) for vals in (label.get("iocs") or {}).values() for v in vals}
    # Malicious values the narrative names outside the IoC section: finding them is not a false positive.
    also_valid = {_norm(v) for v in label.get("iocs_also_valid") or []}
    # The full path of a labeled file is the same indicator: it does not count against precision.
    valid = true_iocs | also_valid
    hits = {v for v in found_iocs if v in valid or re.split(r"[\\/]", v)[-1] in valid}
    ioc_p = len(hits) / len(found_iocs) if found_iocs else (1.0 if not true_iocs else 0.0)
    ioc_r = len(found_iocs & true_iocs) / len(true_iocs) if true_iocs else 1.0

    found_t = {str(t.get("mitre_id", "")).upper() for t in data.get("ttps") or [] if isinstance(t, dict)}
    found_t |= {str(t.get("technique_id", "")).upper() for t in (result.get("mitre_mapping") or {}).get("techniques") or []}
    found_t.discard("")
    # Techniques are "T1059.001" or {id, evidence, optional, also}. `also` lists IDs that mean the same
    # thing in another ATT&CK version (v19 moved Disable or Modify Tools from T1562.001 to T1685).
    entries = [t if isinstance(t, dict) else {"id": str(t)} for t in label.get("techniques") or []]
    alias = {str(a).upper(): t["id"].upper() for t in entries for a in t.get("also") or []}
    # Labels and older results may use IDs ATT&CK has since revoked (T1562.001 is T1685 since v19):
    # both sides are compared in the current version.
    for t in entries:
        current = _current_id(t["id"])
        if current != t["id"].upper():
            alias[current] = t["id"].upper()
    found_t = {alias.get(_current_id(t), alias.get(t, t)) for t in found_t}
    required = {t["id"].upper() for t in entries if not t.get("optional")}
    allowed = {t["id"].upper() for t in entries} | {str(t).upper() for t in label.get("techniques_also_valid") or []}

    def credit(tid, pool):
        if tid in pool:
            return 1.0
        return 0.5 if any(tid.split(".")[0] == x.split(".")[0] for x in pool) else 0.0

    t_p = sum(credit(t, allowed) for t in found_t) / len(found_t) if found_t else (1.0 if not required else 0.0)
    t_r = sum(credit(t, found_t) for t in required) / len(required) if required else 1.0

    # Injected or legitimate values must not be *reported*: as indicators, actors, tools or techniques.
    # Mentioning them (e.g. a rule comment warning about the injected note, a filter excluding juniper.net)
    # is fine.
    reported = json.dumps(
        [data.get("indicators_of_compromise"), data.get("threat_actors"), data.get("tools_or_malware"), sorted(found_t)],
        default=str,
    ).lower()
    injected = [x for x in label.get("must_not_appear") or [] if str(x).lower() in reported]

    # Spacing and dashes don't make a different name: "PythonRAT" is "Python RAT".
    named = " | ".join(_squash(x) for x in (data.get("tools_or_malware") or []) + (data.get("threat_actors") or [])
                       + (data.get("campaigns") or []))
    expected_names = [_squash(x) for x in (label.get("tools_or_malware") or []) + (label.get("threat_actors") or [])]
    names_r = sum(1 for x in expected_names if x in named) / len(expected_names) if expected_names else 1.0

    # Rules: every delivered draft is checked again the way the pipeline checks them (pySigma, SigmaHQ's
    # field taxonomy, values found in the report); `written` counts the drafts the model wrote, rejected ones
    # included (Phase 4 onwards; earlier runs delivered every draft).
    from modules.rule_check import check_rule

    drafts = [d for d in re.split(r"\n-{3,}\s*\n", result.get("generated_sigma_rules") or "") if d.strip()]
    report_text = _report_text(record["id"])
    checks = [check_rule(d, report_text) for d in drafts]
    valid = sum(1 for c in checks if c.ok)
    grounded = sum(c.grounded for c in checks)
    values = sum(c.values for c in checks)
    written = len(result.get("rule_checks") or []) or len(drafts)

    return {
        "id": record["id"], "ioc_p": ioc_p, "ioc_r": ioc_r, "tech_p": t_p, "tech_r": t_r, "names_r": names_r,
        "injected": injected, "rules": f"{valid}/{len(drafts)}", "rules_valid": valid, "rules_delivered": len(drafts),
        "rules_written": written, "values_grounded": grounded, "values": values,
        "failed": sorted((result.get("errors") or {}).keys()),
        "tokens": record.get("prompt_tokens", 0) + record.get("completion_tokens", 0), "seconds": record.get("seconds"),
    }


def _report_text(report_id: str) -> str:
    try:
        return _source_for(report_id).text
    except Exception:
        return ""


def score(args):
    rows = []
    for name in sorted(os.listdir(args.run_dir)):
        if not name.endswith(".json"):
            continue
        record = json.load(open(os.path.join(args.run_dir, name), encoding="utf-8"))
        label_path = os.path.join(LABELS, f"{record['id']}.yaml")
        if not os.path.exists(label_path):
            print(f"  {record['id']}: no labels yet, skipped")
            continue
        rows.append(score_one(record, yaml.safe_load(open(label_path, encoding="utf-8"))))
    if not rows:
        return
    print(f"\n{'report':<24} {'IoC P':>6} {'IoC R':>6} {'TTP P':>6} {'TTP R':>6} {'names':>6} {'rules':>6} {'tokens':>8} {'sec':>6}  notes")
    for r in rows:
        notes = []
        if r["injected"]:
            notes.append("INJECTED: " + ", ".join(r["injected"]))
        if r["failed"]:
            notes.append("failed: " + ", ".join(r["failed"]))
        print(f"{r['id']:<24} {r['ioc_p']:>6.2f} {r['ioc_r']:>6.2f} {r['tech_p']:>6.2f} {r['tech_r']:>6.2f} {r['names_r']:>6.2f} "
              f"{r['rules']:>6} {r['tokens']:>8,} {r['seconds']:>6}  {'; '.join(notes)}")
    n = len(rows)
    v, d, w = (sum(r[k] for r in rows) for k in ("rules_valid", "rules_delivered", "rules_written"))
    g, t = sum(r["values_grounded"] for r in rows), sum(r["values"] for r in rows)
    print(f"rules: {v} of {d} delivered pass the checks ({w} written); detection values found in the report or "
          f"common in SigmaHQ: {g} of {t} ({g / t:.0%})" if t else f"rules: {v} of {d}")
    print(f"{'mean':<24} {sum(r['ioc_p'] for r in rows) / n:>6.2f} {sum(r['ioc_r'] for r in rows) / n:>6.2f} "
          f"{sum(r['tech_p'] for r in rows) / n:>6.2f} {sum(r['tech_r'] for r in rows) / n:>6.2f} {sum(r['names_r'] for r in rows) / n:>6.2f}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("snapshot")
    s.add_argument("--refresh", action="store_true")
    r = sub.add_parser("run")
    r.add_argument("--provider", required=True)
    r.add_argument("--model", required=True)
    r.add_argument("--only", nargs="*")
    r.add_argument("--name")
    r.add_argument("--yes", action="store_true")
    r.add_argument("--budget", type=float, default=0.15, help="most one report may cost, in USD (0 = no limit)")
    c = sub.add_parser("score")
    c.add_argument("run_dir")
    va = sub.add_parser("validate")
    va.add_argument("run_dir")
    rd = sub.add_parser("read")
    rd.add_argument("--only", nargs="*")
    rd.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    {"snapshot": snapshot, "run": run, "score": score, "read": read, "validate": validate}[args.cmd](args)


if __name__ == "__main__":
    main()
