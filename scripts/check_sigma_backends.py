#!/usr/bin/env python3
"""
Which pySigma backends can convert PERSEPTOR's rules today?

Converts a sample of SigmaHQ rules (one per common log source) with every installed backend
and prints a pass/fail table. Run it in a throwaway environment, for example:

    uv run --no-project --python 3.13 --with pysigma-backend-splunk \
        --with pysigma-backend-elasticsearch --with pysigma-backend-kusto \
        --with pysigma-backend-sqlite python scripts/check_sigma_backends.py

Result on 2 December 2026 (pySigma 1.5.1; the Elastic and Kusto backends do not accept pySigma 2.x yet):
    Splunk 5/5 · Elastic Lucene, ES|QL, EQL 5/5 each · SQLite 5/5
    Kusto (Sentinel/Defender) 4/5: dns_query has no Defender table mapping
    QRadar AQL: needs pySigma 0.11 and a `regex` build with no Python 3.13 wheel; on 3.12 it
    converts 3/5 and crashes on CIDR values. It needs porting before PERSEPTOR can use it.
"""

import importlib
import importlib.metadata as md
import os
import sys
import traceback

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ROOT, "Global_Sigma_Rules", "rules", "windows")

# One well-known rule per log source PERSEPTOR writes.
SAMPLES = {
    "process_creation": "process_creation/proc_creation_win_mshta_http.yml",
    "network_connection": "network_connection/net_connection_win_rundll32_net_connections.yml",
    "dns_query": "dns_query/dns_query_win_mega_nz.yml",
    "registry_set": "registry/registry_set/registry_set_asep_reg_keys_modification_currentversion.yml",
    "file_event": "file/file_event/file_event_win_csharp_compile_artefact.yml",
}

# (label, module, backend class, output format, pipelines to apply)
BACKENDS = [
    ("Splunk SPL", "sigma.backends.splunk", "SplunkBackend", "default", ["splunk_windows"]),
    ("Elastic Lucene", "sigma.backends.elasticsearch", "LuceneBackend", "default", ["ecs_windows"]),
    ("Elastic ES|QL", "sigma.backends.elasticsearch", "ESQLBackend", "default", ["ecs_windows"]),
    ("Elastic EQL", "sigma.backends.elasticsearch", "EqlBackend", "default", ["ecs_windows"]),
    ("Sentinel / Defender KQL", "sigma.backends.kusto", "KustoBackend", "default", ["microsoft_xdr"]),
    ("QRadar AQL", "sigma.backends.QRadarAQL", "QRadarAQLBackend", "default", ["qradar_fields"]),
    ("SQLite (validation)", "sigma.backends.sqlite", "sqliteBackend", "default", []),
]


def _pipeline(name):
    from sigma.plugins import InstalledSigmaPlugins

    plugins = InstalledSigmaPlugins.autodiscover()
    factory = plugins.pipelines.get(name)
    return factory() if factory else None


def main():
    from sigma.collection import SigmaCollection

    print(f"pySigma {md.version('pysigma')}  Python {sys.version.split()[0]}\n")
    # Paths only: pipelines rewrite rule objects in place, so every conversion loads its own copy.
    rules = {}
    for source, rel in SAMPLES.items():
        path = os.path.join(CORPUS, rel)
        if not os.path.exists(path):
            print(f"  missing sample for {source}: {rel}")
            continue
        rules[source] = path

    for label, module, cls, fmt, pipelines in BACKENDS:
        try:
            mod = importlib.import_module(module)
            backend_cls = getattr(mod, cls)
        except Exception as e:
            print(f"{label:<26} NOT INSTALLED  ({type(e).__name__}: {str(e)[:90]})")
            continue
        pipeline = None
        missing = []
        for name in pipelines:
            p = _pipeline(name)
            if p is None:
                missing.append(name)
            else:
                pipeline = p if pipeline is None else pipeline + p
        results = []
        for source, path in rules.items():
            try:
                pipeline = None
                for name in pipelines:
                    p = _pipeline(name)
                    if p is not None:
                        pipeline = p if pipeline is None else pipeline + p
                backend = backend_cls(processing_pipeline=pipeline)
                out = backend.convert(SigmaCollection.load_ruleset([path]), fmt)
                results.append((source, "ok", str(out[0])[:110].replace("\n", " ") if out else ""))
            except Exception as e:
                results.append((source, "FAIL", f"{type(e).__name__}: {str(e)[:110]}"))
        passed = sum(1 for _, s, _ in results if s == "ok")
        note = f"  (pipelines not found: {', '.join(missing)})" if missing else ""
        print(f"{label:<26} {passed}/{len(results)} converted{note}")
        for source, status, detail in results:
            print(f"    {status:<4} {source:<20} {detail}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        sys.exit(1)
