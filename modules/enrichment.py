"""
Looking an indicator up outside this machine: VirusTotal, AlienVault OTX and abuse.ch ThreatFox.

Off unless the user sets a key for a service (.env: VT_API_KEY, OTX_API_KEY, THREATFOX_AUTH_KEY) and
allows lookups for the run. Only public indicators are sent: private and reserved IP addresses, and
names that do not look like internet domains, are refused before anything leaves.

    lookup("185.220.101.4")   # {"value", "kind", "sent_to": [...], "results": {"virustotal": {...}, ...}}
"""

import base64
import ipaddress
import os
import re
from typing import Dict, List

import requests

from modules.indicators import refang
from modules.logging_config import get_logger

logger = get_logger("enrichment")

TIMEOUT_S = 15
KEYS = {"virustotal": "VT_API_KEY", "otx": "OTX_API_KEY", "threatfox": "THREATFOX_AUTH_KEY"}
_HASH = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$", re.I)
_DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
_cache: Dict[str, dict] = {}


class NotSent(ValueError):
    """The value is not a public indicator, or no service is configured; nothing left the machine."""


def configured() -> List[str]:
    return [name for name, env in KEYS.items() if os.environ.get(env, "").strip()]


def kind_of(value: str) -> str:
    v = refang(value.strip()).strip()
    if _HASH.match(v):
        return "hash"
    if v.lower().startswith(("http://", "https://")):
        return "url"
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return "domain" if _DOMAIN.match(v) else ""
    if not ip.is_global:
        raise NotSent(f"{v} is a private or reserved address; it is not sent anywhere")
    return "ip"


def lookup(value: str) -> dict:
    services = configured()
    if not services:
        raise NotSent("No lookup service has a key (VT_API_KEY, OTX_API_KEY or THREATFOX_AUTH_KEY in .env)")
    v = refang(value.strip()).strip()
    kind = kind_of(v)
    if not kind:
        raise NotSent(f"{value!r} is not an IP address, domain, URL or file hash")
    if v.lower() in _cache:
        return _cache[v.lower()]
    results, sent = {}, []
    for name in services:
        try:
            results[name] = _SERVICES[name](v, kind, os.environ[KEYS[name]].strip())
            sent.append(name)
        except requests.RequestException as e:
            results[name] = {"error": f"request failed: {type(e).__name__}"}
            sent.append(name)  # the request went out even if the answer did not come back
        except _Skip as e:
            results[name] = {"skipped": str(e)}
    logger.info(f"Enrichment: {kind} sent to {', '.join(sent) or 'nothing'}")
    out = {"value": v, "kind": kind, "sent_to": sent, "results": results}
    _cache[v.lower()] = out
    return out


class _Skip(Exception):
    """This service does not look up this kind of indicator."""


def _virustotal(v: str, kind: str, key: str) -> dict:
    path = {"hash": f"files/{v}", "ip": f"ip_addresses/{v}", "domain": f"domains/{v}",
            "url": "urls/" + base64.urlsafe_b64encode(v.encode()).decode().rstrip("=")}[kind]
    r = requests.get(f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": key}, timeout=TIMEOUT_S)
    if r.status_code == 404:
        return {"found": False}
    r.raise_for_status()
    a = (r.json().get("data") or {}).get("attributes") or {}
    out = {"found": True, "detections": a.get("last_analysis_stats"), "reputation": a.get("reputation"),
           "tags": (a.get("tags") or [])[:8]}
    if kind == "hash":
        out.update(name=a.get("meaningful_name"), type=a.get("type_description"),
                   threat_label=(a.get("popular_threat_classification") or {}).get("suggested_threat_label"))
    if kind == "ip":
        out.update(asn_owner=a.get("as_owner"), country=a.get("country"))
    return out


def _otx(v: str, kind: str, key: str) -> dict:
    section = {"hash": "file", "url": "url", "domain": "domain",
               "ip": "IPv6" if ":" in v else "IPv4"}[kind]
    r = requests.get(f"https://otx.alienvault.com/api/v1/indicators/{section}/{v}/general",
                     headers={"X-OTX-API-KEY": key}, timeout=TIMEOUT_S)
    if r.status_code == 404:
        return {"found": False}
    r.raise_for_status()
    pulses = (r.json().get("pulse_info") or {})
    return {"found": bool(pulses.get("count")), "pulses": pulses.get("count", 0),
            "pulse_names": [p.get("name") for p in (pulses.get("pulses") or [])[:5]]}


def _threatfox(v: str, kind: str, key: str) -> dict:
    body = {"query": "search_hash", "hash": v} if kind == "hash" else {"query": "search_ioc", "search_term": v}
    r = requests.post("https://threatfox-api.abuse.ch/api/v1/", json=body, headers={"Auth-Key": key}, timeout=TIMEOUT_S)
    r.raise_for_status()
    j = r.json()
    data = j.get("data") if j.get("query_status") == "ok" and isinstance(j.get("data"), list) else []
    return {"found": bool(data), "matches": [
        {"malware": d.get("malware_printable"), "threat_type": d.get("threat_type"),
         "confidence": d.get("confidence_level"), "first_seen": d.get("first_seen")}
        for d in data[:5]
    ]}


_SERVICES = {"virustotal": _virustotal, "otx": _otx, "threatfox": _threatfox}
