"""
Indicators found by pattern, not by a model: every hash, IP, URL, domain, e-mail, CVE, file name
and registry key the text contains, refanged, with where it is in the text.

    found = find_indicators(document.text, source_url)

Finding is deterministic and complete; deciding is not. A report also names the publisher's own
site, the legitimate installer next to the trojanized one, the researcher's sandbox. Those calls
need the context, so the model labels each candidate's role (see modules/llm/schemas.py) and only
malicious and attacker-used ones are reported. What is clearly never an indicator (internal
addresses, the publisher's domain, reference sites) is dropped here.

Reports write indicators defanged so they cannot be clicked: example[.]com, hxxps://, 1.2.3[.]4,
user[at]example.com. `refang` turns those back into the values a SIEM would match.
"""

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlparse

# ─── refang ───────────────────────────────────────────────────────────────

_DOT = re.compile(r"\s?(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\[\s\.\s\])\s?", re.IGNORECASE)
_AT = re.compile(r"\s?(?:\[at\]|\(at\)|\[@\])\s?", re.IGNORECASE)
_SCHEME = re.compile(r"\bh(?:xx|\*\*|XX)p(s?)(?:\[:\]|:)?//", re.IGNORECASE)
_COLON = re.compile(r"\[:\]")


def refang(text: str) -> str:
    text = _SCHEME.sub(lambda m: f"http{m.group(1).lower()}://", text)
    text = _DOT.sub(".", text)
    text = _AT.sub("@", text)
    return _COLON.sub(":", text)


# ─── patterns ─────────────────────────────────────────────────────────────

EXTENSIONS = (
    "exe|dll|sys|scr|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|lnk|iso|img|vhdx?|zip|rar|7z|gz|tgz|tar|msi|msix|appx|jar|"
    "py|pyc|sh|elf|so|ko|dylib|dmg|pkg|docm|docx?|xlsm|xlsx?|pptm|pptx?|rtf|one|chm|cpl|ocx|bin|dat|tmp|aspx?|jsp|php|"
    "apk|cab|ini|cfg|conf|xll|wll|scpt|plist|txt|log|asd|o"
)
_SEP = r"(?:\.|\[\.\]|\(\.\)|\{\.\}|\[dot\])"  # a dot, plain or defanged
_LABEL = r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?"
_HEX = r"[0-9a-f]"

PATTERNS = {
    "url": re.compile(r"\b(?:https?|hxxps?)(?:\[:\]|:)//[^\s<>\"'`|]+", re.IGNORECASE),
    "email": re.compile(rf"\b[a-z0-9._%+\-]+(?:@|\[at\]|\(at\)|\[@\]){_LABEL}(?:{_SEP}{_LABEL})+", re.IGNORECASE),
    "ip": re.compile(rf"(?<![\d.\w])(?:\d{{1,3}}{_SEP}){{3}}\d{{1,3}}(?!\.?\d)(?::\d{{1,5}})?"),
    "sha256": re.compile(rf"(?<!{_HEX}){_HEX}{{64}}(?!{_HEX})", re.IGNORECASE),
    "sha1": re.compile(rf"(?<!{_HEX}){_HEX}{{40}}(?!{_HEX})", re.IGNORECASE),
    "md5": re.compile(rf"(?<!{_HEX}){_HEX}{{32}}(?!{_HEX})", re.IGNORECASE),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE),
    "registry_key": re.compile(r"\b(?:HKLM|HKCU|HKU|HKCR|HKCC|HKEY_[A-Z_]+)\\[^\s\"'<>|,;]+", re.IGNORECASE),
    "eth_address": re.compile(r"(?<![0-9a-z])0x[0-9a-f]{40}(?![0-9a-f])", re.IGNORECASE),
    "hostname": re.compile(r"\b(?:WIN|DESKTOP|LAPTOP|SRV|SERVER)-[A-Z0-9]{5,15}\b"),
    "file_path": re.compile(r"(?<![\w:/.\-])/(?:[\w.\-]+/)+[\w.\-]+(?![\w/])"),
    "filename": re.compile(
        r"(?<![\w.\-])[\w\-!$~]+(?:\.[\w\-!$~]+)*(?:\.|\[\.\])(?:" + EXTENSIONS + r")(?![\w\-])",
        re.IGNORECASE,
    ),
    "domain": re.compile(rf"(?<![\w@.\-/\\]){_LABEL}(?:{_SEP}{_LABEL})+(?![\w\-]|\.\w)", re.IGNORECASE),
}

# File extensions that are also top-level domains: "invoice.zip" is a file unless written defanged.
_FILE_TLDS = {"zip", "mov", "sh", "py", "rs", "pl", "js", "bat", "exe", "dll", "doc", "pdf", "lnk", "iso", "bin", "dat", "tmp", "one", "ps1"}
# Top-level domains seen in reports. Two-letter country codes are accepted by shape.
_TLDS = set(
    "com net org info biz io co me ru cn top xyz online site shop app dev cloud pro live tech store fun icu club "
    "work space website link click buzz cyou rest bar vip life today world news email support services digital "
    "host network systems solutions tools zone media agency group center company page best plus mobi name asia "
    "onion bit gov edu mil int ac cc tv ws su ly la to im lol sbs cfd beauty hair skin quest monster autos boats "
    "homes yachts bond lat run red blue pink help win bid trade date review loan men cam ink wiki social cloudns "
    "duckdns ngrok workers pages dynu ddns hopto zapto serveo".split()
)
_INTERNAL = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
)]
# Sites a report links to as references; they are never the attacker's.
REFERENCE_DOMAINS = {
    "attack.mitre.org", "mitre.org", "cve.org", "cve.mitre.org", "nvd.nist.gov", "nist.gov", "cisa.gov",
    "virustotal.com", "any.run", "app.any.run", "hybrid-analysis.com", "urlscan.io", "abuse.ch", "bazaar.abuse.ch",
    "twitter.com", "x.com", "linkedin.com", "facebook.com", "youtube.com", "w3.org", "schema.org", "creativecommons.org",
    "googletagmanager.com", "google-analytics.com", "doubleclick.net", "gravatar.com", "wp.com", "wordpress.org",
}


@dataclass
class Indicator:
    id: str  # I1, I2, … in text order
    kind: str  # a key of RESULT_FIELDS
    value: str  # refanged; lower-cased where case does not matter
    raw: str  # as written in the report
    start: int
    end: int
    defanged: bool = False
    role: str = "unclassified"  # set from the model's labels
    note: str = ""
    mentions: List[int] = field(default_factory=list)  # offsets of every occurrence


def _registrable(host: str) -> str:
    """Approximate registrable domain: the last two labels (three under a two-letter second level like co.uk)."""
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "net", "org", "gov", "ac", "edu"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _clean_url(raw: str) -> str:
    # Sentence punctuation and closing brackets are not part of the URL.
    while raw and raw[-1] in ".,;:!?)]}'\"":
        if raw[-1] in ")]}" and raw.count({")": "(", "]": "[", "}": "{"}[raw[-1]]) >= raw.count(raw[-1]):
            break
        raw = raw[:-1]
    return raw


def _ok_ip(value: str, text: str, start: int) -> bool:
    try:
        ip = ipaddress.ip_address(value.split(":")[0])
    except ValueError:
        return False
    if any(ip in n for n in _INTERNAL):
        return False
    before = text[max(0, start - 12):start].lower()
    return not re.search(r"(?:version|ver\.?|v)\s*$", before)  # 12.85.0.0 after "version" is not an address


def _ok_domain(value: str, defanged: bool, publisher: str) -> bool:
    labels = value.split(".")
    tld = labels[-1]
    if tld.isdigit() or len(labels) < 2:
        return False
    if not defanged:
        if tld in _FILE_TLDS:
            return False
        if tld not in _TLDS and not (len(tld) == 2 and tld.isalpha()):
            return False
    reg = _registrable(value)
    return not (publisher and reg == publisher) and value not in REFERENCE_DOMAINS and reg not in REFERENCE_DOMAINS


def _ok_hash(value: str) -> bool:
    return not value.isdigit() and len(set(value)) > 4  # long digit runs and 000…0 placeholders are not hashes


def find_indicators(text: str, source_url: str = "") -> List[Indicator]:
    """Every indicator in `text`, deduplicated by value, ordered by first appearance."""
    publisher = _registrable(urlparse(source_url).hostname or "") if source_url.startswith("http") else ""
    spans: List[tuple] = []  # (start, end, kind, raw)
    taken: List[tuple] = []  # spans already claimed by URLs and e-mails

    def overlaps(s: int, e: int) -> bool:
        return any(s < te and ts < e for ts, te in taken)

    for kind in ("url", "email"):
        for m in PATTERNS[kind].finditer(text):
            raw = _clean_url(m.group()) if kind == "url" else m.group()
            spans.append((m.start(), m.start() + len(raw), kind, raw))
            taken.append((m.start(), m.start() + len(raw)))
    for kind in ("registry_key", "eth_address", "sha256", "sha1", "md5", "cve", "hostname", "ip", "file_path", "filename", "domain"):
        for m in PATTERNS[kind].finditer(text):
            if kind in ("domain", "filename", "ip", "file_path", "sha1", "md5") and overlaps(m.start(), m.end()):
                continue
            if kind == "file_path" and (m.group().count("/") < 2 or "*" in m.group()):
                continue
            spans.append((m.start(), m.end(), kind, m.group()))
            if kind in ("registry_key", "eth_address", "sha256", "sha1", "md5", "ip", "file_path", "filename"):
                taken.append((m.start(), m.end()))

    # Hosts inside URLs and e-mails are indicators too (a domain list and a URL list are both useful).
    for s, e, kind, raw in list(spans):
        if kind in ("url", "email"):
            host = urlparse(refang(raw)).hostname if kind == "url" else refang(raw).split("@")[-1]
            if host:
                spans.append((s, e, "ip" if re.fullmatch(r"[\d.]+", host) else "domain", host))
            if kind == "url":
                name = urlparse(refang(raw)).path.rsplit("/", 1)[-1]
                if PATTERNS["filename"].fullmatch(name):
                    spans.append((s, e, "filename", name))

    found: Dict[tuple, Indicator] = {}
    for s, e, kind, raw in sorted(spans):
        defanged = refang(raw) != raw
        value = refang(raw).strip()
        if kind in ("domain", "email", "md5", "sha1", "sha256", "cve", "eth_address"):
            value = value.lower()
        if kind == "cve":
            value = value.upper()
        if kind == "domain":
            value = value.strip(".")
            if not _ok_domain(value, defanged, publisher):
                continue
        elif kind == "url":
            host = (urlparse(value).hostname or "").lower()
            if not host or (publisher and _registrable(host) == publisher) or _registrable(host) in REFERENCE_DOMAINS:
                continue
        elif kind == "ip" and not _ok_ip(value, text, s):
            continue
        elif kind in ("md5", "sha1", "sha256") and not _ok_hash(value):
            continue
        key = (kind, value.lower())
        if key in found:
            found[key].mentions.append(s)
            continue
        found[key] = Indicator(id="", kind=kind, value=value, raw=raw, start=s, end=e, defanged=defanged, mentions=[s])

    out = sorted(found.values(), key=lambda i: i.start)
    for n, ind in enumerate(out, start=1):
        ind.id = f"I{n}"
    return out


# Where each kind goes in the result's indicators_of_compromise.
RESULT_FIELDS = {
    "ip": "ips", "domain": "domains", "url": "urls", "email": "email_addresses", "md5": "file_hashes",
    "sha1": "file_hashes", "sha256": "file_hashes", "filename": "filenames", "registry_key": "registry_keys", "cve": "cves",
    "file_path": "file_paths", "hostname": "hostnames", "eth_address": "crypto_addresses",
}
REPORTED_ROLES = ("malicious", "attacker_used")
HASH_KINDS = ("md5", "sha1", "sha256")
# Windows binaries an attacker runs but does not bring: their use is behavior (in the steps), not an indicator.
SYSTEM_BINARIES = set(
    "cmd.exe powershell.exe pwsh.exe mshta.exe rundll32.exe regsvr32.exe wscript.exe cscript.exe msiexec.exe "
    "schtasks.exe at.exe certutil.exe bitsadmin.exe wmic.exe net.exe net1.exe nltest.exe whoami.exe systeminfo.exe "
    "reg.exe sc.exe tasklist.exe taskkill.exe ipconfig.exe netstat.exe nslookup.exe ping.exe arp.exe route.exe "
    "explorer.exe svchost.exe lsass.exe conhost.exe curl.exe tar.exe expand.exe extrac32.exe findstr.exe "
    "forfiles.exe hh.exe installutil.exe msbuild.exe odbcconf.exe regasm.exe regsvcs.exe cmstp.exe mavinject.exe "
    "msdt.exe esentutl.exe ntdsutil.exe vssadmin.exe wevtutil.exe bcdedit.exe wbadmin.exe icacls.exe attrib.exe "
    "takeown.exe netsh.exe dism.exe diskshadow.exe dsquery.exe quser.exe query.exe qwinsta.exe mstsc.exe "
    "notepad.exe winword.exe excel.exe outlook.exe chrome.exe msedge.exe firefox.exe iexplore.exe "
    "comsvcs.dll shell32.dll kernel32.dll ntdll.dll advpack.dll ieadvpack.dll url.dll zipfldr.dll".split()
)


def grouped(indicators: List[Indicator], roles=REPORTED_ROLES) -> Dict[str, List[str]]:
    """The reported indicators as {field: [values]} for the result."""
    out: Dict[str, List[str]] = {f: [] for f in dict.fromkeys(RESULT_FIELDS.values())}
    for ind in indicators:
        if ind.role not in roles:
            continue
        if ind.role == "attacker_used" and ind.kind == "filename" and ind.value.lower() in SYSTEM_BINARIES:
            continue
        out[RESULT_FIELDS[ind.kind]].append(ind.value)
    return out


def by_id(indicators: List[Indicator]) -> Dict[str, Indicator]:
    return {i.id: i for i in indicators}


def get(indicators: List[Indicator], kind: str, value: str) -> Optional[Indicator]:
    return next((i for i in indicators if i.kind == kind and i.value.lower() == value.lower()), None)


def watchlist_csv(indicators: List[dict]) -> str:
    """The reported indicators as CSV to load into a SIEM lookup or watchlist: type, value, role, note."""
    import csv
    import io

    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["type", "value", "role", "note"])
    for i in indicators:
        if i.get("role") not in REPORTED_ROLES:
            continue
        if i.get("role") == "attacker_used" and i.get("kind") == "filename" and str(i.get("value", "")).lower() in SYSTEM_BINARIES:
            continue
        w.writerow([RESULT_FIELDS.get(i.get("kind"), i.get("kind")), i.get("value", ""), i.get("role", ""), i.get("note", "")])
    return out.getvalue()
