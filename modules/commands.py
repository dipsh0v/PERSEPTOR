"""
Command lines found by pattern: every line of a code block, and every line, table cell or
sentence fragment that starts with a program an attacker would run, with where it is in the text.

    found = find_commands(document)

Like indicators (modules/indicators.py), finding is deterministic and deciding is not: reports also
print the vendor's own hunting queries and detection scripts, and example commands. The model gives
each candidate a role and attaches the attacker's to the step they belong to (modules/graph.py).
Measured on the eval set before this existed, the model alone carried 17% of the reports' command
lines into the attack graph.
"""

import re
from dataclasses import dataclass
from typing import List

from modules.reading import Document

MAX_COMMANDS = 150
MAX_CHARS = 600

PROGRAMS = (
    "cmd|powershell|pwsh|schtasks|reg|net|net1|wmic|rundll32|regsvr32|mshta|curl|wget|bash|sh|zsh|python3?|py|nltest|"
    "vssadmin|certutil|bitsadmin|msiexec|sc|whoami|ipconfig|systeminfo|tasklist|taskkill|psexec(?:64)?|paexec|adfind|"
    "rclone|chmod|crontab|launchctl|osascript|nohup|wevtutil|bcdedit|wbadmin|icacls|attrib|netsh|nslookup|quser|"
    "dsquery|ntdsutil|esentutl|procdump(?:64)?|mimikatz|cscript|wscript|xcopy|robocopy|expand|tar|7za?|7zr|sudo|"
    "systemctl|insmod|modprobe|base64|xattr|spctl|openssl|nc|ncat|socat|ssh|scp|dscl|"
    "plink|anydesk|screenconnect|rustdesk|net\\.exe|ping|arp|route|fsutil|diskshadow|cipher|takeown|"
    "invoke-webrequest|iwr|invoke-expression|iex|start-process|new-object|set-mppreference|add-mppreference|"
    "set-itemproperty|new-itemproperty|get-wmiobject|get-ciminstance|invoke-wmimethod|copy-item|remove-item|"
    "compress-archive|expand-archive|add-type|start-bitstransfer"
)
_START = re.compile(rf"^\s*(?:[\w:\\/.\-\"~$%]*[\\/])?\"?(?:{PROGRAMS})(?:\.exe)?\"?(?=\s+\S)", re.IGNORECASE)
# Inside a sentence: "ran mshta.exe hxxp://…" — up to the end of the sentence, a closing quote or bracket.
_INLINE = re.compile(
    rf"(?<![\w\-./\\])(?:[\w:\\.\-]*\\)?(?:{PROGRAMS})(?:\.exe)?\s+(?:-|/|\"|'|[A-Za-z]:\\|hxxp|http|\\\\|\w+[=:])[^\n]{{2,300}}?"
    rf"(?=(?:[.;,]\s+[A-Z])|[\u201d\"'`)\]]\s|$|\n)",
    re.IGNORECASE,
)
_COMMENT = re.compile(r"^\s*(?:#|//|rem\s|::|--|;)", re.IGNORECASE)
# Query languages vendors print for hunting; the model judges them, but these are never attacker commands.
_QUERY = re.compile(r"^\s*(?:\||let\s|where\s|project\s|summarize\s|DeviceProcessEvents|SecurityEvent|index=|sourcetype=|SELECT\s)", re.IGNORECASE)


@dataclass
class CommandCandidate:
    id: str  # C1, C2, … in text order
    text: str  # exactly as in the report
    start: int
    end: int
    source: str  # code, table, line, inline
    role: str = "unclassified"  # attacker, defender, example, unclear: from the model
    step: int = 0  # the step it was attached to (1-based), 0 when none


def find_commands(doc: Document) -> List[CommandCandidate]:
    found: List[CommandCandidate] = []
    seen = set()

    def add(text: str, start: int, source: str):
        text = text.strip().rstrip(".,;")
        key = " ".join(text.lower().split())
        if len(text) < 6 or len(text) > MAX_CHARS or key in seen or _COMMENT.match(text) or _QUERY.match(text):
            return
        seen.add(key)
        found.append(CommandCandidate(id="", text=text, start=start, end=start + len(text), source=source))

    for b in doc.blocks:
        pos = b.start
        for line in b.text.split("\n"):
            if b.kind == "code":
                add(line, pos + len(line) - len(line.lstrip()), "code")
            elif b.kind == "table":
                offset = 0
                for cell in line.split(" | "):
                    if _START.match(cell):
                        add(cell, pos + offset + len(cell) - len(cell.lstrip()), "table")
                    offset += len(cell) + 3
            elif _START.match(line):
                add(line, pos + len(line) - len(line.lstrip()), "line")
            else:
                for m in _INLINE.finditer(line):
                    add(m.group(), pos + m.start(), "inline")
            pos += len(line) + 1

    found.sort(key=lambda c: c.start)
    found = found[:MAX_COMMANDS]
    for n, c in enumerate(found, start=1):
        c.id = f"C{n}"
    return found
