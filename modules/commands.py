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


# ─── what a command shows ─────────────────────────────────────────────────

# Techniques a command line shows by itself. The command is a verified quote from the report, so a
# step that ran it shows these techniques whether or not the model listed them. Old IDs are fine:
# they are resolved against ATT&CK v20 when used.
COMMAND_TECHNIQUES = [
    (r"\b(?:powershell|pwsh)(?:\.exe)?\b|\b(?:iex|invoke-expression)\b", "T1059.001"),
    (r"\bcmd(?:\.exe)?\s+/[ckq]\b", "T1059.003"),
    (r"\b(?:ba|z)?sh\s+-c\b", "T1059.004"),
    (r"\bosascript\b", "T1059.002"),
    (r"\bpython3?(?:\.exe)?\s", "T1059.006"),
    (r"\bwmic(?:\.exe)?\b", "T1047"),
    (r"\bschtasks(?:\.exe)?\b", "T1053.005"),
    (r"\bcrontab\b", "T1053.003"),
    (r"\brundll32(?:\.exe)?\b", "T1218.011"),
    (r"\bregsvr32(?:\.exe)?\b", "T1218.010"),
    (r"\bmshta(?:\.exe)?\b", "T1218.005"),
    (r"\bmsiexec(?:\.exe)?\b.*(?:/i|/q|https?://)", "T1218.007"),
    (r"\bcertutil(?:\.exe)?\b.*-urlcache|\b(?:curl|wget)(?:\.exe)?\s|\b(?:invoke-webrequest|iwr|start-bitstransfer)\b", "T1105"),
    (r"\bcertutil(?:\.exe)?\b.*-decode|\bbase64\s+(?:-d|--decode)\b", "T1140"),
    (r"\bbitsadmin(?:\.exe)?\b", "T1197"),
    (r"\breg(?:\.exe)?\s+add\b.*\\(?:Run|RunOnce)\b", "T1547.001"),
    (r"\breg(?:\.exe)?\s+add\b|\b(?:set|new)-itemproperty\b", "T1112"),
    (r"\breg(?:\.exe)?\s+query\b", "T1012"),
    (r"\bvssadmin(?:\.exe)?\b.*\bdelete\b|shadowcopy\b.*\bdelete\b|win32_shadowcopy.*remove|\bwbadmin(?:\.exe)?\b.*\bdelete\b|bcdedit.*recoveryenabled\s+no", "T1490"),
    (r"\bntdsutil\b|\bwbadmin(?:\.exe)?\b.*ntds\.dit", "T1003.003"),
    (r"comsvcs(?:\.dll)?.*(?:minidump|#\+?0*\^?2\^?4)|\bsekurlsa::|\bprocdump(?:64)?(?:\.exe)?\b.*lsass", "T1003.001"),
    (r"\bnet1?(?:\.exe)?\s+user\b.*\s/add\b.*\s/do(?:m|main)\b", "T1136.002"),
    (r"\bnet1?(?:\.exe)?\s+user\b(?!.*\s/do(?:m|main)\b).*\s/add\b", "T1136.001"),
    (r"\bnet1?(?:\.exe)?\s+group\b.*\s/do(?:m|main)\b", "T1069.002"),
    (r"\bnet1?(?:\.exe)?\s+localgroup\b", "T1069.001"),
    (r"\bnet1?(?:\.exe)?\s+user\b(?!.*\s/(?:add|delete|active)\b).*\s/do(?:m|main)\b", "T1087.002"),
    (r"\bnet1?(?:\.exe)?\s+user\b.*\s/active:yes\b", "T1098"),
    (r"\bnltest(?:\.exe)?\b.*(?:domain_trusts|dclist|dsgetdc)", "T1482"),
    (r"\badfind(?:\.exe)?\b", "T1087.002"),
    (r"\bwhoami(?:\.exe)?\b|\bquser(?:\.exe)?\b|\bquery\s+user\b", "T1033"),
    (r"\bsysteminfo(?:\.exe)?\b", "T1082"),
    (r"\btasklist(?:\.exe)?\b|\bget-process\b", "T1057"),
    (r"\bipconfig(?:\.exe)?\b|\broute\s+print\b", "T1016"),
    (r"\bnetstat(?:\.exe)?\b", "T1049"),
    (r"\bping(?:\.exe)?\s|\bnet1?(?:\.exe)?\s+view\b", "T1018"),
    (r"\b(?:psexec|paexec)(?:64)?(?:\.exe)?\b", "T1569.002"),
    (r"\bsc(?:\.exe)?\s+(?:\\\\\S+\s+)?(?:create|config)\b|\bnew-service\b", "T1543.003"),
    (r"\bwevtutil(?:\.exe)?\s+cl\b|\bclear-eventlog\b", "T1070.001"),
    (r"\b(?:set|add)-mppreference\b", "T1562.001"),
    (r"\bnetsh(?:\.exe)?\b.*\b(?:firewall|advfirewall)\b.*\b(?:off|disable|delete)\b", "T1562.004"),
    (r"(?:^|\s)-(?:e|ec|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", "T1027.010"),
    (r"\bchmod\s+\+x\b", "T1222.002"),
    (r"\blaunchctl\s+(?:load|bootstrap)\b", "T1543.001"),
    (r"\bsystemctl\s+(?:enable|start)\b", "T1543.002"),
    (r"\b(?:insmod|modprobe)\b", "T1547.006"),
    (r"\bxattr\s+-(?:c|d|r)\b", "T1553.001"),
    (r"\battrib(?:\.exe)?\s+\+h\b", "T1564.001"),
]
_COMMAND_TECHNIQUES = [(re.compile(p, re.IGNORECASE), t) for p, t in COMMAND_TECHNIQUES]


def implied_techniques(command: str) -> List[str]:
    """ATT&CK IDs (current in v20) that the command line shows by itself."""
    from modules import attack

    out = []
    for pattern, tid in _COMMAND_TECHNIQUES:
        if pattern.search(command):
            current = attack.resolve(tid).id
            if current and current not in out:
                out.append(current)
    return out
