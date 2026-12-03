"""
Indicator text helpers shared by reading and extraction.

Reports write indicators defanged so they cannot be clicked: example[.]com, hxxps://, 1.2.3[.]4,
user[at]example.com. `refang` turns those back into the values a SIEM would match.
"""

import re

_DOT = re.compile(r"\s?(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\[\s\.\s\])\s?", re.IGNORECASE)
_AT = re.compile(r"\s?(?:\[at\]|\(at\)|\[@\])\s?", re.IGNORECASE)
_SCHEME = re.compile(r"\bh(?:xx|\*\*|XX)p(s?)(?:\[:\]|:)?//", re.IGNORECASE)
_COLON = re.compile(r"\[:\]")


def refang(text: str) -> str:
    text = _SCHEME.sub(lambda m: f"http{m.group(1).lower()}://", text)
    text = _DOT.sub(".", text)
    text = _AT.sub("@", text)
    return _COLON.sub(":", text)
