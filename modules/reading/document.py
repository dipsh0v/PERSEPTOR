"""
A report as read: ordered blocks of text, each with its place in the full text.

Everything after reading works on `Document.text`; a block's `start`/`end` are offsets into it,
so a quote the model gives back can be found (`locate`) and shown in context. Long reports are
split along block boundaries (`chunks`) for models with small context windows.
"""

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

SEPARATOR = "\n\n"
KINDS = ("heading", "paragraph", "list", "table", "code", "quote", "figure", "outside")


@dataclass
class Block:
    kind: str  # one of KINDS; "outside" = lines with indicators found outside the article body
    text: str
    page: Optional[int] = None  # PDFs: 1-based page number
    start: int = 0
    end: int = 0


@dataclass
class Document:
    blocks: List[Block]
    source: str = ""  # the URL, or pdf://<filename>
    title: str = ""
    reader: str = ""  # how it was read, e.g. "trafilatura", "browser+trafilatura", "pdfplumber"
    images: List[str] = field(default_factory=list)  # figure URLs inside the article
    text: str = field(init=False, default="")

    def __post_init__(self):
        self.blocks = [b for b in self.blocks if b.text.strip()]
        parts, pos = [], 0
        for b in self.blocks:
            b.text = b.text.strip()
            b.start, b.end = pos, pos + len(b.text)
            parts.append(b.text)
            pos = b.end + len(SEPARATOR)
        self.text = SEPARATOR.join(parts)

    def block_at(self, offset: int) -> Optional[Block]:
        for b in self.blocks:
            if b.start <= offset < b.end:
                return b
        return None

    def locate(self, quote: str) -> Optional[Tuple[int, int]]:
        """Where `quote` is in the text, ignoring case, spacing and typographic quotes; None if absent."""
        needle = _loose(quote)
        if not needle:
            return None
        flat, index = _loose_with_index(self.text)
        i = flat.find(needle)
        if i < 0:
            return None
        return index[i], index[i + len(needle) - 1] + 1

    def chunks(self, max_chars: int) -> List[Tuple[int, int]]:
        """(start, end) spans of at most max_chars that cut only between blocks (or inside one too long to fit)."""
        spans: List[Tuple[int, int]] = []
        start = end = None
        for b in self.blocks:
            if b.end - b.start > max_chars:  # a single huge block: cut it at line breaks
                if start is not None:
                    spans.append((start, end))
                    start = None
                spans.extend(_cut(self.text, b.start, b.end, max_chars))
                continue
            if start is None:
                start, end = b.start, b.end
            elif b.end - start <= max_chars:
                end = b.end
            else:
                spans.append((start, end))
                start, end = b.start, b.end
        if start is not None:
            spans.append((start, end))
        return spans


_TYPOGRAPHIC = str.maketrans({"‘": "'", "’": "'", "“": '"', "”": '"', " ": " "})


def _loose(s: str) -> str:
    return re.sub(r"\s+", " ", s.translate(_TYPOGRAPHIC)).strip().lower()


def _loose_with_index(s: str) -> Tuple[str, List[int]]:
    """`_loose(s)` and, for each of its characters, the offset it came from in `s`."""
    out, index, space = [], [], False
    for i, ch in enumerate(s.translate(_TYPOGRAPHIC)):
        if ch.isspace():
            if not space and out:
                out.append(" ")
                index.append(i)
            space = True
            continue
        space = False
        out.append(ch.lower())
        index.append(i)
    return "".join(out), index


def _cut(text: str, start: int, end: int, max_chars: int) -> List[Tuple[int, int]]:
    spans = []
    while end - start > max_chars:
        cut = text.rfind("\n", start, start + max_chars)
        if cut <= start:
            cut = start + max_chars
        spans.append((start, cut))
        start = cut
    spans.append((start, end))
    return spans
