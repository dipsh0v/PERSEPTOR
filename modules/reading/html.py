"""
HTML reports: the article body by trafilatura, plus any indicators the page has outside it.

trafilatura drops menus, footers and related-post lists, and sometimes also what a vendor puts in
its own widgets: an IoC box in plain <div>s, or a CVE list it judges too link-heavy. Lines from the
rest of the page that contain an indicator (hash, IP, CVE, URL, a defanged value) are therefore
kept in one "outside" block, so cleaning the page never costs an indicator.
"""

import re
import warnings
from typing import List
from urllib.parse import urljoin

# trafilatura's downloader (unused here) imports urllib3's SOCKS support and warns that PySocks is missing.
warnings.filterwarnings("ignore", message="SOCKS support in urllib3", module="urllib3")

import trafilatura  # noqa: E402
from bs4 import BeautifulSoup  # noqa: E402
from lxml import etree  # noqa: E402

from modules.logging_config import get_logger  # noqa: E402
from modules.reading.document import Block, Document  # noqa: E402

logger = get_logger("reading.html")

# Text shorter than this is treated as a failed extraction (a script-only page, a consent wall).
MIN_ARTICLE_CHARS = 200
MAX_OUTSIDE_CHARS = 20_000

_INDICATOR = re.compile(
    r"\b[a-f0-9]{32}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{64}\b"  # MD5, SHA-1, SHA-256
    r"|\b\d{1,3}(?:(?:\.|\[\.\]|\(\.\))\d{1,3}){3}\b"  # IPv4, plain or defanged
    r"|\bCVE-\d{4}-\d{4,}\b"
    r"|\bhxxps?\b|\[\.\]|\(\.\)|\[:\]|\[at\]"  # defanged anything
    r"|\bhttps?://[^\s\"'<>]+",
    re.IGNORECASE,
)


def read_html(content: bytes, url: str = "", reader: str = "trafilatura") -> Document:
    xml = trafilatura.extract(
        content, url=url or None, output_format="xml", include_tables=True, include_images=True,
        include_comments=False, include_links=False, include_formatting=False, favor_recall=True,
        deduplicate=False, with_metadata=True,
    )
    blocks: List[Block] = []
    images: List[str] = []
    title = ""
    if xml:
        root = etree.fromstring(xml.encode("utf-8"))
        title = root.get("title") or ""
        main = root.find("main")
        for el in main if main is not None else []:
            blocks.extend(_blocks(el, url, images))

    article = "\n".join(b.text for b in blocks)
    outside = _indicator_lines(content, article)
    if outside:
        blocks.append(Block("outside", "Also on the page, outside the article:\n" + outside))
    doc = Document(blocks=blocks, source=url, title=title, reader=reader, images=images)
    logger.info(f"Read {len(doc.text)} chars in {len(doc.blocks)} blocks ({len(outside)} chars outside the article)")
    return doc


def article_chars(doc: Document) -> int:
    return sum(len(b.text) for b in doc.blocks if b.kind != "outside")


def _blocks(el, base_url: str, images: List[str]) -> List[Block]:
    tag = el.tag
    if tag == "head":
        return [Block("heading", _text(el))]
    if tag == "p":
        return [Block("paragraph", _text(el))]
    if tag == "list":
        return [Block("list", "\n".join("- " + _text(item) for item in el.iter("item")))]
    if tag == "table":
        rows = []
        for row in el.iter("row"):
            cells = [" ".join(_text(c).split()) for c in row.iter("cell")]
            if any(cells):
                rows.append(" | ".join(cells))
        return [Block("table", "\n".join(rows))]
    if tag == "code":
        return [Block("code", _text(el, keep_lines=True))]
    if tag == "quote":
        return [Block("quote", _text(el))]
    if tag == "graphic":
        src = el.get("src")
        if src:
            images.append(urljoin(base_url, src) if base_url else src)
        alt = (el.get("alt") or el.get("title") or "").strip()
        return [Block("figure", f"[Figure: {alt}]")] if alt else []
    text = _text(el)
    return [Block("paragraph", text)] if text else []


def _text(el, keep_lines: bool = False) -> str:
    """An element's text; <lb/> becomes a line break (itertext would glue the words together)."""
    parts = [el.text or ""]
    for child in el:
        parts.append("\n" if child.tag == "lb" else _text(child, keep_lines))
        parts.append(child.tail or "")
    text = "".join(parts)
    if keep_lines:
        return text.strip("\n")
    return "\n".join(" ".join(line.split()) for line in text.splitlines()).strip()


def _indicator_lines(content: bytes, article: str) -> str:
    """Lines of the whole page that hold an indicator and are not already in the article text."""
    soup = BeautifulSoup(content, "html.parser")
    for tag in soup(["script", "style", "noscript", "template", "svg"]):
        tag.decompose()
    seen = _squash(article)
    out, size = [], 0
    for line in soup.get_text("\n").splitlines():
        line = " ".join(line.split())
        if not line or len(line) > 500 or not _INDICATOR.search(line):
            continue
        key = _squash(line)
        if key in seen:
            continue
        seen += "\n" + key
        out.append(line)
        size += len(line) + 1
        if size > MAX_OUTSIDE_CHARS:
            break
    return "\n".join(out)


def _squash(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip().lower()
