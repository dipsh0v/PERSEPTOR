"""
Getting a report from a URL.

The guarded fetcher downloads it (public hosts only, the checked address pinned, size capped),
the bytes pick the reader (a link can serve a PDF), and a headless browser is used only when the
static page has no article text. A link that was redirected to the site's front page is refused:
reading a home page as the report silently produces a wrong analysis.

The raw bytes are kept under data/sources/<sha256>, so a report can be read again later.
"""

import hashlib
import os
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

from modules.config import config
from modules.logging_config import get_logger
from modules.net import fetch
from modules.reading import Document, article_chars, is_pdf, read_bytes, read_html
from modules.reading.browser import render_html
from modules.reading.html import MIN_ARTICLE_CHARS

logger = get_logger("pipeline.fetch")

MAX_REPORT_BYTES = 40 * 1024 * 1024


class FetchError(Exception):
    """The report could not be read; the message is for the user."""


@dataclass
class Fetched:
    document: Document
    final_url: str
    sha256: str
    rendered: bool  # read from the browser-rendered page


def sources_dir() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(config.database.path)), "sources")


def keep_source(content: bytes, ext: str) -> str:
    """Store the raw report once by content hash; returns the hash."""
    digest = hashlib.sha256(content).hexdigest()
    try:
        os.makedirs(sources_dir(), exist_ok=True)
        path = os.path.join(sources_dir(), f"{digest}.{ext}")
        if not os.path.exists(path):
            with open(path, "wb") as f:
                f.write(content)
    except OSError as e:
        logger.warning(f"Could not keep the raw source: {e}")
    return digest


def landed_elsewhere(requested: str, final: str) -> bool:
    """
    True when a link to a specific page ended on a site's front or section page: the report moved
    or was taken down and the site sends visitors home instead of answering 404.
    """
    req, fin = urlparse(requested), urlparse(final)
    req_parts = [p for p in req.path.split("/") if p]
    fin_parts = [p for p in fin.path.split("/") if p]
    if len(req_parts) < 2 or len(fin_parts) > 1:
        return False
    slug = req_parts[-1].lower()
    return slug not in fin.path.lower()


def fetch_report(url: str) -> Fetched:
    try:
        page = fetch(url, max_bytes=MAX_REPORT_BYTES, timeout=45)
    except ConnectionError as e:
        raise FetchError(f"Could not reach the site: {e}")

    if page.status < 400 and landed_elsewhere(url, page.url):
        raise FetchError(
            f"The link redirected to {page.url}, which looks like the site's front page, not the report. "
            "The report may have moved; find its current address and try that."
        )

    doc: Optional[Document] = None
    sha = ""
    if page.status < 400 and page.content:
        pdf = is_pdf(page.content, page.content_type)
        sha = keep_source(page.content, "pdf" if pdf else "html")
        doc = read_bytes(page.content, page.content_type, page.url)
        if pdf or article_chars(doc) >= MIN_ARTICLE_CHARS:
            return Fetched(doc, page.url, sha, rendered=False)
        logger.info(f"Static page has {article_chars(doc)} article chars; rendering it in a browser")
    elif page.status in (404, 410):
        raise FetchError(f"The site answered {page.status}: the report is not at this address")
    else:
        logger.info(f"Static fetch got HTTP {page.status}; rendering the page in a browser")

    html = render_html(url)
    if html:
        rendered = read_html(html.encode("utf-8"), url, reader="browser+trafilatura")
        if doc is None or article_chars(rendered) > article_chars(doc):
            return Fetched(rendered, url, keep_source(html.encode("utf-8"), "html"), rendered=True)
    if doc is not None and doc.text:
        return Fetched(doc, page.url, sha, rendered=False)
    raise FetchError(f"Could not read the page (HTTP {page.status}). It may need a login or block automated access.")
