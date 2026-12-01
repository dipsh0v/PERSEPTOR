"""
Article fetching for URL analysis.

Static HTTP first (fast, keeps tables intact), Playwright only when the page
needs JavaScript or the static text is too thin.
"""

import re
from typing import Tuple

import requests
from bs4 import BeautifulSoup

from modules.content_fetcher import fetch_page_content
from modules.logging_config import get_logger

logger = get_logger("pipeline.fetch")

_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate",
}

# Class names that usually wrap the article body.
_CONTENT_CLASSES = [
    "articlebody", "article-body", "article-content",
    "entry-content", "post-body", "post-content",
    "story-body", "content-body", "blog-content",
    "article__body",
]

_HEX_FRAGMENT = re.compile(r"^[a-fA-F0-9]{16,32}$")


def _get(url: str) -> BeautifulSoup:
    """GET the page; retry once without TLS verification for sites with broken certificates."""
    try:
        session = requests.Session()
        session.headers.update(_HEADERS)
        resp = session.get(url, timeout=30, allow_redirects=True)
        resp.raise_for_status()
        return BeautifulSoup(resp.content, "html.parser")
    except requests.exceptions.RequestException as e:
        logger.warning(f"HTTP fetch failed for {url}: {e} — retrying with verify=False")
        import urllib3

        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        resp = requests.get(url, timeout=30, headers=_HEADERS, allow_redirects=True, verify=False)
        resp.raise_for_status()
        return BeautifulSoup(resp.content, "html.parser")


def _main_text(soup: BeautifulSoup) -> str:
    """Pick the article body: known content classes, then <article>/<main>, then the densest <div>."""
    best = ""
    for cls_name in _CONTENT_CLASSES:
        el = soup.find(class_=lambda x: x and cls_name in str(x).lower())
        if el:
            candidate = el.get_text(separator="\n", strip=True)
            if len(candidate) > len(best):
                best = candidate
    if len(best) < 200:
        for tag_name in ("article", "main"):
            el = soup.find(tag_name)
            if el:
                candidate = el.get_text(separator="\n", strip=True)
                if len(candidate) > len(best):
                    best = candidate
    if len(best) < 200:
        for div in soup.find_all("div"):
            text = div.get_text(separator="\n", strip=True)
            if len(text) > len(best) and len(text) > 300:
                html_len = len(str(div))
                # Skip huge wrapper divs: most of their bytes are markup.
                if html_len and len(text) / html_len > 0.15:
                    best = text
    if len(best) < 200:
        best = soup.get_text(separator="\n", strip=True)
    return re.sub(r"\n{3,}", "\n\n", best).strip()


def _tables(soup: BeautifulSoup) -> str:
    """IoC tables, one row per line: get_text() alone breaks hashes and filenames across lines."""
    sections = []
    for table in soup.find_all("table"):
        rows = table.find_all("tr")
        if not rows:
            continue
        header = [h.get_text(strip=True) for h in rows[0].find_all(["th", "td"])]
        data = []
        for row in rows[1:]:
            cells = [c.get_text(separator=" ", strip=True) for c in row.find_all(["td", "th"])]
            if any(cells):
                data.append(cells)
        if data:
            sections.append("\n[TABLE: " + " | ".join(header) + "]\n" + "".join(" | ".join(r) + "\n" for r in data))
    if sections:
        logger.info(f"Extracted {len(sections)} structured tables from HTML")
        return "\n\n[STRUCTURED_TABLES]\n" + "\n".join(sections)
    return ""


def reconstruct_hashes(text: str) -> str:
    """Join MD5/SHA-1/SHA-256 values that a table layout split over two lines."""
    lines = text.split("\n")
    out = []
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if _HEX_FRAGMENT.match(line) and i + 1 < len(lines):
            nxt = lines[i + 1].strip()
            if _HEX_FRAGMENT.match(nxt) and len(line + nxt) in (32, 40, 64):
                out.append(f"[HASH-{len(line + nxt)}] {line + nxt}")
                i += 2
                continue
        out.append(lines[i])
        i += 1
    return "\n".join(out)


def fetch_article(url: str) -> Tuple[str, BeautifulSoup, bool]:
    """
    Fetch a report page. Returns (text, soup, used_playwright).
    The soup is returned so images can be collected for OCR.
    """
    try:
        soup = _get(url)
        http_failed = False
    except requests.exceptions.RequestException as e:
        logger.warning(f"HTTP retry also failed for {url}: {e} — will try Playwright")
        soup, http_failed = BeautifulSoup("", "html.parser"), True

    text = ""
    if not http_failed:
        for tag in soup(["script", "style", "nav", "footer", "header", "noscript", "aside"]):
            tag.decompose()
        text = _main_text(soup) + _tables(soup)
    text = reconstruct_hashes(text)

    if http_failed or len(text) < 200:
        reason = "HTTP failed" if http_failed else f"only {len(text)} chars"
        logger.info(f"Static fetch insufficient ({reason}), trying Playwright...")
        try:
            pw_text = fetch_page_content(url, wait_time=12).get("text", "")
            if len(pw_text) > len(text):
                logger.info(f"Playwright got {len(pw_text)} chars (vs {len(text)} static)")
                return pw_text, soup, True
        except Exception as e:
            logger.warning(f"Playwright fallback failed: {e}")
    return text, soup, False
