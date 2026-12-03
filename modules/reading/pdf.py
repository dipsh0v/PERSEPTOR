"""
PDF reports with pdfplumber: the text between tables, and each table row by row.

Advisories put indicators in narrow table columns, where a value wraps inside its cell
("advanced_port_sc" / "anner.exe", a hash broken before its last character). Plain text
extraction keeps those breaks; reading the table keeps the cell together. A cell with no spaces
is an identifier, so its lines are joined without one.

Pages without a text layer (scans) are read with OCR when an OCR engine is installed.
"""

import io
import re
from typing import List

import pdfplumber

from modules.logging_config import get_logger
from modules.reading.document import Block, Document

logger = get_logger("reading.pdf")

MIN_PAGE_CHARS = 20  # less than this on a page: treat it as a scan
MAX_PAGES = 300


def read_pdf(content: bytes, name: str = "report.pdf") -> Document:
    blocks: List[Block] = []
    scanned = 0
    with pdfplumber.open(io.BytesIO(content)) as pdf:
        for number, page in enumerate(pdf.pages[:MAX_PAGES], start=1):
            page_blocks = _page_blocks(page, number)
            if sum(len(b.text) for b in page_blocks) < MIN_PAGE_CHARS:
                ocr = _ocr_page(content, number - 1)
                if ocr:
                    scanned += 1
                    page_blocks = [Block("paragraph", ocr, page=number)]
            blocks.extend(page_blocks)
        pages = len(pdf.pages)
    doc = Document(blocks=blocks, source=f"pdf://{name}", title=name, reader="pdfplumber" + ("+ocr" if scanned else ""))
    logger.info(f"Read {len(doc.text)} chars from {pages} pages ({scanned} by OCR)")
    return doc


def _page_blocks(page, number: int) -> List[Block]:
    tables = sorted(page.find_tables(), key=lambda t: t.bbox[1])
    blocks, top = [], 0
    for table in tables:
        x0, t_top, x1, t_bottom = table.bbox
        if t_top > top:
            blocks += _text_blocks(page.crop((0, top, page.width, t_top)), number)
        rows = [" | ".join(c for c in cells if c) for cells in _merge_wrapped([[_cell(c) for c in row] for row in table.extract()])]
        rows = [r for r in rows if r]
        if rows:
            blocks.append(Block("table", "\n".join(rows), page=number))
        top = max(top, t_bottom)
    if top < page.height:
        blocks += _text_blocks(page.crop((0, top, page.width, page.height)), number)
    return blocks


def _text_blocks(region, number: int) -> List[Block]:
    text = region.extract_text() or ""
    return [Block("paragraph", para, page=number) for para in _paragraphs(text)]


def _paragraphs(text: str) -> List[str]:
    """pdfplumber gives one line per text line; a blank line or a short last line ends a paragraph."""
    paras, current = [], []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            if current:
                paras.append(" ".join(current))
                current = []
            continue
        current.append(line)
        if len(line) < 60 and line.endswith((".", ":", "!", "?")):
            paras.append(" ".join(current))
            current = []
    if current:
        paras.append(" ".join(current))
    return paras


_HEX = re.compile(r"^[0-9a-fA-F]+$")
_HAS_EXTENSION = re.compile(r"\.[A-Za-z0-9]{1,5}$")


def _unfinished(value: str) -> bool:
    """A cell value cut by the column width: hex of no hash length, or a name with no extension yet."""
    if not value or " " in value:
        return False
    if _HEX.match(value) and len(value) >= 16:
        return len(value) not in (32, 40, 64, 128)
    return not _HAS_EXTENSION.search(value)


def _merge_wrapped(rows: List[List[str]]) -> List[List[str]]:
    """
    Join rows that only continue the cells above: pdfplumber puts the wrapped end of a value
    ("anner.exe" under "advanced_port_sc") on a row of its own.
    """
    out: List[List[str]] = []
    for row in rows:
        filled = [i for i, c in enumerate(row) if c]
        prev = out[-1] if out else None
        if (
            prev is not None
            and filled
            and len(filled) < sum(1 for c in prev if c)
            and all(i < len(prev) and _unfinished(prev[i]) and " " not in row[i] for i in filled)
        ):
            for i in filled:
                prev[i] += row[i]
            continue
        out.append(list(row))
    return out


def _cell(value) -> str:
    if not value:
        return ""
    lines = [ln.strip() for ln in str(value).splitlines() if ln.strip()]
    if all(" " not in ln for ln in lines):
        return "".join(lines)  # an identifier wrapped by the column width
    return " ".join(lines)


def _ocr_page(content: bytes, index: int) -> str:
    from modules.reading.images import ocr_available, ocr_image

    if not ocr_available():
        return ""
    try:
        import pypdfium2 as pdfium

        image = pdfium.PdfDocument(content)[index].render(scale=2).to_pil()
        return ocr_image(image)
    except Exception as e:
        logger.warning(f"OCR of page {index + 1} failed: {e}")
        return ""
