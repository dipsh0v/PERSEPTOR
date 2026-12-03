"""
Reading a report into a Document: HTML (html.py), PDF (pdf.py), text in figures (images.py).

`read_bytes` picks the reader from what the bytes are, not from the URL: a link that looks like
an article can serve a PDF, and the other way round.
"""

from modules.reading.document import Block, Document
from modules.reading.html import article_chars, read_html
from modules.reading.pdf import read_pdf


def is_pdf(content: bytes, content_type: str = "") -> bool:
    return content[:5] == b"%PDF-" or "pdf" in (content_type or "").lower()


def read_bytes(content: bytes, content_type: str = "", source: str = "") -> Document:
    if is_pdf(content, content_type):
        name = source.rsplit("/", 1)[-1] or "report.pdf"
        doc = read_pdf(content, name)
        doc.source = source or doc.source
        return doc
    return read_html(content, source)


__all__ = ["Block", "Document", "article_chars", "is_pdf", "read_bytes", "read_html", "read_pdf"]
