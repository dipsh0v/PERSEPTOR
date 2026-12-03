"""Reading reports: the Document model, HTML and PDF readers, and the fetch decisions around them."""

import pytest

from modules.reading import Block, Document, is_pdf, read_bytes, read_html
from modules.reading.pdf import _cell, _merge_wrapped, _paragraphs

ARTICLE = """<html><head><title>Loader analysis</title></head><body>
<nav><a href="/">Home</a> <a href="/blog">Blog</a> <a href="/about">About us</a></nav>
<article>
<h1>Loader analysis</h1>
<p>The actor delivered a loader through a fake installer. On first run it executed
<code>rundll32.exe C:\\ProgramData\\a.dll,Start</code> and contacted its server.</p>
<p>The second stage reached out to update-check[.]example over HTTPS every ten minutes, and the
operators then moved laterally with remote services before staging data for exfiltration.</p>
<table><tr><th>Indicator</th><th>Type</th></tr>
<tr><td>203.0.113.7</td><td>C2 IP</td></tr>
<tr><td>loader.dll</td><td>File</td></tr></table>
<p>Persistence came from a scheduled task named UpdateCheck that ran the loader at logon, and the
loader itself was signed with a stolen certificate to avoid suspicion during installation.</p>
</article>
<div class="widget">MD5 <div>ae44745919f4ef516581ebfaa97a0b4a</div></div>
<footer>Copyright 2026 Example Security. All rights reserved.</footer>
</body></html>""".encode()


# ─── Document ─────────────────────────────────────────────────────────────


def test_offsets_point_into_the_text():
    doc = Document(blocks=[Block("heading", "Title"), Block("paragraph", "  Body text.  "), Block("table", "a | b")])
    for b in doc.blocks:
        assert doc.text[b.start:b.end] == b.text
    assert doc.block_at(doc.text.index("Body")).kind == "paragraph"


def test_locate_ignores_spacing_case_and_curly_quotes():
    doc = Document(blocks=[Block("paragraph", "The task is named \u201cUpdate   Check\u201d\nat logon.")])
    start, end = doc.locate('named "update check" at LOGON')
    assert doc.text[start:end] == "named \u201cUpdate   Check\u201d\nat logon"
    assert doc.locate("not in the report") is None


def test_chunks_cut_between_blocks():
    doc = Document(blocks=[Block("paragraph", "a" * 40), Block("paragraph", "b" * 40), Block("paragraph", "c" * 40)])
    spans = doc.chunks(90)
    assert [doc.text[s:e] for s, e in spans] == ["a" * 40 + "\n\n" + "b" * 40, "c" * 40]


def test_a_huge_block_is_cut_at_line_breaks():
    doc = Document(blocks=[Block("code", "\n".join("x" * 30 for _ in range(10)))])
    spans = doc.chunks(100)
    assert len(spans) > 1 and all(e - s <= 100 for s, e in spans)
    assert "".join(doc.text[s:e] for s, e in spans) == doc.text


# ─── HTML ─────────────────────────────────────────────────────────────────


def test_html_keeps_the_article_and_drops_the_chrome():
    doc = read_html(ARTICLE, "https://blog.example/posts/loader-analysis")
    assert "fake installer" in doc.text and "update-check[.]example" in doc.text
    assert "About us" not in doc.text and "All rights reserved" not in doc.text
    table = next(b for b in doc.blocks if b.kind == "table")
    assert "203.0.113.7 | C2 IP" in table.text


def test_indicators_outside_the_article_are_kept():
    doc = read_html(ARTICLE, "https://blog.example/posts/loader-analysis")
    outside = [b for b in doc.blocks if b.kind == "outside"]
    assert len(outside) == 1 and "ae44745919f4ef516581ebfaa97a0b4a" in outside[0].text
    assert "203.0.113.7" not in outside[0].text, "values already in the article are not repeated"


def test_bytes_pick_the_reader():
    assert is_pdf(b"%PDF-1.7 ...") and is_pdf(b"", "application/pdf") and not is_pdf(b"<html>", "text/html")
    assert read_bytes(ARTICLE, "text/html", "https://blog.example/x/y").reader == "trafilatura"


# ─── PDF ──────────────────────────────────────────────────────────────────


def test_wrapped_table_values_are_joined():
    rows = [
        ["File Name", "Hash"],
        ["advanced_port_sc", "4b036cc9930bb42454172f888b8fde1087797fc0c9d31ab546748bd2496bd3e5"],
        ["anner.exe", ""],
        ["!!!OPEN_ME!!!.txt", "68A49D5A097E3850F3BB572BAF2B75A8E158DADB70BADDC205C2628A9B660E7"],
        ["", "A"],
        ["klg.dll", ""],  # a real row with a missing hash: the cell above is complete, so it stays
    ]
    merged = _merge_wrapped(rows)
    assert merged[1][0] == "advanced_port_scanner.exe"
    assert merged[2][1] == "68A49D5A097E3850F3BB572BAF2B75A8E158DADB70BADDC205C2628A9B660E7A"
    assert merged[3] == ["klg.dll", ""]


def test_cells_join_identifiers_without_spaces():
    assert _cell("advanced_port_sc\nanner.exe") == "advanced_port_scanner.exe"
    assert _cell("Sophos Endpoint\nAgent service") == "Sophos Endpoint Agent service"


def test_paragraphs_from_pdf_lines():
    text = "The actor used a loader that ran\nat logon and beaconed out.\nShort heading:\n\nNext paragraph."
    assert _paragraphs(text) == ["The actor used a loader that ran at logon and beaconed out.", "Short heading:", "Next paragraph."]


def _tiny_pdf(text: str) -> bytes:
    """A one-page PDF with one line of text, written by hand (no PDF library needed)."""
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode()
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out, offsets = bytearray(b"%PDF-1.4\n"), []
    for i, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, xref)
    return bytes(out)


def test_pdf_is_read_with_pages():
    doc = read_bytes(_tiny_pdf("C2 traffic went to 203.0.113.7 every ten minutes."), "", "https://x.example/r.pdf")
    assert "203.0.113.7" in doc.text and doc.reader == "pdfplumber"
    assert doc.blocks[0].page == 1 and doc.source == "https://x.example/r.pdf"


# ─── fetch decisions ──────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "requested, final, moved",
    [
        ("https://www.welivesecurity.com/en/eset-research/dynowiper-update/", "https://www.eset.com/us/?uri=/en/x", True),
        ("https://blog.example/2026/05/loader/", "https://blog.example/", True),
        ("http://blog.example/2026/05/loader/", "https://blog.example/2026/05/loader/", False),
        ("https://blog.example/2026/05/loader", "https://blog.example/research/loader", False),
        ("https://blog.example/loader", "https://blog.example/", False),  # one segment: could be a short link
    ],
)
def test_front_page_redirects_are_caught(requested, final, moved):
    from modules.pipeline.fetch import landed_elsewhere

    assert landed_elsewhere(requested, final) is moved
