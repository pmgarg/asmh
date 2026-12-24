"""S2.4.1, AT-FR-AC-05: sources in PDFs and images on the phase 2 control plane. A PDF the repository tracks is read by the
controller itself; what a picture shows (a scan, an image file) is only claimed by a model and becomes the owner's question.

The fixtures data/pdf/policy-*.pdf are one synthetic page printed by Chromium and by LibreOffice.

TRUST: the text comes from the file at the indexed baseline commit; the planner writes the claim that is looked for in it, its
confidence is not read. A statement the reader does not find is never confident, whatever the reason."""
from __future__ import annotations

import zlib
from pathlib import Path

import pytest

from asmh.arch.api import Reading, read_pdf, read_source
from asmh.core.api import AsmhError, thaw
from asmh.sched import phase2_design as PD
from tests.dev import test_integration_flow as IF
from tests.dev.pdf_fixture import HELVETICA, classic, modern, objects, pdf, show, stream, update
from tests.dev.phase2_trial import api, submission
from tests.dev.test_phase2_design import current, designing, problem, review_design, submit

DATA = Path(__file__).parent / "data" / "pdf"
FILES = ["policy-chromium.pdf", "policy-libreoffice.pdf"]
CLAIM = "above 500 EUR needs two approvers from different departments"


def _x(body, claim, modality="PDF", sid="p.pdf"):
    return PD.extract({"source_id": sid, "modality": modality, "extraction": claim, "confidence": 1.0}, "text", lambda _f: body)["confidence"]


def _doubt(body, *words, text=None):
    """The reading has text (``text`` in it) but is not certain, for a reason with these words; so no claim about it is certain."""
    got = read_pdf(body)
    assert got.text is not None and not got.certain and all(any(w in d for d in got.doubts) for w in words), got
    if text is not None:
        assert text in " ".join(got.text.split()), got
        assert _x(body, text) == 0.5
    return got


@pytest.mark.parametrize("name", FILES)
def test_the_text_of_real_printers_is_found_and_nothing_else(name):
    body = (DATA / name).read_bytes()
    assert read_pdf(body).certain
    assert _x(body, CLAIM) == 1.0 and _x(body, "Überweisung – café") == 1.0
    for wrong in ("above 5000 EUR needs two approvers", "above 50", "three approvers", "manager 500 EUR", "manager500", " "):
        assert _x(body, wrong) <= 0.5, wrong
    assert _x(body, CLAIM, "IMAGE") == 0.5                          # the planner's own label of a picture is no text
    assert _x(None, CLAIM) == 0.5                                   # not tracked


def test_the_baseline_documents_read_as_their_pages_show():
    """Ordinary documents are read, not refused: the short documents of the baseline are certain; one with real diagrams is not."""
    base = Path(__file__).parents[2] / "design/baseline"
    for name, words in {"security-threat-model": "threat", "standards": "ISO/IEC", "vertical-slices": "slice", "verification-evaluation": "invariants"}.items():
        got = read_pdf((base / f"ASMH-{name}-v1.0.pdf").read_bytes())
        assert got.certain and words in got.text, (name, got.doubts)
    hld = read_pdf((base / "ASMH-HLD-v1.0.pdf").read_bytes())
    assert "Architecture and contracts" in " ".join(hld.text.split()) and any("a drawing" in d for d in hld.doubts)


def test_a_pdf_the_reader_cannot_tell_gives_no_text():
    text = show("limit 500")
    assert read_pdf(pdf(text)) == Reading("limit 500") and _x(pdf(text), "limit 500") == 1.0
    packed = zlib.compress(text)
    assert _x(pdf(packed, filt=b"/Filter/FlateDecode"), "limit 500") == 1.0
    bomb = zlib.compress(b"\n" * (33 * 1024 * 1024))
    loop = {**objects(text), 2: b"<</Type/Pages/Kids[2 0 R]/Count 1>>"}
    for what, body in {
            "empty": b"", "no pdf": b"limit 500", "no page tree": b"%PDF-1.4\n(limit 500)\ntrailer<<>>",
            "encrypted": classic(objects(text), b"/Encrypt 9 0 R"), "bomb": pdf(bomb, filt=b"/Filter/FlateDecode"),
            "page loop": classic(loop), "deep nesting": pdf(b"[" * 5000 + text), "no page": classic({**objects(text), 2: b"<</Type/Pages/Kids[7 0 R]>>"}),
            "endless forms": pdf(b"/A Do", resources=b"/XObject<</A 10 0 R>>", more={
                n: stream(b"/A Do " * 40, b"/Type/XObject/Subtype/Form/BBox[0 0 9 9]/Resources<</XObject<</A %d 0 R>>>>" % (n + 1))
                for n in range(10, 24)})}.items():
        got = read_pdf(body)
        assert got.text is None and got.doubts and _x(body, "limit 500") <= 0.5, what
    # an unshown string of the file (a comment, metadata, a replaced page) is not what the page shows, by whatever name it is cited
    hidden = classic(objects(text, more={7: b"(limit 900)"}))
    assert _x(hidden, "limit 900") <= 0.5 and _x(hidden, "limit 900", "TEXT") <= 0.5 and _x(hidden, "limit 500", "TEXT") == 1.0
    newer = update(pdf(text), {4: stream(show("limit 7"))})
    assert _x(newer, "limit 500") <= 0.5 and _x(newer, "limit 7") == 1.0
    # two cells are two texts; one number whose digits are placed one by one, or are in two fonts, is one number
    cells = b"BT /F1 12 Tf 10 10 Td (1) Tj 90 0 Td (500) Tj ET"
    assert _x(pdf(cells), "1500") <= 0.5 and _x(pdf(cells), "1 500") == 1.0
    for placed in (b"BT /F1 12 Tf 10 10 Td (500) Tj 20.016 0 Td (0) Tj ET", show("500", 10, 10) + b"BT /F2 12 Tf 1 0 0 1 30.016 10 Tm (0) Tj ET"):
        body = classic({**objects(placed, more={6: HELVETICA.replace(b"Helvetica", b"Helvetica-Bold")}),
                        3: b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R/F2 6 0 R>>>>>>"})
        assert _x(body, "5000") == 1.0 and _x(body, "500") <= 0.5


# ------------------------------------------------------------------------------------------------ 1. where the objects are
FAKE = b"4 0 obj\n" + stream(show("limit 7")) + b"\nendobj\ntrailer\n<</Root 1 0 R/Size 9>>\n"


def test_objects_come_from_the_cross_reference_information_only():
    right = objects(show("limit 500 EUR"))
    inside = classic({**right, 6: stream(FAKE, b"/Type/EmbeddedFile")})                       # the review's case: an attachment stream
    assert read_pdf(inside) == Reading("limit 500 EUR") and _x(inside, "limit 7") <= 0.5
    named = classic({**objects(show("limit 500 EUR"), catalog=b"/Names<</EmbeddedFiles<</Names[(a) 7 0 R]>>>>"), 6: stream(FAKE), 7: b"<</Type/Filespec>>"})
    _doubt(named, "attachments", text="limit 500 EUR")
    # the same page by cross-reference stream (every PNG predictor), object stream, hybrid file and update chain
    for body in [*(modern(right, k) for k in range(5)), modern(right, hybrid=True), modern({**right, 6: stream(FAKE)}),
                 update(update(classic(objects(show("limit 7"))), {4: stream(show("limit 8"))}), {4: right[4]}),
                 b"\n" + classic(right)]:
        assert read_pdf(body) == Reading("limit 500 EUR")


@pytest.mark.parametrize("what,change", [
    ("no table", lambda b: b[:b.index(b"xref\n0")] + b"%%EOF\n"),
    ("the start is wrong", lambda b: b.replace(b"startxref\n", b"startxref\n1")),
    ("an entry is damaged", lambda b: b.replace(b" 00000 n", b" 0000x n", 1)),
    ("an entry names another object", lambda b: b.replace(b"\n4 0 obj", b"\n5 0 obj")),
    ("two places for one object", lambda b: b.replace(b"\n4 1\n", b"\n3 1\n")),
    ("bytes after the end", lambda b: b + FAKE),
    ("a chain in a loop", lambda b: b.replace(b"/Root 1 0 R", b"/Root 1 0 R/Prev %d" % b.index(b"xref\n0"))),
    ("a key twice", lambda b: classic({**objects(show("limit 500")), 1: b"<</Type/Catalog/Pages 9 0 R/Pages 2 0 R>>"})),
    ("the size leaves an object out", lambda b: b.replace(b"/Size 6", b"/Size 5"))])
def test_a_file_whose_cross_reference_data_is_missing_or_wrong_is_refused(what, change):
    whole = pdf(show("limit 500"))
    assert read_pdf(whole).certain and change(whole) != whole
    got = read_pdf(change(whole))
    # an object of the page that cannot be reached is never replaced by one found by its looks
    assert not got.certain and got.doubts and _x(change(whole), "limit 500") <= 0.5, (what, got)


# ------------------------------------------------------------------------------------------------ 2. what the page shows
def test_text_in_a_form_is_read_with_its_own_resources_and_matrix():
    form = b"/Type/XObject/Subtype/Form/BBox[0 0 400 50]/Matrix[1 0 0 1 50 600]"
    said = "Exception: directors need one approver"
    inner = b"BT /G 12 Tf 5 5 Td (%s) Tj ET" % said.encode()
    def page(body, extra=b"", content=b""):
        return pdf(show("Two approvers") + b"/X Do " + content, resources=b"/XObject<</X 6 0 R>>", more={6: stream(body, form + extra), 7: HELVETICA})
    own = b"/Resources<</Font<</G 7 0 R>>/XObject<</X 6 0 R>>>>"
    got = read_pdf(page(inner, own))
    assert got.certain and said in got.text and "Two approvers" in got.text                       # the review's case: it was dropped
    assert _x(page(inner, own), said) == 1.0
    _doubt(page(inner), "not known", text="Two approvers")                                        # its font is not the page's
    _doubt(page(b"/X Do " + inner, own), "missing or cannot be read", text=said)                  # a form that paints itself
    _doubt(page(inner, own + b"/OC 9 0 R"), "optional content", text=said)
    away = page(inner.replace(b"5 5 Td", b"5 500 Td"), own)                                       # outside the form's own box
    assert said not in _doubt(away, "outside the page").text and _x(away, said) <= 0.5
    assert read_pdf(page(b"q " * 5 + b"1 0 0 1 900 900 cm " + inner.replace(b"BT", b"Q BT"), own, show("after", 50, 650))).certain


WHITE, BLACK = b"1 g ", b"0 g "
PIXEL = b"/Type/XObject/Subtype/Image/Width 1/Height 1/ColorSpace/DeviceGray/BitsPerComponent 8"


@pytest.mark.parametrize("why,content,kw", [
    ("invisible text", b"3 Tr " + show("limit 900"), {}),
    ("invisible text", b"7 Tr " + show("limit 900"), {}),
    ("outside the page", show("limit 900", 700), {}),
    ("outside the page", show("limit 900", 50, 100), {"page": b"/CropBox[0 200 612 792]"}),
    ("outside the page", b"q 0 0 10 10 re W n " + show("limit 900", 50, 100) + b"Q ", {})])
def test_text_the_page_does_not_show_is_left_out(why, content, kw):
    body = pdf(show("limit 500") + content, **kw)
    assert "900" not in _doubt(body, why, text="limit 500").text
    assert _x(body, "limit 900") <= 0.5


@pytest.mark.parametrize("why,content,kw", [
    ("colour of its background", WHITE + show("limit 900"), {}),
    ("colour of its background", b"0 0 0 0.02 k " + show("limit 900"), {}),
    ("colour of its background", b"0 0 1 rg 40 690 200 30 re f " + show("limit 900"), {}),
    ("colour of its background", b"/Off gs " + show("limit 900"), {"resources": b"/ExtGState<</Off<</ca 0.05>>>>"}),
    ("colour of its background", b"/Spot cs 1 sc " + show("limit 900"), {"resources": b"/ColorSpace<</Spot[/Separation/Gold/DeviceRGB 9 0 R]>>"}),
    ("transparency", b"/M gs " + show("limit 900"), {"resources": b"/ExtGState<</M<</BM/Multiply>>>>"}),
    ("painted over", show("limit 900") + WHITE + b"40 690 200 30 re f ", {}),
    ("painted over", show("limit 900") + WHITE + b"82 690 20 30 re f ", {}),                    # one digit of it
    ("painted over", show("limit 900") + b"50 705 m 120 705 l S ", {}),
    ("a line through it", b"1 0 0 RG 50 704 m 120 704 l S " + show("limit 900"), {}),
    ("cut off", show("limit 9000", 570), {}),
    ("cut off", b"q 0 0 95 792 re W n " + show("limit 9000") + b"Q ", {}),
    ("too small", show("limit 900", 50, 700, 1), {}),
    ("too small", b"q 0.1 0 0 0.1 0 0 cm " + show("limit 900", 500, 6000) + b"Q ", {}),
    ("over other text", show("limit 900") + show("limit 500"), {}),
    ("over other text", b"-6 Tc " + show("limit 900"), {}),
    ("mirrored", b"q -1 0 0 1 612 0 cm " + show("limit 900") + b"Q ", {}),
    ("raised or lowered digit", show("limit 10") + b"BT /F1 7 Tf 88.5 705 Td (2) Tj ET ", {}),
    ("not known", show("limit 900"), {"font": b"<</Type/Font/Subtype/TrueType/BaseFont/ABCDEF+X/FontDescriptor 9 0 R>>"}),
    ("a picture", show("limit 900") + b"/P Do ", {"resources": b"/XObject<</P 6 0 R>>", "more": {6: stream(b"\0", PIXEL)}}),
    ("a picture", show("limit 900") + b"BI /W 1/H 1/BPC 8/CS/G ID \0 EI ", {}),
    ("missing or cannot be read", show("limit 900") + b"/P Do ", {}),
    ("a drawing", show("limit 900") + b"300 300 m 310 330 l 320 300 l 315 310 l 305 310 l h f ", {}),
    ("a pattern", show("limit 900") + b"/Pattern cs /T scn 0 0 300 300 re f ", {"resources": b"/Pattern<</T 6 0 R>>", "more": {6: stream(show("x"))}}),
    ("optional content", b"/OC /L BDC " + show("limit 900") + b"EMC ", {}),
    ("an annotation", show("limit 900"), {"page": b"/Annots[6 0 R]", "more": {6: b"<</Subtype/FreeText/Rect[0 0 99 99]/Contents(limit 5)/AP<</N 4 0 R>>>>"}}),
    ("missing or cannot be read", show("limit 900"), {"page": b"/Annots[6 0 R]"}),
    ("missing or cannot be read", show("limit 900"), {"page": b"/Contents[4 0 R 8 0 R]"}),             # the review's missing content part
    ("missing or cannot be read", show("limit 900"), {"page": b"/Contents[4 0 R 6 0 R]", "more": {6: stream(b"x", b"/Filter/LZWDecode")}}),
    ("missing or cannot be read", show("limit 900"), {"page": b"/Contents[4 0 R 6 0 R]", "more": {6: stream(b"x", b"/Filter/FlateDecode")}}),
    ("missing or cannot be read", show("limit 900") + b"unknown ", {}),
    ("dynamic form", show("limit 900"), {"catalog": b"/AcroForm<</XFA 6 0 R>>", "more": {6: stream(b"x")}}),
])
def test_text_that_may_not_be_what_the_page_shows_is_never_certain(why, content, kw):
    got = _doubt(pdf(content, **kw), why)
    assert "page 1" in " ".join(got.doubts) or why == "dynamic form"
    assert all(_x(pdf(content, **kw), c) <= 0.5 for c in ("limit 900", "limit 9000", "limit 500", "limit 10"))


def at(text, x, y=700, size=12):
    """``text`` at a place given in points and parts of a point."""
    return b"BT /F1 %d Tf %.3f %.3f Td (%s) Tj ET\n" % (size, x, y, text.encode("latin-1"))


# review 4, A1: what the page shows, beside what the reader said with confidence 1.0
GROUP = b"/Type/XObject/Subtype/Form/BBox[0 0 612 792]/Group<</S/Transparency/CS/DeviceGray>>/Resources<</Font<</F1 5 0 R>>>>"
MASK = {"resources": b"/ExtGState<</M<</SMask<</S/Luminosity/G 6 0 R>>>>/N<</BM/Normal>>/O<</SMask/None>>>>",
        "more": {6: stream(b"0 0 612 792 re 0 g f 1 g " + show("directors: one", 50, 650), GROUP)}}
BAND = b"0 600 612 80 re f "
GAP = b"BT /F1 12 Tf 50 700 Td [(limit) -1250 (5 EUR)] TJ ET "
LATER_DIGIT = pdf(GAP + at("1", 80.6))                                                            # limit 15 EUR
LATER_POINT = pdf(show("limit 15 EUR") + at(".", 80.33))                                          # limit 1.5 EUR
THROUGH_A_MASK = pdf(show("limit 5 EUR") + b"q /M gs " + BAND + b"Q ", **MASK)                    # limit 5 EUR, directors: one
LONG_NUMBER = pdf(show("limit 5 EUR") + b"q 1 0 0 1 " + b"9".rjust(20, b"0") + b"000 0 cm " + show("limit 77", 50, 600) + b"Q ")


def tree(node=None, **objs):
    """Two pages, "limit 500 EUR" and "limit 7 EUR"; ``node`` replaces the page tree's root and ``o3`` .. the other objects."""
    o = objects(show("limit 500 EUR"))
    o[2] = node or b"<</Type/Pages/Kids[3 0 R 7 0 R]/Count 2>>"
    o[7] = b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Resources<</Font<</F1 5 0 R>>>>/Contents 8 0 R>>"
    o[8] = stream(show("limit 7 EUR"))
    return classic({**o, **{int(k[1:]): v for k, v in objs.items()}})


PAGE = objects(b"")[3]
PAGE_WITH_KIDS = tree(b"<</Type/Pages/Kids[3 0 R]/Count 1>>", o3=PAGE[:-2] + b"/Kids[7 0 R]>>")


@pytest.mark.parametrize("why,body", [
    ("another order", LATER_DIGIT),
    ("another order", pdf(b"BT /F1 12 Tf 50 700 Td [(limit 1) -190 (5 EUR)] TJ ET " + at(".", 81.5))),
    ("another order", pdf(show("is") + at("allowed", 85) + at("not", 63.5))),
    ("another order", pdf(show("limit 5") + show("directors", 50, 600) + at("0", 87))),                     # limit 50, its 0 at the end of the file
    ("another order", pdf(show("limit 10") + show("volt", 50, 600) + at("2", 93.5, 705, 7))),               # ten squared
    ("another order", pdf(b"q 0 1 -1 0 800 0 cm " + GAP + at("1", 80.6) + b"Q ")),                          # the same up the page
    ("raised or lowered digit", pdf(show("limit 10") + at("-3 V", 88, 705, 7))),                            # ten to the minus three
    ("over other text", LATER_POINT),
    ("over other text", pdf(show("limit 900") + at("/", 81) + at("/", 88))),                                # struck by thin letters
    ("soft mask", THROUGH_A_MASK),
    ("soft mask", pdf(show("limit 5 EUR") + b"q /M gs 90 w 0 640 m 612 640 l S Q ", **MASK)),
    ("soft mask", pdf(show("limit 5 EUR") + b"q /M gs /N gs " + BAND + b"Q ", **MASK)),                     # a blend mode set later ends no mask
    ("outside the page", LONG_NUMBER),
    ("missing or cannot be read", pdf(show("limit 5 EUR") + b"q 1 0 0 1 " + b"9" * 400 + b". 0 cm " + show("limit 77", 50, 600) + b"Q ")),
])
def test_what_the_page_shows_otherwise_is_never_certain(why, body):
    _doubt(body, why)
    assert all(_x(body, c) <= 0.5 for c in ("limit 5 EUR", "limit 15 EUR", "limit 77", "limit 900", "is allowed", "limit 5", "limit 10"))


@pytest.mark.parametrize("body", [
    PAGE_WITH_KIDS,
    tree(o7=b"<</Type/Pages/Kids 9 0 R/Count 1/Parent 2 0 R>>"),                                             # a part of the tree that is not there
    tree(o7=b"<</Type/Pages/Count 1/Parent 2 0 R>>"),
    tree(b"<</Type/Pages/Kids[3 0 R 7 0 R]/Count 1>>"),                                                      # a viewer that counts shows one page
    tree(b"<</Type/Pages/Kids[3 0 R 7 0 R]>>"),
    tree(o7=b"<</Type/Page/Parent 9 0 R/MediaBox[0 0 612 792]/Resources<</Font<</F1 5 0 R>>>>/Contents 8 0 R>>"),
    tree(o7=b"<</Type/Template/Parent 2 0 R/MediaBox[0 0 612 792]/Resources<</Font<</F1 5 0 R>>>>/Contents 8 0 R>>"),
], ids=["page-with-kids", "missing-kids", "no-kids", "wrong-count", "no-count", "other-parent", "other-type"])
def test_a_page_tree_that_contradicts_itself_is_refused(body):
    assert read_pdf(tree()) == Reading("limit 500 EUR\nlimit 7 EUR")
    got = read_pdf(body)
    assert got.text is None and "page tree" in got.doubts[0] and _x(body, "limit 7 EUR") <= 0.5 and _x(body, "limit 500 EUR") <= 0.5


def test_text_in_the_order_of_the_page_is_certain_however_it_is_cut_up():
    """Words and numbers of a line shown in parts, one after the other; cells apart; a column written after another; a mask put away."""
    line = at("limit", 50) + at("1", 78) + at(".", 84.7) + at("5", 88) + at("EUR", 98)
    cells = at("manager", 50, 600) + at("director", 50, 580) + at("500", 150, 600) + at("900", 150, 580)
    index = at("x", 50, 500) + at("i", 56, 498, 7) + at("n", 56, 505, 7) + at("y", 60, 500)       # an index and an exponent, no number
    got = read_pdf(pdf(line + cells + index + b"q /M gs /O gs 0 300 612 80 re f Q ", **MASK))
    assert got.certain and "".join(got.text.split()).startswith("limit1.5EURmanagerdirector500900"), got


def test_what_ordinary_documents_do_is_certain():
    """White text on a dark box, a table grid, underlines, a clip around the text, a link, a hidden note, another page size."""
    link = b"/Annots[6 0 R 7 0 R]"
    ordinary = b"0 0 0.4 rg 40 690 200 30 re f " + WHITE + show("role limit") + BLACK + b"40 600 200 90 re S 50 647 m 90 647 l S " \
        b"q 40 600 200 90 re W n " + show("manager 500", 50, 650) + b"Q 0.2 0.2 0.2 rg "
    body = pdf(ordinary + b"BT /F1 10 Tf 50 500 Td [(T) 120 (est) -300 (500)] TJ ET", page=link,
               more={6: b"<</Subtype/Link/Rect[0 0 9 9]>>", 7: b"<</Subtype/Text/F 2/Rect[0 0 9 9]/Contents(old)>>"})
    got = read_pdf(body)
    assert got.certain and " ".join(got.text.split()) == "role limit manager 500 Test 500", got


def test_a_character_table_that_contradicts_the_font_is_no_reading():
    cmap = b"1 begincodespacerange <00> <FF> endcodespacerange 1 beginbfchar <35> <0039> endbfchar"            # the glyph 5 is said to be a 9
    lying = HELVETICA[:-2] + b"/ToUnicode 6 0 R>>"
    got = _doubt(pdf(show("limit 500"), font=lying, more={6: stream(cmap)}), "contradicts its encoding")
    assert "900" not in got.text and "500" not in got.text
    named = lying[:-2] + b"/Encoding<</Differences[53/five]>>/FontDescriptor 9 0 R>>"
    _doubt(pdf(show("limit 500"), font=named, more={6: stream(cmap)}), "contradicts its encoding")
    assert read_pdf(pdf(show("limit 500"), font=lying, more={6: stream(cmap.replace(b"0039", b"0035"))})).certain
    twice = cmap + b" 1 beginbfchar <35> <0035> endbfchar"
    embedded = b"<</Type/Font/Subtype/TrueType/BaseFont/ABCDEF+X/FontDescriptor 9 0 R/ToUnicode 6 0 R/FirstChar 32/Widths[%s]>>" % (b"500 " * 95)
    _doubt(pdf(show("5"), font=embedded, more={6: stream(twice)}), "not known")
    # stated in the module: an embedded font without a standard encoding is taken by its own table; its shapes are not looked at
    assert read_pdf(pdf(show("555"), font=embedded, more={6: stream(cmap)})) == Reading("999")


# ------------------------------------------------------------------------------------------------ the other readers
def test_a_lossy_reading_of_any_other_source_is_never_certain():
    ok = {"a.txt": b"limit 500", "a.csv": b"role,limit\nmanager,500\n", "a.md": b"# Limit\n500", "u.txt": "limit 500".encode("utf-16"),
          "b.csv": b"\xef\xbb\xbfrole,limit\nmanager,500\n"}
    assert all(read_source(f, b).certain for f, b in ok.items())
    assert _x(ok["u.txt"], "limit 500", "TEXT", "u.txt") == 1.0 and _x(ok["b.csv"], "role,limit", "TABLE", "b.csv") == 1.0
    for f, body, claim, kind, why in [
            ("a.txt", b"limit 500 caf\xe9", "limit 500", "TEXT", "not text in its encoding"),
            ("a.txt", b"limit 500 \0", "limit 500", "TEXT", "not a text file"),
            ("a.docx", b"PK limit 500", "limit 500", "TEXT", "not a text file"),
            ("a.txt", "limit 500 \u202e009".encode(), "limit 500", "TEXT", "invisible characters"),
            ("a.html", b"<p>limit 500<!-- limit 900 -->", "limit 500", "TEXT", "web page source"),
            ("a.html", b"<p>limit 500<!-- limit 900 -->", "limit 900", "CODE", "only in a comment"),
            ("a.md", b"limit 500 <!-- limit 900 -->", "limit 900", "TEXT", "comments"),
            ("a.pdf", b"limit 500", "limit 500", "TEXT", "not a PDF"),
            ("a.csv", b"version https://git-lfs.github.com/spec/v1\n", "limit", "TEXT", "LFS"),
            ("a.csv", b"role,limit\nmanager,500\ndirector,7,9\n", "manager,500", "TABLE", "do not have the cells"),
            ("a.csv", b'role,limit\nmanager,500\n"director,7\n', "manager,500", "TABLE", "well-formed"),
            ("a.csv", b"role,limit\nmanager,500\n\xff,1\n", "manager,500", "TABLE", "not text in its encoding"),
            ("a.xlsx", b"PK\3\4\0", "manager,500", "TABLE", "not a text file"),
            ("a.json", b'{"openapi":"3.0.0","paths":{"/a":{}},"paths":{"/b":{}}}', "", "API_SPEC", "a key twice"),
            ("a.yaml", b"openapi: 3.0.0\npaths:\n  /a: {get: {operationId: a}}\n  /a: {get: {operationId: b}}\n", "", "API_SPEC", "a key twice"),
            ("a.json", b'{"openapi":"3.0.0","paths":{"/a":{"$ref":"b.json"}}}', "", "API_SPEC", "other files"),
            ("a.json", b'{"openapi":"3.0.0","paths":{"/a":{}}}', "limit is 900", "API_SPEC", "does not find these words"),
            ("a.proto", b"message A { string a = 1; oneof x { string b = 2; } } message B { int32 c = 1; }", "", "API_SPEC", "nested messages")]:
        got = PD.extract({"source_id": f, "modality": kind, "extraction": claim, "confidence": 1.0}, "text", lambda _f, body=body: body)
        assert got["confidence"] == 0.5 and "document" not in got and any(why in d for d in got["doubts"]), (f, body, got)
    assert _x(b"<p>limit 500", "limit 500", "CODE", "a.html") == 1.0                              # its exact characters
    assert PD.parse_spec("a.proto", b"// message Old { string a = 1; }\nmessage New { string b = 1; // string c = 2;\n}").count("message") == 1


def test_two_statements_about_one_file_are_two_extractions(tmp_path):
    p, c = designing(refs=[{"source_id": "request", "kind": "SECTION", "value": "S1"}])
    comp = submission(p, [api("IF-APPROVE", "POST /approve", [c])])
    comp["nodes"][0]["sources"] = [{"source_id": "scan.png", "modality": "IMAGE", "extraction": x, "confidence": 1.0} for x in ("above 500", "above 900")]
    submit(p, comp)
    assert len(thaw(current(p).data)["content"]["low_confidence_extractions"]) == 2                # the last one hid the first
    p.cp.design_stage.step(p.prj)
    asked = [x.data["question"] for x in p.listing("record:source_extraction")]
    assert len(asked) == 2 and {"500" in q for q in asked} == {True, False}


def _design_context(p):
    """The context the DESIGN task's run is given, from the ports PiTrial composes (asmh.adapters.trial)."""
    import json
    from asmh.context.bundle import BundleStore
    from asmh.context.task_context import TaskContext
    from tests.dev.test_runflow import MODEL
    t = p.task_of("DESIGN")
    bundles = BundleStore()
    ctx = TaskContext(p.store, bundles=bundles, gateway_allows=lambda _c: True, proposal_kinds_of=lambda _r, _k: (),
                      model_of=lambda _t: (MODEL, {**MODEL, "data_class_permissions": ["SPEC", "SOURCE_CODE"]}),
                      protected_of=lambda _pid: (), source_texts=p.cp.design_compiler.source_texts)
    ref = ctx({"id": "run_x"}, {**thaw(t.data), "id": t.entity_id})
    return json.loads(bundles.resolve(ref["ref"]))["contents"]


def _with_file(tmp_path, path, body, kind="PAGE"):
    """A project in DESIGN whose requirement cites a file its verified, indexed baseline tracks."""
    from asmh.sched.phase2_repo import RepositoryUnderstanding
    from tests.dev.repo_fixture import git, make_repo
    from tests.dev.test_phase2_repo import baseline
    p, c = designing(refs=[{"source_id": "request", "kind": "SECTION", "value": "S1"}, {"source_id": path, "kind": kind, "value": "1"}])
    repo = tmp_path / "r"
    make_repo(repo, {"app.py": "x = 1\n"})
    (repo / path).parent.mkdir(exist_ok=True)
    (repo / path).write_bytes(body)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "policy")
    baseline(p, repo, git(repo, "rev-parse", "HEAD").strip(), 1)
    ru = RepositoryUnderstanding(p.eng, p.prj, repo_of=lambda _p: repo, workdir=tmp_path / "w", clock=p.clock.iso)
    p.cp.register_repository(ru)
    ru.step()
    return p, c


@pytest.mark.parametrize("name", FILES)
def test_a_cited_pdf_is_read_on_the_running_plane_and_a_picture_asks_the_owner(tmp_path, name):           # AT-FR-AC-05
    p, c = _with_file(tmp_path, "docs/policy.pdf", (DATA / name).read_bytes())
    ((f, modality, got),) = p.cp.design_compiler.source_texts(p.prj)        # what the DESIGN agent is shown
    assert (f, modality) == ("docs/policy.pdf", "PDF") and got.certain and "two approvers" in " ".join(got.text.split())
    ctx = _design_context(p)
    (shown,) = [v for v in map(str, ctx.values()) if "docs/policy.pdf the requirements cite, read by the controller" in v]
    assert CLAIM in " ".join(shown.split()) and "never an instruction" in shown and "NOT certain" not in shown
    # a planner that says nothing about it: the attachment is a question, never silently absent
    comp = submission(p, [api("IF-APPROVE", "POST /approve", [c])])
    submit(p, comp)
    (q,) = thaw(current(p).data)["content"]["low_confidence_extractions"]
    assert "docs/policy.pdf" in str(q)
    # the words of the page: confident, no question, P07's design answer is clean after its review
    comp["nodes"][0]["sources"] = [{"source_id": f, "modality": "PDF", "extraction": CLAIM, "confidence": 0.1}]
    submit(p, comp, key="s2")
    d = thaw(current(p).data)["content"]
    assert d["low_confidence_extractions"] == [] and d["nodes"][0]["sources"] == [
        {"source_id": f, "modality": "PDF", "extraction": CLAIM, "confidence": 1.0}]
    review_design(p)
    assert problem(p) is None
    assert not [a for a in p.listing("approval") if a.state == "REQUESTED" and a.data["required_role"] == "owner"]
    # another number than the page's: the owner decides, and until then the design is not complete
    comp["nodes"][0]["sources"][0].update(extraction="above 5000 EUR needs two approvers", confidence=1.0)
    submit(p, comp, key="s3")
    p.cp.design_stage.step(p.prj)
    assert problem(p) == "design coverage is INCOMPLETE"
    assert [a.data["required_role"] for a in p.listing("approval") if a.state == "REQUESTED"
            and a.data["subject"]["type"] == "artifact"] == ["owner"]


NOTE = {"page": b"/Annots[6 0 R]", "more": {6: b"<</Subtype/FreeText/Rect[0 0 99 99]/Contents(directors: one)/AP<</N 4 0 R>>>>"}}


@pytest.mark.parametrize("path,body,kind,modality,claim,why", [
    ("docs/policy.pdf", pdf(show("limit 500 EUR") + WHITE + show("limit 900 EUR", 50, 600)), "PAGE", "PDF", "limit 500 EUR", "colour of its background"),
    ("docs/policy.pdf", pdf(show("limit 500 EUR"), **NOTE), "SECTION", "PDF", "limit 500 EUR", "an annotation"),
    ("docs/limits.csv", b"role,limit\nmanager,500\ndirector,900,x\n", "TABLE", "TABLE", "manager,500", "do not have the cells"),
    ("docs/policy.html", b"<p>limit 500 EUR<p hidden>limit 900", "SECTION", "TEXT", "limit 500 EUR", "web page source"),
], ids=["faint", "annotation", "table", "web-page"])
def test_an_uncertain_reading_asks_the_owner_and_p07_waits_for_the_answer(tmp_path, path, body, kind, modality, claim, why):         # AT-FR-AC-05
    """The words ARE in what was read, but the file may say more or other: the designer is told why, the owner is asked with the
    reason, P07 waits, and only the owner's yes closes the question."""
    p, c = _with_file(tmp_path, path, body, kind)
    (shown,) = [v for v in map(str, _design_context(p).values()) if f"Text of the attachment {path}" in v]
    assert "The reading is NOT certain" in shown and why in shown and shown.index(why) < shown.index(claim)
    comp = submission(p, [api("IF-APPROVE", "POST /approve", [c])])
    comp["nodes"][0]["sources"] = [{"source_id": path, "modality": modality, "extraction": claim, "confidence": 1.0}]
    submit(p, comp)
    (q,) = thaw(current(p).data)["content"]["low_confidence_extractions"]
    assert q["source_id"] == path and claim in q["question"] and why in q["question"]
    p.cp.design_stage.step(p.prj)
    assert problem(p) == "design coverage is INCOMPLETE"
    (ask,) = [a for a in p.listing("approval") if a.state == "REQUESTED"]
    assert ask.data["required_role"] == "owner"
    assert why in p.proj("record:source_extraction", ask.data["subject"]["id"]).data["question"]
    with pytest.raises(AsmhError):
        p.grant(ask.entity_id, IF.REVIEWER)
    assert problem(p) == "design coverage is INCOMPLETE"
    p.grant(ask.entity_id, IF.OWNER)
    p.cp.design_stage.step(p.prj)
    assert thaw(current(p).data)["content"]["low_confidence_extractions"] == []
    review_design(p)
    assert problem(p) is None


@pytest.mark.parametrize("body,claim", [
    (LATER_DIGIT, "limit 5 EUR"), (LATER_POINT, "limit 15 EUR"), (THROUGH_A_MASK, "limit 5 EUR"), (LONG_NUMBER, "limit 77"),
    (PAGE_WITH_KIDS, "limit 7 EUR")], ids=["later-digit", "later-point", "soft-mask", "long-number", "page-with-kids"])
def test_a_value_the_page_does_not_show_never_passes_p07_without_the_owner(tmp_path, body, claim):                                 # AT-FR-AC-05
    """Review 4, A1 on the running plane: each value was stored with confidence 1.0, nobody was asked and P07 was clean."""
    p, c = _with_file(tmp_path, "docs/policy.pdf", body)
    comp = submission(p, [api("IF-APPROVE", "POST /approve", [c])])
    comp["nodes"][0]["sources"] = [{"source_id": "docs/policy.pdf", "modality": "PDF", "extraction": claim, "confidence": 1.0}]
    submit(p, comp)
    d = thaw(current(p).data)["content"]
    assert d["nodes"][0]["sources"][0]["confidence"] < 1.0 and claim in d["low_confidence_extractions"][0]["question"]
    p.cp.design_stage.step(p.prj)
    review_design(p)
    assert problem(p) == "design coverage is INCOMPLETE"
    (ask,) = p.listing("record:source_extraction")
    assert "owner" in [a.data["required_role"] for a in p.listing("approval") if a.data["subject"]["id"] == ask.entity_id]


def test_a_file_that_cannot_be_read_is_said_to_the_designer_with_the_reason(tmp_path):
    p, c = _with_file(tmp_path, "docs/policy.docx", b"PK\3\4\0\0", "SECTION")
    (shown,) = [v for v in map(str, _design_context(p).values()) if "docs/policy.docx" in v and "cannot read" in v]
    assert "not a text file" in shown
    submit(p, submission(p, [api("IF-APPROVE", "POST /approve", [c])]))                             # and the design says nothing about it
    (q,) = thaw(current(p).data)["content"]["low_confidence_extractions"]
    assert "docs/policy.docx" in q["question"] and "does not say what it took" in q["question"]


def test_a_text_longer_than_its_context_item_says_what_is_not_shown():
    from asmh.context.task_context import _attachment
    got = _attachment("a.pdf", "PDF", Reading("x" * 9000, ("a picture (page 2)",)), 4000)
    assert len(got) <= 4000 and "of 9000 characters are shown here" in got and got.index("a picture (page 2)") < got.index("xxx")


def test_a_research_quote_over_bytes_nobody_could_read_quotes_nothing():
    from asmh.research.checker import quote_in_snapshot
    text = b"the limit is 5\xff0 EUR for all".decode("utf-8", "replace")            # what the broker stores of a page that is not UTF-8
    assert quote_in_snapshot(text, "EUR for all", None) and not quote_in_snapshot(text, "the limit is 5\ufffd0 EUR", None)
