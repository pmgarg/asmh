"""S2.4.1, AT-FR-AC-05: sources in PDFs and images on the phase 2 control plane. A PDF the repository tracks is read by the
controller itself; what a picture shows (a scan, an image file) is only claimed by a model and becomes the owner's question.

The fixtures data/pdf/policy-*.pdf are one synthetic page printed by Chromium and by LibreOffice.

TRUST: the text comes from the file at the indexed baseline commit; the planner writes the claim that is looked for in it, its
confidence is not read. A statement the reader does not find is never confident, whatever the reason."""
from __future__ import annotations

import zlib
from pathlib import Path
from types import SimpleNamespace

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


@pytest.mark.parametrize("kind,paint", [(k, p) for k in (1, 2, 3, 4) for p in ("sh", "pattern")])
def test_a_shading_that_can_draw_a_shape_is_a_doubt_and_a_gradient_is_none(kind, paint):
    sh = b"<</ShadingType %d/ColorSpace/DeviceGray/Function 6 0 R/Coords[%s]>>" % (kind, b"0 0 0 9" if kind == 2 else b"0 0 0 0 0 9")
    body, res = (b"q 50 400 200 200 re W n /S sh Q ", b"/Shading<</S %s>>" % sh) if paint == "sh" else (
        b"q /Pattern cs /S scn 50 400 200 200 re f Q ", b"/Pattern<</S<</PatternType 2/Shading %s>>>>" % sh)
    got = read_pdf(pdf(at("limit", 50) + body, resources=res, more={6: b"<</FunctionType 2/Domain[0 1]/C0[1]/C1[0]/N 1>>"}))
    assert got.certain == (kind in (2, 3)), got


APART = at("approval is", 50) + at("needed", 145)                                                 # 36 points between them
BETWEEN = {
    "later": APART + at("not", 122),
    "before both": at("not", 122) + APART,
    "after another line": APART + at("directors", 50, 600) + at("not", 122),
    "one TJ with a wide gap": b"BT /F1 12 Tf 50 700 Td [(approval is) -3000 (needed)] TJ ET " + at("not", 122),
    "a very wide gap": at("approval is", 50) + at("needed", 500) + at("not", 300),
    "smaller and a little higher": APART + at("not", 122, 704, 9),
    "two words": APART + at("not", 116) + at("yet", 134, 700, 6),
    "in a form": APART + b"/X Do ",
    "up the page": b"q 0 1 -1 0 800 0 cm " + APART + at("not", 122) + b"Q ",
}


@pytest.mark.parametrize("name", sorted(BETWEEN))
def test_a_word_between_two_texts_of_a_line_is_a_doubt_at_any_distance(name):                                    # review 4, FD3
    form = {"resources": b"/XObject<</X 6 0 R>>", "more": {6: stream(at("not", 122), b"/Type/XObject/Subtype/Form/BBox[0 0 612 792]"
                                                                     b"/Resources<</Font<</F1 5 0 R>>>>")}} if name == "in a form" else {}
    body = pdf(BETWEEN[name] + at("limit 5", 50, 500), **form)
    _doubt(body, "another order")
    assert _x(body, "approval is needed") == 0.5 and _x(body, "approval is") == 0.5 and _x(body, "limit 5") == 1.0    # only that line


def test_cells_words_and_footnote_marks_in_their_places_are_no_doubt():
    """Rows cell by cell, columns one after the other, a line under or over the gap, a justified line, the mark of a footnote."""
    rows = b"".join(at(t, x, y) for y in (600, 585) for t, x in (("role", 50), ("limit", 200), ("approver", 350)))
    columns = b"".join(at(t, x, y) for t, x in (("alpha", 50), ("beta", 200), ("gamma", 350)) for y in (500, 485))
    lines = at("above", 50, 400) + at("above", 200, 400) + at("below", 120, 388) + at("over", 120, 412)
    marks = at("sum", 50, 300) + at("total", 90, 300) + at("a", 73, 305, 6)
    got = read_pdf(pdf(APART + rows + columns + lines + marks))
    assert got.certain, got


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


@pytest.mark.parametrize("more,mapped,certain", [
    (b"", b"<0035>", True), (b"/CIDToGIDMap/Identity", b"<0035>", True), (b"/CIDToGIDMap 7 0 R", b"<0035>", False),
    (b"", b"<200B>", False), (b"", b"<00AD>", True)],
    ids=["plain", "identity", "glyph-map", "nothing-to-see", "soft-hyphen"])
def test_a_table_that_chooses_other_glyphs_or_hides_a_letter_is_a_doubt(more, mapped, certain):                   # review 4, A2
    font = (b"<</Type/Font/Subtype/Type0/BaseFont/AAAAAA+X/Encoding/Identity-H/ToUnicode 6 0 R/DescendantFonts[<</Type/Font/Subtype/"
            b"CIDFontType2/BaseFont/AAAAAA+X/DW 500%s>>]>>" % more)
    table = stream(b"1 begincodespacerange <0000> <FFFF> endcodespacerange 2 beginbfrange <0020> <0034> <0020> <0036> <007e> <0036> endbfrange "
                   b"1 beginbfchar <0035> " + mapped + b" endbfchar")
    text = "".join("%04x" % ord(c) for c in "limit 500").encode()
    got = read_pdf(pdf(b"BT /F1 12 Tf 50 700 Td <%s> Tj ET" % text, font=font, more={6: table, 7: stream(b"\0\0" * 200)}))
    assert got.certain == certain, got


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
            ("a.proto", b'import "b.proto"; message A { string a = 1; } message B { b.C c = 1; }', "", "API_SPEC", "other files")]:
        got = PD.extract({"source_id": f, "modality": kind, "extraction": claim, "confidence": 1.0}, "text", lambda _f, body=body: body)
        assert got["confidence"] == 0.5 and "document" not in got and any(why in d for d in got["doubts"]), (f, body, got)
    assert _x(b"<p>limit 500", "limit 500", "CODE", "a.html") == 1.0                              # its exact characters
    assert PD.parse_spec("a.proto", b"// message Old { string a = 1; }\nmessage New { string b = 1; // string c = 2;\n}")[0].count("message") == 1


# ------------------------------------------------------------------------------------------------ review of 24 December: what was certain and wrong
def _extract(sid, modality, body, said):
    return PD.extract({"source_id": sid, "modality": modality, "extraction": said, "confidence": 1.0}, None, lambda _f: body)


@pytest.mark.parametrize("content,said", [
    (show("The limit is") + show("500 EUR", 121) + b"BT /F1 12 Tf 114.4 700 Td (1) Tj ET ", "limit is 500"),                  # the page shows 1500 EUR
    (b"BT /F1 12 Tf 50 700 Td [(The limit is )-556(500 EUR)] TJ ET BT /F1 12 Tf 114 700 Td (1) Tj ET ", "limit is 500"),
    (show("The limit is 5") + b"BT /F1 12 Tf 115.5 700 Td (00 EUR) Tj ET ", "limit is 5"),                                    # 5 00 EUR
    (show("Rate 25 percent") + b"BT /F1 12 Tf 82.6 700 Td (.) Tj ET ", "Rate 25 percent"),                                    # 2.5
    (show("Offset 500") + b"BT /F1 12 Tf 85 700 Td (-) Tj ET ", "Offset 500"),                                                # -500
    (show("limit 10") + show("x", 300) + b"BT /F1 7 Tf 88.5 705 Td (2) Tj ET ", "limit 10")])                                 # ten squared
def test_a_statement_whose_neighbours_touch_it_is_never_certain(content, said):
    assert _x(pdf(content), said) == 0.5
    assert _x(pdf(content + show("another line", 50, 500)), "another line") == 1.0                 # the doubt is about its line


def test_one_number_in_three_runs_is_one_number():
    """Its thin middle part does not make the outer parts look like texts that touch; many doubts on a page are doubts about the page."""
    fonts = {**objects(show("Rate 1") + b"BT /F2 12 Tf 83.346 700 Td (.) Tj /F1 12 Tf (5) Tj ET", more={6: HELVETICA.replace(b"Helvetica", b"Helvetica-Bold")}),
             3: b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R/F2 6 0 R>>>>>>"}
    assert read_pdf(classic(fonts)) == Reading("Rate 1.5") and _x(classic(fonts), "Rate 1") == 0.5
    many = b"".join(show("a", 50 + 50 * (i % 10), 50 + i) * 2 for i in range(400))
    got = read_pdf(pdf(many + show("limit 500")))
    assert len(got.spots) <= 2 and all(s[2] is None for s in got.spots) and _x(pdf(many + show("limit 500")), "limit 500") == 0.5


def test_a_quotation_ends_where_its_words_and_numbers_end():
    for more in ("0", "00", " 000", "'000", ",000", ".5", ",5", "\u2009000", " \n000", "/10", "e3", "-10", "\u201310", ":30", "\u00d710", "\u00b2", "th"):
        body = f"The limit is 5{more} EUR".encode()
        assert _x(body, "limit is 5", "TEXT", "p.txt") == 0.5 and _x(body, f"limit is 5{more}", "TEXT", "p.txt") == 1.0, more
    for before in ("1", "1 ", "1.", "1,", "1'", "-", "\u2212"):
        assert _x(f"Pay {before}500 EUR".encode(), "500 EUR", "TEXT", "p.txt") == 0.5, before
    for text in ("The limit is 5.", "(The limit is 5)", "The limit is 5, or 7", "The limit is 5 EUR", "The limit is 5\n6 people", "x. The limit is 5"):
        assert _x(text.encode(), "limit is 5", "TEXT", "p.txt") == 1.0, text
    assert _x(b"max_limit = 5", "limit = 5", "CODE", "a.py") == 0.5 and _x(b"a manager-free zone", "a manager", "TEXT", "p.txt") == 0.5


TINT = b"<</FunctionType 2/Domain[0 1]/C0[1 1 1]/C1[%s]/N 1>>"


@pytest.mark.parametrize("before,kw", [
    (b"/S cs 1 scn ", {"resources": b"/ColorSpace<</S[/Separation/Black/DeviceRGB " + TINT % b"1 1 1" + b"]>>"}),
    (b"/G gs ", {"resources": b"/ExtGState<</G<</TR<</FunctionType 2/Domain[0 1]/C0[1]/C1[1]/N 1>>>>>>"}),
    (b"/G gs ", {"resources": b"/ExtGState<</G<</TR2[9 0 R 9 0 R 9 0 R 9 0 R]>>>>"}),
    (b"0 g ", {"resources": b"/ColorSpace<</DefaultGray[/Separation/X/DeviceRGB " + TINT % b"1 1 1" + b"]>>"}),
    (b"1 Tr 0.5 w [0 1000] 500 d ", {}), (b"1 Tr 0.01 w ", {}), (b"2 Tr 5 w 1 G ", {}),
    (b"/C cs 1 scn ", {"resources": b"/ColorSpace<</C[/CalGray<</WhitePoint[0.95 1 1.08]/Gamma 0.01>>]>>"})])
def test_text_nobody_sees_is_doubted_whatever_hides_it(before, kw):
    assert _x(pdf(b"q " + before + show("for directors") + b"Q ", **kw), "for directors") == 0.5


def test_a_colour_that_is_seen_is_certain():
    for before, kw in [(b"/S cs 1 scn ", {"resources": b"/ColorSpace<</S[/Separation/Black/DeviceRGB " + TINT % b"0 0 0" + b"]>>"}),
                       (b"/G gs ", {"resources": b"/ExtGState<</G<</TR/Identity/TR2/Default>>>>"}), (b"1 Tr 0.5 w [] 0 d ", {}),
                       (b"/C cs 0 scn ", {"resources": b"/ColorSpace<</C[/CalGray<</WhitePoint[0.95 1 1.08]/Gamma 2.2>>]/DefaultRGB[/CalRGB<</WhitePoint[0.95 1 1.08]>>]>>"})]:
        assert _x(pdf(b"q " + before + show("for directors") + b"Q ", **kw), "for directors") == 1.0, (before, read_pdf(pdf(b"q " + before + show("a") + b"Q ", **kw)))


def two_pages(first: bytes, second: bytes, resources: bytes = b"", more: dict | None = None) -> bytes:
    page = b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents %d 0 R/Resources<</Font<</F1 5 0 R/T3 6 0 R>>" + resources + b">>>>"
    square = b"600 0 d1 0 0 500 500 re f"
    drawn = b"<</Type/Font/Subtype/Type3/FontBBox[0 0 0 0]/FontMatrix[0.001 0 0 0.001 0 0]/CharProcs<</b 7 0 R>>/Encoding<</Differences[33/b]>>/FirstChar 33/Widths[600]>>"
    return classic({1: b"<</Type/Catalog/Pages 2 0 R>>", 2: b"<</Type/Pages/Kids[3 0 R 8 0 R]/Count 2>>", 3: page % 4, 4: stream(first), 5: HELVETICA,
                    6: drawn, 7: stream(square), 8: page % 9, 9: stream(second), **(more or {})})


def test_a_doubt_is_about_its_page_or_line_and_not_about_the_whole_file():
    bullet = b"BT /T3 12 Tf 30 600 Td (!) Tj ET "
    drawing = b"300 300 m 310 330 l 320 300 l 315 310 l 305 310 l h f "
    body = two_pages(show("limit 500") + bullet + show("one approver", 50, 600), show("limit 900") + drawing)
    got = read_pdf(body)
    assert {d.rsplit("(", 1)[1] for d in got.doubts} == {"page 1)", "page 2)"}, got.doubts                     # all are listed
    assert _x(body, "limit 500") == 1.0                                  # neither the drawing of page 2 nor the bullet elsewhere
    x = _extract("p.pdf", "PDF", body, "one approver")
    assert x["confidence"] == 0.5 and any("drawings of the file (page 1)" in d for d in x["doubts"])            # the bullet stands on its line
    x = _extract("p.pdf", "PDF", body, "limit 900")
    assert x["confidence"] == 0.5 and x["doubts"] == ["a drawing, which is not read (page 2)"]
    x = _extract("p.pdf", "PDF", body, "one approver limit 900")          # over the page break: the doubts of both
    assert x["confidence"] == 0.5 and {d[-3:-1] for d in x["doubts"]} == {" 1", " 2"}
    assert _extract("p.pdf", "PDF", body, "limit 700")["doubts"][-1] == "the controller does not find these words in what it can read of the file"
    # the same words on a page without a doubt: that place counts
    assert _x(two_pages(show("limit 500") + drawing, show("limit 500")), "limit 500") == 1.0
    # a drawn letter that paints far from where it stands, or does more than paint, is doubted where it may paint
    for proc in (b"600 0 d1 0 0 500 9000 re f", b"600 0 d0 /G gs 0 0 9 9 re f", b"600 0 d0 BT (x) Tj ET"):
        assert _x(two_pages(show("limit 500") + bullet, b"", more={7: stream(proc)}), "limit 500") == 0.5, proc
    # what holds for the whole file holds for every page
    whole = classic(objects(show("limit 500"), catalog=b"/AcroForm<</XFA 6 0 R>>", more={6: stream(b"x")}))
    assert "dynamic form" in _extract("p.pdf", "PDF", whole, "limit 500")["doubts"][0]


@pytest.mark.parametrize("sid,body,said", [
    ("a.yaml", b"openapi: 3.0.0\npaths:\n  /a:\n    get:\n      # maximum is 100\n      responses: {200: {description: maximum is 500}}\n", "maximum is 100"),
    ("a.proto", b"// maximum is 100\nmessage A { string id = 1; } /* maximum is 500 */", "maximum is 100"),
    ("a.json", b'{"openapi":"3.0.0","paths":{},"x-a":{"limit": 100, "limit": 500}}', '"limit": 100'),
    ("r.csv", b"country,days\nDE,14,30\nFR,14\n", "DE,14,30"),
    ("d.csv", b"country,days,days\nDE,14,30\n", "DE,14,30"), ("s.csv", b"country;days\nDE;14\n", "DE;14"),
    ("p.md", b"The limit is ~~100~~ 500 EUR", "100"), ("p.md", b"~~The limit is 100 EUR.~~\n\nThe limit is 500 EUR", "The limit is 100 EUR"),
    ("p.md", b"[//]: # (The limit is 100)\nThe limit is 500", "The limit is 100"), ("p.md", b"<div hidden>The limit is 100</div>\nThe limit is 500", "The limit is 100"),
    ("p.md", b'[a]: http://x.org "The limit is 100"\nThe limit is 500', "The limit is 100"),
    ("p.rst", b".. The limit is 100\n\nThe limit is 500", "The limit is 100"), ("p.rst", b"..\n   The limit is 100\n\nThe limit is 500", "The limit is 100"),
    ("p.adoc", b"// The limit is 100\nThe limit is 500", "The limit is 100"), ("p.adoc", b"////\nThe limit is 100\n////\nThe limit is 500", "The limit is 100"),
    ("a.py", b"x = 500  # limit is 100\n", "limit is 100"), ("a.c", b"int x = 500; // limit is 100\n", "limit is 100"), ("a.php", b"<?php /* limit is 100 */ ?>", "limit is 100")])
def test_what_a_file_does_not_state_is_not_certain_by_any_modality(sid, body, said):
    for modality in ("TEXT", "CODE", *(("API_SPEC",) if sid[2:] in ("yaml", "json", "proto") else ()), *(("TABLE",) if sid.endswith("csv") else ())):
        if modality == "CODE" and b"<div hidden>" in body:
            continue                                                                        # its exact characters
        assert _extract(sid, modality, body, said)["confidence"] == 0.5, modality


def test_what_the_same_files_do_state_is_certain():
    for sid, modality, body, said in [
            ("a.yaml", "TEXT", b"a: 1\n---\nlimit: 500 # was 100\n", "limit: 500"), ("a.py", "CODE", b"x = 500  # limit is 100\n", "x = 500"),
            ("p.md", "TEXT", b"# Policy\nSee [a].\n\n[a]: http://x.org\nThe limit is **500** EUR <br> x", "The limit is **500** EUR"),
            ("p.rst", "TEXT", b"Policy\n======\n\n.. note:: The limit is 500\n\n| a | b |\n", "The limit is 500"), ("p.adoc", "TEXT", b"= Policy\nThe limit is 500", "The limit is 500"),
            ("c.csv", "TABLE", b"country,days\nDE,14\n", "country,days\nDE,14"), ("a.c", "CODE", b'#define LIMIT 500\nchar *u = "http://x";', "#define LIMIT 500")]:
        assert _extract(sid, modality, body, said)["confidence"] == 1.0, sid


OAS = {"openapi": "3.0.3", "info": {"title": "x", "version": "1.0"}, "security": [{"key": []}],
       "components": {"schemas": {"O": {"type": "object", "properties": {"id": {"type": "string"}, "s": {"$ref": "#/components/schemas/S"}}}, "S": {"enum": ["A", "B"]}},
                      "parameters": {"P": {"name": "page", "in": "query", "schema": {"type": "integer"}}},
                      "responses": {"R": {"description": "made", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/O"}}}},
                                    "E": {"description": "bad", "content": {"application/problem+json": {"schema": {"type": "object"}}}}},
                      "requestBodies": {"B": {"required": True, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/O"}}}}}},
       "paths": {"/orders/{id}": {"parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
                                  "get": {"operationId": "read", "parameters": [{"name": "status", "in": "query", "required": True, "schema": {"type": "string"}},
                                                                                {"$ref": "#/components/parameters/P"}, {"name": "X-Tenant", "in": "header", "required": True, "schema": {"type": "string"}}],
                                          "responses": {"200": {"$ref": "#/components/responses/R"}, "400": {"$ref": "#/components/responses/E"}}},
                                  "put": {"operationId": "write", "requestBody": {"$ref": "#/components/requestBodies/B"}, "responses": {"204": {"description": "ok"}}}}}}


def _spec(doc, name="a.json"):
    import json
    return _extract(name, "API_SPEC", json.dumps(doc).encode() if isinstance(doc, dict) else doc, "")


def test_an_openapi_file_is_read_with_its_parameters_and_references():
    from asmh.arch.api import spec_catalogue
    got = _spec(OAS)
    assert got["confidence"] == 1.0, got
    read, write = (i for i in spec_catalogue(got["document"]))
    schema = {"type": "object", "properties": {"id": {"type": "string"}, "s": {"enum": ["A", "B"]}}}
    p = read["signature"]["parameters"]
    assert read["signature"]["returns"] == schema and read["signature"]["error_bodies"] == {"400": {"type": "object"}}
    assert p["required"] == ["header", "path", "query"] and p["properties"]["query"] == {
        "type": "object", "properties": {"page": {"type": "integer"}, "status": {"type": "string"}}, "required": ["status"]}
    assert p["properties"]["header"]["required"] == ["X-Tenant"] and p["properties"]["path"]["required"] == ["id"]
    assert read["semantics"]["preconditions"] == ["the caller is authorised by key"] and read["semantics"]["errors"] == [{"code": "400", "condition": "bad"}]
    assert write["signature"]["parameters"]["properties"]["body"] == schema and "body" in write["signature"]["parameters"]["required"]


@pytest.mark.parametrize("change,why", [
    (lambda d, op: op.update(requestBody={"content": {"multipart/form-data": {"schema": {}}}}), "not JSON"),
    (lambda d, op: op["responses"].update({"200": {"$ref": "#/components/responses/None"}}), "a part it does not have"),
    (lambda d, op: d["components"]["schemas"].update(S={"$ref": "b.json#/S"}), "other files"),
    (lambda d, op: d["components"]["schemas"].update(S={"properties": {"o": {"$ref": "#/components/schemas/O"}}}), "contains itself"),
    (lambda d, op: op.update(callbacks={"a": {}}), "callbacks"),
    (lambda d, op: op["responses"].update({"202": {"description": "later"}}), "several success answers"),
    (lambda d, op: op["responses"]["400"].update({"$ref": "#/components/responses/E", "headers": {}}), "beside a reference"),
    (lambda d, op: op["parameters"].append({"name": "f", "in": "query", "style": "deepObject", "schema": {}}), "whose form is not read"),
    (lambda d, op: op["parameters"].append({"name": "f", "in": "query", "content": {"application/json": {}}}), "whose form is not read"),
    (lambda d, op: op["parameters"].append({"name": "f", "in": "path", "required": True, "schema": {}}), "its path does not name"),
    (lambda d, op: d["paths"].update({"/y": {"trace": {}}}), "trace"), (lambda d, op: d.update(openapi="4.0"), "version"),
    (lambda d, op: d.update(webhooks={"a": {}}), "webhooks")])
def test_what_the_reader_of_an_openapi_file_leaves_out_is_a_doubt(change, why):
    import copy
    d = copy.deepcopy(OAS)
    change(d, d["paths"]["/orders/{id}"]["get"])
    got = _spec(d)
    assert got["confidence"] == 0.5 and "document" not in got and any(why in x for x in got["doubts"]), got


PROTO = b"""syntax = "proto3"; package shop.v1;
enum State { option allow_alias = false; NEW = 0; PAID = 1; }
message Order { reserved 4, 6 to 9; string id = 1 [deprecated = true]; State state = 2; map<string, Line> lines = 3;
  oneof pay { string card = 5; bytes cash = 10; }
  message Line { optional uint32 count = 1; repeated string tags = 2; } }
message Ask { string id = 1; }
service Shop { rpc GetOrder(Ask) returns (stream shop.v1.Order); }"""


@pytest.mark.parametrize("body", [b'{"openapi": "3.0.0", %s}', b'{"\\u006fpenapi": "3.0.0", %s}', b'{"open\\u0061pi": "3.0.0", %s}', b'{"openap\\u0069": "3.0.0", %s}',
                                  b'"\\x6fpenapi": 3.0.0\n%s', b'"\\U0000006fpenapi": 3.0.0\n%s'])
def test_a_specification_is_in_the_reuse_catalogue_however_its_key_is_written(body):
    """C10.6: a file skipped here would let the design add an interface the repository already has."""
    json_paths, name = b'"paths": {"/a": {"get": {"operationId": "a", "responses": {"200": {"description": "x"}}}}}', "a.json" if body.startswith(b"{") else "a.yaml"
    files = {name: body % json_paths, "b.json": b'{"text": "caf\\u00e9"}'}
    repo = SimpleNamespace(current=lambda: (None, {"commit": "0" * 40}, None), baseline_files=lambda suffixes: sorted(files), baseline_file=files.get)
    got = PD.read_specs(repo)
    assert list(got["files"]) == [name] and "/a" in str(got["files"][name]), got


def test_a_proto_file_is_read_with_its_nested_messages_enums_and_services():
    from asmh.arch.api import spec_catalogue
    plain = PROTO.replace(b" option allow_alias = false;", b"")
    got = _spec(plain, "a.proto")
    assert got["confidence"] == 1.0, got
    by = {i["name"]: i for i in spec_catalogue(got["document"])}
    assert set(by) == {"Order", "Order.Line", "Ask", "Shop.GetOrder"}
    f = {x["name"]: x for x in by["Order"]["signature"]["fields"]}
    assert f["state"]["enum"] == {"NEW": 0, "PAID": 1} and f["card"]["oneof"] == "pay" and f["lines"]["type"] == "map<string, Line>"
    assert f["id"]["options"] == {"deprecated": True} and by["Order"]["signature"]["reserved"] == ["4, 6 to 9"]
    assert by["Order.Line"]["signature"]["fields"][0] == {"name": "count", "type": "uint32", "number": 1, "repeated": False, "optional": True}
    call = by["Shop.GetOrder"]
    assert call["kind"] == "API_OPERATION" and call["signature"]["operation"] == "RPC /shop.v1.Shop/GetOrder" and call["signature"]["response"]["stream"] is True
    assert call["signature"]["request"] == {"message": "Ask", "fields": [{"name": "id", "type": "string", "number": 1, "repeated": False}]}
    for body, why in [(PROTO, "options that are not read"), (plain + b" message X { Nowhere n = 1; }", "does not declare"),
                      (plain + b" message X { extensions 100 to 199; }", "extensions"), (plain + b" enum Free { A = 0; }", "no message uses"),
                      (plain + b" extend Order { string x = 100; }", "extends"), (plain + b" message X { string a = 1; string b = 1; }", "one number")]:
        got = _spec(body, "a.proto")
        assert got["confidence"] == 0.5 and any(why in x for x in got["doubts"]), (why, got)


# ------------------------------------------------------------------------------------------------ files made to be slow or large
def _heavy(content: bytes, **kw) -> bytes:
    return pdf(zlib.compress(content, 9), filt=b"/Filter/FlateDecode", **kw)


def _bomb(depth: int) -> bytes:
    body = "openapi: 3.0.0\nx0: &x0 {type: string}\n" + "".join(
        f"x{i}: &x{i} {{type: object, properties: {{{', '.join(f'p{j}: *x{i - 1}' for j in range(10))}}}}}\n" for i in range(1, depth))
    return (body + 'paths:\n  /a: {get: {responses: {200: {description: ok, content: {application/json: {schema: *x%d}}}}}}\n' % (depth - 1)).encode()


HOSTILE = {
    "paint": lambda: _heavy(b"0 0 612 792 re f\n" * 60_000 + b"BT /F1 9 Tf 9 9 Td " + b"(a) Tj T* " * 60_000 + b"ET"),
    "operands": lambda: _heavy(b"[]" * 8_000_000), "states": lambda: _heavy(b"/G gs " * 30_000, resources=b"/ExtGState<</G<<%s>>>>" % b"".join(b"/k%d 1" % i for i in range(60_000))),
    "annotations": lambda: classic({**objects(b""), 2: b"<</Type/Pages/Kids[%s]/Count 5000>>" % (b"<</MediaBox[0 0 9 9]/Annots 6 0 R>>" * 5000),
                                    6: b"[" + b"8 0 R " * 100_000 + b"]", 8: b"<</Subtype/Popup>>"})}


@pytest.mark.parametrize("name", HOSTILE)
def test_work_in_a_pdf_is_bounded_by_what_it_costs(name):
    import time
    body, at = HOSTILE[name](), time.process_time()
    assert read_pdf(body).text is None and time.process_time() - at < 25


def test_an_alias_bomb_or_a_reference_bomb_is_no_specification():
    assert _spec(_bomb(3), "a.yaml")["confidence"] == 1.0
    for body in (_bomb(9), b"openapi: 3.0.0\npaths: {}\na: &a [*a]\n", b"openapi: 3.0.0\npaths: {}\nx: [" + b"1," * 900_000 + b"]\n"):
        got = _spec(body, "a.yaml")
        assert got["confidence"] == 0.5 and "document" not in got and len(str(got)) < 2000, got
    schemas = {"s0": {"type": "string"}, **{f"s{i}": {"properties": {f"p{j}": {"$ref": f"#/components/schemas/s{i - 1}"} for j in range(10)}} for i in range(1, 9)}}
    got = _spec({"openapi": "3.0.0", "components": {"schemas": schemas}, "paths": {"/a": {"get": {"responses": {
        "200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/s8"}}}}}}}}})
    assert got["confidence"] == 0.5 and any("too large" in d for d in got["doubts"])


def test_an_alias_bomb_stalls_no_other_reader_of_the_repository():
    """The index of the baseline, the discovery of its CI and an ADR's contract check read the project's YAML too."""
    import time
    from asmh.arch import adr_checks as AC
    from asmh.repo import discovery, index
    merge = b"a0: &a0 {k: 1}\n" + b"".join(b"a%d: &a%d {<<: [%s]}\n" % (i, i, b", ".join([b"*a%d" % (i - 1)] * 10)) for i in range(1, 12))
    for body in (_bomb(9), merge, b"a: &a {b: *a}\n"):
        at = time.monotonic()
        keys, why = index._config_keys("app.yaml", body)
        assert keys == [] and "YAMLError" in why and time.monotonic() - at < 2
        with pytest.raises(index.yaml.YAMLError):
            discovery._ci_scripts(".gitlab-ci.yml", body.decode(), [])
        with pytest.raises(AC.SpecError):
            AC.parse_document(body.decode(), False)
    keys, why = index._config_keys("app.yaml", b"a: &a {b: 1}\nc: {<<: *a, d: 2024-01-01}\n---\ne: [1]\n")
    assert why is None and [k for k, _line in keys] == ["a", "a.b", "c", "c.b", "c.d", "e"]


@pytest.mark.parametrize("limit,value", [("WALL_SECONDS", 1), ("CPU_SECONDS", 1), ("MEMORY", 45_000_000)])
def test_the_reading_process_is_ended_at_its_limits(monkeypatch, limit, value):
    """The limits hold whatever the reader does, also for work its own budget does not foresee; the answer is the owner's question."""
    import time
    from asmh.arch import source_host as SH
    monkeypatch.setattr(SH, "_cache", type(SH._cache)())
    monkeypatch.setattr(SH, limit, value)
    body, at = (Path(__file__).parents[2] / "design/baseline/ASMH-assurance-pack-v1.0.pdf").read_bytes(), time.monotonic()
    got = _extract("p.pdf", "PDF", body, "verification")
    assert got["confidence"] == 0.5 and got["doubts"] == [SH.TOO_MUCH] and time.monotonic() - at < 15
    at = time.monotonic()
    assert _extract("p.pdf", "PDF", body, "threat")["doubts"] == [SH.TOO_MUCH] and time.monotonic() - at < 0.5        # not tried again
    monkeypatch.setattr(SH, "_cache", type(SH._cache)())
    late = PD.extract({"source_id": "p.pdf", "modality": "PDF", "extraction": "x"}, None, lambda _f: body, SH.SourceReader(0))
    assert late["doubts"] == [SH.NO_TIME] and not SH._cache                                          # the request's time is over: said, and tried again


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


@pytest.mark.parametrize("path,body,modality,why", [
    ("docs/policy.pdf", HOSTILE["paint"], "PDF", "too much content"),
    ("docs/policy.pdf", (Path(__file__).parents[2] / "design/baseline/ASMH-assurance-pack-v1.0.pdf").read_bytes, "PDF", "gave up on the file"),
    ("docs/api.yaml", lambda: _bomb(9), "API_SPEC", "expands to more values")], ids=["work", "killed", "aliases"])
def test_a_hostile_file_does_not_stall_the_plane_and_asks_the_owner(tmp_path, monkeypatch, path, body, modality, why):        # AT-FR-AC-05
    """While the design task's context is built and the submission is read, other threads use the store (whose one lock a read held over
    the reading would keep); then the file is a question to the owner, P07 waits, and a step of the controller reads nothing again."""
    import threading
    import time
    from asmh.arch import source_host as SH
    monkeypatch.setattr(SH, "_cache", type(SH._cache)())
    monkeypatch.setattr(SH, "WALL_SECONDS", 3 if why.startswith("gave") else SH.WALL_SECONDS)
    p, c = _with_file(tmp_path, path, body(), "SECTION")
    comp = submission(p, [api("IF-APPROVE", "POST /approve", [c])])
    comp["nodes"][0]["sources"] = [{"source_id": path, "modality": modality, "extraction": "limit is 500", "confidence": 1.0}]
    shown, waits, failed = [], [], []

    def work():
        try:
            shown.append(_design_context(p))
            submit(p, comp)
        except BaseException as e:                                       # shown by the assertion below
            failed.append(e)
    t, began = threading.Thread(target=work), time.monotonic()
    t.start()
    while t.is_alive():
        at = time.monotonic()
        p.listing("approval")
        with p.store.transaction():                                      # a writer gets the store too
            pass
        waits.append(time.monotonic() - at)
        time.sleep(0.01)
    assert not failed, failed
    assert max(waits) < 1.5 and time.monotonic() - began < 60, (max(waits), time.monotonic() - began)
    assert any(path in v and why in v for v in map(str, shown[0].values()))
    at = time.monotonic()
    p.cp.design_stage.step(p.prj)
    assert time.monotonic() - at < 3                                    # the answer is kept
    (q,) = thaw(current(p).data)["content"]["low_confidence_extractions"]
    assert why in q["question"] and problem(p) == "design coverage is INCOMPLETE"
    assert [a.data["required_role"] for a in p.listing("approval") if a.state == "REQUESTED"] == ["owner"]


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


@pytest.mark.parametrize("ended,again", [(3, False), (-9, True), (1, True)])
def test_a_reading_the_machine_ended_is_tried_again_and_the_files_own_too_much_is_not(monkeypatch, ended, again):
    """A process killed for want of memory was taken as "this file is too much" for as long as the plane ran."""
    from asmh.arch import source_host as SH
    monkeypatch.setattr(SH, "_cache", type(SH._cache)())
    monkeypatch.setattr(SH, "RETRY_SECONDS", 0)
    real = SH.subprocess.run
    monkeypatch.setattr(SH.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=ended, stdout=b"", stderr=b""))
    assert SH.SourceReader()("a.txt", b"plain words\n").reading.doubts == (SH.TOO_MUCH,)
    monkeypatch.setattr(SH.subprocess, "run", real)
    assert (SH.SourceReader()("a.txt", b"plain words\n").reading.text is not None) is again
