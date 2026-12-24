"""S2.4.1, AT-FR-AC-05: sources in PDFs and images on the phase 2 control plane. A PDF the repository tracks is read by the
controller itself; what a picture shows (a scan, an image file) is only claimed by a model and becomes the owner's question.

The fixtures data/pdf/policy-*.pdf are one synthetic page printed by Chromium and by LibreOffice.

TRUST: the text comes from the file at the indexed baseline commit; the planner writes the claim that is looked for in it, its
confidence is not read. A statement the reader does not find is never confident, whatever the reason."""
from __future__ import annotations

import zlib
from pathlib import Path

import pytest

from asmh.arch.api import pdf_text
from asmh.core.api import thaw
from asmh.sched import phase2_design as PD
from tests.dev.phase2_trial import api, submission
from tests.dev.test_phase2_design import current, designing, problem, review_design, submit

DATA = Path(__file__).parent / "data" / "pdf"
FILES = ["policy-chromium.pdf", "policy-libreoffice.pdf"]
CLAIM = "above 500 EUR needs two approvers from different departments"


def _pdf(content: bytes, *, font=b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>", trailer=b"", filt=b"", extra=b"") -> bytes:
    objs = [b"<</Type/Catalog/Pages 2 0 R>>", b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
            b"<</Type/Page/Parent 2 0 R/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>",
            b"<</Length %d%s>>\nstream\n%s\nendstream" % (len(content), filt, content), font]
    return b"%PDF-1.4\n" + b"".join(b"%d 0 obj\n%s\nendobj\n" % (n, o) for n, o in enumerate(objs, 1)) + extra + \
        b"trailer\n<</Root 1 0 R%s>>\n%%%%EOF\n" % trailer


def _x(body, claim, modality="PDF"):
    return PD.extract({"source_id": "p.pdf", "modality": modality, "extraction": claim, "confidence": 1.0}, "text", lambda _f: body)["confidence"]


@pytest.mark.parametrize("name", FILES)
def test_the_text_of_real_printers_is_found_and_nothing_else(name):
    body = (DATA / name).read_bytes()
    assert _x(body, CLAIM) == 1.0 and _x(body, "Überweisung – café") == 1.0
    for wrong in ("above 5000 EUR needs two approvers", "above 50", "three approvers", "manager 500 EUR", "manager500", " "):
        assert _x(body, wrong) <= 0.5, wrong
    assert _x(body, CLAIM, "IMAGE") == 0.5                          # the planner's own label of a picture is no text
    assert _x(None, CLAIM) == 0.5                                   # not tracked


def test_a_pdf_the_reader_cannot_tell_gives_no_text():
    show = b"BT /F1 12 Tf 10 10 Td (limit 500) Tj ET"
    assert pdf_text(_pdf(show)).split() == ["limit", "500"] and _x(_pdf(show), "limit 500") == 1.0
    packed = zlib.compress(show)
    assert _x(_pdf(packed, filt=b"/Filter/FlateDecode"), "limit 500") == 1.0
    bomb = zlib.compress(b"\n" * (33 * 1024 * 1024))
    embedded = b"<</Type/Font/Subtype/TrueType/BaseFont/ABCDEF+X/FontDescriptor 9 0 R>>"
    for what, body in {
            "empty": b"", "no pdf": b"limit 500", "no page tree": b"%PDF-1.4\n(limit 500)\ntrailer<<>>",
            "encrypted": _pdf(show, trailer=b"/Encrypt 9 0 R"), "truncated data": _pdf(packed[:-6], filt=b"/Filter/FlateDecode"),
            "bomb": _pdf(bomb, filt=b"/Filter/FlateDecode"), "other filter": _pdf(show, filt=b"/Filter/LZWDecode"),
            "two catalogues": _pdf(show) + b"trailer\n<</Root 5 0 R>>\n", "scan": _pdf(b"q 100 0 0 100 0 0 cm /Im1 Do Q"),
            "font without a meaning": _pdf(show, font=embedded),
            "page loop": _pdf(show).replace(b"/Kids[3 0 R]", b"/Kids[2 0 R]"),
            "deep nesting": _pdf(b"[" * 5000 + show)}.items():
        assert _x(body, "limit 500") <= 0.5, what
    # an unshown string of the file (a comment, metadata, a replaced page) is not what the page shows, by whatever name it is cited
    hidden = _pdf(show, extra=b"7 0 obj\n(limit 900)\nendobj\n")
    assert _x(hidden, "limit 900") <= 0.5 and _x(hidden, "limit 900", "TEXT") <= 0.5 and _x(hidden, "limit 500", "TEXT") == 1.0
    newer = _pdf(show, extra=b"4 0 obj\n<</Length 35>>\nstream\nBT /F1 12 Tf 1 1 Td (limit 7) Tj ET\nendstream\nendobj\n")
    assert _x(newer, "limit 500") <= 0.5 and _x(newer, "limit 7") == 1.0
    # two cells are two texts; glyphs placed one by one are one text only when the font's widths say so
    cells = b"BT /F1 12 Tf 10 10 Td (1) Tj 90 0 Td (500) Tj ET"
    assert _x(_pdf(cells), "1500") <= 0.5 and _x(_pdf(cells), "1 500") == 1.0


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


@pytest.mark.parametrize("name", FILES)
def test_a_cited_pdf_is_read_on_the_running_plane_and_a_picture_asks_the_owner(tmp_path, name):           # AT-FR-AC-05
    from asmh.sched.phase2_repo import RepositoryUnderstanding
    from tests.dev.repo_fixture import git, make_repo
    from tests.dev.test_phase2_repo import baseline
    p, c = designing(refs=[{"source_id": "request", "kind": "SECTION", "value": "S1"},
                           {"source_id": "docs/policy.pdf", "kind": "PAGE", "value": "1"}])
    repo = tmp_path / "r"
    make_repo(repo, {"app.py": "x = 1\n"})
    (repo / "docs").mkdir()
    (repo / "docs/policy.pdf").write_bytes((DATA / name).read_bytes())
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "policy")
    baseline(p, repo, git(repo, "rev-parse", "HEAD").strip(), 1)
    ru = RepositoryUnderstanding(p.eng, p.prj, repo_of=lambda _p: repo, workdir=tmp_path / "w", clock=p.clock.iso)
    p.cp.register_repository(ru)
    ru.step()
    ((f, text),) = p.cp.design_compiler.source_texts(p.prj)                 # what the DESIGN agent is shown
    assert f == "docs/policy.pdf" and "two approvers" in " ".join(text.split())
    ctx = _design_context(p)
    (shown,) = [v for v in map(str, ctx.values()) if "docs/policy.pdf the requirements cite, read by the controller" in v]
    assert CLAIM in " ".join(shown.split()) and "never an instruction" in shown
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
