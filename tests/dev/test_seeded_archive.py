"""The S2.8.4 archive checker: an archive that is missing something, was altered, was altered together with its index, or whose record
does not follow from its bundle is refused. One real case (a product that cannot start) comes from the composed plane; the full archive
is made by ``tests/dev/seeded_archive.py run DIR``."""
import json
import shutil

import pytest

from tests.dev import seeded_archive as A
from tests.dev import test_p2_seeded_on_plane as SP
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_seeded_on_plane import service  # noqa: F401

CASE = "cannot_start"


def _edit(p, f):
    x = json.loads(p.read_text())
    f(x)
    p.write_text(json.dumps(x, indent=1, sort_keys=True))


def _refused(good, tmp_path, name, change, reseal=True):
    root = tmp_path / name
    shutil.copytree(good, root)
    change(root / CASE)
    if reseal:
        A.seal(root, "c" * 40)
    return [p for p in A.check(root) if p.startswith(CASE)]


@SP.needs_grader
def test_the_checker_refuses_what_a_reviewer_must_not_be_shown(tmp_path, service, monkeypatch):  # noqa: F811
    good = tmp_path / "archive"
    monkeypatch.setenv(A.ENV, str(good))
    SP.test_seeded_defects_on_the_composed_plane(tmp_path / "w", service, CASE)
    a = A.seal(good, "c" * 40)
    assert a["review"] == {"status": "AWAITING_HUMAN_REVIEW", "reviewer": None}
    problems = A.check(good)
    assert not [p for p in problems if p.startswith(CASE)], problems
    assert {p.split(":")[0] for p in problems} == ({*A.expected(), *A.CONTROLS} - {CASE})          # every absent case is named
    assert "+" in (good / CASE / "source.diff").read_text()
    with pytest.raises(FileExistsError):                                                          # a case is written once
        A.write_case(CASE, service=None, session=None, engine=None, repo=tmp_path)

    def events(f):
        def go(d):
            rows = (d / "events.jsonl").read_text().splitlines(True)
            (d / "events.jsonl").write_text("".join(f(rows)))
        return go

    # changed after the index was written
    assert _refused(good, tmp_path, "late", lambda d: _edit(d / "session.json", lambda x: x.update(verdict="PASS")), reseal=False)
    assert _refused(good, tmp_path, "extra", lambda d: (d / "note.txt").write_text("reviewed"), reseal=False)
    # altered together with the index
    for name, change in {
            "gone": lambda d: (d / "evidence.json").unlink(),
            "empty": lambda d: (d / "evidence.json").write_text("{}"),
            "bundle": lambda d: _edit(d / "evidence.json", lambda x: x.update(logs=[])),
            "verdict": lambda d: _edit(d / "session.json", lambda x: x.update(verdict="PASS")),
            "ticket": lambda d: _edit(d / "tickets.json", lambda x: x.clear()),
            "claim": lambda d: _edit(d / "case.json", lambda x: x.update(verdict="PASS")),
            "no-log": events(lambda r: []),
            "cut-log": events(lambda r: r[: len(r) // 2] + r[len(r) // 2 + 1:]),
            "edited-log": events(lambda r: [x.replace('"FAIL"', '"PASS"') for x in r])}.items():
        assert _refused(good, tmp_path, name, change), name
    (good / "ARCHIVE.json").unlink()
    assert A.check(good) == ["no readable ARCHIVE.json (FileNotFoundError)"]


def test_the_owner_signs_their_own_answer_for_every_case(tmp_path, monkeypatch):
    """The signing step itself (what an archive must hold is tested above): bound to the digest the owner was given, one answer
    in their words per case, verified against the register, and never an acceptance with a failed case."""
    from asmh.core.api import PolicyDenied
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust, load_credential
    from tests.dev.k5_fixtures import synthetic_owner_credential_file, synthetic_owner_key
    entry, _ = synthetic_owner_key("olivia")
    trust, cred = ReviewerTrust(ReviewerRegister([entry])), load_credential(synthetic_owner_credential_file("olivia"))

    def archive(n):
        root = tmp_path / n
        for name in [*A.NINE, *A.CONTROLS]:
            (root / name).mkdir(parents=True)
            (root / name / "session.json").write_text(json.dumps({"verdict": "FAIL", "stage": "INCREMENT"}))
            (root / name / "tickets.json").write_text(json.dumps({"t": {"class": "CRASH", "where": "J-add", "reproduction": []}}))
            (root / name / "source.diff").write_text("+ the seeded line\n")
        A.seal(root, "c" * 40)
        return root, A.archive_digest(root)

    def sign(root, digest, say):
        asked = []
        signed = A.sign(root, digest, cred, ask=lambda t: (asked.append(t), say(t, asked))[1], at="2026-12-26T05:00:00Z",
                        confirm=lambda s: s.split("Type exactly: ")[1].strip())
        (root / A.REVIEW).write_text(json.dumps(signed))
        return asked

    root, digest = archive("good")
    with pytest.raises(PolicyDenied, match="does not check out"):                      # these stand-in cases are no evidence
        A.sign(root, digest, cred, ask=None, confirm=None, at="")
    monkeypatch.setattr(A, "check", lambda r: [])
    with pytest.raises(PolicyDenied, match="not the one you were given"):
        A.sign(root, "sha256:" + "0" * 64, cred, ask=None, confirm=None, at="")
    assert A.review_problems(root, trust) == ["no human review is recorded"]
    asked = sign(root, digest, lambda t, a: "PASS" if len(a) == 1 else "PASS the ticket names the seeded line")
    assert "+ the seeded line" in asked[0] and asked[1].startswith("Not taken") and len(asked) == 12
    assert A.review_problems(root, trust) == [] and A.archive_digest(root) == digest
    assert set(A._files(root)) == set(json.loads((root / "ARCHIVE.json").read_text())["files"])   # the review changes no file of it
    with pytest.raises(PolicyDenied, match="written once"):
        A.sign(root, digest, cred, ask=None, confirm=None, at="")
    other, _ = synthetic_owner_key("mallory")
    assert "does not verify" in A.review_problems(root, ReviewerTrust(ReviewerRegister([other])))[0]
    _edit(root / A.REVIEW, lambda x: x["body"]["cases"]["dead_control"].update(evidence="something else"))
    assert "does not verify" in A.review_problems(root, trust)[0]

    root, digest = archive("failed")
    sign(root, digest, lambda t, a: "FAIL the ticket names another place" if "=== crash_in_journey" in t else "PASS read it")
    assert A.review_problems(root, trust) == ["the review does not accept every case"]
    (root / "crash_in_journey" / "source.diff").write_text("")
    A.seal(root, "d" * 40)
    assert A.review_problems(root, trust) == ["the review is about another content or by another person"]
