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
