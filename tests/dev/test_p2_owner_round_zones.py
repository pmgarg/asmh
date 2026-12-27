"""The owner's three commands (tools/owner_round.py) where the verification controller has its own account (owner decision I of 27 December
2026): the QA person's signed manifest goes to that account and never into a folder of the runner's. ``sudo`` is played by a call of the
same program in this process; the controller's side is its own code over its own directory. Synthetic only."""
from __future__ import annotations

import contextlib
import json
import os
import pwd
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ValidationError, record_digest
from asmh.evals import approval_review as AR
from asmh.evals import qa_review as Q
from asmh.evals import test_review_packet as TRP
from asmh.security import zones as Z
from asmh.verify import controller_acceptance as A
from asmh.verify.acceptance_suite import outline
from asmh.verify.api import CONTROLLER
from tests.dev import test_cp33_independent_qa as I
from tests.dev.test_controller_bodies import BODIES, held, zone  # noqa: F401 (fixtures)
from tests.dev.test_cp33_independent_qa import loaded, w  # noqa: F401 (fixtures)
from tests.dev.test_cr0091_independent_replacement import c  # noqa: F401 (fixture)
from tests.dev.test_p2_owner_round_qa import O, _qa, run  # noqa: F401 (fixture)


class Controller:
    """The deployment of the services on one computer and what the controller's account does with an answer it was given."""

    def __init__(self, root, world):
        self.state = root / "controller"
        self.box = self.state / "acceptance"
        self.box.mkdir(parents=True)
        self.box.chmod(0o700)
        ch, loaded = world.ch, world.loaded                                  # noqa: F811
        me = pwd.getpwuid(os.geteuid()).pw_name
        self.zones = {"python": "/opt/x/python", "controller": {"user": me, "state": str(self.state)}}
        self.digest, self.ran, self.rc, self.taken = loaded["digest"], [], 0, None
        ch.answers, world.pv.remote = self.answer, object()                  # the products too run in that service
        ch.suite = {k: v for k, v in loaded.items() if k != "suite"}

    def sudo(self, argv):
        self.ran.append(argv)
        if self.rc == 0:
            A.give(argv[-1], self.zones["controller"])
        return SimpleNamespace(returncode=self.rc)

    def answer(self, packet):
        for f in self.box.glob("answer-*.json"):
            a = json.loads(f.read_text())
            f.rename(f.with_name(f"read-{f.name}"))
            if a["signed"]["body"]["acceptance"]["digest"] != self.digest:
                raise PolicyDenied("the signed QA manifest was refused: it was signed for another acceptance suite")
            self.taken = a
        a = self.taken
        return {"manifest": outline(a["manifest"]), "signed": a["signed"]} \
            if a and a["signed"]["body"]["packet_digest"] == record_digest(dict(packet)) else None


class Round:
    def __init__(self, tmp, controller):
        self.tmp, self.at = tmp, controller
        self.args = (tmp / "state", tmp / "reviews", "runner")

    def collect(self):
        return O.collect(*self.args, self.tmp / "b.json", settle_s=0.0, zones=self.at.zones)

    def sign(self, qa, *typed):
        got = self.collect()
        return O.sign(self.tmp / "b.json", "/no/owner/key", self.tmp / "a.json", ask=I.typed(got["code"], *typed), qa=qa)

    def deliver(self):
        return O.deliver(self.tmp / "b.json", self.tmp / "a.json", *self.args, self.tmp / "register.json", zones=self.at.zones, run=self.at.sudo)

    def open(self):
        return sorted(O.pending(*self.args[:2]))


@pytest.fixture
def r(run, tmp_path):  # noqa: F811
    return Round(tmp_path, Controller(tmp_path, run))


def _private(root, *but):
    """The files below ``root`` that show a private check, outside of ``but``."""
    return [f for f in sorted(root.rglob("*")) if f.is_file() and not any(f.is_relative_to(b) for b in but) and b"/add?a=2" in f.read_bytes()]


def test_the_signed_manifest_goes_to_the_controllers_account_and_leaves_none_of_its_checks_here(run, r, tmp_path):  # noqa: F811
    name, d = f"qa-manifest/{run.prj}", run.ch.folder(run.prj)
    assert r.sign(_qa(tmp_path), "", "1,2")["signed"] == [name]
    assert b"/add?a=2" in (tmp_path / "a.json").read_bytes()
    assert r.deliver() == {"delivered": [name], "not_delivered": {}}
    (argv,) = r.at.ran
    assert argv[:-1] == ["sudo", "/opt/x/python", "-I", "-B", "-m", "asmh.verify.controller_acceptance"] and not os.path.exists(argv[-1])
    (given,) = r.at.box.iterdir()
    assert given.name == f"answer-{run.prj}.json" and stat.S_IMODE(given.stat().st_mode) == 0o600
    (tmp_path / "suite.zip").unlink()                                        # the person's own machine
    assert _private(tmp_path, r.at.state) == [] and not (d / Q.DECISION_FILE).exists()
    assert r.open() == []                                                    # given, not read yet: nobody is asked twice
    assert any("registered, signed by" in x for x in run.ch.step(run.pv, run.prj)) and run.pv.manifest_ready(run.prj)[0]
    assert r.open() == [] and not (d / Q.GIVEN_FILE).exists() and run.ch.step(run.pv, run.prj) == []


def test_an_answer_the_account_did_not_take_stays_with_the_person_and_is_asked_again(run, r, tmp_path):  # noqa: F811
    name = f"qa-manifest/{run.prj}"
    r.sign(_qa(tmp_path), "", "1,2")
    r.at.rc = 1                                                              # a wrong password
    got = r.deliver()
    assert got["delivered"] == [] and "did not take it (exit 1)" in got["not_delivered"][name] and r.open() == [name]
    assert not (run.ch.folder(run.prj) / Q.DECISION_FILE).exists()
    r.at.rc = 0
    assert r.deliver()["delivered"] == [name] and r.open() == []             # the same file again


def test_an_answer_the_controller_refuses_is_asked_again_with_the_reason(run, r, tmp_path):  # noqa: F811
    other = I.write_zip(tmp_path / "other.zip", suite={**I.SUITE, "checks": I.SUITE["checks"][:1]})
    r.sign(_qa(tmp_path, suite=other), "", "1")
    r.deliver()
    assert r.open() == [] and "was refused" in run.ch.step(run.pv, run.prj)[0] and r.open() == [f"qa-manifest/{run.prj}"]
    r.collect()
    assert "another acceptance suite" in json.loads((tmp_path / "b.json").read_text())["items"][0]["refused_before"]
    r.sign(_qa(tmp_path), "", "1,2")
    r.deliver()
    assert "registered" in run.ch.step(run.pv, run.prj)[0]


def test_an_answer_to_an_earlier_packet_does_not_hide_the_new_one(run, r, tmp_path):  # noqa: F811
    r.sign(_qa(tmp_path), "", "1,2")
    r.deliver()
    f = run.ch.folder(run.prj) / Q.PACKET_FILE
    f.write_text(json.dumps({**json.loads(f.read_text()), "requirements_digest": "sha256:new"}))
    assert r.open() == [f"qa-manifest/{run.prj}"]


def test_a_manifest_of_another_project_is_not_given(run, r, tmp_path):  # noqa: F811
    r.sign(_qa(tmp_path), "", "1,2")
    a = json.loads((tmp_path / "a.json").read_text())
    (signed,) = a["answers"].values()
    signed["signed"]["body"]["project_id"] = "prj_other"
    (tmp_path / "a.json").write_text(json.dumps(a))
    assert "another project" in r.deliver()["not_delivered"][f"qa-manifest/{run.prj}"] and r.at.ran == []


def test_a_replacement_shown_by_digests_is_approved_with_the_authors_own_answers(c, tmp_path):  # noqa: F811
    from unittest import mock
    c.ch.dir = tmp_path / "state" / "requirement-review"
    c.d, r = c.ch.folder(c.prj), Round(tmp_path, Controller(tmp_path, c))
    c.d.mkdir(parents=True)
    r.at.taken, name = c.answer, f"qa-replacement/{c.prj}"
    assert "waits for an independent approval" in c.ch.step(c.pv, c.prj)[0] and r.open() == [name]
    assert [n["kind"] for n in c.ch.needs(c.pv, c.prj)] == ["QA_REPLACEMENT"]
    who = I.approver()
    qa = {"key": tmp_path / "k", "identity": who["identity"], "use": who["use"]}
    (tmp_path / "author.json").write_text(json.dumps({"format": O.ANSWERS, "answers": {f"qa-manifest/{c.prj}": c.answer}}))
    (tmp_path / "none.json").write_text(json.dumps({"format": O.ANSWERS, "answers": {}}))
    with mock.patch.object(Q, "key_id_of", lambda _k: who["key_id"]), mock.patch.object(Q, "signed_with", lambda b, _k: who["sign"](b)):
        assert r.sign(qa, "it shows it")["left_open"] == [name]                                              # digests alone show nobody a check
        assert r.sign({**qa, "answers": [tmp_path / "none.json"]}, "it shows it")["left_open"] == [name]
        assert r.sign({**qa, "answers": [tmp_path / "author.json"]}, "it shows it")["signed"] == [name]
    assert r.deliver()["delivered"] == [name] and r.at.ran == []             # an approval holds no check: beside its request as before
    assert "registered" in c.ch.step(c.pv, c.prj)[0] and r.open() == []


def test_a_request_about_an_answer_that_is_no_longer_in_force_is_withdrawn(c, tmp_path):  # noqa: F811
    c.ch.dir = tmp_path / "state" / "requirement-review"
    r = Round(tmp_path, Controller(tmp_path, c))
    c.ch.folder(c.prj).mkdir(parents=True)
    r.at.taken = c.answer
    c.ch.step(c.pv, c.prj)
    assert r.open()
    r.at.taken = None
    assert c.ch.step(c.pv, c.prj) == [] and r.open() == []


def test_the_review_of_the_tests_is_told_and_its_packet_never_copied(tmp_path):
    reviews, z = tmp_path / "reviews", {"controller": {"state": "/srv/c"}}
    for n, decided in ((2, False), (10, False), (3, True)):
        d = reviews / "prj_1" / f"gen-{n}"
        d.mkdir(parents=True)
        (d / TRP.PACKET_FILE).write_text("{}")
        if decided:
            (d / f"{TRP.DECISION_FILE}.applied-x").touch()
    (note,) = O.by_hand(reviews, z)
    assert "/srv/c/review/prj_1/test-review-packet.json (read it with sudo)" in note and str(reviews / "prj_1" / "gen-10") in note
    assert str(reviews / "prj_1" / "gen-10" / TRP.PACKET_FILE) in O.by_hand(reviews, None)[0]
    with pytest.raises(ValidationError, match="wait for your review"):
        O.collect(tmp_path / "state", reviews, "r", tmp_path / "b.json", settle_s=0.0, zones=z)
    (reviews / "prj_1" / "gen-10" / TRP.DECISION_FILE).touch()
    assert O.by_hand(reviews, z) == []


def test_a_deployment_that_cannot_be_read_is_an_error_and_never_none(tmp_path, monkeypatch):
    from asmh.security import api
    monkeypatch.setattr(api, "DEPLOYMENT", tmp_path / "zones.json")
    assert O._zones() is None
    (tmp_path / "zones.json").write_text("{")
    with pytest.raises(Exception, match="no deployment|JSONDecodeError"):
        O._zones()
    (tmp_path / "zones.json").unlink()
    (tmp_path / "zones.json").symlink_to(tmp_path / "gone")
    with pytest.raises(Exception, match="no deployment"):
        O._zones()
    assert Z.DEPLOYMENT


def test_a_person_reads_the_body_of_a_test_where_only_root_does(held, tmp_path, capsys):  # noqa: F811
    """An approval about one protected test: before, its packet asked the runner's account for a body it no longer has."""
    h = held.store.inventory(CONTROLLER, purpose="t")[0]
    rows = SimpleNamespace(projections=SimpleNamespace(list=lambda *_: [], get=lambda _t, _i: None))
    asked = {"id": "apr_1", "project_id": held.store.project_id, "subject": {"type": "protected_test", "id": h["handle"]}}
    out, _ = AR.content_of(SimpleNamespace(read=lambda: contextlib.nullcontext(rows)), lambda _p: held.store, asked)
    (t,) = out.values()
    assert "body" not in t and t["body_digest"]
    f = Path(t[AR.BODY_AT])
    assert f.read_bytes() == BODIES[h["criterion"]] and stat.S_IMODE(f.stat().st_mode) == 0o600 and stat.S_IMODE(f.parent.stat().st_mode) == 0o700
    with pytest.raises(PolicyDenied, match="no protected test of this project"):
        held.store.review_body(handle="../../x")
    d = tmp_path / "reviews" / "approvals" / "apr_1"
    d.mkdir(parents=True)
    (d / "packet.json").write_text(json.dumps({"content": out, "approval": {}, "approval_id": "apr_1"}, default=str))
    with pytest.MonkeyPatch.context() as m:
        m.setattr(O, "nobody_signs", lambda _p: "")
        got = O.collect(tmp_path / "state", tmp_path / "reviews", "r", tmp_path / "b.json", settle_s=0.0)
    assert [n for n in got["notes"] if f"sudo cat {f}" in n]
