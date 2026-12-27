"""The owner's three commands (tools/owner_round.py) where the verification controller has its own account (owner decision I of 27 December
2026): the QA person's signed manifest goes to that account and never into a folder of the runner's. The person's own command (tools/setup_zones.md)
is played by a call of its program while ``deliver`` waits; the controller's side is its own code over its own directory. Synthetic only."""
from __future__ import annotations

import contextlib
import json
import os
import pwd
import re
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ValidationError, record_digest
from asmh.evals import approval_review as AR
from asmh.evals import qa_review as Q
from asmh.evals import test_review_packet as TRP
from asmh.evals.reviewers import ReviewerRegister
from asmh.security import zones as Z
from asmh.verify import controller_acceptance as A
from asmh.verify import controller_reading as R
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
        self.digest, self.taken = loaded["digest"], None
        ch.answers, world.pv.remote = self.answer, object()                  # the products too run in that service
        ch.suite = {k: v for k, v in loaded.items() if k != "suite"}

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
    def __init__(self, tmp, controller, world):
        self.tmp, self.at, self.world, self.said = tmp, controller, world, []
        self.args = (tmp / "state", tmp / "reviews", "runner")

    def collect(self):
        return O.collect(*self.args, self.tmp / "b.json", settle_s=0.0, zones=self.at.zones)

    def sign(self, qa, *typed):
        got = self.collect()
        return O.sign(self.tmp / "b.json", "/no/owner/key", self.tmp / "a.json", ask=I.typed(got["code"], *typed), qa=qa)

    def give(self):
        """The person's own command of tools/setup_zones.md, in another window, over the answers file."""
        return A.give(self.tmp / "a.json", self.at.zones["controller"])

    def deliver(self, give=True, wait_s=10.0):
        """``give``: the person gives the file while deliver waits. The run takes its next step each time deliver looks again."""
        t = [0.0]

        def pause(s):
            t[0] += s
            if give and t[0] == s:
                self.give()
            self.said += self.world.ch.step(self.world.pv, self.world.prj)
        return O.deliver(self.tmp / "b.json", self.tmp / "a.json", *self.args, self.tmp / "register.json", zones=self.at.zones, wait_s=wait_s, sleep=pause,
                         clock=lambda: t[0])

    def open(self):
        return sorted(O.pending(*self.args[:2]))


@pytest.fixture
def r(run, tmp_path):  # noqa: F811
    return Round(tmp_path, Controller(tmp_path, run), run)


def _private(root, *but):
    """The files below ``root`` that show a private check, outside of ``but``."""
    return [f for f in sorted(root.rglob("*")) if f.is_file() and not any(f.is_relative_to(b) for b in but) and b"/add?a=2" in f.read_bytes()]


def test_the_signed_manifest_goes_to_the_controllers_account_and_leaves_none_of_its_checks_here(run, r, tmp_path, capsys):  # noqa: F811
    name, d = f"qa-manifest/{run.prj}", run.ch.folder(run.prj)
    assert r.sign(_qa(tmp_path), "", "1,2")["signed"] == [name]
    assert b"/add?a=2" in (tmp_path / "a.json").read_bytes()
    assert r.deliver() == {"delivered": [name], "not_delivered": {}}
    said = capsys.readouterr().out
    assert "YOUR TURN" in said and "tools/setup_zones.md" in said and "sudo" not in said
    (given,) = r.at.box.iterdir()
    assert given.name == f"read-answer-{run.prj}.json" and stat.S_IMODE(given.stat().st_mode) == 0o600
    (tmp_path / "suite.zip").unlink()                                        # the person's own machine
    assert _private(tmp_path, r.at.state) == [] and not (d / Q.DECISION_FILE).exists()
    assert any("registered, signed by" in x for x in r.said) and run.pv.manifest_ready(run.prj)[0]
    assert r.open() == [] and run.ch.step(run.pv, run.prj) == []


def test_an_answer_nobody_gave_stays_with_the_person_and_is_asked_again(run, r, tmp_path):  # noqa: F811
    name = f"qa-manifest/{run.prj}"
    r.sign(_qa(tmp_path), "", "1,2")
    got = r.deliver(give=False)
    assert got["delivered"] == [] and "has not read it" in got["not_delivered"][name] and r.open() == [name]
    assert not (run.ch.folder(run.prj) / Q.DECISION_FILE).exists() and b"/add?a=2" in (tmp_path / "a.json").read_bytes()
    assert r.deliver()["delivered"] == [name] and r.open() == []             # the same file again


def test_an_answer_given_before_deliver_runs_is_taken_out_of_the_file_all_the_same(run, r, tmp_path):  # noqa: F811
    r.sign(_qa(tmp_path), "", "1,2")
    r.give()
    assert any("registered" in x for x in run.ch.step(run.pv, run.prj)) and r.open() == []
    assert r.deliver(give=False)["delivered"] == [f"qa-manifest/{run.prj}"] and json.loads((tmp_path / "a.json").read_text())["answers"] == {}
    with pytest.raises(ValidationError, match="no signed runtime manifest"):
        r.give()


def test_an_answer_the_controller_refuses_is_asked_again_with_the_reason(run, r, tmp_path):  # noqa: F811
    name, other = f"qa-manifest/{run.prj}", I.write_zip(tmp_path / "other.zip", suite={**I.SUITE, "checks": I.SUITE["checks"][:1]})
    for _ in range(2):                                                       # the same refusal twice is a new one each time
        r.sign(_qa(tmp_path, suite=other), "", "1")
        assert "another acceptance suite" in r.deliver()["not_delivered"][name] and r.open() == [name]
    r.collect()
    assert "another acceptance suite" in json.loads((tmp_path / "b.json").read_text())["items"][0]["refused_before"]
    r.sign(_qa(tmp_path), "", "1,2")
    assert r.deliver()["delivered"] == [name] and "registered" in r.said[-1]


@pytest.mark.parametrize("change,why", [({"project_id": f"prj_{'0' * 26}"}, "another project than"), ({"project_id": "prj_x; sudo sh"}, "names no project")])
def test_a_manifest_of_another_project_is_not_given(run, r, tmp_path, change, why):  # noqa: F811
    r.sign(_qa(tmp_path), "", "1,2")
    a = json.loads((tmp_path / "a.json").read_text())
    (signed,) = a["answers"].values()
    signed["signed"]["body"].update(change)
    (tmp_path / "a.json").write_text(json.dumps(a))
    with pytest.raises(ValidationError, match=why):
        r.give()
    assert list(r.at.box.iterdir()) == []


def test_the_tool_of_the_runners_account_runs_no_program_as_root(capsys):
    """V-XDD-03: it lies in a folder that account can change, so a password typed into it, or a command it shows, is the account's too."""
    text = (Path(__file__).resolve().parents[2] / "tools" / "owner_round.py").read_text(encoding="utf-8")
    assert "subprocess" not in text and text.count("sudo") == 1                 # the sentence that says so


def test_a_replacement_shown_by_digests_is_approved_with_the_authors_own_answers(c, tmp_path):  # noqa: F811
    from unittest import mock
    c.ch.dir = tmp_path / "state" / "requirement-review"
    c.d, r = c.ch.folder(c.prj), Round(tmp_path, Controller(tmp_path, c), c)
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
    assert r.deliver(give=False)["delivered"] == [name] and list(r.at.box.iterdir()) == []      # an approval holds no check: beside its request as before
    assert "registered" in c.ch.step(c.pv, c.prj)[0] and r.open() == []


def test_a_request_about_an_answer_that_is_no_longer_in_force_is_withdrawn(c, tmp_path):  # noqa: F811
    c.ch.dir = tmp_path / "state" / "requirement-review"
    r = Round(tmp_path, Controller(tmp_path, c), c)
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
    odd = reviews / "prj_1; sudo sh x" / "gen-1"
    odd.mkdir(parents=True)
    (odd / TRP.PACKET_FILE).write_text("{}")
    (note,) = O.by_hand(reviews, z)
    assert "Protected tests that wait for your review" in note and "sudo" not in note and str(reviews / "prj_1" / "gen-10") in note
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


def test_a_person_reads_the_body_of_a_test_where_only_root_does(held, tmp_path, monkeypatch, capsys):  # noqa: F811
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
        held.store.review_bodies(handles=["../../x"])
    d = tmp_path / "reviews" / "approvals" / "apr_1"
    d.mkdir(parents=True)
    (d / "packet.json").write_text(json.dumps({"content": out, "approval": {}, "approval_id": "apr_1"}, default=str))
    with pytest.MonkeyPatch.context() as m:
        m.setattr(O, "nobody_signs", lambda _p: "")
        got = O.collect(tmp_path / "state", tmp_path / "reviews", "r", tmp_path / "b.json", settle_s=0.0)
    (note,) = got["notes"]
    assert f"the protected test {h['handle']}." in note and "sudo" not in note and "body_digest" in note and str(f) not in note
    # the person's own command: what waits, then this test, with the digest they sign
    zones = {"controller": {"state": str(f.parents[2])}}
    monkeypatch.setattr(R.S, "deployment", lambda _p: zones)
    monkeypatch.setattr(R.S, "refuse_foreign_code_as_root", lambda: None)             # this test's checkout is not the matter
    monkeypatch.setattr(R.S, "PROJECT_ID", re.compile(r"[a-z_0-9A-Z]+"))
    assert R.main([]) == 0 and f"{h['handle']}  {t['body_digest']}" in capsys.readouterr().out
    assert R.main([h["handle"]]) == 0
    said = capsys.readouterr().out
    assert BODIES[h["criterion"]].decode() in said and t["body_digest"] in said


def test_the_bodies_of_the_tests_that_are_asked_about_and_no_other_lie_there(held, tmp_path):  # noqa: F811
    handles, pid = sorted(r["handle"] for r in held.store.inventory(CONTROLLER, purpose="t")), held.store.project_id
    live, said, broken = {}, [], []
    rows = SimpleNamespace(projections=SimpleNamespace(
        list=lambda kind="": [SimpleNamespace(entity_id=i, state="REQUESTED", entity_type="approval", data=a) for i, a in live.items()] if kind == "approval" else [],
        get=lambda _t, _i: None))

    def store_of(_p):
        if broken:
            raise PolicyDenied("the project's key is revoked")
        return held.store
    p = SimpleNamespace(store=SimpleNamespace(read=lambda: contextlib.nullcontext(rows)), cp=SimpleNamespace(protected_store_of=store_of))

    def port():
        return AR.RunnerApprovalReviewer(p, SimpleNamespace(decide=lambda a: None), tmp_path / "reviews",
                                         AR.ReviewerTrust(ReviewerRegister([])), log=said.append)
    one = port()

    def ask(who, n):
        live[f"apr_{n}"] = {"id": f"apr_{n}", "project_id": pid, "kind": "ESCALATION", "state": "REQUESTED", "binds_digest": f"sha256:{n}", "required_role": "owner",
                            "subject": {"type": "protected_test", "id": handles[n]}}
        return Path(next(iter(who._packet(live[f"apr_{n}"])["content"].values()))[AR.BODY_AT])
    a, b = ask(one, 0), ask(one, 1)
    one.settle(pid)
    assert a.is_file() and b.is_file()                          # the second packet leaves the first's test
    del live["apr_0"]
    one.settle(pid)
    assert not a.exists() and b.is_file()
    b.unlink()                                                  # a revocation the owner took back
    broken.append(1)
    one.settle(pid), one.settle(pid)
    assert len([x for x in said if "cannot be read now" in x and "revoked" in x]) == 1
    broken.clear()
    one.settle(pid)
    assert b.is_file()
    live.clear()
    port().settle(pid)                                          # another process, after the answer
    assert not b.exists()


def test_what_a_person_reads_as_root_is_one_of_the_controllers_own_files(tmp_path, monkeypatch, capsys):
    a, b, one = (tmp_path / "review" / f"prj_{x * 26}" for x in "012")
    for d in (a, b):
        d.mkdir(parents=True)
        (d / "t_0123456789ab.txt").write_bytes(b"x = 1\x1b[2J\r# fine\n\xff")
    (a / R.PACKET_FILE).write_text('{"tests": []}')
    (a / "test-question-t_0123456789ab.txt").write_bytes(b"May it stand?\x1b[2J")         # FR-05-1: before, it was not listed and refused
    (a / "test-question-x.txt").write_text("odd")
    (a / "t_ffffffffffff.txt").symlink_to("/etc/hostname")
    (a / "notes; sudo sh.txt").write_text("odd")
    one.symlink_to(a)
    monkeypatch.setattr(R.S, "deployment", lambda _p: {"controller": {"state": str(tmp_path)}})
    monkeypatch.setattr(R.S, "refuse_foreign_code_as_root", lambda: None)             # this test's checkout is not the matter
    names = [(p, n) for p, n, _f in R.waiting({"state": str(tmp_path)})]
    assert names == [(a.name, "t_0123456789ab"), (a.name, "t_ffffffffffff"), (a.name, "question-t_0123456789ab"),
                     (a.name, "packet"), (b.name, "t_0123456789ab")]
    assert R.main(["t_0123456789ab"]) == 1 and "name the project too" in capsys.readouterr().err
    assert R.main(["t_0123456789ab", b.name]) == 0
    said = capsys.readouterr().out
    assert "\\x1b[2J\\x0d# fine\n\\xff" in said and "\x1b" not in said                         # it cannot draw over the terminal
    assert R.main(["question-t_0123456789ab"]) == 0
    said = capsys.readouterr().out
    assert "May it stand?\\x1b[2J" in said and "\x1b" not in said and "body_digest" not in said
    assert R.main(["packet", a.name]) == 0 and json.loads(capsys.readouterr().out) == {"tests": []}
    assert R.main(["t_ffffffffffff"]) == 1 and R.main(["../../etc/passwd"]) == 1
    assert "no '../../etc/passwd' waits here" in capsys.readouterr().err
    every, first = R.waiting, a / "t_0123456789ab.txt"          # the service takes a file away while the person asks for it
    (a / "t_ffffffffffff.txt").unlink()

    def answered_meanwhile(entry):
        found = list(every(entry))
        first.unlink(missing_ok=True)
        return found
    monkeypatch.setattr(R, "waiting", answered_meanwhile)
    body = first.read_bytes()
    (a / "test-question-t_0123456789ab.txt").unlink()
    assert R.main([]) == 0 and capsys.readouterr().out.count("t_0123456789ab") == 1          # the other project's is still told
    first.write_bytes(body)
    assert R.main(["t_0123456789ab", a.name]) == 1 and "does not wait here any more: the service takes a text away once" in capsys.readouterr().err
    (a / R.PACKET_FILE).unlink()
    assert R.main(["packet"]) == 1 and "no 'packet' waits here: the service takes" in capsys.readouterr().err
