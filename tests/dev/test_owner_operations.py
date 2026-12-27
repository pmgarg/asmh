"""SW4-02 (FR-VR-11, FR-TG-08): the owner revokes signed evidence of a running plane with one signed file.

Trusts: the reviewer register given to the channel (governance; the builder holds no key of it), the
plane's hash-chained log for single use. Untrusted: the files. Probes: ABSENT (no register), EMPTY (no nonce, no
target), OLDER COPY (the same file again, an expired one), ALTERED WITH ITS OWN METADATA (payload changed; signed by a
key that is not an owner's), ALTERNATE PATH (another project's directory, another project's evidence)."""
from __future__ import annotations

import base64
import json
from datetime import timedelta

import pytest

from asmh.core.api import InMemoryStateStore, NotFound, new_id
from asmh.policy.api import Directory
from asmh.sched.api import OwnerOperations
from tests.dev import test_integration_flow as IF
from tests.dev.owner_signing import owner_key, owner_register, signed_operation
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_gates_composed import gate_evidence


class Ops:
    def __init__(self, ev, tmp):
        self.p = IF.Platform(InMemoryStateStore(), evidence=ev, directory=Directory(
            {**IF.DIRECTORY.principals, "olivia-owner": {"kind": "human", "roles": ["owner"]}}))
        IF.to_requirements(self.p)
        self.prj, self.ev, self.cp = self.p.prj, ev, self.p.cp
        self.trust = owner_register()
        self.cp.evidence_store_of = ev.store
        self.cp.evidence_producers[self.prj] = ev.producer
        self.cp.owner_operations = OwnerOperations(self.cp, tmp / "ops", trust_of=lambda: self.trust)
        self.dir = tmp / "ops" / self.prj
        self.dir.mkdir(parents=True)

    def evidence(self, pid=None):
        pid = pid or self.prj
        return self.ev.store(pid).append_evidence(self.ev.producer.produce(gate_evidence(pid, "SEC-1", "PASS")))

    def sign(self, eid, name="op.json", *, at=None, **override):
        now = at or self.cp.clock.dt()
        pred = {"capability": "EVIDENCE_REVOCATION", "operation": "revoke", "projects": [self.prj],
                "target": {"evidence_id": eid, "reason": "VERIFIER_DEFECT"},
                "decision_ref": "decision 1", "nonce": new_id("evt"), "granted_at": now.isoformat(),
                "expires_at": (now + timedelta(hours=1)).isoformat(), **override}
        env = signed_operation(pred)
        (self.dir / name).write_text(json.dumps(env))
        return env

    def step(self):
        return self.cp.owner_operations.step(self.prj)

    def revoked(self):
        return self.ev.store(self.prj).revoked_ids()


@pytest.fixture
def ops(producer, verifier, tmp_path):  # noqa: F811
    e = IF.Evidence(producer, verifier, tmp_path / "ev")
    (tmp_path / "ev").mkdir(exist_ok=True)
    yield Ops(e, tmp_path)
    e.close()


def test_the_owners_file_revokes_the_evidence_once_through_the_maintenance_job(ops):
    eid = ops.evidence()
    ops.sign(eid)
    seen = []
    ops.cp.evidence_revoked = lambda project, evidence: seen.append((project, evidence))
    jobs = ops.cp.maintenance(ops.prj)
    assert "owner_operations" in jobs.jobs
    jobs.jobs["owner_operations"].fn()
    assert ops.revoked() == {eid} and seen == [(ops.prj, eid)]
    assert [f.name.split("-")[0] for f in ops.dir.iterdir()] == ["op.json.applied"]
    with ops.cp.store.read() as u:
        (rec,) = u.projections.list("record:owner_operation")
    assert rec.data["by"]["id"] == "olivia-owner" and rec.data["target"]["evidence_id"] == eid
    rev = json.loads(base64.b64decode(json.loads(ops.ev.store(ops.prj)._envelopes(
        "kind = 'REVOCATION'")[0])["payload"]))["predicate"]
    assert rev["revoked_by"] == {"id": "olivia-owner", "kind": "human"} and rev["reason"] == "VERIFIER_DEFECT"


def test_a_used_expired_altered_or_foreign_file_revokes_nothing(ops, tmp_path):
    first, eid = ops.evidence(), ops.evidence()
    used = ops.sign(first)
    ops.step()
    (ops.dir / "again.json").write_text(json.dumps(used))                                   # OLDER COPY
    assert "single use" in ops.step()[0]
    now = ops.cp.clock.dt()

    def refused(why, **kw):
        ops.sign(eid, **kw)
        (line,) = ops.step()
        assert "refused" in line and why in line, line
        assert why in (ops.dir / "refused.txt").read_text()
    refused("not in force", at=now - timedelta(hours=3))
    refused("longer than", expires_at=(now + timedelta(days=9)).isoformat())
    refused("no nonce", nonce="")
    refused("not exactly project", projects=[ops.prj, new_id("prj")])
    refused("not exactly project", projects=[new_id("prj")])
    refused("exactly its evidence_id", target={"evidence_id": eid})
    refused("no owner operation", capability="WAIVERS")
    refused("different decider", decided_by="prateek")
    refused("reason must be", target={"evidence_id": eid, "reason": "BORED"})
    env = ops.sign(eid)                                                                     # ALTERED payload
    env["body"]["target"]["reason"] = "OTHER"
    (ops.dir / "op.json").write_text(json.dumps(env))
    assert "refused" in ops.step()[0]
    (ops.dir / "op.json").write_text("{")
    assert "not JSON" in ops.step()[0]
    entry, cred, _ = owner_key()
    verifier_key = owner_key("vera", "INDEPENDENT_VERIFIER")
    for trust, why, kw in (
            (owner_register(verifier_key[0]), "not registered as OWNER_APPROVER", {}),
            (owner_register({**entry, "status": "REVOKED"}), "revoked", {}),
            (owner_register(owner_key("olivia-owner", algorithm="HMAC-SHA256")[0]), "not registered", {}),
            (owner_register(entry), "other fields", {"extra": 1})):
        ops.trust = trust
        refused(why, **kw)
    (ops.dir / "op.json").write_text(json.dumps(signed_operation({"capability": "X", "operation": "revoke"}, key=verifier_key)))
    assert "refused" in ops.step()[0]
    from tests.dev.test_approvals import owner_trust as cosign_trust
    ops.trust = cosign_trust()                                      # the register decides which form counts, not the file
    refused("not an in-toto")
    ops.trust = owner_register()
    refused("", target={"evidence_id": new_id("evd"), "reason": "OTHER"})                    # no such evidence
    assert ops.revoked() == {first}


def test_an_operation_waits_while_the_register_or_the_store_cannot_be_read(ops):
    eid = ops.evidence()
    ops.sign(eid)
    ops.trust = None                                                                         # ABSENT
    assert "waits" in ops.step()[0] and (ops.dir / "op.json").exists()
    ops.trust = owner_register()
    ops.cp.evidence_producers.clear()
    assert "waits" in ops.step()[0] and ops.revoked() == set()


def test_a_crash_after_the_revocation_only_completes_the_record(ops, monkeypatch):
    eid = ops.evidence()
    ops.sign(eid)
    put = ops.cp.engine.put_record

    def crash(kind, *a, **kw):
        if kind == "owner_operation":
            raise KeyboardInterrupt
        return put(kind, *a, **kw)
    monkeypatch.setattr(ops.cp.engine, "put_record", crash)
    with pytest.raises(KeyboardInterrupt):
        ops.step()
    monkeypatch.undo()
    assert ops.revoked() == {eid} and "applied" in ops.step()[0]
    assert len(ops.ev.store(ops.prj)._envelopes("kind = 'REVOCATION'")) == 1


def test_a_revocation_derives_the_capability_register_again(ops, monkeypatch):
    """FR-TG-08: with a register, the revoked evidence is derived from at once; without one nothing is written."""
    calls = []
    monkeypatch.setattr(ops.cp.capabilities, "on_evidence", lambda pid, *, idempotency_key: calls.append(pid))
    eid = ops.evidence()
    ops.cp.evidence_revoked(ops.prj, eid)
    assert calls == []
    monkeypatch.setattr(ops.cp.capabilities, "register", lambda pid: {"capabilities": []})
    ops.cp.evidence_revoked(ops.prj, eid)
    assert calls == [ops.prj]


def test_a_retry_after_a_crash_moves_the_gate_too(ops, monkeypatch):
    """V-IB-01: ended after the revocation was stored and before the gate was told: the next round tells it."""
    eid, store, seen = ops.evidence(), ops.ev.store(ops.prj), []

    def gate(evidence_id):
        if not seen:
            seen.append("ended")
            raise KeyboardInterrupt
        seen.append(evidence_id)
    store.on_revocation(gate)
    ops.sign(eid)
    with pytest.raises(KeyboardInterrupt):
        ops.step()
    assert ops.revoked() == {eid} and "applied" in ops.step()[0] and seen == ["ended", eid]
    with pytest.raises(NotFound):
        store.notify_revoked(ops.evidence())


def test_the_owners_tool_signs_what_the_plane_applies(ops, tmp_path, monkeypatch, capsys):
    import datetime as D

    import tools.reviewer_cli as T
    eid, (_, _, key_file) = ops.evidence(), owner_key()
    monkeypatch.setattr(ops.cp.clock.__class__, "dt", lambda self: D.datetime.now(D.timezone.utc))
    args = ["owner-operation", "--project", ops.prj, "--capability", "EVIDENCE_REVOCATION", "--operation", "revoke", "--target",
            f"evidence_id={eid}", "--target", "reason=SUITE_DEFECT", "--ref", "d", "--credential-file", str(key_file), "--hours", "1",
            "--out", str(ops.dir / "op.json")]
    assert T.main(args, confirm=lambda s: "yes") != 0 and not (ops.dir / "op.json").exists()
    assert T.main(args, confirm=lambda s: s.split("Type exactly: ")[1]) == 0
    assert "applied" in ops.step()[0] and ops.revoked() == {eid}
    assert T.main([a.replace("EVIDENCE_REVOCATION", "WAIVERS") for a in args], confirm=lambda s: "") != 0
    verifier_file = owner_key("vera", "INDEPENDENT_VERIFIER")[2]
    assert T.main([a.replace(str(key_file), str(verifier_file)) for a in args], confirm=lambda s: "") != 0
    assert "OWNER_APPROVER" in capsys.readouterr().err


def test_the_owners_tool_closes_a_defect_ticket_through_the_projects_product_validation(ops, monkeypatch):
    """VER-04: close_ticket had no caller, so a ticket that waits for a person stayed open for good."""
    import datetime as D

    import tools.reviewer_cli as T
    monkeypatch.setattr(ops.cp.clock.__class__, "dt", lambda self: D.datetime.now(D.timezone.utc))
    seen = []

    class Products:
        def human_needs(self, project):
            return []

        def waiting_replacements(self, project):
            return []

        def close_ticket(self, project, target, principal):
            seen.append((project, dict(target), dict(principal)))
            return {"ticket": target["ticket"], "closed_by": target["session"]}
    args = ["owner-operation", "--project", ops.prj, "--capability", "DEFECT_TICKET", "--operation", "close", "--target", "ticket=dt-1",
            "--target", "session=pvs-2", "--target", "reason=the journey was wrong", "--ref", "d", "--credential-file",
            str(owner_key()[2]), "--hours", "1", "--out", str(ops.dir / "op.json")]
    assert T.main(args, confirm=lambda s: s.split("Type exactly: ")[1]) == 0
    assert "waits" in ops.step()[0] and seen == []                                    # no product validation on this plane yet
    ops.cp.products[ops.prj] = Products()
    assert "applied" in ops.step()[0]
    assert seen == [(ops.prj, {"ticket": "dt-1", "session": "pvs-2", "reason": "the journey was wrong"},
                     {"id": "olivia-owner", "kind": "human"})]
    with ops.cp.store.read() as u:
        (rec,) = u.projections.list("record:owner_operation")
    assert rec.data["result"] == {"ticket": "dt-1", "closed_by": "pvs-2"}


def test_the_signing_round_shows_a_ticket_and_a_question_and_takes_each_answer_to_the_plane(ops, tmp_path, monkeypatch):
    """The run waits for both: the owner's one round must offer them, and what they sign must be what the plane applies."""
    import datetime as D
    from types import SimpleNamespace

    import tools.owner_round as O
    monkeypatch.setattr(ops.cp.clock.__class__, "dt", lambda self: D.datetime.now(D.timezone.utc))
    ops.cp.owner_operations.dir = tmp_path / "state" / "owner-operations"
    waits, seen = [{"kind": "DEFECT_TICKET", "ticket": "dt-1", "session": "pvs-2", "class": "CHECK_FAILED", "where": "C1", "action": "sign"}], []

    class Products:
        def human_needs(self, project):
            return waits

        def waiting_replacements(self, project):
            return []

        def close_ticket(self, project, target, principal):
            seen.append((dict(target), principal["id"]))
            waits.clear()
            return {"ticket": target["ticket"], "closed_by": target["session"]}
    question = {"consultation": "cns-1", "digest": "sha256:" + "1" * 64, "question": "Which port?", "options": ["8080", "9090"], "task": "tsk-1"}
    monkeypatch.setattr(ops.cp, "requirements", SimpleNamespace(
        open_questions=lambda project: [question] if len(seen) < 2 else [],
        answer_question=lambda project, target, who: (seen.append((dict(target), who["id"])), {"id": "cns-1", "task": "tsk-1", "answer": target["choice"]})[1]))
    ops.cp.products[ops.prj] = Products()
    assert ops.step() == []                                            # nothing signed yet: the list is written for the round
    state, reviews, b, a = tmp_path / "state", tmp_path / "reviews", tmp_path / "b.json", tmp_path / "a.json"
    got = O.collect(state, reviews, "r", b, settle_s=0.0)
    assert sorted(i.split("/")[0] for i in got["items"]) == ["defect-ticket", "owner-question"]
    typed = {"check code": [got["code"]], "Which port?": ["9", "2"], "Type CLOSE": ["yes", "CLOSE", "CLOSE the journey was wrong"]}
    text = []

    def ask(t):
        text.append(t)
        return next(v for k, v in typed.items() if k in t).pop(0)
    signed = O.sign(b, str(owner_key()[2]), a, ask=ask, confirm=lambda t: t.split("Type exactly: ")[1].split("\n")[0])
    assert signed["left_open"] == [] and "pvs-2" in "".join(text) and not any(typed.values())
    assert O.deliver(b, a, state, reviews, "r", tmp_path / "register.json")["not_delivered"] == {}
    assert O.pending(state, reviews) == {}                             # answered: not asked again while the run has not read it
    assert all("applied" in x for x in ops.step()) and sorted(t.get("choice") or t["reason"] for t, _w in seen) == ["9090", "the journey was wrong"]
    assert {w for _t, w in seen} == {"olivia-owner"}
    ops.step()
    assert O.pending(state, reviews) == {}


def test_what_waits_for_the_owner_is_listed_for_the_signing_round(ops, monkeypatch):
    """RUN-05, VER-04: an agent's question and a ticket only the owner can close stand in one file the signing round reads; it is written when
    something waits, follows every change and is never taken for a signed operation."""
    from types import SimpleNamespace
    rows, waits, f = [], [], ops.dir / "questions.json"
    monkeypatch.setattr(ops.cp, "requirements", SimpleNamespace(open_questions=lambda project: list(rows)))

    replaced = []

    class Products:
        def human_needs(self, project):
            return waits

        def waiting_replacements(self, project):
            return replaced

        def close_ticket(self, project, target, principal):
            waits.clear()
            return {"ticket": target["ticket"], "closed_by": target["session"]}
    ops.cp.products[ops.prj] = Products()
    assert ops.step() == [] and not f.exists()                         # nothing waits: nothing is written
    replaced.append({"signed_manifest": "sha256:" + "2" * 64})             # decision F: a QA check another person must approve
    assert ops.step() == [] and json.loads(f.read_text()) == {"project": ops.prj, "questions": [], "replacements": replaced}
    replaced.clear()
    rows.append({"consultation": "cns-1", "digest": "sha256:" + "1" * 64, "question": "Which port?", "options": ["8080", "9090"]})
    waits.append({"kind": "DEFECT_TICKET", "ticket": "dt-1", "session": "pvs-2", "class": "CHECK_FAILED", "where": "C1", "action": "sign"})
    assert ops.step() == []
    assert json.loads(f.read_text()) == {"project": ops.prj, "questions": rows, "tickets": [
        {"ticket": "dt-1", "session": "pvs-2", "class": "CHECK_FAILED", "where": "C1"}]}
    rows.clear()
    ops.sign("", capability="DEFECT_TICKET", operation="close", target={"ticket": "dt-1", "session": "pvs-2", "reason": "the journey was wrong"})
    assert [x for x in ops.step() if "applied" in x] and json.loads(f.read_text()) == {"project": ops.prj, "questions": []}


def test_the_committed_register_holds_a_key_that_can_sign_operations():
    """SW4-02 left 1: the channel is usable with the register the owner already keeps: no key ceremony is owed."""
    from pathlib import Path

    from asmh.evals.reviewers import ReviewerRegister
    reg = ReviewerRegister.load(Path(__file__).resolve().parents[2] / "governance/reviewers/register.json")
    assert [e["identity"] for e in reg.entries
            if (e["role"], e["algorithm"], e["status"]) == ("OWNER_APPROVER", "SSH-ED25519", "ACTIVE")]


def test_evidence_of_another_project_is_not_found(ops):
    other = new_id("prj")
    eid = ops.evidence(other)
    with pytest.raises(NotFound):
        ops.ev.store(ops.prj).get(eid)
    ops.sign(eid)
    assert "refused" in ops.step()[0] and ops.ev.store(other).revoked_ids() == set()


def test_a_plane_with_its_own_time_holds_the_owner_to_real_time(ops):
    """A trial's plane keeps its own clock and the owner signs in real time: the machine's clock decides."""
    eid = ops.evidence()
    real = ops.cp.clock.dt() + timedelta(days=40)
    ops.cp.owner_operations = OwnerOperations(ops.cp, ops.dir.parent, trust_of=lambda: ops.trust, clock=lambda: real)
    ops.sign(eid, "plane-time.json")
    assert "refused" in ops.step()[0] and eid not in ops.revoked()
    ops.sign(eid, "real-time.json", at=real)
    assert "applied" in ops.step()[0] and eid in ops.revoked()


def test_the_owner_assesses_the_risks_and_accepts_one_by_signed_files(ops, monkeypatch):
    """Decision 6 (EV2-04, FR-POL-13): the production path. Nobody else's file counts, and the round is told what is missing."""
    import datetime as D

    import tools.reviewer_cli as T
    monkeypatch.setattr(ops.cp.clock.__class__, "dt", lambda self: D.datetime.now(D.timezone.utc))
    R, risks = "2099-01-01T00:00:00Z", ops.cp.risk_register(ops.prj)
    f = ops.dir / "questions.json"
    ops.step()
    assert not f.exists()                                                  # no approved requirement yet: nothing to assess
    with ops.cp.store.transaction() as u:
        from asmh.core.store import Projection, freeze
        u.projections.put(Projection("requirement", new_id("req"), "APPROVED", 1, freeze({"project_id": ops.prj, "version": 1}), 1))
    ops.step()
    need = json.loads(f.read_text())["risks"]
    assert "nobody assessed" in need["unassessed"] and need["to_accept"] == [] and need["registered"] == []
    risk = {"risk_key": "R-1", "title": "tokens leak", "source": "THREAT_MODEL", "owner": {"id": "olivia-owner", "kind": "human"}, "likelihood": "LOW",
            "impact": "HIGH", "treatment": "ACCEPT", "controls": [], "evidence": [], "residual": "HIGH", "review_date": R}
    doc = {"scope": "the service", "requirements": need["requirements"], "outcome": "RISKS_IDENTIFIED", "owner": risk["owner"], "review_date": R,
           "risks": [risk]}
    (ops.dir.parent / "a.json").write_text(json.dumps(doc))

    def sign(name, op, *targets):
        args = ["owner-operation", "--project", ops.prj, "--capability", "RISK_ASSESSMENT", "--operation", op, "--ref", "d", "--credential-file",
                str(owner_key()[2]), "--hours", "1", "--out", str(ops.dir / name), *(x for t in targets for x in ("--target", t))]
        assert T.main(args, confirm=lambda s: s.split("Type exactly: ")[1]) == 0
        return [x for x in ops.step() if name in x][0]
    assert "refused" in sign("1.json", "record", "assessment={}", "reason=r")
    assert "applied" in sign("2.json", "record", f"assessment=@{ops.dir.parent / 'a.json'}", "reason=first look")
    need = json.loads(f.read_text())["risks"]
    assert need["unassessed"] == "" and [x["risk"] for x in need["to_accept"]] == ["R-1"] and risks.gate_item()["status"] == "FAIL"
    assert "refused" in sign("3.json", "accept", "risk=R-1", "digest=sha256:" + "0" * 64, "reason=r")
    assert "applied" in sign("4.json", "accept", "risk=R-1", f"digest={need['to_accept'][0]['digest']}", "reason=small")
    assert risks.gate_item()["status"] == "PASS" and "risks" not in json.loads(f.read_text())
    assert "applied" in sign("5.json", "accept", "risk=R-1", f"digest={need['to_accept'][0]['digest']}", "reason=small")           # again: nothing new
    with ops.cp.store.read() as u:
        assert [p.state for p in u.projections.list("approval") if p.data.get("kind") == "RISK_ACCEPTANCE"] == ["GRANTED"]
