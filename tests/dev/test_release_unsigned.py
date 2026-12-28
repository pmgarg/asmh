"""DEC28B-03 for phase 4: where the verification controller is a service of its own, the control plane signs no evidence of a release in its place.
It asks the service for all that the service finds itself (tests/dev/test_controller_release_product.py, _gates.py, _staging.py, _drills.py). Every place that
would sign refuses by name, before it does anything, and without a way of the service to staging the release waits before it."""
from __future__ import annotations

import json
from contextlib import nullcontext
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from asmh.core.api import PolicyDenied
from asmh.release.api import ReleaseJudge, ReleasePipeline, StagingController, Unsigned, signer
from asmh.sched import release_path
from asmh.sched.release_gates import Answer, ReleaseGates, tree_digest
from asmh.sched.release_path import ReleasePath
from asmh.verify.api import RemotePublisher

PID, WHY = "prj_01J00000000000000000000001", "OPEN: the verification service"
BUNDLE = {"version": "1", "digest": "sha256:p"}
MAN = {"project_id": PID, "source_commit": "c", "source_tree": "t", "artifacts": [{"digest": "sha256:a"}], "changes_data": False}


DECLARED = SimpleNamespace(in_force=lambda *_a: {"digest": "sha256:d", "text": {"text": "of the owner"}})


class Untouched:
    """Whatever the caller tries before it knows who signs is a fault of this test."""

    def __getattr__(self, name):
        raise AssertionError(f"{name} was used before anybody could sign")


def on_a_protected_plane():
    """The publisher that the plane really composes with the service (asmh/sched/integration/plane.py)."""
    return RemotePublisher(Untouched(), Untouched(), PID, lambda: "2026-12-28T10:00:00.000Z", lambda: {"version": 1, "digest": "sha256:p"}, "1")


def test_the_plane_has_no_signing_session_beside_the_service():
    assert on_a_protected_plane().producer is None
    with pytest.raises(Unsigned, match=WHY):
        signer(None)
    assert signer(own := object()) is own


ANSWERS = {("REQUIREMENTS", "REQ-1"): Answer("PASS", ""), ("SECURITY", "SEC-2"): Answer("PASS", "", {"risky": ["tsk_9"]}), ("REGRESSION", "RGR-1"): Answer(None, ""),
           ("FUNCTIONALITY", "APV-2"): Answer("PASS", "", {"tickets": ["DEF-1"]}), ("OPERATIONS", "APV-3"): Answer("PASS", ""),
           ("OPERATIONS", "OPS-3"): Answer("PASS", "", {"seen_by": {"shop": "health question", "mail": "alert"}})}


def gates(monkeypatch, *records, answer=lambda what: {"evidence": ["evd_1"]}, now="2026-12-28T10:00:00.000Z"):
    """The gates of a release on a plane with the service, `records`: those it holds already; what it asks the service is in `asked`."""
    held = [{"id": f"evd_{n}", "created_at": "2026-12-28T09:00:00.000Z", "environment_digest": "sha256:e", "policy_bundle": BUNDLE, **r} for n, r in enumerate(records)]
    store = SimpleNamespace(revoked_ids=set, by_subject=lambda q: [r for r in held if r["subject"] == q["subject"]], envelope=lambda i: {"of": i},
                            append_evidence=lambda _r: pytest.fail("the plane kept a record that it made itself"))
    publisher = RemotePublisher(Untouched(), store, PID, lambda: now, lambda: BUNDLE, "1")
    it = object.__new__(ReleaseGates)
    it.asked = []

    def ask(**what):
        it.asked.append(what)
        return answer(what)
    it.cp = SimpleNamespace(operations=SimpleNamespace(resilience=DECLARED), store=SimpleNamespace(read=nullcontext), clock=SimpleNamespace(dt=lambda: datetime.fromisoformat(now)),
                            phase2=SimpleNamespace(gates=SimpleNamespace(gate_signer=lambda _pid: ask)))
    it._manifest, it.judge = lambda *_a: MAN, lambda *_a: ANSWERS
    it._ports = lambda _pid: {"publisher": publisher, "environment": SimpleNamespace(current_digest=lambda: "sha256:e")}
    it._reviewer = lambda: SimpleNamespace(verdict_of=lambda *_a: {"signed": "by a person"})
    module = "asmh.sched.release_gates."
    monkeypatch.setattr(module + "ReadView", lambda _u: SimpleNamespace(projection=lambda *_a: None))
    monkeypatch.setattr(module + "release_run", lambda *_a: {"evidence": {"C1": "evd_a", "C2": "evd_b"}})
    monkeypatch.setattr(module + "semantic_check", lambda *_a: {})
    return it


def kept(item, outcome="PASS", gate="REQUIREMENTS"):
    answer = ANSWERS[gate, item]
    return {"subject": {"source_commit": "c", "artifact_digests": sorted(["sha256:a", tree_digest("t")]), "gate_item": {"gate": gate, "item": item}},
            "test_suite": {"tier": 2, "suite_id": "release-gate:" + item, "digest": answer.digest(gate, item)}, "result": {"outcome": outcome}}


def test_the_plane_asks_the_service_and_says_no_result(monkeypatch):
    """Only what it answers itself is asked about, by the digest under which it finds the signed answer again."""
    it = gates(monkeypatch)
    assert it.sign("r") == ["evd_1"]
    (what,) = it.asked
    about = what.pop("about")
    assert what == {"gate": "RELEASE_PRODUCT", "commit": "c", "other": "c", "tree": "t", "task": ""}
    assert about == {"manifest": MAN, "asked": {i: ANSWERS[g, i].digest(g, i) for g, i in (("REQUIREMENTS", "REQ-1"), ("SECURITY", "SEC-2"), ("FUNCTIONALITY", "APV-2"), ("OPERATIONS", "APV-3"), ("OPERATIONS", "OPS-3"))},
                     "review": {"signed": "by a person"}, "evidence": [{"of": "evd_a"}, {"of": "evd_b"}], "defects": ["DEF-1"], "risky": ["tsk_9"],
                     "operations": {"declaration": {"text": "of the owner"}, "alerted": ["mail"]}}


@pytest.mark.parametrize("outcome, now, again", [("PASS", "2026-12-28T10:00:00.000Z", False), ("FAIL", "2026-12-28T10:00:00.000Z", False),
                                                 ("UNVERIFIABLE", "2026-12-28T09:05:00.000Z", False), ("UNVERIFIABLE", "2026-12-28T09:10:00.000Z", True)])
def test_what_the_service_answered_is_asked_again_only_where_it_could_not_say(monkeypatch, outcome, now, again):
    it = gates(monkeypatch, kept("REQ-1", outcome), now=now)
    it.sign("r")
    assert ("REQ-1" in it.asked[0]["about"]["asked"]) is again


class Seen:
    """What the plane reads: the requirements that are approved now."""

    def __init__(self, **approved):
        self.rows = [SimpleNamespace(entity_id=r, state="APPROVED", data={"project_id": PID, "version": v, "criteria": []}) for r, v in approved.items()]

    def projection(self, _kind, _id):
        return None

    def projections(self, kind):
        return self.rows if kind == "requirement" else []


def asked(monkeypatch, view=Seen(req_1=1), session="ses_1", record="art_1"):
    """{item: the digest under which the answer to it is found again} of a release whose product, review and run are as given."""
    it, man = gates(monkeypatch), {**MAN, "requirement_versions": [{"id": "req_1", "version": 1}], "merges": []}
    it._pv = lambda _pid: SimpleNamespace(requirements=lambda _p: None, environment=lambda _p: None, service=lambda _p: SimpleNamespace(apv_items=lambda *_a: {
        "APV-1": {"outcome": "UNVERIFIABLE", "session": session, "reason": ""}, "APV-2": {"outcome": "PASS", "tickets": [], "reason": ""},
        "APV-3": {"outcome": "UNVERIFIABLE", "session": None, "reason": ""}}))
    it.cp.release_machine = SimpleNamespace(requirement_problems=lambda *_a: [])
    it.cp.currency_ports = {PID: (None, lambda *_a, **_kw: {"PASS"})}
    monkeypatch.setattr("asmh.sched.release_gates.release_run", lambda *_a: {
        "id": record, "outcome": "PASS", "criteria": ["C1"], "evidence": {"C1": "evd_a"}, "level_selection": {"levels": [1, 2], "security_relevant": False},
        "regression": {"release": True, "scope": "FULL_SUITE", "build": "PASS", "suite": ["t"], "tests": ["t"], "outcomes": {"t": "PASS"}}})
    said = {("REQUIREMENTS", "REQ-1"): it._requirements(view, "r", man), **it._verified(view, PID, man), **it._product(view, PID, man)}
    return {i: a.digest(g, i) for (g, i), a in said.items() if a.outcome == "PASS"}


def test_a_question_names_whatever_its_answer_can_change_with(monkeypatch):
    """So that it is a new question, asked at once, when that has changed: a service that could not say is otherwise asked again only after a pause, and one
    that said FAIL never."""
    first, run = asked(monkeypatch), {"FUN-1", "RGR-1", "SEC-2", "REQ-3", "FUN-3"}
    assert set(first) == run | {"REQ-1", "APV-2"} and asked(monkeypatch) == first

    def changed(**kw):
        return {i for i, d in asked(monkeypatch, **kw).items() if d != first[i]}
    assert changed(session="ses_2") == {"APV-2"}                                 # a new product session of the same file
    assert changed(record="art_2") == run                                        # a new run of the whole product at the same commit
    assert changed(view=Seen(req_1=1, req_2=1)) == changed(view=Seen(req_1=2)) == run | {"REQ-1"}


def test_a_refusal_of_the_service_leaves_the_release_waiting(monkeypatch):
    def refused(_what):
        raise PolicyDenied("this service has not run the release file")
    with pytest.raises(Unsigned, match="signed nothing about this release: this service has not run the release file"):
        gates(monkeypatch, answer=refused).sign("r")


def judge():
    return ReleaseJudge(producer=None, owner=None, records=None, policy={}, dependency_policy={}, profile="", environment=lambda: "sha256:e",
                        policy_bundle={}, clock=lambda: datetime.now(timezone.utc))


def drilled(monkeypatch, ask, held=(), design="sha256:d"):
    path = object.__new__(ReleasePath)
    path._approved_design = lambda: {"digest": design}
    path.project_id, path.producer, path._manifest_of, path.store = PID, None, lambda _r: {**MAN, "artifacts": [{"digest": "sha256:a", "provenance_ref": "p"}]}, SimpleNamespace(all_evidence=lambda: held)
    path.file, path.envelope = lambda d: b"file of " + d.encode(), lambda ref: json.dumps({"of": ref})
    path.cp = SimpleNamespace(store=SimpleNamespace(read=nullcontext), operations=SimpleNamespace(resilience=DECLARED, run_drills=Untouched()),
                              phase2=SimpleNamespace(gates=SimpleNamespace(gate_signer=lambda _pid: ask)))
    path._statement = lambda: {"signed": "by the owner"}
    path.copy = lambda: pytest.fail("a copy was made that nobody can sign for")
    monkeypatch.setattr(release_path, "ReadView", lambda _u: None)
    return path._drill("r")


@pytest.mark.parametrize("place", [
    lambda mp: StagingController(Untouched(), producer=None, policy_bundle={}, clock=Untouched()).run(MAN, b"x"),
    lambda mp: judge()._signed(MAN, "SUP-1", "PASS", "", "i")], ids=["level 5", "the release's own gates"])
def test_every_place_that_signs_for_a_release_refuses_by_name(monkeypatch, place):
    with pytest.raises(Unsigned, match=WHY):
        place(monkeypatch)


def test_the_service_makes_the_drills_and_the_plane_no_copy(monkeypatch):
    """AT-FR-OP-06: once for a release and a declaration; one that broke off is asked for again, three times in all; a refusal is a wait."""
    asked = []

    def ask(**what):
        asked.append(what)
        return {"evidence": [], "outcomes": {"OPS-RESTORE": "PASS"}}
    assert drilled(monkeypatch, ask) == {"OPS-RESTORE": "PASS"}
    (what,) = asked
    assert (what["gate"], what["commit"], what["tree"]) == ("RELEASE_DRILLS", "c", "t")
    assert what["about"]["file"] == b"file of sha256:a" and what["about"]["provenance"] == {"of": "p"} and what["about"]["declaration"] == {"text": "of the owner"} and what["about"]["admission"] == {"signed": "by the owner"}

    def held(*outcomes, declaration="sha256:d", details="{}"):
        return [{"id": f"evd_{n}", "created_at": f"2026-12-28T0{n}:00:00Z", "obligation_id": "OPS-RESTORE", "result": {"outcome": o, "details": details}, "subject": {"artifact_digests": ["sha256:a"]},
                 "test_suite": {"suite_id": release_path.DRILLS, "digest": declaration}} for n, o in enumerate(outcomes)]
    for rows, again in ((held("PASS"), False), (held("FAIL"), False), (held("ERROR"), True), (held("ERROR", "ERROR", "ERROR"), False), (held("PASS", declaration="sha256:x"), True),
                        (held("UNVERIFIABLE"), True), (held(*["UNVERIFIABLE"] * 3), False), (held("PASS", details='{"design": "sha256:d"}'), False),
                        (held("PASS", details='{"design": "sha256:old"}'), True), (held(*["ERROR"] * 3, details='{"design": null}'), True)):   # CR-0133: another design
        asked.clear()
        drilled(monkeypatch, ask, rows)
        assert bool(asked) is again, rows

    def refused(**_what):
        raise PolicyDenied("the build service signed another file")
    with pytest.raises(Unsigned, match="made no drills of this release: the build service signed another file"):
        drilled(monkeypatch, refused)


def test_plane_and_service_name_the_approved_design_by_the_same_digest(monkeypatch):
    """CR-0133: the promotion compares the drill's design with the one in force, whichever of the two made the drill."""
    from asmh.core.api import record_digest
    from asmh.verify.controller_release_data import approved_design
    content, reviewed = {"interfaces": [{"id": "IF-1"}], "version": 3}, [True]
    monkeypatch.setattr(release_path, "current_design_record", lambda *_: SimpleNamespace(data={"content": content, "project_id": PID, "note": "the record's own"}))
    monkeypatch.setattr(release_path, "manual_design_reviewed", lambda *_: reviewed[0])
    monkeypatch.setattr(release_path, "compilation_of", lambda rec: (None, "none") if rec is None else (rec.data["content"], ""))
    path = object.__new__(ReleasePath)
    path.project_id = PID
    assert path.design_in(None) == approved_design(SimpleNamespace(what=SimpleNamespace(design=content))) == {"digest": record_digest(content), "interfaces": content["interfaces"]}
    reviewed[0] = False
    assert path.design_in(None) is None and approved_design(SimpleNamespace(what=None)) is None


@pytest.mark.parametrize("problems, said", [(["SECURITY is OPEN"], []), ([], [WHY])], ids=["gates open", "gates passed"])
def test_a_release_waits_before_staging_and_the_owner_is_not_asked_for_a_deploy(monkeypatch, problems, said):
    monkeypatch.setattr(release_path, "ReadView", lambda _u: SimpleNamespace(projection=lambda *_a: "release"))
    path, told = object.__new__(ReleasePath), []
    path.project_id, path.producer = PID, None
    path.cp = SimpleNamespace(verification_service=SimpleNamespace(staging_way=lambda: False), store=SimpleNamespace(read=nullcontext), approvals=Untouched(), waits=SimpleNamespace(escalate=lambda *a, **_k: told.append(a[2])),
                              release_machine=SimpleNamespace(gate_problems=lambda *_a: problems, policy_allows_staging=Untouched()))
    path._ask_staging("r")
    assert len(told) == len(said) and all(w in t for w, t in zip(said, told))
    assert path._staging_allowed(None, "r") is False                           # whatever the policy or an older approval allows


def test_a_release_that_exists_already_waits_with_the_reason(monkeypatch):
    """A plane that got its service later: the step changes nothing, ends no turn with an error, and says for what it waits."""
    monkeypatch.setattr("asmh.release.pipeline.record_deployments", lambda *_a: None)
    it = object.__new__(ReleasePipeline)
    it.engine, it.clock, it._why, it._release = None, lambda: None, {}, lambda _r: SimpleNamespace(state="PRE_STAGING_CHECKS")

    def step(_r):
        signer(None)
    it._step = step
    assert it.run("r") == "PRE_STAGING_CHECKS" and WHY in it.waiting("r")


@pytest.mark.parametrize("service", [None, object()], ids=["the controller in this process", "a service of its own"])
def test_a_session_handed_to_the_path_signs_nothing_beside_the_service(monkeypatch, service):
    """The way around: whoever composes the path hands it a signing session although the controller is a service of its own."""
    given, session = [], SimpleNamespace(signer=object())
    judge = "ReleaseJudge" if service is None else "ServiceJudge"               # that one signs nothing: it asks
    monkeypatch.setattr(release_path, judge, lambda *_a, producer=None, **_k: given.append(producer) or MagicMock())
    monkeypatch.setattr(release_path, "StagingController", lambda *_a, producer, **_k: given.append(producer) or MagicMock())
    cp = MagicMock(verification_service=service)
    path = ReleasePath(cp, PID, build=MagicMock(), records=MagicMock(), envelope=MagicMock(), trust={}, licences=({}, "P"), owner=MagicMock(), target=MagicMock(),
                       producer=session, runtime=MagicMock())
    assert [*given, path.producer] == [session if service is None else None] * 3
    assert path.pipeline.copied == path.pipeline.gate_evidence.copied == path._copied        # AT-FR-AD-05: the NOTICE and the gate ask the same comparison


def test_a_gate_that_stays_failed_is_told_to_the_owner_by_name(monkeypatch):
    """Not a passing fault, once for the same gates, and nothing any more when it passes or the release ended."""
    path, told, gates_ = object.__new__(ReleasePath), {}, {}
    path.project_id, path._failed = PID, {}
    said: list = []

    def escalate(_pid, key, why, hold):
        assert hold is False and key not in told
        told[key] = why
        said.append(why)
    path.cp = SimpleNamespace(store=SimpleNamespace(read=nullcontext), waits=SimpleNamespace(escalate=escalate, settle=lambda _p, key: told.pop(key, None)))
    path._gates = lambda _v, _r: gates_
    monkeypatch.setattr(release_path, "ReadView", lambda _u: None)

    def gate(state, stage="PRE_STAGING"):
        return SimpleNamespace(stage=stage, state=state, reasons=(f"APV-2 is {state}",))
    gates_ |= {"FUNCTIONALITY": gate("FAIL"), "QUALITY": gate("PASS"), "SECURITY": gate("PENDING"), "DATA": gate("FAIL", "PRODUCTION")}
    for turn in range(6):
        path._tell_gates("rel_1", "PRE_STAGING_CHECKS")
        assert len(said) == (turn >= 2)
    assert told == {"release-gate:rel_1": "release rel_1 does not pass before staging: FUNCTIONALITY: APV-2 is FAIL"}
    gates_["SECURITY"] = gate("FAIL")
    for _ in range(3):
        path._tell_gates("rel_1", "PRE_STAGING_CHECKS")
    assert len(said) == 2 and "SECURITY" in said[-1]
    path._tell_gates("rel_1", "CANCELLED")
    assert path._failed == {}                                                    # and `work` ends the wait that is left
