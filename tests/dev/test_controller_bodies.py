"""Owner decision I of 2026-12-27: what the control plane needs from the bodies of protected tests, asked of the verification controller's
service (asmh/verify/controller_bodies.py): the scan of a worker's context, the packet of the human review, the run archive.

Trusts: the service's own store and folder. Probes: a body (or a line of one) in any answer, a context or a reviewer's words that quote a
test, a packet that says what the store does not, a body changed on its way to the person."""
from __future__ import annotations

import json
import stat
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.context.api import plane_protected_of
from asmh.core.api import AsmhError, NotFound, PolicyDenied, ValidationError, new_id
from asmh.evals import test_review_packet as TRP
from asmh.evals.run_archive import write_archive
from asmh.verify.api import CONTROLLER, packet_test
from asmh.verify.controller_bodies import BODY_CALLS
from tests.dev import signed_approvals as SA
from tests.dev import test_verify_service as TVS
from tests.dev.test_controller_service import OBLIGATIONS, PRJ, zone  # noqa: F401 (fixture)
from tests.dev.test_cp19_qualification_test_review import (PACKET_FILE, _gen, _qualifying_trial, _resume, _sign,  # noqa: F401
                                                           evidence, needs_grader, owner, producer, signer, store, verifier)

LINE = "# the sum of two negative numbers is negative"
BODIES = {TVS.C1: TVS.PROT1 + f"\n{LINE}\n".encode(), TVS.C2: TVS.PROT2}


def _admit(store):
    SA.show(store._service, SA.requirement(TVS.REQ), obligations=OBLIGATIONS)
    return [store.admit(CONTROLLER, {**TVS.ptest(crit, body, oid), "project_id": PRJ}, body)
            for (crit, body), oid in zip(BODIES.items(), ("TO-ADD", "TO-MUL"))]


@pytest.fixture
def held(zone):  # noqa: F811
    """The service with two protected tests; every answer it gives is kept."""
    answers, call = [], zone.service._call
    zone.service._call = lambda name, body: (answers.append(call(name, body)), answers[-1])[1]
    store = zone.service.store()
    _admit(store)
    return SimpleNamespace(store=store, answers=answers, zone=zone)


def _no_body_in(answers):
    said = b"\n".join(answers).decode()
    lines = [x.strip() for b in BODIES.values() for x in b.decode().splitlines() if len(x.strip()) >= 12]
    assert lines and not [x for x in lines if x in said or json.dumps(x)[1:-1] in said]


class _NoRequirements:
    def read(self):
        from contextlib import nullcontext
        return nullcontext(SimpleNamespace(projections=SimpleNamespace(list=lambda _t: [], get=lambda _t, _i: None)))


def test_a_context_is_compared_in_the_service(held):
    sources = plane_protected_of(_NoRequirements(), lambda _p: held.store, CONTROLLER, qa_reference_of=lambda _p: ["the reference criterion says forty-two"],
                                 grader_material_of=lambda _p: [])
    got = sources.read(PRJ)
    texts = {"a": f"see: {LINE}", "b": "nothing of the kind is said here", "c": "the  reference criterion says\nforty-two."}
    who = {"run": new_id("run"), "task": new_id("tsk")}
    assert got.leaks(texts, **who) == ["c"] and got.leaks({"b": texts["b"]}, **who) == [] == got.leaks({"a": texts["a"]}, [LINE], **who)
    assert got.leaks({"a": texts["a"], "b": texts["b"]}, **who) == []                        # the plane is not told what the service found
    assert [e["found_in"] for e in held.zone.controller.entries(PRJ) if e["kind"] == "CONTEXT"] == [[], ["a"], ["a"]]
    # the record of the scan is the one a store in this process gives
    ps = held.zone.controller._live[next(iter(held.zone.controller._live))].store
    here = plane_protected_of(_NoRequirements(), lambda _p: ps, CONTROLLER, qa_reference_of=sources.qa_reference_of, grader_material_of=sources.grader_material_of)
    assert got.inventory == here.read(PRJ).inventory and got.inventory["protected_tests"]["count"] == 2
    assert sources.binding == here.binding and here.read(PRJ).leaks(texts, **who) == ["a", "c"]
    with pytest.raises(PolicyDenied, match="no body leaves it"):
        sources.sources(PRJ)
    _no_body_in(held.answers)


def _packet(held, **change):
    rows = {r["handle"]: r for r in held.store.inventory(CONTROLLER, purpose="t")}
    crit = {"given": "two numbers", "when": "they are added", "then": "the sum is given"}
    tests = [packet_test(r, held.store.review_facts(CONTROLLER, h, purpose="t"), crit, []) for h, r in rows.items() if r["criterion"] == TVS.C1]
    return json.loads(json.dumps({"format": TRP.PACKET_FORMAT, "project_id": PRJ, "candidate": "c" * 40, "suite_digest": held.store.suite_digest(),
                                  "tests": tests, "generation": {"number": 1, "basis": "b", "nonce": "n"}, **change}, default=list))


def test_the_person_reads_the_packet_the_service_wrote(held, owner):  # noqa: F811
    cred, trust = owner
    mine = _packet(held)
    path = Path(held.store.review_packet(packet=mine))
    assert path.is_relative_to(held.zone.root / "c") and stat.S_IMODE(path.stat().st_mode) == 0o600 and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    full = json.loads(path.read_text())
    assert full["tests"][0]["body"] == BODIES[TVS.C1].decode() and TRP.packet_digest(full) == TRP.packet_digest(mine)
    TRP.verify_decision(_sign(cred, full), mine, trust)                       # signed over the full one, taken for the one kept here
    with pytest.raises(ValidationError, match="this is the control plane's copy"):
        _sign(cred, mine)
    full["tests"][0]["body"] += "\n# harmless"
    with pytest.raises(PolicyDenied, match="the packet was changed"):
        _sign(cred, full)
    from tools.reviewer_cli import test_review as shown_and_signed
    with pytest.raises(PolicyDenied, match="the packet was changed"):         # before the person is shown anything
        shown_and_signed(cred, full, verdicts=[], notes="", confirm=None, ask=lambda _t: pytest.fail("shown"))
    _no_body_in(held.answers)


@pytest.mark.parametrize("change, why", [
    (lambda t: t.update(body_digest="sha256:" + "0" * 64), "what the store does not"),
    (lambda t: t["requirement"].update(version=7), "what the store does not"),
    (lambda t: t["criterion"].update(id="AC-OTHER"), "what the store does not"),
    (lambda t: t.update(evidence_ids=["evd_never_shown"]), "other evidence"),
    (lambda t: t.update(body="assert True"), "what the store does not"),
    (lambda t: t.update(handle="pt_made_up"), "no current protected test")])
def test_a_packet_that_says_what_the_store_does_not(held, change, why):
    packet = _packet(held)
    change(packet["tests"][0])
    with pytest.raises(PolicyDenied, match=why):
        held.store.review_packet(packet=packet)
    for other in ({"project_id": "prj_other"}, {"suite_digest": "sha256:" + "0" * 64}):
        with pytest.raises(PolicyDenied, match="another project or suite"):
            held.store.review_packet(packet=_packet(held, **other))
    assert not (held.zone.root / "c" / "review").exists()


def test_a_run_archive_never_holds_what_it_cannot_read(held, tmp_path):
    with pytest.raises(PolicyDenied, match="no body leaves it"):
        write_archive(tmp_path / "archive", "r1", SimpleNamespace(), PRJ, held.store, CONTROLLER)
    assert not (tmp_path / "archive").exists()
    for gone in ("test_bodies", "context_leaks", "context_words"):
        with pytest.raises(NotFound):
            held.zone.service.ask(gone, texts={"": "is this in a test?"}, public=[])


class _There:
    """A plane's store as the plane has it when the bodies lie elsewhere: every call but those that give a body, and the service's own."""

    def __init__(self, store, state):
        self._at, self._session = store, SimpleNamespace(store=store, project=store.project_id, id="s", service=SimpleNamespace(
            state=state, ledger=lambda _p, _e: None, entries=lambda _p: [], contexts=threading.Lock()))

    def __getattr__(self, name):
        if name in ("read_body", "record_of", "criterion_subset", "blackbox_subset"):
            raise AttributeError(name)
        if name in BODY_CALLS:
            return lambda **kw: BODY_CALLS[name](self._session, **kw)
        return getattr(self._at, name)


@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_the_whole_review_with_the_bodies_elsewhere(store, evidence, base_registry, tmp_path, owner, monkeypatch):  # noqa: F811
    cred, trust = owner
    said, init = [], TRP.QualificationTestReview.__init__

    def composed(self, cp, *a, **kw):
        init(self, cp, *a, **{**kw, "log": said.append})
        of = self.store_of
        self.store_of = lambda p: _There(of(p), tmp_path / "service")
    monkeypatch.setattr(TRP.QualificationTestReview, "__init__", composed)
    p, rec, op, port = _qualifying_trial(store, evidence, base_registry, tmp_path, trust)
    assert rec.outcome == "AWAITING_HUMAN", (rec.outcome, rec.blockers, port.packet_refusals)
    kept = json.loads((_gen(p, port) / PACKET_FILE).read_text())
    written = tmp_path / "service" / "review" / p.prj / PACKET_FILE
    assert kept["tests"] and not any("body" in t for t in kept["tests"])
    (told,) = [m for m in said if "QUALIFICATION TEST REVIEW NEEDED" in m]
    assert str(written) in told
    (_gen(p, port) / "test-review-decision.json").write_text(json.dumps(_sign(cred, json.loads(written.read_text()))))
    done = _resume(p)
    assert done.outcome == "DONE" and port.problems(p.prj) == [], (done.outcome, port.refused)


def test_the_owner_reads_a_test_they_are_asked_about_in_the_services_folder(held):
    """V-TCA-02: the text goes into the service's own folder, never into an answer; it goes when nobody is asked any more."""
    (h1, h2) = [r["handle"] for r in held.store.inventory(CONTROLLER, purpose="t")]
    bodies = {t: held.zone.controller._live[next(iter(held.zone.controller._live))].store.read_body(CONTROLLER, t, purpose="t").decode() for t in (h1, h2)}
    got = held.store.owner_questions(asked={h1: "May this test stand?"}, keep=[])
    path = Path(got[h1])
    assert path.is_relative_to(held.zone.root / "c") and stat.S_IMODE(path.stat().st_mode) == 0o600 and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert path.read_text().startswith("May this test stand?") and path.read_text().endswith(bodies[h1])
    other = Path(held.store.owner_questions(asked={h2: "And this?"}, keep=[h1])[h2])
    assert path.exists() and other.exists()
    packet = Path(held.store.review_packet(packet=_packet(held)))
    held.store.review_packet(packet=None)                                      # the packet of the qualification is a matter of its own
    assert not packet.exists() and path.exists() and other.exists()
    held.store.owner_questions(asked={}, keep=[h2])
    assert not path.exists() and other.exists()
    held.store.owner_questions(asked={}, keep=[])
    assert not (held.zone.root / "c" / "review" / PRJ).exists()
    for bad in ("../../x", "pt_made_up"):
        with pytest.raises(AsmhError):
            held.store.owner_questions(asked={bad: "?"}, keep=[])
    _no_body_in(held.answers)
