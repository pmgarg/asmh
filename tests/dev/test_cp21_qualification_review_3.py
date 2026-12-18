"""Cold review 3 N3-02 and N3-05 of the qualification test review (asmh.evals.test_review_packet).

N3-02: a signed decision is applied only in the generation it was signed for. Before the fix the packet named no
generation, so the N2-04 path (a kept test whose review lapsed makes a new generation of the same product) could make a
later generation whose packet was byte-identical to an earlier one; the person's earlier decision (applied, then the
owner revoked its grant) placed again in the new generation's folder verified and re-granted the test. Now:

* every packet names its generation (number, basis and a random nonce recorded in the generation record), so its digest
  is the generation's own and the decision (which binds the digest, and carries the generation) never verifies
  elsewhere; tools/reviewer_cli.py test-review shows the generation to the person before they confirm;
* the generation record keeps the project-wide set of applied decisions (digest of the SIGNED body, so a copy wrapped
  with unsigned extra keys is the same decision), carried into every new generation, and a decision applied in one
  generation is refused in every other, even if two packets were identical (tested with the nonce taken away).

N3-05: the review holds no vacuity executor or port of its own. Each packet's null-candidate runs use the project's own
executor and port from the control plane (``cp.vacuity_of(project_id)``); a project with none runs nothing (fail
closed)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.evals import test_review_packet as TRP
from asmh.evals.test_review_packet import DECISION_FILE, GENERATION_RECORD, QualificationTestReview, packet_digest
from tests.dev.test_cp19_qualification_test_review import _qualification_approvals, owner  # noqa: F401
from tests.dev.test_cp20_qualification_recovery import _aside, _composed, _fresh, _signed, _state
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import evidence, store, trial  # noqa: F401 (fixtures)
from tests.dev.test_verify_service import needs_grader


class Shiftable(QualificationTestReview):
    """The product's basis can be moved on by the test (stands for a product digest change, as the CP20 tests do)."""
    shift = ""

    def _basis(self, project_id):
        scope, basis = super()._basis(project_id)
        return scope, basis and basis + type(self).shift


class Unbound(Shiftable):
    """The packet's generation binding taken away (every packet as before the fix): only the project-wide set of
    applied decisions stands between an old decision and a later generation with an identical packet."""
    shift = ""

    @staticmethod
    def _generation_binding(n, basis):
        return {}


def _cli_signed(cred, packet, shown):
    """The person's decision through tools/reviewer_cli.py test-review, recording what they are shown."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
    import reviewer_cli

    def confirm(summary):
        shown.append(summary)
        return summary.rsplit("Type exactly: ", 1)[1].strip()
    return reviewer_cli.test_review(cred, packet, verdicts=[f"{t['handle']}=APPROVE" for t in packet["tests"]],
                                    notes="", confirm=confirm)


def _to_identical_later_generation(p, port_cls, tmp_path, trust, cred, *, sign=_signed):
    """The cold review's scenario: generation 3 lists the kept test T and the person's decision D3 is applied; the basis
    moves to generation 4 (nothing to review); the owner revokes T, so generation 5 lists T again for the same product
    content. Returns (review, ask, kept, gen3, packet3, d3, gen5, packet5)."""
    person = {"id": cred.identity, "kind": "human"}
    port_cls.shift = ""
    gen1 = _fresh(p, tmp_path, trust, cls=port_cls).generation(p.prj)
    ask = dict(_qualification_approvals(p)[0].data, id=_qualification_approvals(p)[0].entity_id)
    kept = sorted(gen1["tests"])[0]
    grant1 = gen1["requests"][kept]
    p.cp.approvals.grant(grant1, person, gen1["tests"][kept]["binds_digest"])
    port_cls.shift = "+moved"
    new = _fresh(p, tmp_path, trust, cls=port_cls)
    new.step(p.prj)
    gen2 = new.generation(p.prj)
    (new._gen_dir(p.prj, gen2) / DECISION_FILE).write_text(json.dumps(_signed(cred, new.packet(p.prj, gen2))))
    new.decide(ask)
    p.cp.approvals.revoke(grant1, person)
    new.step(p.prj)
    gen3 = new.generation(p.prj)
    assert gen3["generation"] == 3 and kept in gen3["tests"], gen3
    packet3 = new.packet(p.prj, gen3)
    d3 = json.dumps(sign(cred, packet3))
    (new._gen_dir(p.prj, gen3) / DECISION_FILE).write_text(d3)
    new.decide(ask)
    asked3 = [a for a in _qualification_approvals(p, "GRANTED") if a.entity_id == gen3["requests"][kept]]
    assert len(asked3) == 1, (new.refused, new.decided)
    asked3 = asked3[0]
    port_cls.shift = "+moved twice"
    new.step(p.prj)
    assert new.generation(p.prj)["generation"] == 4 and not new.generation(p.prj)["packet_digest"]
    p.cp.approvals.revoke(asked3.entity_id, person)          # the owner revokes T's grant
    new.step(p.prj)
    gen5 = new.generation(p.prj)
    assert gen5["generation"] == 5 and kept in gen5["tests"] and gen5["reasked"] == [kept], gen5
    return new, ask, kept, gen3, packet3, d3, gen5, new.packet(p.prj, gen5)


@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_a_decision_signed_for_an_earlier_generation_never_applies_in_a_later_identical_one(
        store, evidence, base_registry, tmp_path, owner):  # noqa: F811
    """Before N3-02: generation 5's packet had generation 3's digest and D3, placed again, re-granted T."""
    cred, trust = owner
    p, rec, _port = _composed(store, evidence, base_registry, tmp_path, trust, cls=Shiftable)
    assert rec.outcome == "AWAITING_HUMAN", (rec.outcome, rec.blockers)
    shown = []
    new, ask, kept, gen3, packet3, d3, gen5, packet5 = _to_identical_later_generation(
        p, Shiftable, tmp_path, trust, cred, sign=lambda c, pk: _cli_signed(c, pk, shown))
    # REPLAY: generation 3's applied decision placed in generation 5's folder, read by a restarted process
    d5 = new._gen_dir(p.prj, gen5)
    (d5 / DECISION_FILE).write_text(d3)
    restarted = _fresh(p, tmp_path, trust, cls=Shiftable)
    restarted.decide(ask)
    assert _state(p, gen5["requests"][kept]) == "REQUESTED", "generation 3's decision re-granted T in generation 5"
    assert restarted.refused and "another packet, generation" in restarted.refused[-1]["reason"], restarted.refused
    assert not (d5 / DECISION_FILE).exists() and len(_aside(d5, "refused")) == 1
    # each generation's packet names it: same tests and product content, different digest
    assert [t["handle"] for t in packet5["tests"]] == [t["handle"] for t in packet3["tests"]]
    assert packet_digest(packet5) != packet_digest(packet3) == gen3["packet_digest"]
    assert packet5["generation"] == gen5["packet_binding"] and packet5["generation"]["number"] == 5
    assert packet5["generation"]["nonce"] != packet3["generation"]["nonce"]
    # the person saw the generation they were answering (tools/reviewer_cli.py test-review), and the decision binds it
    assert any(f"Packet generation 3 (basis {gen3['basis']}, nonce {gen3['packet_binding']['nonce']})" in s
               for s in shown), shown
    assert json.loads(d3)["body"]["generation"] == gen3["packet_binding"] == packet3["generation"]
    # the same decision with its generation edited to 5 no longer verifies (the signature covers the generation)
    forged = json.loads(d3)
    forged["body"] = {**forged["body"], "generation": dict(packet5["generation"]),
                      "packet_digest": packet_digest(packet5)}
    (d5 / DECISION_FILE).write_text(json.dumps(forged))
    restarted.decide(ask)
    assert _state(p, gen5["requests"][kept]) == "REQUESTED" and len(restarted.refused) == 2
    # the person's fresh decision for generation 5 is applied
    (d5 / DECISION_FILE).write_text(json.dumps(_signed(cred, packet5)))
    restarted.decide(ask)
    assert _state(p, gen5["requests"][kept]) == "GRANTED", restarted.refused

    # a generation recorded before packets named their generation is replaced by a new (bound) one at the next step
    g = restarted.generation(p.prj)
    legacy = {k: v for k, v in g.items() if k not in ("version", "packet_binding")}
    p.cp.engine.put_record(GENERATION_RECORD, p.prj, legacy, project_id=p.prj, actor=dict(TRP.CONTROLLER),
                           idempotency_key="test-legacy-generation", expected_version=int(g["version"]))
    with pytest.raises(PolicyDenied, match="does not name that generation"):
        restarted.packet(p.prj, restarted.generation(p.prj))
    restarted.step(p.prj)
    after = restarted.generation(p.prj)
    assert after["generation"] == g["generation"] + 1 and "packet_binding" in after


@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_the_project_wide_set_of_applied_decisions_refuses_a_replay_even_with_an_identical_packet(
        store, evidence, base_registry, tmp_path, owner):  # noqa: F811
    """With the packet's generation binding taken away (packets as before the fix: generation 5's packet IS generation
    3's), the generation record's project-wide set of applied decisions alone refuses D3 in generation 5, also when
    the copy is wrapped with an unsigned extra key."""
    cred, trust = owner
    p, rec, _port = _composed(store, evidence, base_registry, tmp_path, trust, cls=Unbound)
    assert rec.outcome == "AWAITING_HUMAN", (rec.outcome, rec.blockers)
    new, ask, kept, gen3, packet3, d3, gen5, packet5 = _to_identical_later_generation(
        p, Unbound, tmp_path, trust, cred)
    assert packet_digest(packet5) == packet_digest(packet3)            # no binding: identical packets
    d5 = new._gen_dir(p.prj, gen5)
    for copy in (json.loads(d3), {**json.loads(d3), "wrapped": "an unsigned extra key"}):
        (d5 / DECISION_FILE).write_text(json.dumps(copy))
        restarted = _fresh(p, tmp_path, trust, cls=Unbound)
        restarted.decide(ask)
        assert _state(p, gen5["requests"][kept]) == "REQUESTED"
        assert restarted.refused and "applied in generation 3" in restarted.refused[-1]["reason"], restarted.refused
        assert not (d5 / DECISION_FILE).exists()
    assert len(_aside(d5, "refused")) == 2
    from asmh.core.api import record_digest
    mine = record_digest(json.loads(d3)["body"])
    assert gen5["spent_decisions"].get(mine) == 3, gen5.get("spent_decisions")   # carried through generations 4, 5


# ------------------------------------------------------------------------------------------------------------- N3-05
class _Store:
    def inventory(self, controller, purpose=None):
        return []


def _review(cp):
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    r = QualificationTestReview(cp, "/nonexistent-review-dir", ReviewerTrust(ReviewerRegister([])),
                                criterion_of=lambda pid, c: None, log=lambda m: None)
    r.store_of = lambda pid: _Store()
    return r


def _control_plane():
    from asmh.core.api import InMemoryStateStore
    from tests.dev import test_integration_flow as IF
    return IF.Platform(InMemoryStateStore()).cp


def test_each_projects_packet_is_built_with_its_own_vacuity_executor_and_port(monkeypatch):
    """Before N3-05: one executor and port 8080 (the review's own) for every project's null-candidate runs."""
    cp = _control_plane()
    ex_a, ex_b = object(), object()
    cp.register_vacuity("prj_a", ex_a, lambda: 8080)
    cp.register_vacuity("prj_b", ex_b, lambda: 9000)
    built = {}

    def build_packet(store, controller, **kw):
        built[kw["project_id"]] = (kw.get("vacuity_executor"), kw.get("vacuity_port"))
        raise TRP.NothingToReview("captured")
    monkeypatch.setattr(TRP, "build_packet", build_packet)
    review = _review(cp)
    scope = {"candidate": "c" * 40, "digest": "sha256:x", "evidence": {}}
    for pid in ("prj_a", "prj_b", "prj_unregistered"):
        with pytest.raises(TRP.NothingToReview):
            review._build(pid, scope)
    assert built["prj_a"][0] is ex_a and built["prj_a"][1] == 8080
    assert built["prj_b"][0] is ex_b and built["prj_b"][1] == 9000
    assert built["prj_unregistered"] == (None, None)                   # nothing to run with: no default port either
    assert review.vacuity_of("prj_b") == (ex_b, 9000) and review.vacuity_of("prj_unregistered") is None


def test_the_review_has_no_vacuity_executor_or_port_of_its_own():
    cp = _control_plane()
    with pytest.raises(TypeError):
        QualificationTestReview(cp, "/x", None, criterion_of=lambda pid, c: None, vacuity_executor=object())
    with pytest.raises(TypeError):
        QualificationTestReview(cp, "/x", None, criterion_of=lambda pid, c: None, vacuity_port=9000)


def test_a_project_without_its_own_vacuity_port_runs_nothing_and_the_packet_is_refused(monkeypatch):
    """None from the control plane (no plane registered the project): no null candidates are run and a test whose
    vacuity is not verified refuses the packet (fail closed), never run on another project's executor or a default
    port. The same store under a registered project runs them on exactly that project's executor and port."""
    from tests.dev.test_cr0024_test_review_packet import CRITERIA, _store
    s, h1, h2 = _store(verified=False)
    ran = []
    from asmh.verify.protected_store import VacuityRun
    real = VacuityRun.run                          # the null candidates run through D's split API only (N4-01)
    monkeypatch.setattr(VacuityRun, "run", lambda job, ex, **kw: ran.append((job.handle, ex, kw.get("port")))
                        or real(job, ex, **kw))
    obligations = {r["obligation_id"] for r in s.inventory(TRP.CONTROLLER, purpose="t")}
    scope = {"qualifying": True, "candidate": "c" * 40, "digest": "sha256:" + "0" * 64,
             "protected_suite": s.suite_digest(), "evidence": {ob: [f"evd_{ob}"] for ob in obligations}}
    cp = _control_plane()
    other, mine = object(), object()
    cp.register_vacuity("prj_other", other, lambda: 9000)              # another project's port: never used
    review = _review(cp)
    review.store_of = lambda pid: s
    review.criterion_of = lambda pid, c: CRITERIA.get(c)
    with pytest.raises(PolicyDenied, match="vacuity is not verified"):
        review._build("prj_unregistered", scope)
    assert ran == []
    cp.register_vacuity("prj_mine", mine, lambda: 9001)
    with pytest.raises((PolicyDenied, ValidationError)):              # (no evidence store composed: refused later)
        review._build("prj_mine", scope)
    assert sorted(h for h, _, _ in ran) == sorted([h1, h2]) and all(ex is mine and port == 9001 for _, ex, port in ran)
