"""Checkpoint 23 B2 / F-runtime-02 (owner decision 2026-12-18, Option B interim; LLD C06.7, FR-RQ-13): the human
REQUIREMENT_REVIEW on the PRODUCTION path of a composed trial.

* When the requirement set is submitted (no DRAFT member, at least one PROPOSED) and the stakeholder map is recorded,
  C opens the review itself (`RequirementsService.ensure_quality_review`, called after Q01, after the map and as a
  maintenance job): `record:requirement_review` status OPEN, bound to the exact set digest, with the complete
  checklist, and ONE REVIEW approval request (authors = the set's authors).
* The conductor's human port decides it with a verdict AND evidence for every item (HumanDecision.verdicts): C records
  them for the review's set digest (`record_quality_review`), then B grants (all PASS) or denies by the same human.
* SPEC approvals are not put to anyone while the review does not allow them; B's A01/Q02 still refuse them.
* The scripted trial's reviewer is a DEVELOPMENT stand-in (labelled `use: DEVELOPMENT` in the record, never
  qualified evidence); the CR-0012 evaluation operator never decides the review (unattended benchmark trials need a
  real human reviewer for this step: open owner question in CR-DRAFT-F-runtime-02).

Trust anchors (owner standing rule). What the check trusts, and who can write it:
* the review record `record:requirement_review` and the stakeholder map record: written only by C's
  RequirementsService (actor asmh-requirements) through the engine's versioned put_record; the reviewed set and its
  digest are recomputed from the committed requirement projections at every check (`current_review_set`), never read
  from the caller;
* the reviewer's authority: B's owner-maintained Directory (`human_roles` port), never the principal dict the caller
  passes; the REVIEW approval's grant is re-checked by B in the committing transaction (approver_authorised,
  separation_of_duties against the set's authors, binds_digest_current against the current set);
* the SPEC gate: B's composed `spec_quality` port (C's spec_quality_problem) inside A01 and Q02.
Probes:
* ABSENT: no review / no stakeholder map / no composed port -> SPEC refused (test_cp22d_*: missing map, fail closed;
  here: an operator-only trial never reaches SPEC approval);
* EMPTY: verdicts missing an item, a verdict with no or blank evidence, no verdicts at all -> refused, the review stays
  OPEN, SPEC refused (test_incomplete_or_evidence_less_decisions_are_refused, test_a_decision_without_verdicts_...);
* OLDER COPY (rollback): a review decided for an earlier set digest -> stale, refused at recording and at SPEC
  (test_a_review_of_a_stale_set_digest_is_refused);
* ALTERED TOGETHER WITH ITS OWN METADATA: a requirement naming a review record whose digest is not the recorded one
  is refused (spec_quality_problem pointer digest); a forged DECIDED record still needs B's GRANTED REVIEW approval by
  the same authenticated human binding the current set (test_cp22d another_human_cannot_grant...); an OPEN record is
  never a pass (test_an_open_review_never_unlocks_spec);
* ALTERNATE PATH/ROUTE: the evaluation operator (HumanPort and B's grant), an agent, an unauthenticated human, and an
  author are refused (test_the_operator_never_decides_the_review, test_conductor_refuses_*).
"""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, PreconditionFailed, ValidationError, thaw
from asmh.evals.conductor import HumanDecision
from asmh.req.review import quality_items
from tests.dev.test_cp22d_requirement_review import all_pass, draft, smap
from tests.dev.test_integration_flow import to_requirements
from tests.dev.test_integration_flow import OWNER, Platform, stakeholder_map, trial

AGENT = {"id": "builder-1", "kind": "agent_role"}
OPERATOR_PRINCIPAL = {"id": "asmh-eval-operator", "kind": "service"}


@pytest.fixture
def p():
    s = InMemoryStateStore()
    yield Platform(s)
    s.close()


def submitted(p, n=1):
    """The project in REQUIREMENTS with its stakeholder map recorded at discovery, then n drafts submitted (Q01)."""
    elic = to_requirements(p)
    p.req.record_stakeholder_map(p.prj, smap(), recorded_by=OWNER, idempotency_key="map")
    rids = [draft(p, elic, title=f"Approve expense {i}", key=f"d{i}") for i in range(n)]
    aprs = []
    for i, rid in enumerate(rids):
        assert p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None,
                                 idempotency_key=f"s{i}") == "PROPOSED"
        aprs.append(p.proj("requirement", rid).data["pending_spec_approval"])
    return elic, rids, aprs


def reviews(p):
    return [r for r in p.listing("record:requirement_review")]


def review_approvals(p):
    return [a for a in p.listing("approval") if a.data.get("kind") == "REVIEW"
            and (a.data.get("subject") or {}).get("type") == "requirement_review"]


def specs(p):
    return [a for a in p.listing("approval") if a.data.get("kind") == "SPEC"]


# ------------------------------------------------------------------------------- production trigger (no trial)

def test_the_review_opens_itself_when_the_set_is_submitted(p):
    _, rids, aprs = submitted(p, 2)
    (rv,) = reviews(p)
    d = thaw(rv.data)
    assert d["status"] == "OPEN" and d["assurance_type"] == "REQUIREMENT_REVIEW"
    assert sorted(d["items"]) == sorted(quality_items(rids)) and [e["id"] for e in d["set"]] == sorted(rids)
    (ra,) = review_approvals(p)
    assert ra.state == "REQUESTED" and ra.data["subject"]["id"] == rv.entity_id
    assert set(ra.data["authors"]) == {a for e in d["set"] for a in e["authors"]} and ra.data["authors"]
    for apr in aprs:                                      # opened, not decided: SPEC is still refused
        with pytest.raises((PreconditionFailed, PolicyDenied)):
            p.grant(apr, OWNER)


def test_the_review_is_not_opened_while_a_member_is_still_a_draft(p):
    elic, (rid,), _ = submitted(p, 1)
    assert len(reviews(p)) == 1
    draft(p, elic, title="Reject expense", key="d-later")           # the set changed and is not submitted
    assert p.req.ensure_quality_review(p.prj) == []
    assert len(reviews(p)) == 1


def test_an_open_review_never_unlocks_spec(p):
    from asmh.core.api import ReadView
    _, (rid,), (apr,) = submitted(p)
    (ra,) = review_approvals(p)
    with pytest.raises((PreconditionFailed, PolicyDenied)):
        p.grant(ra.entity_id, OWNER)                                 # granted with no verdicts recorded ...
        p.grant(apr, OWNER)
    with p.eng.store.read() as u:
        assert p.cp.approval_guards.spec_quality_refusal(ReadView(u), rid) is not None
    with pytest.raises((PreconditionFailed, PolicyDenied)):
        p.grant(apr, OWNER)                                          # ... never counts as a review


def test_incomplete_or_evidence_less_decisions_are_refused(p):
    _, (rid,), (apr,) = submitted(p)
    missing = all_pass([rid])
    del missing[f"{rid}:singular"]
    no_evidence = all_pass([rid])
    no_evidence[f"{rid}:feasible"] = {"verdict": "PASS"}
    blank = all_pass([rid])
    blank["SET:complete"] = {"verdict": "PASS", "evidence": "  "}
    bare = {i: "PASS" for i in quality_items([rid])}                 # bare verdicts, no evidence at all
    for i, v in enumerate((missing, no_evidence, blank, bare)):
        with pytest.raises(ValidationError):
            p.req.record_quality_review(p.prj, reviewer=OWNER, verdicts=v, idempotency_key=f"qr{i}")
    (rv,) = reviews(p)
    assert rv.data["status"] == "OPEN"
    with pytest.raises((PreconditionFailed, PolicyDenied)):
        p.grant(apr, OWNER)


@pytest.mark.parametrize("who", [AGENT, OPERATOR_PRINCIPAL, {"id": "mallory", "kind": "human"},
                                 {"id": "builder-1", "kind": "human"}])
def test_only_an_authenticated_human_of_the_directory_decides(p, who):
    """An agent, the evaluation operator, a human unknown to the trusted directory and an agent principal claiming to
    be human are refused: the authority is the directory, not the caller's principal dict."""
    _, (rid,), _ = submitted(p)
    with pytest.raises(PolicyDenied):
        p.req.record_quality_review(p.prj, reviewer=who, verdicts=all_pass([rid]), idempotency_key="qr")
    with pytest.raises(PolicyDenied):
        p.req.record_stakeholder_map(p.prj, smap(), recorded_by=who, idempotency_key="map2")
    assert p.proj("record:requirement_review", reviews(p)[0].entity_id).data["status"] == "OPEN"


def test_the_operator_never_decides_the_review(p):
    """B refuses the CR-0012 operator's grant of a requirement review's REVIEW approval (approver_authorised: the
    operator reviews only research plans and design records); its HumanPort leaves it open (operator-only trial)."""
    submitted(p)
    (ra,) = review_approvals(p)
    with pytest.raises((PreconditionFailed, PolicyDenied)):
        p.approvals.grant(ra.entity_id, OPERATOR_PRINCIPAL, ra.data["binds_digest"])
    assert p.proj("approval", ra.entity_id).state == "REQUESTED"


# ------------------------------------------------------------------------------- composed conductor trials

def _ports_by_review(rec_actions):
    return [a["action"] for a in rec_actions if a["actor"] == "human"]


def test_composed_trial_reaches_spec_only_through_a_complete_review():
    """The conductor-driven composed trial: the review opens itself at submission, the DEVELOPMENT stand-in decides
    every item PASS with evidence, B grants by the same human, and only then are the SPEC approvals asked and
    granted; the record is labelled DEVELOPMENT (never qualified evidence)."""
    store = InMemoryStateStore()
    p, rec, op, _ = trial(store)
    end = "RESEARCH" if p.cp.deployed_phase == 2 else "DESIGN"          # past SPEC; without an evidence store phase 2's research never ends
    assert not rec.errors and rec.final_state == end, (rec.outcome, rec.final_state, rec.errors)
    reqs = p.listing("requirement")
    (rv,) = reviews(p)
    d = thaw(rv.data)
    assert d["status"] == "DECIDED" and d["outcome"] == "PASS" and d["use"] == "DEVELOPMENT"
    assert d["reviewer"] == OWNER and sorted(d["items"]) == sorted(quality_items([r.entity_id for r in reqs]))
    assert all(v["verdict"] == "PASS" and v["evidence"].strip() for v in d["verdicts"].values())
    assert sorted(e["id"] for e in d["set"]) == sorted(r.entity_id for r in reqs)
    assert p.proj("record:stakeholder_map", p.prj).data["use"] == "DEVELOPMENT"
    (ra,) = review_approvals(p)
    assert ra.state == "GRANTED" and ra.data["approver"] == OWNER
    assert all(r.state == "APPROVED" and r.data["quality_review"]["review_id"] == rv.entity_id for r in reqs)
    human = _ports_by_review(rec.actions)
    first_spec = min(i for i, a in enumerate(human) if any(a.startswith(f"granted {s.entity_id}") for s in specs(p)))
    review_grant = next(i for i, a in enumerate(human) if a.startswith(f"granted {ra.entity_id}"))
    assert review_grant < first_spec and "DEVELOPMENT" in human[review_grant]
    assert all(s.state == "GRANTED" and s.data["decided_at"] >= ra.data["decided_at"] for s in specs(p))
    # the operator decided no requirement review (it was never put to it)
    assert all(x.kind != "REVIEW" or x.approval_id != ra.entity_id for x in op.log)


def test_an_operator_only_trial_waits_for_a_human_reviewer():
    """Unattended: the CR-0012 operator alone never decides the review, so the trial never reaches SPEC approval and
    the conductor reports the open review as a person's pending work (open owner question)."""
    store = InMemoryStateStore()
    p, rec, op, _ = trial(store, human=lambda op: op.inner, rounds=25)
    assert rec.final_state == "REQUIREMENTS" and rec.outcome in ("AWAITING_HUMAN", "ROUND_LIMIT"), rec.outcome
    (ra,) = review_approvals(p)
    assert ra.state == "REQUESTED" and reviews(p)[0].data["status"] == "OPEN"
    assert specs(p) and all(s.state == "REQUESTED" for s in specs(p))
    assert all(r.state == "PROPOSED" for r in p.listing("requirement"))
    assert any(x.get("approval") == ra.entity_id for x in rec.pending_human)
    left = [x for x in op.log if x.approval_id == ra.entity_id]
    assert left and all(x.outcome == "LEFT_OPEN" and "not an operator decision" in x.reason for x in left)


class _Port:
    """A human port that decides the requirement review in one bad way, delegating everything else."""

    def __init__(self, inner, p, mode):
        self.inner, self.p, self.mode, self.asked = inner, p, mode, 0

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def decide(self, a):
        subj = a.get("subject") or {}
        if a.get("kind") != "REVIEW" or subj.get("type") != "requirement_review":
            return self.inner.decide(a)
        self.asked += 1
        if self.asked > 1:
            return None                                   # asked again (a new review): leaves it open
        rec = self.p.proj("record:requirement_review", subj["id"])
        items = list(rec.data["items"])
        rid = sorted(i for i in items if not i.startswith("SET:"))[0].split(":")[0]
        v = {i: {"verdict": "PASS", "evidence": f"checked {i}"} for i in items}
        who = dict(OWNER)
        if self.mode == "missing":
            del v[f"{rid}:unambiguous"]
        elif self.mode in ("FAIL", "UNVERIFIABLE"):
            v[f"{rid}:verifiable"] = {"verdict": self.mode, "evidence": "no observable outcome"}
        elif self.mode == "no_evidence":
            v["SET:consistent"] = {"verdict": "PASS", "evidence": ""}
        elif self.mode == "agent":
            who = dict(AGENT)
        elif self.mode == "operator":
            who = dict(OPERATOR_PRINCIPAL)
        elif self.mode == "author":
            who = {"id": thaw(self.p.proj("requirement", rid).data["created_by"])["id"], "kind": "human"}
        elif self.mode == "stale":
            # the set changes between reading the review and deciding it: the stakeholder map is confirmed again
            m = stakeholder_map()
            m[0] = {**m[0], "concerns": ["approve, reject and track expenses"]}
            self.p.req.record_stakeholder_map(self.p.prj, m, recorded_by=OWNER, idempotency_key="map-again")
        elif self.mode == "none":
            return HumanDecision(grant=True, principal=dict(OWNER))
        return HumanDecision(grant=True, principal=who, verdicts=v, use="DEVELOPMENT", reason="Say which roles may approve.")


@pytest.mark.parametrize("mode", ["missing", "FAIL", "UNVERIFIABLE", "no_evidence", "stale", "none",
                                  "agent", "operator", "author"])
def test_a_conductor_decision_that_is_not_a_complete_independent_pass_blocks_spec(mode):
    store = InMemoryStateStore()
    p, rec, op, _ = trial(store, human=lambda op: _Port(op.inner, op.p, mode), rounds=25)
    assert rec.final_state == "REQUIREMENTS", (mode, rec.outcome, rec.final_state)
    if mode not in ("FAIL", "UNVERIFIABLE"):
        assert all(r.state == "PROPOSED" for r in p.listing("requirement"))
    # checkpoint 23 fix wave Fruntime-02: a FAIL/UNVERIFIABLE review is no longer a silent dead end; the defective
    # requirement's SPEC approval is DENIED (Q03, revision), see tests/dev/test_cp23_fix_review.py
    assert specs(p) and not any(s.state == "GRANTED" for s in specs(p))
    first = sorted(review_approvals(p), key=lambda a: a.data["created_at"])[0]
    assert first.state != "GRANTED"
    rv = p.proj("record:requirement_review", first.data["subject"]["id"])
    if mode in ("FAIL", "UNVERIFIABLE"):
        assert rv.data["status"] == "DECIDED" and rv.data["outcome"] == "DEFECTS" and first.state == "DENIED"
        assert any(s.state == "DENIED" for s in specs(p))           # Fruntime-02: sent back for revision
        said = {a.data.get("decision_notes") for a in [first, *(s for s in specs(p) if s.state == "DENIED")]}
        assert said == {"Say which roles may approve."}             # the reviewer's words go with it to the revision
        assert any("denied SPEC" in a["action"] and f"verifiable {mode}" in a["action"]
                   for a in rec.actions if a["actor"] == "human")
    else:
        assert rv.data["status"] == "OPEN"                          # nothing was recorded for it
        assert any(a["action"].startswith(f"left open {first.entity_id}") for a in rec.actions
                   if a["actor"] == "human"), mode
