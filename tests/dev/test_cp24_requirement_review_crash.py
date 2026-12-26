"""Checkpoint 24 (independent review CP23-04, P1 crash safety): a signed REQUIREMENT_REVIEW decision is recorded
durably and its effects are settled by replay, never consumed before they are applied.

The defect (static path, reproduced here on the composed SQLite plane): ``SignedRequirementReview.step`` recorded the
signed decision, moved ``decision.json`` aside as ``ingested`` and only then settled the REVIEW approval
(``settle_quality_review``), and on DEFECTS denied the REVIEW then each SPEC approval, logging a failure. A crash (or a
settlement error) after the rename left the review DECIDED with its REVIEW ask REQUESTED for ever: on restart there is
no ``decision.json`` (step returns), ``owner_steps`` hides the ask (its decision was ingested), and
``ensure_quality_review`` sees a REQUESTED ask and returns. On DEFECTS, a crash between the REVIEW denial and the SPEC
denials left part of the set PROPOSED.

What is now true: the decision record (``record:requirement_review`` DECIDED) and its settlement row
(``record:requirement_review_settlement``, status RECORDED, one per (review, ask)) commit in ONE transaction; the
settlement is applied idempotently (quality pointers, REVIEW grant/deny by the reviewer, every SPEC denial on DEFECTS)
and only then marked SETTLED. Every maintenance round (the ``requirement_review`` job's ``ensure_quality_review``, the
signed-file job, the conductor before it asks a person) reconciles RECORDED rows, re-verifying before the first effect:
the review is still the current set's, the ask is still REQUESTED, unexpired, the newest ask of the review and binds
exactly what was recorded, the kept signature still verifies against the register (ACTIVE key) for exactly that ask,
and it is what the record says. A lapsed, superseded or revoked decision is VOID (grants nothing); a revoked signer is
an explicit owner escalation and the reviewer is asked to re-sign; a repeated failure of an effect is a bounded wait
escalated to the owner.

TRUST ANCHOR: the settlement row is written only by C's service actor through the engine, in the same transaction as
the decision; it is NOT trusted for authority: the reconciler re-verifies the kept signed decision against the
composed reviewer register (owner-written, protected ref) and B's committed ask. Probes (test_settlement_row_probes):
ABSENT (a DECIDED record with no row: settled only from its own re-verified signature), EMPTY (a row with no signed
decision: VOID), OLDER COPY (a row of an expired ask: VOID), ALTERED WITH ITS METADATA (a row re-pointed at the new ask
with the old signature, or grant flipped on DEFECTS: VOID / denied), ALTERNATE PATH (the ensure job, the conductor and
the file job settle through the one reconciler).

Synthetic test keys only (the keys fixture provisions throw-away HMAC keys under tmp_path).
"""
from __future__ import annotations

import json
import shutil
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ReadView, SqliteStateStore, thaw
from asmh.evals.requirement_review import SignedRequirementReview, owner_steps
from asmh.evals.reviewers import OWNER_APPROVER, ReviewerTrust, load_credential, provision
from tests.dev.test_cp22d_requirement_review import draft, smap
from tests.dev.test_cp23_fix_review import _review_approval, _sign_review, _submitted, keys  # noqa: F401
from tests.dev.test_integration_flow import OWNER, Clock, Platform

SETTLEMENT = "record:requirement_review_settlement"


class Crash(BaseException):
    """The process dies here (fault injection): nothing after this point of the round runs."""


def _crash_after(obj, name, when=lambda *a, **k: True, n=1, before=False):
    """Wrap ``obj.name`` so its n-th matching call raises Crash (after the call commits, or instead of it)."""
    orig = getattr(obj, name)
    hits = []

    def wrapped(*a, **k):
        if when(*a, **k):
            hits.append(1)
            if len(hits) == n:
                if before:
                    raise Crash(f"before {name}")
                orig(*a, **k)
                raise Crash(f"after {name}")
        return orig(*a, **k)
    setattr(obj, name, wrapped)
    return hits


def _boot(tmp_path, keys, clock, prj=None, trust=None):
    """One process: a new plane over the same SQLite file and a new file channel over the same review directory."""
    p = Platform(SqliteStateStore(tmp_path / "plane.db"), clock=clock)
    p.cp.reviewer_trust = p.req.reviewer_trust = trust or keys.trust
    p.prj = prj
    return p, SignedRequirementReview(p.cp, tmp_path / "rv", log=lambda m: None)


def _asked(tmp_path, keys, n=1):
    clock = Clock()
    p, rr = _boot(tmp_path, keys, clock)
    elic, rids = _submitted(p, n)
    rr.step(p.prj)
    (ra,) = _review_approval(p)
    d = tmp_path / "rv" / p.prj / ra.data["subject"]["id"]
    packet = json.loads((d / "packet.json").read_text())
    assert packet["ask"] == ra.entity_id
    return SimpleNamespace(p=p, rr=rr, clock=clock, elic=elic, rids=rids, ra=ra, d=d, packet=packet,
                           rid=ra.data["subject"]["id"], dir=tmp_path / "rv")


def _verdicts(packet, **over):
    v = {i: {"verdict": "PASS", "evidence": f"read {i}"} for i in packet["items"]}
    v.update({i: {"verdict": x, "evidence": f"read {i}: {x}"} for i, x in over.items()})
    return v


def _deliver(s, keys, who="olivia", verdicts=None, packet=None):
    signed = _sign_review(s.p, keys.cred[who], verdicts=verdicts, packet=packet or s.packet)
    (s.d / "decision.json").write_text(json.dumps(signed))
    return signed


def _review_steps(s):
    return [x for x in owner_steps(s.dir, s.p.prj) if x["step"] == "requirement-review"]


def _settlements(p):
    return [thaw(x.data) for x in p.listing(SETTLEMENT)]


def _specs(p, rid):
    return [a for a in p.listing("approval") if a.data.get("kind") == "SPEC"
            and (a.data.get("subject") or {}).get("id") == rid]


def _assert_pass_settled(p, s, escalations=0):
    """Exactly the recorded decision, applied once: one REVIEW ask, GRANTED by its signer for the recorded binding;
    the SPEC approvals are no longer held; nobody is asked to sign again; the settlement row is SETTLED."""
    from asmh.req.api import spec_quality_problem
    got = [(a.entity_id, a.state, (a.data.get("approver") or {}).get("id")) for a in _review_approval(p)]
    assert got == [(s.ra.entity_id, "GRANTED", "olivia")], got                  # BEFORE: REQUESTED, approver None
    (a,) = _review_approval(p)
    assert a.data["binds_digest"] == s.ra.data["binds_digest"]
    rec = thaw(p.proj("record:requirement_review", s.rid).data)
    assert rec["status"] == "DECIDED" and rec["use"] == "HUMAN" and rec["reviewer"]["id"] == "olivia"
    assert rec["approval"] == s.ra.entity_id
    with p.store.read() as u:
        assert [spec_quality_problem(ReadView(u), r) for r in s.rids] == [None] * len(s.rids)
    assert _review_steps(s) == []                                               # no second signature asked
    assert [(x["ask"], x["status"]) for x in _settlements(p)] == [(s.ra.entity_id, "SETTLED")]
    assert len([x for x in p.listing("approval") if x.data.get("kind") == "ESCALATION"]) == escalations


def _assert_defects_settled(p, s):
    """DEFECTS applied completely: the REVIEW ask DENIED once by its signer, EVERY gated member's SPEC approval DENIED
    by the same human (the defective one with its defects, the others returned with the set), then Q03 -> DRAFT."""
    got = [(a.entity_id, a.state, (a.data.get("approver") or {}).get("id")) for a in _review_approval(p)]
    assert got == [(s.ra.entity_id, "DENIED", "olivia")], got
    for r in s.rids:
        assert [(a.state, (a.data.get("approver") or {}).get("id")) for a in _specs(p, r)] == \
            [("DENIED", "olivia")], (r, [a.state for a in _specs(p, r)])         # BEFORE: a SPEC still REQUESTED
    assert [(x["ask"], x["status"]) for x in _settlements(p)] == [(s.ra.entity_id, "SETTLED")]
    p.cp.triggers.advance(p.prj)
    assert [p.state("requirement", r) for r in s.rids] == ["DRAFT"] * len(s.rids)
    assert _review_steps(s) == []


# --------------------------------------------------------------------------------------------- crash boundaries
def test_crash_after_the_signature_verified_is_replayed_from_the_file(tmp_path, keys, monkeypatch):
    from asmh.req import signed_review as SR
    s = _asked(tmp_path, keys)
    _deliver(s, keys)
    _crash_after(SR, "verify_decision")
    with pytest.raises(Crash):
        s.rr.step(s.p.prj)
    monkeypatch.undo()
    assert s.p.proj("record:requirement_review", s.rid).data["status"] == "OPEN"     # nothing recorded
    p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
    out = rr2.step(p2.prj)
    assert any(x.startswith(f"granted {s.ra.entity_id} by olivia") for x in out), out
    _assert_pass_settled(p2, s)


def test_crash_after_the_review_record_before_its_pointers(tmp_path, keys):
    s = _asked(tmp_path, keys, n=2)
    _deliver(s, keys)
    _crash_after(s.p.req, "_put", when=lambda m, e, d, note: "quality_review" in d, before=True)
    with pytest.raises(Crash):
        s.rr.step(s.p.prj)
    assert s.p.proj("record:requirement_review", s.rid).data["status"] == "DECIDED"
    p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
    rr2.step(p2.prj)
    _assert_pass_settled(p2, s)


def test_crash_during_the_quality_pointer_writes(tmp_path, keys):
    s = _asked(tmp_path, keys, n=2)
    _deliver(s, keys)
    _crash_after(s.p.req, "_put", when=lambda m, e, d, note: "quality_review" in d, n=1)
    with pytest.raises(Crash):
        s.rr.step(s.p.prj)
    ptrs = [s.p.proj("requirement", r).data.get("quality_review") for r in s.rids]
    assert sum(1 for x in ptrs if x) == 1                                            # one pointer written
    p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
    # the always-composed requirement_review job alone completes it (no decision file is needed any more)
    p2.req.ensure_quality_review(p2.prj)
    _assert_pass_settled(p2, s)


@pytest.mark.parametrize("job", ["file_channel", "ensure_job"])
def test_crash_after_the_decision_file_is_consumed_before_the_review_is_settled(tmp_path, keys, monkeypatch, job):
    """The reviewer's exact counterexample: the file is ingested, the process dies before the REVIEW is settled."""
    from asmh.evals import requirement_review as RR
    s = _asked(tmp_path, keys)
    _deliver(s, keys)
    _crash_after(RR, "move_aside", when=lambda f, raw, kind: kind == "ingested")
    with pytest.raises(Crash):
        s.rr.step(s.p.prj)
    monkeypatch.undo()
    assert not (s.d / "decision.json").exists()                                      # consumed
    for _ in range(2):                                                               # restart once, then twice
        p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
        rr2.step(p2.prj) if job == "file_channel" else p2.req.ensure_quality_review(p2.prj)
        _assert_pass_settled(p2, s)


def test_crash_after_the_review_grant_before_the_settlement_is_marked(tmp_path, keys):
    s = _asked(tmp_path, keys)
    _deliver(s, keys)
    _crash_after(s.p.req.approvals, "grant", when=lambda rid, *a, **k: rid == s.ra.entity_id)
    with pytest.raises(Crash):
        s.rr.step(s.p.prj)
    assert s.p.state("approval", s.ra.entity_id) == "GRANTED"
    for _ in range(2):
        p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
        rr2.step(p2.prj)
        _assert_pass_settled(p2, s)                     # never granted twice, never a second ask


def test_fail_crash_between_spec_denials_and_again_after_restart(tmp_path, keys):
    """FAIL on one member of three: the REVIEW is denied, then the process dies after the first SPEC denial; the first
    restart dies after the next one; the second restart completes. Every member goes back, each SPEC denied once."""
    s = _asked(tmp_path, keys, n=3)
    _deliver(s, keys, verdicts=_verdicts(s.packet, **{f"{sorted(s.rids)[1]}:verifiable": "FAIL"}))
    specs = {a.entity_id for r in s.rids for a in _specs(s.p, r)}
    _crash_after(s.p.req.approvals, "deny", when=lambda rid, *a, **k: rid in specs, n=1)
    with pytest.raises(Crash):
        s.rr.step(s.p.prj)
    assert s.p.state("approval", s.ra.entity_id) == "DENIED"
    assert sorted(s.p.state("approval", x) for x in specs) == ["DENIED", "REQUESTED", "REQUESTED"]
    p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
    _crash_after(p2.req.approvals, "deny", when=lambda rid, *a, **k: rid in specs, n=1)
    with pytest.raises(Crash):
        rr2.step(p2.prj)                                # BEFORE: returns [] (nothing left to drive the denials)
    assert sorted(p2.state("approval", x) for x in specs) == ["DENIED", "DENIED", "REQUESTED"]
    p3, rr3 = _boot(tmp_path, keys, s.clock, s.p.prj)
    rr3.step(p3.prj)
    _assert_defects_settled(p3, s)
    q = {r: thaw(p3.proj("requirement", r).data) for r in s.rids}
    assert q[sorted(s.rids)[1]]["quality_defects"] == ["verifiable FAIL"]
    assert [q[r].get("returned_with_set") for r in sorted(s.rids)] == [s.rid, None, s.rid]


def test_unverifiable_crash_after_the_review_denial(tmp_path, keys):
    s = _asked(tmp_path, keys, n=2)
    _deliver(s, keys, verdicts=_verdicts(s.packet, **{"SET:complete": "UNVERIFIABLE"}))
    _crash_after(s.p.req.approvals, "deny", when=lambda rid, *a, **k: rid == s.ra.entity_id)
    with pytest.raises(Crash):
        s.rr.step(s.p.prj)
    for _ in range(2):
        p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
        p2.req.ensure_quality_review(p2.prj)
        _assert_defects_settled(p2, s)


def test_a_settlement_error_is_retried_then_escalated_never_silent(tmp_path, keys):
    """A SPEC denial that keeps failing (not a crash: an error B raises) leaves the row RECORDED and is retried; at the
    plane's wait bound it is escalated to the owner; once the cause is gone it completes."""
    from asmh.core.api import Conflict
    s = _asked(tmp_path, keys, n=2)
    _deliver(s, keys, verdicts=_verdicts(s.packet, **{f"{s.rids[0]}:verifiable": "FAIL"}))
    specs = {a.entity_id for r in s.rids for a in _specs(s.p, r)}
    orig = s.p.req.approvals.deny

    def failing(rid, *a, **k):
        if rid in specs:
            raise Conflict("B refused (injected)")
        return orig(rid, *a, **k)
    s.p.req.approvals.deny = failing
    s.p.req.waits.max_rounds = 2
    out = s.rr.step(s.p.prj)
    assert any("not settled" in x for x in out), out
    assert [x["status"] for x in _settlements(s.p)] == ["RECORDED"]
    out = s.p.req.ensure_quality_review(s.p.prj)
    esc = [a for a in s.p.listing("approval") if a.data.get("kind") == "ESCALATION"]
    assert len(esc) == 1 and esc[0].state == "REQUESTED", out
    s.p.req.approvals.deny = orig
    p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
    p2.req.waits.max_rounds = 2
    # the owner releases the escalation (GRANT + hold release), the next round completes it
    p2.approvals.grant(esc[0].entity_id, OWNER, p2.approvals.record(esc[0].entity_id)["binds_digest"])
    p2.cp.lifecycle.release_hold(p2.prj, actor={"id": "asmh-control-plane", "kind": "service"},
                                 expected_version=p2.proj("project", p2.prj).version)
    p2.req.ensure_quality_review(p2.prj)
    got = [(a.entity_id, a.state) for a in _review_approval(p2)]
    assert got == [(s.ra.entity_id, "DENIED")]
    assert sorted(p2.state("approval", x) for x in specs) == ["DENIED", "DENIED"]
    assert [x["status"] for x in _settlements(p2)] == ["SETTLED"]


# --------------------------------------------------------------------------------------------- stale authority
def _crashed_after_consume(tmp_path, keys, monkeypatch, n=1, **sign):
    from asmh.evals import requirement_review as RR
    s = _asked(tmp_path, keys, n=n)
    signed = _deliver(s, keys, **sign)
    _crash_after(RR, "move_aside", when=lambda f, raw, kind: kind == "ingested")
    with pytest.raises(Crash):
        s.rr.step(s.p.prj)
    monkeypatch.undo()
    return s, signed


def test_a_signer_revoked_before_settlement_grants_nothing_and_is_escalated(tmp_path, keys, monkeypatch):
    s, _ = _crashed_after_consume(tmp_path, keys, monkeypatch)
    reg = keys.trust.register.revoke(keys.cred["olivia"].key_id, "synthetic test: key reported lost")
    revoked = ReviewerTrust(reg, [keys.cred["olivia"], keys.cred["rita"]])
    for _ in range(2):
        p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj, trust=revoked)
        rr2.step(p2.prj)
        p2.req.ensure_quality_review(p2.prj)
        assert [a.state for a in _review_approval(p2)] == ["REQUESTED"]           # BEFORE (with a grant): GRANTED
        (st,) = _settlements(p2)
        assert st["status"] == "VOID" and "revoked" in st["reason"], st
        esc = [a for a in p2.listing("approval") if a.data.get("kind") == "ESCALATION"]
        assert [a.state for a in esc] == ["REQUESTED"]                            # explicit, escalated once
    # the reviewer is asked to sign the SAME open ask again (a revoked signature carries no authority)
    assert [x["ask"] for x in _review_steps(s)] == [s.ra.entity_id]
    # she re-signs with her new registered key: it settles (one REVIEW ask, granted once)
    e = provision(tmp_path / "keys" / "olivia-2.json", "olivia", OWNER_APPROVER)
    new = load_credential(tmp_path / "keys" / "olivia-2.json")
    trust = ReviewerTrust(reg.add(e), [keys.cred["olivia"], keys.cred["rita"], new])
    p3, rr3 = _boot(tmp_path, keys, s.clock, s.p.prj, trust=trust)
    (s.d / "decision.json").write_text(json.dumps(_sign_review(p3, new, packet=s.packet)))
    out = rr3.step(p3.prj)
    assert any(x.startswith(f"granted {s.ra.entity_id} by olivia") for x in out), out
    assert [(a.entity_id, a.state) for a in _review_approval(p3)] == [(s.ra.entity_id, "GRANTED")]


def test_an_ask_expired_before_settlement_needs_a_new_signature(tmp_path, keys, monkeypatch):
    s, old = _crashed_after_consume(tmp_path, keys, monkeypatch)
    s.clock.advance(days=8)
    p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
    rr2.step(p2.prj)                                    # the expiry job has not run yet: still nothing is granted
    assert p2.state("approval", s.ra.entity_id) == "REQUESTED"
    assert [(x["status"], "expired" in x["reason"]) for x in _settlements(p2)] == [("VOID", True)]
    p2.approvals.expire_due()
    out = p2.req.ensure_quality_review(p2.prj)
    assert any("opened requirement review" in x for x in out), out
    (ask2,) = [a.entity_id for a in _review_approval(p2) if a.state == "REQUESTED"]
    assert ask2 != s.ra.entity_id
    rr2.step(p2.prj)
    assert [x["ask"] for x in _review_steps(s)] == [ask2]                           # a NEW ask: a new signature
    (s.d / "decision.json").write_text(json.dumps(old))                            # replayed old decision
    out = rr2.step(p2.prj)
    assert any("refused" in x for x in out) and p2.state("approval", ask2) == "REQUESTED", out
    packet = json.loads((s.d / "packet.json").read_text())
    (s.d / "decision.json").write_text(json.dumps(_sign_review(p2, keys.cred["olivia"], packet=packet)))
    out = rr2.step(p2.prj)
    assert any(x.startswith(f"granted {ask2} by olivia") for x in out), out
    assert [(a.entity_id, a.state) for a in _review_approval(p2)] == [(s.ra.entity_id, "EXPIRED"), (ask2, "GRANTED")]
    assert sorted((x["ask"], x["status"]) for x in _settlements(p2)) == \
        sorted([(s.ra.entity_id, "VOID"), (ask2, "SETTLED")])


def test_a_set_changed_before_settlement_grants_nothing(tmp_path, keys, monkeypatch):
    s, old = _crashed_after_consume(tmp_path, keys, monkeypatch)
    p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
    extra = draft(p2, s.elic, title="Export expenses", key="d-extra")
    assert p2.req.submit_spec(extra, review=p2.req.current_review(extra), elicitation_report=None,
                              idempotency_key="s-extra") == "PROPOSED"
    for _ in range(2):
        rr2.step(p2.prj)
        assert p2.state("approval", s.ra.entity_id) != "GRANTED"
        assert [(x["ask"], x["status"]) for x in _settlements(p2)] == [(s.ra.entity_id, "VOID")]
    live = [a for a in _review_approval(p2) if a.state == "REQUESTED" and a.data["subject"]["id"] != s.rid]
    assert len(live) == 1                                                           # the new set's own review
    assert [x["ask"] for x in _review_steps(s) if x["review_id"] == s.rid] == []   # the old one is asked no more
    (s.d / "decision.json").write_text(json.dumps(old))
    with pytest.raises(PolicyDenied):
        p2.req.record_signed_quality_review(p2.prj, old, idempotency_key="replay")


def test_a_different_stakeholder_map_before_settlement_grants_nothing(tmp_path, keys, monkeypatch):
    s, _ = _crashed_after_consume(tmp_path, keys, monkeypatch)
    p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
    other = smap(support={"status": "CONSULTED", "stakeholder_ids": ["pat"], "concerns": ["refunds"]})
    p2.req.record_stakeholder_map(p2.prj, other, recorded_by=OWNER, idempotency_key="map-2")
    rr2.step(p2.prj)
    p2.req.ensure_quality_review(p2.prj)
    assert p2.state("approval", s.ra.entity_id) != "GRANTED"
    assert [(x["ask"], x["status"]) for x in _settlements(p2)] == [(s.ra.entity_id, "VOID")]


def test_duplicate_delivery_before_and_after_settlement(tmp_path, keys, monkeypatch):
    s, signed = _crashed_after_consume(tmp_path, keys, monkeypatch)
    (ingested,) = [f for f in s.d.iterdir() if f.name.startswith("decision.json.ingested-")]
    shutil.copy(ingested, s.d / "decision.json")                                    # delivered again before restart
    p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
    rr2.step(p2.prj)
    _assert_pass_settled(p2, s)
    (s.d / "decision.json").write_text(json.dumps(signed))                          # and again after settlement
    out = rr2.step(p2.prj)
    assert any("refused" in x for x in out), out
    _assert_pass_settled(p2, s)


def test_a_wrong_signer_records_and_settles_nothing(tmp_path, keys):
    s = _asked(tmp_path, keys)
    _deliver(s, keys, who="rita")                                                   # no `owner` role for the ask
    s.rr.step(s.p.prj)
    assert s.p.proj("record:requirement_review", s.rid).data["status"] == "OPEN"
    assert _settlements(s.p) == [] and [a.state for a in _review_approval(s.p)] == ["REQUESTED"]
    p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
    p2.req.ensure_quality_review(p2.prj)
    assert [a.state for a in _review_approval(p2)] == ["REQUESTED"]


# --------------------------------------------------------------------------------------------- trust anchor probes
def test_settlement_row_probes(tmp_path, keys, monkeypatch):
    from asmh.req import service as SVCM
    s, signed = _crashed_after_consume(tmp_path, keys, monkeypatch)
    p = _boot(tmp_path, keys, s.clock, s.p.prj)[0]
    (row,) = [x for x in p.listing(SETTLEMENT)]
    put = p.eng.put_record

    def rewrite(data, key):
        cur = p.proj(SETTLEMENT, row.entity_id)
        put("requirement_review_settlement", row.entity_id, {k: v for k, v in data.items() if k != "project_id"},
            project_id=p.prj, actor=SVCM.ACTOR, idempotency_key=key, expected_version=cur.version)
    base = thaw(row.data)
    # EMPTY: a row with no signed decision is never authority
    rewrite({**base, "authentication": {}}, "probe-empty")
    p.req.ensure_quality_review(p.prj)
    assert p.state("approval", s.ra.entity_id) == "REQUESTED"
    assert thaw(p.proj(SETTLEMENT, row.entity_id).data)["status"] == "VOID"
    # ALTERED WITH ITS METADATA: grant flipped / reviewer swapped in the row: the record and signature decide
    rewrite({**base, "reviewer": {"id": "rita", "kind": "human"}}, "probe-altered")
    p.req.ensure_quality_review(p.prj)
    assert p.state("approval", s.ra.entity_id) == "REQUESTED"
    assert thaw(p.proj(SETTLEMENT, row.entity_id).data)["status"] == "VOID"
    # checkpoint 27 / CP26-01 (changed): a re-delivery of the SAME signed decision is a duplicate of an applied
    # decision and is never applied again (before: it restored the VOID row and granted the ask a second time round);
    # the reviewer's NEW signature for the same open ask restores the row (no new ask)
    (s.d / "decision.json").write_text(json.dumps(signed))
    out = SignedRequirementReview(p.cp, tmp_path / "rv", log=lambda m: None).step(p.prj)
    assert any("duplicate" in x for x in out), out
    assert p.state("approval", s.ra.entity_id) == "REQUESTED"
    assert thaw(p.proj(SETTLEMENT, row.entity_id).data)["status"] == "VOID"
    from asmh.req.api import review_decision_body, sign_review_decision
    from tests.dev.test_cp23_fix_review import _confirm
    packet = p.req.quality_review_packet(p.prj)
    cred = keys.cred["olivia"]
    body = review_decision_body(packet, {i: {"verdict": "PASS", "evidence": f"read {i}"} for i in packet["items"]},
                                identity=cred.identity, role=cred.role, key_id=cred.key_id, notes="signed again")
    (s.d / "decision.json").write_text(json.dumps(sign_review_decision(body, cred, _confirm)))
    SignedRequirementReview(p.cp, tmp_path / "rv", log=lambda m: None).step(p.prj)
    _assert_pass_settled(p, s, escalations=1)          # the owner was told once (the VOID row), never silently


def test_absent_row_and_older_copy(tmp_path, keys, monkeypatch):
    """ABSENT: a DECIDED record whose ask is REQUESTED but which has no settlement row (a store written before this
    fix) is settled only from its OWN kept signed decision, re-verified for exactly its ask. OLDER COPY: a row for an
    ask that expired grants nothing for the next ask."""
    from asmh.req import service as SVCM
    s, signed = _crashed_after_consume(tmp_path, keys, monkeypatch)
    p = _boot(tmp_path, keys, s.clock, s.p.prj)[0]
    (row,) = [x for x in p.listing(SETTLEMENT)]
    # older copy: the row re-pointed at a later ask with the earlier signature
    p.clock.advance(days=8)
    p.approvals.expire_due()
    p.req.ensure_quality_review(p.prj)
    (ask2,) = [a.entity_id for a in _review_approval(p) if a.state == "REQUESTED"]
    forged = {**{k: v for k, v in thaw(row.data).items() if k != "project_id"}, "ask": ask2, "status": "RECORDED",
              "binds_digest": p.approvals.record(ask2)["binds_digest"]}
    p.eng.put_record("requirement_review_settlement", SVCM.settlement_id(s.rid, ask2), forged, project_id=p.prj,
                     actor=SVCM.ACTOR, idempotency_key="probe-older", expected_version=0)
    p.req.ensure_quality_review(p.prj)
    assert p.state("approval", ask2) == "REQUESTED"
    assert thaw(p.proj(SETTLEMENT, SVCM.settlement_id(s.rid, ask2)).data)["status"] == "VOID"


def test_absent_row_legacy_record_is_settled_from_its_own_signature(tmp_path, keys):
    s = _asked(tmp_path, keys)
    signed = _deliver(s, keys)
    (s.d / "decision.json").unlink()
    # a store written before the fix: the decision recorded without its settlement row (the row's `then` absent)
    from asmh.req import service as SVCM
    orig = SVCM.RequirementsService._settlement_row, SVCM.RequirementsService._ensure_settlement_row
    SVCM.RequirementsService._settlement_row = lambda self, *a, **k: None
    SVCM.RequirementsService._ensure_settlement_row = lambda self, *a, **k: None
    try:
        s.p.req.record_signed_quality_review(s.p.prj, signed, idempotency_key="legacy")
    finally:
        SVCM.RequirementsService._settlement_row, SVCM.RequirementsService._ensure_settlement_row = orig
    assert _settlements(s.p) == [] and s.p.state("approval", s.ra.entity_id) == "REQUESTED"
    p2, rr2 = _boot(tmp_path, keys, s.clock, s.p.prj)
    p2.req.ensure_quality_review(p2.prj)
    rr2.step(p2.prj)                                    # the packet no longer names an open ask
    _assert_pass_settled(p2, s)


# --------------------------------------------------------------------------------------------- alternate path
def test_the_conductor_settles_a_recorded_decision_before_asking_anyone(tmp_path, keys, monkeypatch):
    from asmh.evals.conductor import Conductor
    s, _ = _crashed_after_consume(tmp_path, keys, monkeypatch)
    p2, _ = _boot(tmp_path, keys, s.clock, s.p.prj)
    asked = []

    def decide(a):
        asked.append((a.get("kind"), a["id"]))
        return None
    c = Conductor(p2.cp, p2.prj, human=SimpleNamespace(decide=decide), wait=lambda x: None)
    c._answer_approvals()
    assert ("REVIEW", s.ra.entity_id) not in asked, asked                           # BEFORE: the REVIEW is put again
    _assert_pass_settled(p2, s)
