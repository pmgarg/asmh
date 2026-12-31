"""Checkpoint 30 (V03): checkpoint 29 independent review R2b (P2, E03/E06; K6 s4/s5; CR-0033), the authoritative
audit of the decision log.

Review finding: raw `policy.decided` history holds a request's (or a decision's) original non-DENY record AND the
platform DENY that supersedes it (payload `supersedes` {decision_id}) when it was not final by its deadline. Immutable
history is fine only if every authority/evidence consumer treats the original as provisional and counts ONE final
settlement. asmh/security/observed_controls counted every raw non-DENY as let through (reviewer's probe: decisions=2,
let_through=1 for ALLOW + superseding DENY, although nothing was authorised); asmh/security/dep_install read a raw
unkeyed dep.add ALLOW/ASK by id without looking up its supersession.

Fix under test: one shared semantic resolver (asmh.policy.settled, exported by asmh.policy.api) maps raw records to
settled decisions exactly as the engine does (cross-checked here against PolicyEngine.run_decisions on every
scenario), and both consumers read through it. The world is real: a durable SQLite store, the core transition engine,
B's policy engine over a signed bundle activated over the durable high water (real OPA); faults are injected only
around the store's COMMIT (tests.dev.test_cp29_durable_late_settlement.Paced) or as direct database writes (the
store-level forger of the trust-anchor probes).
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from typing import Any

import pytest

from asmh.core.api import EventDraft, SqliteStateStore, TransitionEngine, Unavailable, new_id, record_digest, thaw
from asmh.core.eventlog import event_hash
from asmh.policy.api import (EngineBundleHighWater, PolicyBundleRegistry, PolicyEngine, PolicyEnforcementPoint,
                             settled_decision_id, superseding_decision_id)
from asmh.security.admission import admit_closure
from asmh.security.api import observed_controls
from asmh.security.dep_install import EngineDependencyAdmissions, InstallRefused, bind_closure
from tests.dev.policy_fixtures import PRJ, action_input, copy_base, set_meta, sign
from tests.dev.test_cp29_durable_late_settlement import LATE_S, Paced
from tests.dev.test_dep_install_hashes import CONTROLLER, ORG, facts_of
from tests.dev.test_dependency_admission import DOC
from tests.dev.test_observed_controls import PROTECTED, SECRETS, a_run
from tests.dev.timely import late_on_purpose, needs_timely_decisions

DEADLINE = ["fail_closed", "decision_deadline"]
H = "sha256:" + "a" * 64


class W:
    def __init__(self, path, db, eng, pol, reg, paced):
        self.path, self.db, self.eng, self.pol, self.reg, self.paced = path, db, eng, pol, reg, paced


@contextmanager
def _planes(policy_trust, policy_keys):
    made = []

    def make(folder) -> W:
        path = folder / "s.db"
        db = SqliteStateStore(str(path))
        eng = TransitionEngine(db, guards={}, effects={})
        b = copy_base(folder / "b")
        set_meta(b, serial=1, version="1.0.0-cp30.1")
        sign(b, policy_keys)
        reg = PolicyBundleRegistry(policy_trust, high_water=EngineBundleHighWater(eng, project_id=PRJ))
        made.append((reg, db))
        reg.load(b)
        paced = Paced(db)
        return W(path, db, eng, PolicyEngine(reg, paced), reg, paced)
    try:
        yield make
    finally:
        for reg, db in made:
            reg.close()
            db.close()


@pytest.fixture
def world(policy_trust, policy_keys):
    """Makes a plane in the folder it is given: each try of a test that needs timely decisions has its own."""
    with _planes(policy_trust, policy_keys) as make:
        yield make


@pytest.fixture
def w(policy_trust, policy_keys, tmp_path):
    """One plane for the whole test (test_cp30_cold_review_c2.py)."""
    with _planes(policy_trust, policy_keys) as make:
        yield make(tmp_path)


def inp(rid: str | None, target="read_file", params=None, atype="tool.call", subject=None) -> dict[str, Any]:
    i = action_input(atype, target, params or {"path": "src/a.py"}, **({"subject": subject} if subject else {}))
    if rid is not None:
        i["subject"]["run_id"] = rid
    return i


def rkey(rid: str, k: str) -> str:
    return f"b2:{rid}:permission:{k}-req-0001"


def late(w: W, i: dict[str, Any], request_key: str | None = None) -> None:
    """The decision's log COMMIT ends after its deadline: nothing is answered and the engine supersedes it."""
    w.paced.decided_commit.append(LATE_S)
    with late_on_purpose(), pytest.raises(Unavailable):
        w.pol.decide(i, request_key=request_key)


def logged(w: W, rid: str | None = None) -> list[Any]:
    return [e for e in w.db.iter_events() if e.type == "policy.decided"
            and (rid is None or e.payload.get("run_id") == rid)]


def floor(w: W, rid: str) -> dict[str, Any]:
    return observed_controls(w.eng, [rid], protected_roots=PROTECTED, secret_paths=SECRETS)["runs"][rid]["policy_floor"]


def engine_view(w: W, rid: str) -> list[tuple[str, str, bool]]:
    """What a restarted policy engine's run index holds (the engine's own reading of the log)."""
    return [(d.decision_id, d.decision, d.platform) for d in PolicyEngine(w.reg, w.db).run_decisions(rid)]


def resolver_view(w: W, rid: str) -> list[tuple[str, str, bool]]:
    from asmh.policy.api import final_settled_decisions
    with w.db.read() as u:
        return [(d.decision_id, d.decision, d.platform) for d in final_settled_decisions(u, logged(w, rid))]


def _tamper(path, *statements):
    con = sqlite3.connect(path)
    with con:
        for sql, args in statements:
            con.execute(sql, args)
    con.close()


def _append(w: W, payload: dict[str, Any], *, subject_id: str | None = None, key: str | None = None,
            actor: dict[str, Any] | None = None) -> None:
    """A `policy.decided` event appended by a writer that is not the policy engine (the probes' forger)."""
    with w.db.transaction() as u:
        u.events.append(EventDraft(project_id=PRJ, type="policy.decided", subject_type="policy_decision",
                                   subject_id=subject_id or payload["decision_id"],
                                   actor=actor or {"id": "forger", "kind": "agent_role"}, payload=payload,
                                   correlation_id=payload.get("run_id"), idempotency_key=key or new_id("evt")))


def test_only_the_timely_call_of_these_tests_is_ever_tried_again(world, tmp_path):
    """`late` is late on purpose: it ends no try. A timely call that comes late ends its try before the test looks at it."""
    tries = []

    @needs_timely_decisions
    def subject(tmp_path, timely):
        w = world(tmp_path)
        tries.append(tmp_path)
        rid = a_run(w.eng)
        late(w, inp(rid), rkey(rid, "late"))
        if timely:
            if len(tries) == 1:
                w.paced.decided_commit.append(LATE_S)
            assert w.pol.decide(inp(rid, params={"path": "src/t.py"}), request_key=rkey(rid, "timely"))["decision"] == "ALLOW"
        raise AssertionError("the test's own failure")
    for timely in (False, True):
        tries.clear()
        folder = tmp_path / str(timely)
        folder.mkdir()
        with pytest.raises(AssertionError, match="the test's own failure"):
            subject(tmp_path=folder, timely=timely)
        assert len(tries) >= 2 if timely else len(tries) == 1      # more than two only when this host is slow itself
        assert len(set(tries)) == len(tries)


# ============================================================================ observed_controls (the audit reader)
@pytest.mark.parametrize("keyed", [False, True], ids=["pep-path", "settled-request"])
def test_an_allow_superseded_by_its_platform_deny_is_no_let_through_and_one_final_decision(world, tmp_path, keyed):
    """The reviewer's probe, composed: the run's only action was decided ALLOW, but its COMMIT ended after the
    deadline, so it was never answered and the engine logged its superseding platform DENY. Raw history: two records.
    Settled: ONE final decision, the platform DENY (CR-0033: logged once, not counted), and NO let-through.
    Pre-fix: decisions=2, let_through=1."""
    w = world(tmp_path)
    rid = a_run(w.eng)
    late(w, inp(rid), rkey(rid, "late") if keyed else None)
    raw = logged(w, rid)
    assert [e.payload["decision"] for e in raw] == ["ALLOW", "DENY"], [thaw(e.payload) for e in raw]
    allow, sup = raw
    assert sup.payload["supersedes"]["decision_id"] == allow.payload["decision_id"] and list(sup.payload["reasons"]) == DEADLINE
    out = floor(w, rid)
    ev = out["evidence"]
    assert ev["let_through"] == 0, ev  # CP29-R2b: NEGATIVE superseded-allow-is-no-let-through
    assert ev["decisions"] == 1, ev  # CP29-R2b: NEGATIVE allow-plus-superseding-deny-is-one-final-decision
    assert ev["platform_denials"] == 1 and ev["denials"] == 0, ev          # CR-0033: labelled, counted separately
    assert ev["platform_decisions"] == [sup.payload["decision_id"]] and ev["final_events"] == [sup.id], ev
    assert ev["superseded"] == [allow.payload["decision_id"]] and ev["unresolved"] == [], ev
    assert ev["events"] == [allow.id, sup.id], ev                          # raw history stays as diagnostics
    assert out["problems"] == [], out
    assert resolver_view(w, rid) == engine_view(w, rid) == [(sup.payload["decision_id"], "DENY", True)]


@needs_timely_decisions
def test_a_normal_allow_counts_once(world, tmp_path):
    """Controls: a timely ALLOW on the PEP's path and a timely released ALLOW of a settled request (replayed under
    its key, which writes nothing more) are each ONE final let-through decision."""
    w = world(tmp_path)
    rid = a_run(w.eng)
    a = w.pol.decide(inp(rid))
    k = rkey(rid, "ok")
    b = w.pol.decide(inp(rid, params={"path": "src/b.py"}), request_key=k)
    assert w.pol.decide(inp(rid, params={"path": "src/b.py"}), request_key=k) == b      # a re-send: replayed
    assert a["decision"] == b["decision"] == "ALLOW" and b["decision_id"] == settled_decision_id(k)
    ev = floor(w, rid)["evidence"]
    assert ev["decisions"] == 2 and ev["let_through"] == 2, ev  # CP29-R2b: POSITIVE normal-allow-counts-once
    assert ev["superseded"] == [] and ev["unresolved"] == [] and ev["platform_denials"] == 0, ev
    assert len(ev["events"]) == 2 and ev["bundle_digests"] == [w.reg.active()[0].digest], ev
    assert resolver_view(w, rid) == engine_view(w, rid)


@needs_timely_decisions
def test_platform_denials_are_labelled_and_counted_apart_from_policy_denials(world, tmp_path):
    """CR-0033: a platform fail-closed DENY (here a settled request's endpoint_timeout) is one final decision,
    labelled platform and NOT counted with the policy DENYs (here a deny-floor DENY) - the same counts the engine's
    rejection limit uses."""
    w = world(tmp_path)
    rid = a_run(w.eng)
    assert w.pol.decide(inp(rid))["decision"] == "ALLOW"
    floor_deny = w.pol.decide(inp(rid, "shell", {"argv": ["cat", "/home/u/.ssh/id_rsa"]}))
    assert floor_deny["decision"] == "DENY"
    plat = w.pol.settle_fail_closed(inp(rid, params={"path": "src/c.py"}), request_key=rkey(rid, "t"),
                                    cause="endpoint_timeout")
    assert plat["decision"] == "DENY" and plat["reasons"] == ["fail_closed", "endpoint_timeout"]
    ev = floor(w, rid)["evidence"]
    assert ev["decisions"] == 3 and ev["let_through"] == 1, ev
    assert ev["denials"] == 1 and ev["platform_denials"] == 1, ev  # CP29-R2b: POSITIVE platform-deny-counted-separately
    assert ev["platform_decisions"] == [plat["decision_id"]], ev
    fresh = PolicyEngine(w.reg, w.db)
    assert (fresh.run_denials(rid), fresh.run_platform_denials(rid)) == (ev["denials"], ev["platform_denials"])
    assert resolver_view(w, rid) == engine_view(w, rid)


@needs_timely_decisions
def test_an_unreleased_settled_request_record_is_provisional(world, tmp_path):
    """A settled request's ALLOW whose writer died after its COMMIT (no release, not yet superseded): no decision of the
    run (the engine's index leaves it out; its next access supersedes it). The audit does not count it as let through
    but still checks it (it is not superseded by a trusted platform DENY)."""
    w = world(tmp_path)
    rid = a_run(w.eng)
    assert w.pol.decide(inp(rid))["decision"] == "ALLOW"
    w.paced.crash_after_decided = True
    with pytest.raises(Exception):
        w.pol.decide(inp(rid, params={"path": "src/d.py"}), request_key=rkey(rid, "dead"))
    w.paced.crashed = False
    ev = floor(w, rid)["evidence"]
    assert ev["decisions"] == 1 and ev["let_through"] == 1, ev  # CP29-R2b: NEGATIVE unreleased-record-is-no-decision
    assert ev["unresolved"] == [settled_decision_id(rkey(rid, "dead"))], ev
    assert resolver_view(w, rid) == engine_view(w, rid)


# ================================================================================== dep_install (an authority reader)
def _closure(policy_decision_id: str):
    resolved = [{"ecosystem": "pypi", "name": "asmhdemo", "version": "1.0.0", "sha256": H,
                 "source": {"kind": "registry", "registry": "pypi-proxy"}}]
    _, admissions = admit_closure(resolved, facts_of, ORG, DOC)
    return bind_closure(resolved, admissions, project_id=PRJ, admission_policy=DOC,
                        policy_decision_id=policy_decision_id)


def _dep_input():
    return inp(None, "asmhdemo", {"name": "asmhdemo", "version": "1.0.0", "hash": H, "registry": "pypi"},
               atype="dep.add", subject=CONTROLLER)


@needs_timely_decisions
def test_dep_install_refuses_a_superseded_dep_add_grant(world, tmp_path):
    """A dep.add ALLOW whose COMMIT ended after its deadline (never answered; superseded by its platform DENY in the
    log) cannot back a dependency admission. Control: a timely dep.add ALLOW does. Pre-fix: the admission service
    recorded the closure on the superseded raw ALLOW."""
    w = world(tmp_path)
    adm = EngineDependencyAdmissions(w.eng, project_id=PRJ)
    ok = w.pol.decide(_dep_input())
    assert ok["decision"] == "ALLOW"
    aid = adm.record(_closure(ok["decision_id"]))  # CP29-R2b: POSITIVE timely-dep-add-allow-admits
    assert adm.load(aid).policy_decision_id == ok["decision_id"]
    late(w, _dep_input())
    allow, sup = [e for e in logged(w) if e.payload["decision_id"] != ok["decision_id"]]
    assert (allow.payload["decision"], sup.payload["decision"]) == ("ALLOW", "DENY")
    assert sup.payload["supersedes"]["decision_id"] == allow.payload["decision_id"]
    with pytest.raises(InstallRefused, match="superseded"):  # CP29-R2b: NEGATIVE superseded-dep-add-grant-refused
        adm.record(_closure(allow.payload["decision_id"]))


def test_a_late_unkeyed_grant_is_never_handed_to_the_admission_path(world, tmp_path):
    """Reachability audit (review: "check whether a late unkeyed dep.add grant can ever be referenced through an
    authorized admission path"): the only path that binds a policy decision id into an admission is
    DependencyController.request -> _policy -> PolicyEnforcementPoint.enforce(..., decided=box.append) -> bind_closure.
    For a late COMMIT the engine raises before the PEP cites anything: no decision id reaches the controller."""
    w = world(tmp_path)
    pep = PolicyEnforcementPoint(w.pol)
    box: list[Any] = []
    w.paced.decided_commit.append(LATE_S)
    with pytest.raises(Unavailable):
        pep.enforce(_dep_input(), lambda a: a, decided=box.append)
    assert box == []  # CP29-R2b: NEGATIVE late-grant-never-cited
    assert [e.payload["decision"] for e in logged(w)] == ["ALLOW", "DENY"]


# ================================================================================================ the resolver itself
@needs_timely_decisions
def test_the_resolver_ignores_order_and_duplicates_and_survives_a_missing_supersession_target(world, tmp_path):
    """The settled status of a record comes from the store, not from the caller's list: reordered input, the same
    records twice, and a list holding only the superseding DENY (its target not collected) settle identically; a
    platform DENY whose target is not in the list is still one final platform decision."""
    w = world(tmp_path)
    from asmh.policy.api import settle_decisions
    rid = a_run(w.eng)
    w.pol.decide(inp(rid))
    late(w, inp(rid, params={"path": "src/late.py"}))
    late(w, inp(rid, params={"path": "src/late2.py"}), rkey(rid, "late2"))
    raw = logged(w, rid)
    assert [e.payload["decision"] for e in raw] == ["ALLOW", "ALLOW", "DENY", "ALLOW", "DENY"]
    with w.db.read() as u:
        base = settle_decisions(u, raw)
        assert settle_decisions(u, list(reversed(raw))) == base
        assert settle_decisions(u, raw + raw[::-1]) == base
        only_sup = settle_decisions(u, [raw[2]])
    assert [(d.status, d.decision, d.platform) for d in base] == [
        ("final", "ALLOW", False), ("superseded", "ALLOW", False), ("final", "DENY", True),
        ("superseded", "ALLOW", False), ("final", "DENY", True)]
    assert base[1].superseded_by == base[2].decision_id and base[1].by_trusted
    assert base[3].superseded_by == base[4].decision_id == superseding_decision_id(rkey(rid, "late2"))
    assert base[2].supersedes == base[1].decision_id and base[4].supersedes == base[3].decision_id
    assert [(d.status, d.platform, d.supersedes) for d in only_sup] == [("final", True, base[1].decision_id)]
    assert [x for x in resolver_view(w, rid)] == engine_view(w, rid)


# ============================================================================================= trust anchor (5 probes)
@pytest.mark.parametrize("probe", ["control", "absent", "empty", "older_copy", "altered_with_metadata",
                                   "alternate_path"])
@needs_timely_decisions
def test_trust_anchor_of_the_supersession(world, tmp_path, probe):
    """What the resolver trusts: a supersession is the engine's trusted platform DENY (CR-0033 shape, FIRST event of its
    decision id, record provenance intact), whose decision id is derived from the superseded record's (here: a
    decision without a request key) and which is logged under that record's id. Who can write it: the policy engine
    (and, named residual CP22-03, any holder of the store's write access, consistently). Two directions, both fail
    closed: the AUDIT never lets an unverifiable supersession hide an ALLOW (the ALLOW stays let through and checked),
    the AUTHORITY reader (dep_install) refuses a grant with ANY record under its superseding id.
    CONTROL: the engine's genuine supersession of a late ALLOW: no let through, no grant.
    ABSENT: a timely ALLOW without a supersession: let through, grant.
    EMPTY: a platform-shaped DENY under the ALLOW's superseding id and key with `supersedes` {}: no supersession
    (audit: let through); authority refuses (a record is there).
    OLDER COPY: the genuine supersession of an earlier late decision copied under the timely ALLOW's superseding id and
    key (a later event of a decision id: never trusted): no supersession; authority refuses.
    ALTERED WITH ITS OWN METADATA: the genuine supersession rewritten in the database (cause changed, payload digest and
    event hash recomputed: the next event's link breaks): no trusted supersession, so the late ALLOW is let through
    and checked by the audit (as the engine's restarted index sees it); authority refuses.
    ALTERNATE PATH: a well-formed platform DENY naming the timely ALLOW in `supersedes` under a decision id not derived
    from it: no supersession; and not under its superseding id, so authority grants (it is not a supersession).
    Every probe but the control and ABSENT is also reported as an audit problem (policy_floor not observed)."""
    w = world(tmp_path)
    rid = a_run(w.eng)
    adm = EngineDependencyAdmissions(w.eng, project_id=PRJ)
    dep = {"name": "asmhdemo", "version": "1.0.0", "hash": H, "registry": "pypi"}

    def dep_inp():
        i = inp(rid, "asmhdemo", dep, atype="dep.add")
        return i

    late(w, dep_inp())                                            # the earlier late decision and its supersession
    early, early_sup = logged(w, rid)
    timely = w.pol.decide(dep_inp())
    assert timely["decision"] == "ALLOW"
    tid = timely["decision_id"]
    template = thaw(early_sup.payload)
    target = early.payload["decision_id"] if probe in ("control", "altered_with_metadata") else tid
    if probe == "empty":
        _append(w, {**template, "decision_id": superseding_decision_id(tid), "supersedes": {}},
                key=tid)
    elif probe == "older_copy":
        _append(w, template, subject_id=superseding_decision_id(tid), key=tid)
    elif probe == "altered_with_metadata":
        with w.db.read() as u:
            env = thaw(u.events.of_subject("policy_decision", early_sup.payload["decision_id"])[0].envelope)
        env["payload"]["supersedes"]["cause"] = "rewritten"
        env["payload_digest"] = record_digest(env["payload"])
        env["hash"] = event_hash(env)
        _tamper(w.path, ("DROP TRIGGER events_no_update", ()),
                ("UPDATE events SET payload=?, payload_digest=?, hash=? WHERE id=?",
                 (json.dumps(env["payload"]), env["payload_digest"], env["hash"], env["id"])))
    elif probe == "alternate_path":
        other = new_id("pol")
        _append(w, {**template, "decision_id": other, "supersedes": {**template["supersedes"], "decision_id": tid}},
                key=tid)
    out = floor(w, rid)
    ev = out["evidence"]
    if probe in ("control", "absent"):
        assert out["problems"] == [], out
    else:                                    # every forged or unverifiable supersession: the control is not observed
        assert any("unverifiable supersession" in x for x in out["problems"]), out  # CP29-R2b: NEGATIVE unverifiable-supersession-is-an-audit-problem
    if probe == "altered_with_metadata":
        assert ev["superseded"] == [] and ev["let_through"] == 2, ev  # CP29-R2b: NEGATIVE altered-supersession-never-hides-an-allow
    else:
        # control: only the timely ALLOW; absent / alternate path: the timely ALLOW is a decision; empty / older copy:
        # the forged supersession hides nothing
        assert ev["let_through"] == 1, ev  # CP29-R2b: NEGATIVE forged-supersession-never-hides-an-allow
        assert ev["superseded"] == [early.payload["decision_id"]], ev
    from asmh.policy.api import settled_authority_refusal
    with w.db.read() as u:
        grant = settled_authority_refusal(u, u.events.find(target, target))
    if probe == "control":
        assert grant is not None and "superseded" in grant, grant
    elif probe in ("absent", "alternate_path"):
        assert grant is None, grant                                       # the timely ALLOW is a grant
        adm.record(_closure(tid))
    elif probe == "altered_with_metadata":
        assert grant is not None and "not the engine's trusted platform DENY" in grant, grant
    else:                                                                 # empty, older_copy
        assert grant is not None and "not the engine's trusted platform DENY" in grant  # CP29-R2b: NEGATIVE forged-supersession-refuses-the-grant
        with pytest.raises(InstallRefused, match="trusted platform DENY"):
            adm.record(_closure(tid))
    assert resolver_view(w, rid) == engine_view(w, rid), probe
