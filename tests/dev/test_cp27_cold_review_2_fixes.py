"""Checkpoint 27 cold review 2 (f011efc..HEAD): three defects against the approved CRs, fixed at the root.

1. CR-0030 (P2, fail open): ``asmh.verify.regression.integration_history`` decided whether the integration-baseline
   rule APPLIES from the TRUSTED verified baselines only. When every record:verified_baseline before the task's lease
   was rewritten (OLDER COPY) or altered by another writer, there was no trusted one left: NO_INTEGRATION, the START
   result was kept and an unproven start whose merge tree's integration verification showed the failing test passed
   was repaired as an ordinary failure (T13 LOCAL_DEFECT) from possibly regressed work, not held (T10) as CR-0030
   requires. Applicability is now read from the RAW records (any writer, rewritten or not) or a start tree naming
   one; untrusted ones lead to the unproven (hold) path. Also a task with NO dependency leased after the first merge
   (a single baseline): confirmed against it when trusted, held when it is not.
2. CR-0028 rule 2 (P3): "the settlement's pricing.profile_digest is the digest of the profile that priced
   estimated_cost_usd" was enforced by the producer only. Every reader (structural_problems, record_problems,
   cost_report, settlement_problems, reconcile_run, run_cost_report, paid_accounting_problems and the plane's paid-run
   check, the eval-suite audit) now resolves settlement.pricing.profile_ref against the plane's model-profile store
   (C05.2) and checks digest, model and estimate; an unresolvable profile fails closed.
3. CR-0028 items 6/7 (P3): the eval-suite audit's AT-FR-CP-07 ledger section reconciled a run only when it had usage
   records or settled ledger spend, so a run whose only reserved call became a record:usage_gap passed (ok True).
   Every run is reconciled now and its gaps are listed.
Minor: a draft.3 record without a pinned profile_ref was migrated with the profile ref "None"; it is reported as not
migratable.

Pre-fix evidence: the reviewer's probes in /tmp/cp27rev2 (see the commit message) and these tests on the unfixed tree.
"""
from __future__ import annotations

import copy
import dataclasses
from types import SimpleNamespace as NS

import pytest

from asmh.api import usage as U
from asmh.api.api import cost_report, record_problems, structural_problems
from asmh.core.api import PolicyDenied, ReadView, ValidationError, new_id, thaw
from asmh.router.api import ModelProfiles, validate_profile
from asmh.sched.integration.controller import INTEGRATION_CONTROLLER
from asmh.core.checkpoints import tree_digest
from tests.dev.test_cp27_cr0030_integration_baseline import IPlane, escalations, start_checkpoints
from tests.dev.test_cp27_k5_settlement_reconciliation import (PROFILE_REF, _paid_build, _plane_world, body,
                                                              forward, profile_doc, usage, world)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_router import PRICED, _call
from tests.dev.test_task_run_machines import PRJ, store  # noqa: F401 (fixture)
from tests.dev.test_verify_service import needs_grader
from tests.dev import test_integration_flow as IF

pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")

OTHER = {"id": "asmh-control-plane", "kind": "service"}      # any writer that is not the integration controller
NEXT = "run_01JF0000000000000000000NXT"


# ====================================================================== 1. CR-0030: applicability from raw records
@pytest.fixture
def ipl(producer, verifier, tmp_path, base_registry, monkeypatch):  # noqa: F811
    plain = IF.Platform
    monkeypatch.setattr(IF, "Platform", lambda store, **kw: plain(
        store, policy_engine=IF._policy_engine(base_registry, store), **kw))
    x = IPlane(producer, verifier, tmp_path)
    monkeypatch.setattr(IF, "Platform", plain)
    # the planner keeps its lease (heartbeat under a plane lease TTL of a week, NFR-RE-02 configurable) across the
    # plane's two-hour clock step, so it can add tasks after the first merge (no_dependency_task)
    x.p.leases.ttl = 7 * 86400
    planner = x.p.task_of("PLANNING")
    x.p.leases.renew(planner.entity_id, planner.data["lease_token"], ttl=7 * 86400)
    yield x
    x.evidence.close()


def no_dependency_task(pl):
    """After the first merge (CR-0019 lets a task without dependency in only once an increment has merged) a second planning
    task (the first gives the same criteria out only once, V-PAA-03) adds X with NO dependency and its chain of dependants X <- Y <- Z <- W (the longest critical path, so the scheduler
    leases X next). Returns (X, [Y, Z, W])."""
    from asmh.sched.admission import PlannerAdmission
    first = thaw(pl.p.task_of("PLANNING").data)
    again = new_id("tsk")
    pl.p.eng.create("task", again, project_id=pl.p.prj, actor=OTHER, idempotency_key="plan-again", data={
        k: v for k, v in first.items() if k not in ("current_run_id", "run_ids", "ready_at") and not k.startswith("lease")})
    for step in ("T01", "T03"):                              # this one alone: a tick would lease A's other task B too
        t = pl.p.proj("task", again)
        pl.p.eng.transition(pl.sched._cmd(t, step, f"{step}:{again}"))
    planner = pl.p.proj("task", again)
    refs = (("late-x", ()), ("late-y", ("late-x",)), ("late-z", ("late-y",)), ("late-w", ("late-z",)))
    ids = PlannerAdmission(pl.p.eng, pl.p.leases).submit(
        planner.entity_id, planner.data["lease_token"],
        {"objectives": ["o1"], "add_tasks": [dict(IF.build_item(pl.rid), client_ref=r, depends_on=list(d))
                                             for r, d in refs], "remove_task_ids": []}, idempotency_key="late-tasks")
    assert pl.data(ids[0])["depends_on"] == []
    return ids[0], list(ids[1:])


def _rewrite(pl, bid, key, actor):
    """Rewrite verified baseline ``bid`` with its own data: by the integration controller (a second version: OLDER
    COPY / rollback) or by another writer (ALTERED together with its own metadata)."""
    with pl.p.store.read() as u:
        p = u.projections.get("record:verified_baseline", bid)
    data = {k: v for k, v in thaw(p.data).items() if k != "project_id"}
    pl.p.eng.put_record("verified_baseline", bid, data, project_id=pl.p.prj, actor=actor, idempotency_key=key,
                        expected_version=p.version)


def _assert_held(pl, tid, seen, reason, dependants):
    """Neither a confirmed regression nor an ordinary repair: T10 hold, escalated, nothing restored, dependants
    blocked, the refusal recorded on the failure."""
    assert seen.baseline == "INTEGRATION" and seen.reason.startswith(reason) and seen.tests == {}, seen
    assert seen.unproven, seen                         # the merge tree's integration verification passed the test
    (act,) = pl.work()
    d = pl.data(tid)
    assert act["route"]["action"] == "T10" and pl.state(tid) == "FAILED_TERMINAL", act
    assert d["last_failure"]["start_tree_unproven"] and escalations(pl, tid)
    assert d["last_failure"]["regression_unconfirmed"].startswith(reason), d["last_failure"]
    assert "regression_baseline" not in d["last_failure"] and start_checkpoints(pl, tid) == []
    for _ in range(2):
        pl.sched.tick()
        assert all(pl.state(x) in ("BLOCKED", "PENDING") for x in dependants)
    return act, d


@needs_grader
@pytest.mark.parametrize("writer,reason", [(INTEGRATION_CONTROLLER, "OLDER COPY"), (OTHER, "ALTERED")],
                         ids=["older-copy", "altered"])
def test_every_baseline_before_the_lease_untrusted_is_held_not_repaired(ipl, writer, reason):
    """The reviewer's probe (test_probe_cr0030_sole_baseline.py), both rewrite kinds: C (two dependencies) leased on
    B's verified merge tree; then BOTH verified baselines that preceded the lease are rewritten. Before: no trusted
    baseline left -> NO_INTEGRATION -> T13 LOCAL_DEFECT (repaired from possibly regressed work)."""
    pl = ipl

    def lease(pl, b1, b2):
        pl.lease(pl.c)
        assert pl.start_tree(pl.c)["verified_baseline"]["id"] == b2["id"]
        _rewrite(pl, b2["id"], "rw2", writer)
        _rewrite(pl, b1["id"], "rw1", writer)
    pl.two_dependencies(lease_c=lease)
    act, d = _assert_held(pl, pl.c, pl.observe(pl.c), reason, [pl.d])
    assert act["route"]["action"] == "T10" and d["current_diagnosis"]["result"]["recovery_class"] != "REGRESSION"  # AT-FR-VR-09: NEGATIVE every-prior-baseline-untrusted-held


@needs_grader
def test_a_task_without_dependency_leased_after_the_first_merge_regresses_against_that_baseline(ipl):
    """Positive control for the single-baseline case: X has no dependency and is leased after A's merge (baseline 1,
    the only one): a protected test that passed on that verified merge tree and fails on X is a confirmed REGRESSION,
    restored to the merge tree, X's dependants blocked."""
    pl = ipl
    pl.verified(pl.a)
    b1 = pl.merge(pl.a)
    x, deps = no_dependency_task(pl)
    pl.lease(x)
    assert pl.start_tree(x)["verified_baseline"]["id"] == b1["id"]
    rc, bad = pl.regress(x)
    seen = pl.observe(x)
    assert seen.baseline == "INTEGRATION" and seen.reason == "VERIFIED" and sorted(seen.tests) == ["TO-ADD"], seen
    # as assert_confirmed_and_restored, without the retry (A's other READY task B may take the builder slot first;
    # the RESTART from the start checkpoint is covered by the CR-0030 tests)
    (act,) = pl.work()
    d = pl.data(x)
    assert act["action"] == "T12_REFUSED" and act["route"]["action"] == "T13", act
    assert d["last_failure"]["observed"] == ["PASS_TO_PASS_FAILED"], d["last_failure"]
    base = d["last_failure"]["regression_baseline"]
    assert (base["kind"], base["verified_baseline"], base["commit"]) == ("INTEGRATION", b1["id"], b1["commit"]), base
    assert d["current_diagnosis"]["result"]["recovery_class"] == "REGRESSION"  # AT-FR-VR-09: POSITIVE no-dependency-single-baseline-regression-confirmed
    (rec,) = start_checkpoints(pl, x)
    assert rec["start_of"]["verified_baseline"] == b1["id"] and base["restore"]["seq"] == rec["seq"]
    assert pl.p.cp.checkpoints.restore(rec, pl.tmp / "restored-x") == tree_digest(pl.host.repo, b1["commit"])
    for _ in range(2):
        pl.sched.tick()
        assert all(pl.state(t) in ("BLOCKED", "PENDING") for t in deps)


@needs_grader
@pytest.mark.parametrize("when", ["after-lease", "before-lease"])
def test_a_task_without_dependency_whose_sole_baseline_is_untrusted_is_held(ipl, when):
    """X has no dependency and baseline 1 is the ONLY verified baseline before its lease. Rewritten after the lease
    (the start tree names it: OLDER COPY) or before it (C02 then names no trusted baseline, but the raw record names
    exactly the tree X was checked out from: UNPROVEN START). Before: NO_INTEGRATION -> T13 LOCAL_DEFECT."""
    pl = ipl
    pl.verified(pl.a)
    b1 = pl.merge(pl.a)
    x, deps = no_dependency_task(pl)
    if when == "before-lease":
        _rewrite(pl, b1["id"], "rw1", INTEGRATION_CONTROLLER)
    pl.lease(x)
    if when == "after-lease":
        assert pl.start_tree(x)["verified_baseline"]["id"] == b1["id"]
        _rewrite(pl, b1["id"], "rw1", INTEGRATION_CONTROLLER)
    else:
        st = pl.start_tree(x)
        assert "verified_baseline" not in st and (st["head"], st["tree"]) == (b1["commit"], b1["tree"]), st
    pl.regress(x)
    act, d = _assert_held(pl, x, pl.observe(x), "OLDER COPY" if when == "after-lease" else "UNPROVEN START", deps)
    assert act["route"]["action"] == "T10" and "regression_baseline" not in d["last_failure"]  # AT-FR-VR-09: NEGATIVE sole-baseline-untrusted-held


# ====================================================================== 2. CR-0028 rule 2 in every reader
def _any_ref(doc):
    """A model-profile store that holds ``doc`` under every ref (test_router's records each name a fresh ref)."""
    return lambda ref: copy.deepcopy(doc)


def test_reviewer_probe_a_record_pinning_another_profile_is_refused_by_the_readers():
    """probe_cr0028_profile_digest.py: a fake profile digest and an estimate of 123 USD. Before: structural_problems
    and record_problems returned [] and cost_report was ok."""
    r = _call(1, unc=2000, read=10, write=500, out=300)
    store = _any_ref(PRICED)
    assert record_problems(r, profiles=store) == [] and structural_problems(r, profiles=store) == []  # AT-FR-EV-11: POSITIVE reader-resolves-the-pinned-profile
    bad = copy.deepcopy(r)
    bad["settlement"]["pricing"]["profile_digest"] = "sha256:" + "0" * 64
    bad["estimated_cost_usd"] = 123.0
    probs = structural_problems(bad, profiles=store)
    assert any("profile_digest" in p for p in probs) and any("estimated_cost_usd" in p for p in probs), probs  # AT-FR-EV-11: NEGATIVE pinned-profile-digest-not-the-pricing-profile
    assert any("profile_digest" in p for p in record_problems(bad, profiles=store))
    assert cost_report([bad], profiles=store)["ok"] is False


@pytest.mark.parametrize("change,needle", [
    (lambda r: r["settlement"]["pricing"].__setitem__("profile_digest", validate_profile(
        dict(PRICED, pricing=dict(PRICED["pricing"], output_per_mtok=50.0)))), "profile_digest"),
    (lambda r: r.__setitem__("estimated_cost_usd", r["estimated_cost_usd"] / 2), "estimated_cost_usd"),
    (lambda r: r["model"].__setitem__("model_version", "another"), "model"),
], ids=["digest-of-another-profile", "estimate-not-the-profile-figure", "model-not-the-profile-model"])
def test_each_pricing_field_is_checked_against_the_resolved_profile(change, needle):
    bad = _call(2)
    change(bad)
    probs = record_problems(bad, profiles=_any_ref(PRICED))
    assert any(needle in p for p in probs), probs


@pytest.mark.parametrize("profiles", [None, lambda ref: None, {}], ids=["no-store", "unknown-ref", "empty-store"])
def test_a_reader_that_cannot_resolve_the_profile_fails_closed(profiles):
    """ABSENT / EMPTY store, or a ref the plane does not hold: the rule cannot be checked, so the record is reported."""
    r = _call(3)
    probs = record_problems(r, profiles=profiles)
    assert any("does not resolve" in p for p in probs), probs  # AT-FR-EV-11: NEGATIVE unresolvable-pricing-profile-fails-closed
    assert cost_report([r], profiles=profiles)["ok"] is False


def test_a_record_priced_by_a_profile_the_plane_does_not_pin_fails_reconciliation(store):  # noqa: F811
    """ALTERNATE ROOT: the producer priced the call with another document under the plane's profile ref (a re-priced
    or substituted profile); the stored record is self-consistent (its digest is that document's), so only the
    plane's own store shows it. Every store reader reports it."""
    w, ctl, run = world(store)
    dear = ModelProfiles({PROFILE_REF: profile_doc({"input_per_mtok": 9.0, "output_per_mtok": 9.0,
                                                    "cached_input_per_mtok": 0.9, "cache_write_per_mtok": 11.25})})
    forward(w, ctl, run, [(body(), usage())], recorder=U.RunUsageRecorder(w.eng, dear))
    plane = ModelProfiles({PROFILE_REF: profile_doc()})
    with w.store.read() as u:
        v = ReadView(u)
        good = U.reconcile_run(v, run, profiles=dear)
        rc, rep = U.reconcile_run(v, run, profiles=plane), U.run_cost_report(v, [run], profiles=plane)
        sp = U.settlement_problems(v, run, profiles=plane)
    assert good.ok, good.problems
    assert not rc.ok and any("profile_digest" in p for p in rc.problems), rc.problems
    assert rep["ok"] is False and any("profile_digest" in p for p in sp)


def test_the_plane_refuses_a_paid_run_after_a_record_its_profiles_do_not_price(tmp_path):
    """Composed: ControlPlane.require_paid_accounting reads the plane's model-profile store (C05.2, composed with the
    runtime path). Matching store: authorized; a store that pins another document under the ref, or none at all,
    refuses [ACCOUNTING]."""
    p, w, run = _plane_world()
    forward(w, p.cp.budget, run, [(body(), usage())])
    w.put("execution_run", run, "COMPLETED", {})
    p.cp.model_profiles = ModelProfiles({PROFILE_REF: profile_doc()})
    assert _paid_build(p, tmp_path)({"run_id": NEXT}).paid()
    p.cp.model_profiles = ModelProfiles({PROFILE_REF: profile_doc({"input_per_mtok": 2.0, "output_per_mtok": 10.0,
                                                                   "cached_input_per_mtok": 0.2,
                                                                   "cache_write_per_mtok": 2.5})})
    with pytest.raises(PolicyDenied, match=r"\[ACCOUNTING\].*profile_digest"):  # AT-FR-CP-07: NEGATIVE paid-run-refused-record-not-priced-by-plane-profile
        _paid_build(p, tmp_path)({"run_id": NEXT})
    p.cp.model_profiles = None
    with pytest.raises(PolicyDenied, match=r"\[ACCOUNTING\].*does not resolve"):
        _paid_build(p, tmp_path)({"run_id": NEXT})


def test_the_runtime_path_composes_the_plane_profile_store():
    """The model-profile store given to A's runtime path (PiTrial.bind(profiles=)) is the one the plane's readers use."""
    from asmh.core.api import InMemoryStateStore
    p = IF.Platform(InMemoryStateStore())
    profiles = ModelProfiles({PROFILE_REF: profile_doc()})
    p.cp.runtime_path(adapters={}, probes=None, sandbox=None, request_builder=None, profiles=profiles)
    assert p.cp.model_profiles is profiles


# ---------------------------------------------------------------------- minor: migration without a profile ref
def _legacy(run, task, cost, **over):
    from tests.dev.test_cp27_cr0028_usage_settlement import _legacy_record
    d = _legacy_record(run, task, cost)
    d.update(over)
    return d


def test_a_draft3_record_without_a_profile_ref_is_not_migratable(store):  # noqa: F811
    """Before: migrated with settlement.pricing.profile_ref "None" (the text of a missing value)."""
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage())], feed=lambda i, r: [])
    with w.store.read() as u:
        (res,) = [thaw(p.data) for p in u.projections.list("record:budget_reservation")
                  if p.data.get("run_id") == run and p.data.get("purpose") == "model"]
    legacy = {k: v for k, v in _legacy(run, res["task_id"], res["actual"]["cost_usd"]).items() if k != "profile_ref"}
    w.eng.put_record(U.USAGE_RECORD, "art_01JF00000000000000000000B1", legacy, project_id=PRJ, actor=U.USAGE_ACTOR,
                     idempotency_key="legacy-no-ref")
    with w.store.read() as u:
        v = ReadView(u)
        recs = U.usage_records_of(v, run)
        probs = U.settlement_problems(v, run, profiles=ModelProfiles({PROFILE_REF: profile_doc()}))
    assert recs == [] or all(r["settlement"]["pricing"]["profile_ref"] != "None" for r in recs), recs
    assert any("cannot be migrated" in p and "profile" in p for p in probs), probs
    with pytest.raises(ValidationError, match="profile_ref"):
        U.migrate_usage_record(legacy, profile_ref=None, ledger_reservation_ref="art_01JF0000000000000000000RES")


# ====================================================================== 3. the suite audit sees usage gaps
RUN = "run_01JF0000000000000000000001"


class _View:
    def __init__(self, tables):
        self.tables = tables

    def projections(self, t):
        return list(self.tables.get(t, []))

    def projection(self, t, i):
        return next((p for p in self.tables.get(t, []) if p.entity_id == i), None)


def test_reviewer_probe_a_gap_only_run_fails_the_suite_audit_ledger_section():
    """probe_cr0028_gap_only_run_suite_audit.py: the run's only reserved call became a record:usage_gap and the ledger
    shows no settled model spend. Before: ledger_section ok True (reconcile_run was skipped)."""
    from asmh.evals.suite_audit import ledger_section
    gap = NS(entity_id="art_01JF00000000000000000000G1", version=1, state=None,
             data={"call_id": f"{RUN}/1", "run_id": RUN, "project_id": "prj_x", "task_id": "tsk_x", "model": "m",
                   "reason": "ledger_reservation '': the call was not settled on A's budget ledger",
                   "ledger_reservation": ""})
    run = NS(entity_id=RUN, version=3, state="COMPLETED", data={"project_id": "prj_x", "task_id": "tsk_x"})
    sec = ledger_section(_View({"record:usage_gap": [gap], "execution_run": [run]}), "prj_x", [RUN])
    assert sec["ok"] is False and any("not recorded by the usage producer" in p for p in sec["problems"]), sec  # AT-FR-CP-07: NEGATIVE gap-only-run-fails-suite-ledger
    assert sec["runs"][RUN]["gaps"] == 1 and sec["runs"][RUN]["ok"] is False
    quiet = ledger_section(_View({"execution_run": [run]}), "prj_x", [RUN])
    assert quiet["ok"] is True and quiet["runs"][RUN]["gaps"] == 0, quiet  # a run that made no call stays clean


def test_a_composed_gap_fails_the_suite_audit(store):  # noqa: F811
    """On a store: a gateway charge the producer cannot carry (non-finite) leaves a usage gap; the run's ledger
    settlement then has no record and the gap is listed by the suite audit."""
    from asmh.evals.suite_audit import ledger_section
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage())], feed=lambda i, r: [dataclasses.replace(r[0], charged_usd=float("nan"))])
    with w.store.read() as u:
        sec = ledger_section(ReadView(u), PRJ, [run], profiles=ModelProfiles({PROFILE_REF: profile_doc()}))
    assert sec["ok"] is False and sec["runs"][run]["gaps"] == 1
    assert any("charged_usd" in p for p in sec["problems"]), sec["problems"]
