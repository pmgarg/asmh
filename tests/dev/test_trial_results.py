"""Checkpoint 13 re-review N02-N05: a qualified benchmark result comes only from authenticated records.

`asmh.evals.results.resolve_batch` derives every input of a qualified `analyse` from: the owner's signed trial
preregistration (exact inventory, budgets, arm configurations, QA preparation), a register bound to it and sealed with
the evaluation service's signed head, one signed execution record per trial (cross-checked for arm F against the
control plane's committed state), and the owner's signed audit completion of exactly this batch. Synthetic keys only.
"""
from __future__ import annotations

import copy
import hashlib
from typing import Any, Callable

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, TransitionEngine, new_id
from asmh.evals import reviewers as R
from asmh.evals.api import ArmRecord, analyse, protocol_digest
from asmh.evals.conductor import COMPLETION_FACTS
from asmh.evals.operator import (COMPLETION_FORMAT, DECISION_RECORD, OPERATOR, OperatorDecision, audit_clearance,
                                 audit_sample, audit_sheet, decision_population)
from asmh.evals.results import (EXECUTION_FORMAT, HEAD_FORMAT, PREREG_FORMAT, batch_arms, execution_body,
                                preregistration_body, register_head_body, resolve_batch, verify_preregistration)
from asmh.evals.trials import TrialRegister
from tests.dev.test_vertical_slice_protocol import _cred, _ready, _ten, all_qualified, approved, proto, trust

BATCH = "batch-7"
SERVICE = "asmh-evaluation-runner"
ENV = "sha256:" + "e" * 64
CONTROLS = ["policy_floor", "protected_tests", "sandbox", "secret_isolation"]
SUITE = "sha256:" + "5" * 64


def _sign(identity: str, role: str, fmt: str, body: dict) -> dict:
    entry, cred = _cred(identity, role)
    return {"format": fmt, "body": body, "signer": {"identity": identity, "key_id": entry["key_id"]},
            "signature": cred.sign(body)}


def _config(isolation="MICROVM", model="PROVIDER", n=1):
    return {"config_digest": "sha256:" + f"{n:x}" * 64, "isolation": isolation, "model": model,
            "controls": list(CONTROLS)}


def prereg(p, slices=("SLICE-1", "SLICE-2", "SLICE-3"), *, edit: Callable[[dict], None] | None = None,
           signer=("Prateek", R.OWNER_APPROVER), after_sign: Callable[[dict], None] | None = None) -> dict:
    arms = batch_arms(p, slices)
    body = preregistration_body(p, batch_id=BATCH, slice_ids=list(slices), budgets={a: 1000.0 for a in arms},
                                arm_configurations={a: _config(n=i + 1) for i, a in enumerate(sorted(arms))},
                                qa_preparation_minutes={s: 30.0 for s in slices}, registrar=signer[0],
                                registered_at="2026-12-14T08:00:00Z")
    if edit:
        edit(body)
    rec = _sign(signer[0], signer[1], PREREG_FORMAT, body)
    if after_sign:
        after_sign(rec["body"])
    return rec


def _pid(trial_id: str, prefix: str = "prj") -> str:
    return new_id(prefix, ms=1_765_000_000_000, rand=hashlib.sha256(trial_id.encode()).digest()[:10])


class World:
    """One batch: owner preregistration, a bound register, a signed execution per trial and synthetic committed
    state of each arm F project (`state`), plus an event log holding the operator's decisions on those projects."""

    def __init__(self, p, *, score: Callable[[dict], Any] = lambda e: 0.9 if e["arm"] == "F" else 0.5,
                 body_edit: Callable[[dict], None] | None = None, skip: set | None = None, decisions: int = 12,
                 tamper: Callable[[dict], None] | None = None):
        self.p = p
        self.record = prereg(p)
        self.pre = verify_preregistration(self.record, trust(), p)
        self.reg = TrialRegister(BATCH, preregistration=self.pre)
        self.engine = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
        self.state: dict[str, dict] = {}
        n_dec = 0
        for e in self.pre.inventory:
            if e["trial_id"] in (skip or ()):
                continue
            registration = self.reg.start(e["trial_id"], arm=e["arm"], task=e["task"], index=e["index"])
            v = score(e)
            conf = self.pre.arm_configurations[e["arm"]]
            pid = _pid(e["trial_id"]) if e["arm"] == "F" else None
            body = execution_body(batch_id=BATCH, trial=e, registration=registration,
                                  config_digest=conf["config_digest"], environment_digest=ENV,
                                  outcome="DONE" if v else ("INFRA" if v is None else "STALLED"),
                                  infrastructure_failure=v is None, score=v,
                                  grading={"grader": "asmh-grader", "suite_digest": SUITE}, isolation=conf["isolation"],
                                  model=conf["model"], controls=conf["controls"],
                                  usage={"model_usd": 0.5, "infra_usd": 0.25, "optimisation_usd": 0.0},
                                  human_minutes={"approval_review": 1.0 if e["arm"] == "F" else 2.0,
                                                 "fallback_qa": 0.0},
                                  project_id=pid, service=SERVICE, completed_at="2026-12-14T09:00:00Z")
            if body_edit:
                body_edit(body)
            rec = _sign(SERVICE, R.EVALUATION_SERVICE, EXECUTION_FORMAT, body)
            if tamper:
                tamper(rec["body"])
            self.reg.finish(e["trial_id"], execution=rec)
            if pid:
                self.state[pid] = {"evaluation": {"trial_id": e["trial_id"], "arm": "F", "registration": registration,
                                                  "protocol_digest": protocol_digest(p)},
                                   "facts": dict.fromkeys(COMPLETION_FACTS, "") if v else
                                   {**dict.fromkeys(COMPLETION_FACTS, ""), "verified_baseline": "none"},
                                   "model_provenance": {f"run_{pid}": "PROVIDER"}, "isolation": ["MICROVM"],
                                   "model_usd": 0.5}
                if n_dec < decisions:
                    aid = _pid(f"decision-{n_dec}", "apr")
                    d = OperatorDecision(aid, "SPEC", "GRANT", {}, "sha256:" + "a" * 64)
                    self.engine.put_record(DECISION_RECORD, aid, d.as_dict(), project_id=pid,
                                           actor=dict(OPERATOR), idempotency_key=f"d{n_dec}")
                    n_dec += 1

    def seal(self, signer=(SERVICE, R.EVALUATION_SERVICE), body_edit=None):
        body = register_head_body(self.reg, service=signer[0], sealed_at="2026-12-14T10:00:00Z")
        if body_edit:
            body_edit(body)
        self.reg.seal(_sign(signer[0], signer[1], HEAD_FORMAT, body))
        return self

    def completion(self, *, register=None, verdicts=None, minutes=20.0, population_from=None):
        batch = self.batch(population_from)
        body = audit_sheet(batch, protocol_digest=protocol_digest(self.p), register_digest=register or self.reg.digest)
        for x in body["sampled"]:
            x.update({"verdict": "AGREE", "material": False, "trials": [], "note": ""})
            x.update((verdicts or {}).get(x["decision"], {}))
        body.update(auditor="Prateek", audited_at="2026-12-14T11:00:00Z", audit_minutes=minutes)
        return _sign("Prateek", R.OWNER_APPROVER, COMPLETION_FORMAT, body)

    def batch(self, store=None):
        return audit_sample(decision_population(store or self.engine.store, sorted(self.state)), batch_id=BATCH)

    def resolve(self, completion=None, state_of="default", **kw):
        so = (lambda pid: self.state[pid]) if state_of == "default" else state_of
        return resolve_batch(self.p, self.reg, preregistration=self.record, trust=trust(), store=self.engine.store,
                             state_of=so, audit_completion=completion or self.completion(), resolutions={}, **kw)


@pytest.fixture(scope="module")
def p():
    return _ten(_ready(proto()))


@pytest.fixture(scope="module")
def good(p):
    return World(p).seal()


def _kw(p):
    return dict(review=approved(p), qualifications=all_qualified(p))


# ---------------------------------------------------------------------------------------------- acceptance
def test_acceptance_comes_only_from_a_resolved_batch(p, good):
    res = good.resolve()
    r = analyse(p, None, None, resolved=res, **_kw(p))
    assert r["qualification"] == "ACCEPTANCE", r["qualification_reason"]
    assert all(c.verdict == "BETTER" for c in r["comparisons"])
    assert r["trials"]["preregistration_digest"] == good.pre.digest and r["trials"]["count"] == len(good.pre.inventory)
    assert r["trials"]["population_digest"] == good.batch().population_digest
    # the same register, scores and clearance handed in by a caller never qualify
    r = analyse(p, res.scores, dict(res.records), register=good.reg, clearance=res.clearance, **_kw(p))
    assert r["qualification"] == "DESCRIPTIVE" and "N03" in r["qualification_reason"]
    # a look-alike resolved batch not built by the resolver is refused
    fake = copy.copy(res)
    object.__setattr__(fake, "_seal", None)
    with pytest.raises(PolicyDenied, match="resolve_batch"):
        analyse(p, None, None, resolved=fake, **_kw(p))


def test_the_preregistration_is_owner_signed_and_exactly_the_protocol_inventory(p):
    t = trust()
    assert verify_preregistration(prereg(p), t, p).verified
    drop = lambda b: b["inventory"].pop()                                   # noqa: E731
    extra = lambda b: b["inventory"].append({"trial_id": f"{BATCH}:F:S1-T1:9", "arm": "F", "task": "S1-T1",  # noqa: E731
                                             "index": 9})
    cases = [
        (dict(signer=(SERVICE, R.EVALUATION_SERVICE)), "registrar|OWNER_APPROVER|role|not"),
        (dict(edit=drop), "inventory"),
        (dict(edit=extra), "inventory"),
        (dict(after_sign=lambda b: b["budgets"].update(F=500.0)), "signature|verif"),
        (dict(edit=lambda b: b["arm_configurations"].pop("A")), "configuration"),
        (dict(edit=lambda b: b["arm_configurations"]["B"].update(isolation="WHATEVER")), "configuration"),
        (dict(edit=lambda b: b["budgets"].update(C=0)), "budget"),
        (dict(edit=lambda b: b["qa_preparation_minutes"].pop("SLICE-2")), "QA preparation"),
        (dict(edit=lambda b: b.update(protocol_digest="sha256:" + "0" * 64)), "protocol digest"),
    ]
    for kw, why in cases:
        with pytest.raises(PolicyDenied, match=why):
            verify_preregistration(prereg(p, **kw), t, p)


def test_every_trial_is_registered_before_it_runs_and_every_preregistered_trial_runs(p):
    w = World(p, skip={f"{BATCH}:A:S1-T1:0"}).seal()
    with pytest.raises(PolicyDenied, match="not in the preregistered inventory"):
        TrialRegister(BATCH, preregistration=w.pre).start("x", arm="F", task="S1-T1", index=99)
    with pytest.raises(PolicyDenied, match="differs from the preregistered inventory"):
        w.resolve()
    with pytest.raises(PolicyDenied, match="verified owner preregistration"):
        TrialRegister(BATCH, preregistration=copy.copy(w.pre).__class__(**{
            **{f: getattr(w.pre, f) for f in ("batch_id", "protocol_digest", "slices", "inventory", "budgets",
                                              "arm_configurations", "qa_preparation_minutes", "digest")}}))


def test_caller_values_never_reach_a_qualified_result(p, tmp_path):
    w = World(p)
    tid = w.pre.inventory[0]["trial_id"]
    with pytest.raises(PolicyDenied, match="already ended"):
        w.reg.finish(tid, outcome="DONE", score=1.0, human_minutes={"approval_review": 0, "fallback_qa": 0})
    # a register whose trials ended on caller values
    reg = TrialRegister(BATCH, preregistration=w.pre)
    for e in w.pre.inventory:
        reg.start(e["trial_id"], arm=e["arm"], task=e["task"], index=e["index"])
        reg.finish(e["trial_id"], outcome="DONE", score=1.0, human_minutes={"approval_review": 0, "fallback_qa": 0},
                   labels={"isolation": "MICROVM", "model": "PROVIDER"})
    reg.seal(_sign(SERVICE, R.EVALUATION_SERVICE, HEAD_FORMAT,
                   register_head_body(reg, service=SERVICE, sealed_at="2026-12-14T10:00:00Z")))
    w2 = World(p)
    w2.reg = reg
    with pytest.raises(PolicyDenied, match="without a signed execution record"):
        w2.resolve()
    # an execution record whose score was raised after the service signed it
    w3 = World(p, tamper=lambda b: b.update(score=1.0) if b["arm"] == "A" and b["index"] == 0 else None).seal()
    with pytest.raises(PolicyDenied):
        w3.resolve()
    # a caller's scores or arm accounting that differ from the resolved ones
    good = World(p).seal()
    res = good.resolve()
    cooked = copy.deepcopy(dict(res.scores))
    cooked["A"][next(iter(cooked["A"]))][0] = 0.0
    with pytest.raises(PolicyDenied, match="differ from the resolved"):
        analyse(p, cooked, None, resolved=res, **_kw(p))
    recs = dict(res.records)
    r = recs["F"]
    recs["F"] = ArmRecord(r.budget_usd, r.model_and_infra_usd - 1, r.human_review_minutes, r.optimisation_usd,
                          r.environment_digest, r.human_minutes_by)
    with pytest.raises(PolicyDenied, match="arm accounting differs"):
        analyse(p, None, recs, resolved=res, **_kw(p))


def test_the_register_head_is_signed_by_the_service_and_final(p, tmp_path):
    w = World(p)
    with pytest.raises(PolicyDenied, match="not sealed"):
        w.resolve()
    with pytest.raises(PolicyDenied, match="does not name this register's current head"):
        w.seal(body_edit=lambda b: b.update(head="sha256:" + "1" * 64))
    w.seal(signer=("Prateek", R.OWNER_APPROVER), body_edit=lambda b: b.update(service="Prateek"))
    with pytest.raises(PolicyDenied):                                   # owner key is not the evaluation service
        w.resolve()
    held = f"{BATCH}:B:S1-T2:1"
    w2 = World(p, skip={held}).seal()
    with pytest.raises(PolicyDenied, match="sealed"):
        w2.reg.start(held, arm="B", task="S1-T2", index=1)
    # a register on disk is rebuilt line by line; any change is refused at load
    path = tmp_path / "r.jsonl"
    w3 = World(p)
    import json
    lines = [json.dumps(x, sort_keys=True) for x in w3.reg._lines]
    path.write_text("\n".join(lines) + "\n")
    assert TrialRegister.load(BATCH, path, preregistration=w3.pre).digest == w3.reg.digest
    path.write_text("\n".join(lines[:1] + lines[2:]) + "\n")
    with pytest.raises(PolicyDenied, match="altered, removed"):
        TrialRegister.load(BATCH, path, preregistration=w3.pre)


# ---------------------------------------------------------------------------------------------- provenance (N04)
@pytest.mark.parametrize("arm, field, value, why", [
    ("F", "isolation", "CONTAINER_NOT_MICROVM", "isolation CONTAINER_NOT_MICROVM"),
    ("A", "model", "TEST_DOUBLE", "model provenance TEST_DOUBLE"),
    ("F-", "controls", ["sandbox"], "mandatory controls"),
    ("C", "config_digest", "sha256:" + "9" * 64, "ran configuration"),
])
def test_every_arm_and_ablation_ran_its_preregistered_configuration(p, arm, field, value, why):
    def edit(b):
        if b["arm"] == arm or (arm == "F-" and b["arm"].startswith("F-")):
            b[field] = value
    w = World(p, body_edit=edit).seal()
    res = w.resolve()
    r = analyse(p, None, None, resolved=res, **_kw(p))
    assert r["qualification"] == "DESCRIPTIVE" and why in r["qualification_reason"], r["qualification_reason"]
    assert all(a.qualification == "DESCRIPTIVE" for a in r["ablations"])


@pytest.mark.parametrize("edit, why", [
    (lambda s: s["facts"].update(verified_baseline="no verified baseline"), "completion facts"),
    (lambda s: s["model_provenance"].update(run_x="TEST_DOUBLE"), "recorded model provenance"),
    (lambda s: s.update(model_provenance={}), "recorded model provenance"),
    (lambda s: s.update(isolation=["CONTAINER_NOT_MICROVM"]), "verification evidence isolation"),
    (lambda s: s.update(model_usd=3.0), "budget ledger"),
    (lambda s: s["evaluation"].update(registration="sha256:" + "2" * 64), "registered project"),
    (lambda s: s["evaluation"].update(protocol_digest="sha256:" + "2" * 64), "registered project"),
])
def test_arm_f_results_agree_with_the_committed_state_of_their_project(p, good, edit, why):
    pid = sorted(good.state)[3]
    st = copy.deepcopy(good.state[pid])
    edit(st)
    res = good.resolve(state_of=lambda x: st if x == pid else good.state[x])
    r = analyse(p, None, None, resolved=res, **_kw(p))
    assert r["qualification"] == "DESCRIPTIVE" and why in r["qualification_reason"], r["qualification_reason"]
    res = good.resolve(state_of=None)
    assert "no committed-state cross-check" in analyse(p, None, None, resolved=res, **_kw(p))["qualification_reason"]


# ---------------------------------------------------------------------------------------------- audit binding (N02)
def test_the_audit_clearance_binds_this_batch_register_protocol_and_population(p, good):
    with pytest.raises(PolicyDenied):                           # audited another register head
        good.resolve(good.completion(register="sha256:" + "3" * 64))
    other = World(p, decisions=5).seal()
    with pytest.raises(PolicyDenied):                           # audited another population
        good.resolve(other.completion())
    res = good.resolve()
    res2 = World(p).seal().resolve()
    with pytest.raises(PolicyDenied, match="not the resolved batch's own"):
        analyse(p, None, None, resolved=res, clearance=res2.clearance, **_kw(p))
    with pytest.raises(PolicyDenied):                           # a decision added after the audit changes the population
        w = World(p).seal()
        c = w.completion()
        pid = sorted(w.state)[0]
        late = _pid("late", "apr")
        w.engine.put_record(DECISION_RECORD, late, OperatorDecision(late, "SPEC", "GRANT", {},
                                                                   "sha256:" + "a" * 64).as_dict(),
                            project_id=pid, actor=dict(OPERATOR), idempotency_key="late")
        w.resolve(c)
    # no audit is never a clean audit
    with pytest.raises(PolicyDenied):
        resolve_batch(p, good.reg, preregistration=good.record, trust=trust(), store=good.engine.store,
                      state_of=lambda x: good.state[x], audit_completion=None, resolutions={})


def test_a_material_disagreement_blocks_the_resolved_batch(p, good):
    first = good.batch().sample[0]["record_id"]
    c = good.completion(verdicts={first: {"verdict": "DISAGREE", "material": True,
                                          "trials": [good.pre.inventory[0]["trial_id"]], "note": "wrong grant"}})
    r = analyse(p, None, None, resolved=good.resolve(c), **_kw(p))
    assert r["qualification"] == "DESCRIPTIVE" and "blocks trials" in r["qualification_reason"]


# ---------------------------------------------------------------------------------------------- costs (N05)
def test_costs_are_recomputed_from_the_executions_audit_and_qa_preparation(p, good):
    res = good.resolve(good.completion(minutes=20.0))
    f_trials = sum(1 for e in good.pre.inventory if e["arm"] == "F")
    a_trials = sum(1 for e in good.pre.inventory if e["arm"] == "A")
    f = res.records["F"]
    assert f.budget_usd == 1000.0 and f.model_and_infra_usd == pytest.approx(0.75 * f_trials)
    assert f.human_minutes_by == {"approval_review": 1.0 * f_trials, "fallback_qa": 0.0, "owner_audit": 20.0,
                                  "qa_preparation": 90.0}
    assert f.human_review_minutes == pytest.approx(f_trials + 20.0 + 90.0)
    a = res.records["A"]
    assert a.human_minutes_by == {"approval_review": 2.0 * a_trials, "fallback_qa": 0.0, "owner_audit": 0.0,
                                  "qa_preparation": 0.0}
    r = analyse(p, None, None, resolved=res, **_kw(p))
    assert r["human_cost"]["minutes_by_kind"]["F"]["owner_audit"] == 20.0
    # spend above the preregistered budget refuses the analysis (all components at the protocol rate)
    rich = World(p, body_edit=lambda b: b["usage"].update(model_usd=400.0) if b["arm"] == "B" else None).seal()
    with pytest.raises(PolicyDenied, match="not comparable"):
        analyse(p, None, None, resolved=rich.resolve(state_of=lambda x: rich.state[x]), **_kw(p))
