"""Checkpoint 13 re-review N02-N05: a qualified benchmark result comes only from authenticated records.

`asmh.evals.results.resolve_batch` derives every input of a qualified `analyse` from: the owner's signed trial
preregistration (exact inventory, budgets, arm configurations, QA preparation), a register bound to it and sealed with
the evaluation service's signed head, one signed execution record per trial (cross-checked for arm F against the
control plane's committed state), and the owner's signed audit completion of exactly this batch. Synthetic keys only.
"""
from __future__ import annotations

import copy
import hashlib
import json
from types import SimpleNamespace
from typing import Any, Callable, Mapping
from unittest import mock

import pytest

from asmh.core.api import InMemoryStateStore, record_digest, PolicyDenied, TransitionEngine, ValidationError, freeze, new_id, thaw
from asmh.evals import reviewers as R
from asmh.evals.api import ArmRecord, analyse, protocol_digest
from asmh.evals.conductor import COMPLETION_FACTS
from asmh.evals.operator import (COMPLETION_FORMAT, DECISION_RECORD, OPERATOR, OperatorDecision,
                                 audit_sample, audit_sheet, decision_population)
from asmh.evals import results
from asmh.evals.results import (EXECUTION_FORMAT, HEAD_FORMAT, PREREG_FORMAT, arm_configuration, batch_arms,
                                authorize_qualified_trial, criteria_digest, execution_body, preregistration_body,
                                register_head_body, resolve_batch, verify_execution, verify_preregistration)
from asmh.evals.trials import TrialRegister
from tests.dev.test_vertical_slice_protocol import HARNESS, _cred, _ready, _ten, all_qualified, approved, proto, trust
from tests.dev.k5_fixtures import k5_project

BATCH = "batch-7"
SERVICE = "asmh-evaluation-runner"
ENV = "sha256:" + "e" * 64
SUITE = "sha256:" + "5" * 64
MODEL_ID = "claude-haiku-5-5"
GRADER = "asmh-hidden-grader"
CRITERIA = ("AC1", "AC2", "AC3", "AC4")
CANDIDATE = "c0ffee" * 6 + "abcd"


def _sign(identity: str, role: str, fmt: str, body: dict) -> dict:
    entry, cred = _cred(identity, role)
    return {"format": fmt, "body": body, "signer": {"identity": identity, "key_id": entry["key_id"]},
            "signature": cred.sign(body)}


class ComposedPlane:
    """Test stand-in for the composed ControlPlane the ASMH arms run on: its type and source are part of the arm's
    derived identity (CP18-03)."""
    def __init__(self, **kw):
        self.__dict__.update(kw)


class BaselineAgent:
    """Test stand-in for a comparison arm's composed mechanism (A-E)."""


F_SETTINGS = {"planning": "full", "context_strategy": "indexed", "research_depth_thresholds": "full"}


def mechanisms(p, slices, plane=None) -> dict:
    """CP18-03: the composed mechanism of every arm of the batch; each F-minus arm is F's mechanism with exactly its
    registered difference applied."""
    from asmh.evals.arms import ASMH, ArmMechanism, arm_kind
    arms = batch_arms(p, slices)
    plane = plane if plane is not None else ComposedPlane()
    out = {a: ArmMechanism(arm_kind(p, a), BaselineAgent(), {"harness": a.lower()}) for a in arms
           if arm_kind(p, a) != ASMH}
    out["F"] = ArmMechanism(ASMH, plane, dict(F_SETTINGS), frozenset(F_SETTINGS))
    for s in p["slices"]:
        for ab in s.get("ablations") or ():
            if ab["id"] in arms:
                out[ab["id"]] = ArmMechanism(ASMH, plane, {**F_SETTINGS, **ab["configuration_difference"]},
                                             frozenset(F_SETTINGS))
    return out


def configurations(p, slices) -> dict:
    """Every arm at the protocol's minimum (M01), its configuration the derived identity of its composed mechanism
    (CP18-03); each F-minus arm is F's settings with exactly its registered difference."""
    return {a: arm_configuration(m.identity(), model_id=MODEL_ID) for a, m in mechanisms(p, slices).items()}


def grading_plan(p, slices) -> dict:
    tasks = sorted({t for ts in batch_arms(p, slices).values() for t in ts})
    return {"grader": GRADER, "suites": {t: {"suite_digest": SUITE, "criteria_digest": criteria_digest(CRITERIA)}
                                         for t in tasks}}


def prereg(p, slices=("SLICE-1", "SLICE-2", "SLICE-3"), *, edit: Callable[[dict], None] | None = None,
           signer=("Prateek", R.OWNER_APPROVER), after_sign: Callable[[dict], None] | None = None) -> dict:
    arms = batch_arms(p, slices)
    body = preregistration_body(p, batch_id=BATCH, slice_ids=list(slices), budgets={a: 1000.0 for a in arms},
                                arm_configurations=configurations(p, slices),
                                qa_preparation_minutes={s: 30.0 for s in slices}, environment_digest=ENV,
                                grading=grading_plan(p, slices), harness_candidate=HARNESS, registrar=signer[0],
                                registered_at="2026-12-14T08:00:00Z")
    if edit:
        edit(body)
    rec = _sign(signer[0], signer[1], PREREG_FORMAT, body)
    if after_sign:
        after_sign(rec["body"])
    return rec


def batch_configurations(p) -> dict:
    """The arm configurations every preregistration of these tests names (an arm's configuration depends only on the
    arm), which the slice qualifications were observed on (CP17-03)."""
    return configurations(p, [s["id"] for s in p["slices"]])


_AUTHORITY: dict = {}


def authority(p) -> tuple:
    """The owner's protocol approval and every slice's qualification for protocol `p` (cached per digest)."""
    k = protocol_digest(p)
    if k not in _AUTHORITY:
        _AUTHORITY[k] = (approved(p), all_qualified(p, batch_configurations(p)))
    return _AUTHORITY[k]


_AUTHORIZED: dict = {}


def authorization(p, pre, e, tr=None):
    """CP16-03: the trial's verified authorization, established before it starts (cached per protocol,
    preregistration and trial: the same inputs always give the same authorization)."""
    review, quals = authority(p)
    k = (protocol_digest(p), pre.digest, e["trial_id"])
    if tr is not None or k not in _AUTHORIZED:
        a = authorize_qualified_trial(p, trial_id=e["trial_id"], review=review, qualifications=quals,
                                      preregistration=pre, trust=tr or trust(), authorized_at="2026-12-14T08:30:00Z")
        if tr is not None:
            return a
        _AUTHORIZED[k] = a
    return _AUTHORIZED[k]


DECLARATION = "sha256:" + "d3" * 32      # the F projects' protected-input declaration digest (CP16-06)


def authorization_state(a, registration: str) -> dict:
    """The trial runner's record:trial_authorization of an F project, as trial_state reads it."""
    return {"data": {"authorization": {"digest": a.digest, "content": a.content()}, "registration": registration,
                     "protected_inputs": DECLARATION}, "by_writer": True}


def history_digest(pid: str) -> str:
    """The synthetic project's verification attempt history digest (CP16-01: the signed execution binds it)."""
    return record_digest({"project_id": pid, "attempts": "synthetic"})


DONE_EVENT = {"seq": 41, "id": "evt_done", "ts": "2026-12-14T09:00:00+00:00"}   # the committed completion event
SCALING = ("C", "D")         # the compute-scaling arms (BEST_OF_N, REFINEMENT): their spend matches F's budget (CP15-04)


def scaling_usd(pre, arm: str) -> float:
    """Per-trial model spend that makes a compute-scaling arm spend exactly its matched budget (2 human minutes and
    0.25 infrastructure per trial at the protocol's rate of 75/hour)."""
    n = sum(1 for e in pre.inventory if e["arm"] == arm)
    return pre.budgets[arm] / n - 0.25 - 2.0 / 60.0 * 75.0


def _pid(trial_id: str, prefix: str = "prj") -> str:
    return new_id(prefix, ms=1_765_000_000_000, rand=hashlib.sha256(trial_id.encode()).digest()[:10])


def passed(e) -> int | None:
    """Default grading: F and every F-minus pass every hidden criterion; a baseline completes only trial 0 and passes
    3 of 4 criteria otherwise (so its criterion coverage is high but its complete-product success is 0.2)."""
    if e["arm"].startswith("F"):
        return len(CRITERIA)
    return len(CRITERIA) if e["index"] == 0 else 3


class World:
    """One batch: owner preregistration, a bound register, a signed execution per trial with criterion-level grading
    and synthetic committed state of each F and F-minus project (`state`), plus an event log holding the operator's
    decisions on those projects. `resolve` reads that state through the resolver's own plane reader (patched to the
    synthetic state; tests/dev/test_trial_runtime.py reads it from a real composed plane)."""

    def __init__(self, p, *, grade: Callable[[dict], Any] = passed,
                 body_edit: Callable[[dict], None] | None = None, skip: set | None = None, decisions: int = 12,
                 tamper: Callable[[dict], None] | None = None, path=None, no_product: set | None = None):
        self.p = p
        self.record = prereg(p)
        self.pre = verify_preregistration(self.record, trust(), p)
        self.reg = TrialRegister(BATCH, path, preregistration=self.pre)
        self.engine = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
        self.state: dict[str, dict] = {}
        n_dec = 0
        for e in self.pre.inventory:
            if e["trial_id"] in (skip or ()):
                continue
            auth = authorization(p, self.pre, e)
            registration = self.reg.start(e["trial_id"], arm=e["arm"], task=e["task"], index=e["index"],
                                          authorization=auth)
            k = grade(e)
            conf = self.pre.arm_configurations[e["arm"]]
            human = e["arm"].startswith("F")
            pid = _pid(e["trial_id"]) if human else None
            none = e["trial_id"] in (no_product or ())     # CP18-06: engineering ended before any product
            k = 0 if none else k
            done = k == len(CRITERIA)
            g = None if k is None else {"grader": GRADER, "suite_digest": SUITE, "task": e["task"],
                                        "candidate": None if none else CANDIDATE,
                                        "criteria": {c: "PASS" if i < k else "FAIL" for i, c in enumerate(CRITERIA)}}
            body = execution_body(batch_id=BATCH, trial=e, registration=registration,
                                  config_digest=conf["config_digest"], environment_digest=ENV,
                                  outcome="DONE" if done else ("INFRA" if k is None else "STALLED"),
                                  infrastructure_failure=k is None, grading=g, isolation=conf["isolation"],
                                  model=conf["model"], model_id=conf["model_id"], controls=conf["controls"],
                                  usage={"model_usd": scaling_usd(self.pre, e["arm"]) if e["arm"] in SCALING
                                         else 0.5, "recovered_usd": 0.0, "infra_usd": 0.25, "optimisation_usd": 0.0},
                                  human_minutes={"approval_review": 1.0 if human else 2.0, "fallback_qa": 0.0},
                                  project_id=pid, service=SERVICE, completed_at="2026-12-14T09:00:00Z",
                                  harness_candidate=HARNESS, verification_history=history_digest(pid) if pid else None)
            if body_edit:
                body_edit(body)
            rec = _sign(SERVICE, R.EVALUATION_SERVICE, EXECUTION_FORMAT, body)
            if tamper:
                tamper(rec["body"])
            self.reg.finish(e["trial_id"], execution=rec)
            if pid:
                self.state[pid] = {"evaluation": {"trial_id": e["trial_id"], "arm": e["arm"],
                                                  "registration": registration, "protocol_digest": protocol_digest(p)},
                                   "facts": dict.fromkeys(COMPLETION_FACTS, "") if done else
                                   {**dict.fromkeys(COMPLETION_FACTS, ""), "verified_baseline": "none"},
                                   "model_provenance": {f"run_{pid}": "PROVIDER"},
                                   "model_ids": {f"run_{pid}": MODEL_ID}, "isolation": ["MICROVM"],
                                   "candidate": None if none else CANDIDATE, "model_usd": 0.5, "provider_usd": 0.5,
                                   "recovered_usd": 0.0,
                                   "limits": {"outcome": body["outcome"] if done else None,
                                              "completed_at": "2026-12-14T09:00:00+00:00" if done else None,
                                              "completion_event": dict(DONE_EVENT) if done else None,
                                              "completion_snapshot": {
                                                  "event": dict(DONE_EVENT),
                                                  "facts": dict.fromkeys(COMPLETION_FACTS, ""),
                                                  "facts_digest": record_digest(dict.fromkeys(COMPLETION_FACTS, ""))}
                                              if done else None},
                                   "completion_event": dict(DONE_EVENT) if done else None,
                                   "authorization": authorization_state(auth, registration),
                                   "verification_history": {"digest": history_digest(pid), "attempts": []},
                                   "qa_manifest": None if none else QA_MANIFEST,
                                   "protected_inputs": {"declaration": DECLARATION, "format": "asmh-protected-inputs/3",
                                                        "scan_problems": []}}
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

    def completion(self, *, register=None, verdicts=None, minutes=20.0, store=None):
        batch = self.batch(store)
        body = audit_sheet(batch, protocol_digest=protocol_digest(self.p), register_digest=register or self.reg.digest)
        for x in body["sampled"]:
            x.update({"verdict": "AGREE", "material": False, "trials": [], "note": ""})
            x.update((verdicts or {}).get(x["decision"], {}))
        body.update(auditor="Prateek", audited_at="2026-12-14T11:00:00Z", audit_minutes=minutes)
        return _sign("Prateek", R.OWNER_APPROVER, COMPLETION_FORMAT, body)

    def batch(self, store=None):
        return audit_sample(decision_population(store or self.engine.store, sorted(self.state)), batch_id=BATCH)

    def trial_of(self, pid):
        return self.state[pid]["evaluation"]["trial_id"]

    def resolve(self, completion=None, state_of="default", reg=None, plane="default", resolutions=None):
        so = (lambda pid: self.state[pid]) if state_of == "default" else state_of
        pl = SimpleNamespace(store=self.engine.store) if plane == "default" else plane
        with mock.patch.object(results, "trial_state", lambda cp, pid, **kw: so(pid)):
            return resolve_batch(self.p, reg or self.reg, preregistration=self.record, trust=trust(), plane=pl,
                                 audit_completion=completion or self.completion(), resolutions=resolutions or {})


@pytest.fixture(scope="module")
def p():
    return _ten(_ready(proto()))


@pytest.fixture(scope="module")
def good(p):
    return World(p).seal()


def _kw(p):
    return dict(review=approved(p), qualifications=authority(p)[1], trust=trust())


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
    # M05: the resolved batch is immutable and bound by its digest; a copy given other scores under the same seal
    # is refused
    with pytest.raises(TypeError):
        res.scores["A"] = {}
    with pytest.raises((TypeError, AttributeError)):
        res.records["F"].human_minutes_by["owner_audit"] = 0.0
    forged = copy.copy(res)
    object.__setattr__(forged, "scores", freeze({**thaw(res.scores), "A": {t: [1.0] * 5 for t in res.scores["A"]}}))
    assert not forged.verified
    with pytest.raises(PolicyDenied, match="changed after"):
        analyse(p, None, None, resolved=forged, **_kw(p))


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
        TrialRegister(BATCH, preregistration=w.pre).start("x", arm="F", task="S1-T1", index=99,
                                                          authorization=authorization(p, w.pre, w.pre.inventory[0]))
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
        reg.start(e["trial_id"], arm=e["arm"], task=e["task"], index=e["index"],
                  authorization=authorization(p, w.pre, e))
        reg.finish(e["trial_id"], outcome="DONE", score=1.0, human_minutes={"approval_review": 0, "fallback_qa": 0},
                   labels={"isolation": "MICROVM", "model": "PROVIDER"})
    reg.seal(_sign(SERVICE, R.EVALUATION_SERVICE, HEAD_FORMAT,
                   register_head_body(reg, service=SERVICE, sealed_at="2026-12-14T10:00:00Z")))
    w2 = World(p)
    w2.reg = reg
    with pytest.raises(PolicyDenied, match="without a signed execution record"):
        w2.resolve()
    # an execution record whose score was raised after the service signed it
    w3 = World(p, tamper=lambda b: b["grading"]["criteria"].update(AC4="PASS") if b["arm"] == "A" and b["index"] == 1
               else None).seal()
    with pytest.raises(PolicyDenied):
        w3.resolve()
    # a caller's scores or arm accounting that differ from the resolved ones
    good = World(p).seal()
    res = good.resolve()
    cooked = thaw(res.scores)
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
        w2.reg.start(held, arm="B", task="S1-T2", index=1,
                     authorization=authorization(p, w2.pre, w2.pre.entry(held)))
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
    (lambda s: s.update(isolation=["CONTAINER_NOT_MICROVM"]), "execution isolation"),
    (lambda s: s.update(provider_usd=3.0), "provider_usd"),
    (lambda s: s.update(recovered_usd=0.4), "recovered_usd"),
    (lambda s: s["model_ids"].update({next(iter(s["model_ids"])): "another-model"}), "recorded model ids"),
    (lambda s: s.update(candidate="0" * 40), "verified product"),
    (lambda s: s.update(limits=None), "no durable trial limits"),
    (lambda s: s.update(limits={"outcome": "WALL_LIMIT", "completed_at": None}), "committed outcome WALL_LIMIT"),
    (lambda s: s["facts"].pop("no_open_approvals"), "complete inventory"),
    (lambda s: s.update(completion_event={**DONE_EVENT, "id": "evt_other"}), "committed completion event"),
    (lambda s: s.update(completion_event=None), "committed completion event"),
    (lambda s: s["limits"].update(completed_at="2026-12-14T08:00:00+00:00"), "committed completion event"),
    (lambda s: s["limits"].update(completion_snapshot=None), "one completion snapshot"),
    (lambda s: s["limits"]["completion_snapshot"].update(event={**DONE_EVENT, "id": "evt_other"}),
     "one completion snapshot"),
    (lambda s: s["limits"]["completion_snapshot"]["facts"].update(no_live_runs="live runs [run_x]"),
     "one completion snapshot"),
    (lambda s: s["limits"]["completion_snapshot"].update(facts_digest="sha256:" + "4" * 64),
     "one completion snapshot"),
    (lambda s: s["limits"].update(round_open=3), "interrupted work"),
    (lambda s: s["limits"].update(wait_open_at="2026-12-14T08:30:00+00:00"), "interrupted work"),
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
    with pytest.raises(PolicyDenied, match="composed control plane"):
        good.resolve(plane=None)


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
        resolve_batch(p, good.reg, preregistration=good.record, trust=trust(),
                      plane=SimpleNamespace(store=good.engine.store), audit_completion=None, resolutions={})


def test_a_material_disagreement_blocks_the_resolved_batch(p, good):
    x = good.batch().sample[0]
    own = good.trial_of(x["project_id"])
    c = good.completion(verdicts={x["record_id"]: {"verdict": "DISAGREE", "material": True, "trials": [own],
                                                   "note": "wrong grant"}})
    res = good.resolve(c)
    assert res.clearance.blocked_trials == {own}
    r = analyse(p, None, None, resolved=res, **_kw(p))
    assert r["qualification"] == "DESCRIPTIVE" and "blocks trials" in r["qualification_reason"]


@pytest.mark.parametrize("scope", ["empty", "unknown", "without its own trial"])
def test_a_material_disagreement_without_a_valid_trial_scope_blocks_every_trial(p, good, scope):
    """M06: the owner's disagreement must name trials of this batch, including the trial of the project the decision
    was made in; a missing, unknown or incomplete scope fails closed for the whole batch."""
    x = good.batch().sample[0]
    other = next(t["trial_id"] for t in good.pre.inventory if t["arm"] == "A")
    trials = {"empty": [], "unknown": ["batch-9:F:S1-T1:0"], "without its own trial": [other]}[scope]
    c = good.completion(verdicts={x["record_id"]: {"verdict": "DISAGREE", "material": True, "trials": trials}})
    res = good.resolve(c)
    assert res.clearance.blocked_trials == {t["trial_id"] for t in good.pre.inventory}
    assert "every trial blocked" in res.clearance.reasons[0]


def test_a_resolution_binds_the_decision_version_and_the_affected_evidence(p, good):
    """M06: a signed resolution clears only the exact decision version it names and only while every affected
    trial's evidence is the one the owner judged."""
    from asmh.evals.operator import RESOLUTION_FORMAT, audit_disagreements, resolution_body
    x = good.batch().sample[0]
    own = good.trial_of(x["project_id"])
    c = good.completion(verdicts={x["record_id"]: {"verdict": "DISAGREE", "material": True, "trials": [own]}})
    (dis,) = audit_disagreements(c["body"])
    assert dis.decision_version == x["record_version"]
    evidence = good.resolve(c).executions[own]["evidence"]

    def resolution(**kw):
        body = resolution_body(dis, outcome="OPERATOR_UPHELD", revalidated_trials=[], resolver="Prateek",
                               resolved_at="2026-12-14T12:00:00Z", affected_evidence={own: evidence})
        body.update(kw)
        return {dis.digest: _sign("Prateek", R.OWNER_APPROVER, RESOLUTION_FORMAT, body)}
    assert good.resolve(c, resolutions=resolution()).clearance.blocked_trials == frozenset()
    for bad, why in ((dict(decision_version=dis.decision_version + 1), "decision version"),
                     (dict(affected_evidence={own: "sha256:" + "4" * 64}), "changed after the resolution"),
                     (dict(affected_evidence={}), "exactly the affected trials")):
        cl = good.resolve(c, resolutions=resolution(**bad)).clearance
        assert cl.blocked_trials == {own} and why in cl.reasons[0], cl.reasons


def test_the_audit_population_is_the_decision_history_of_f_and_f_minus_projects(p):
    """M06: decisions in F-minus projects are audited too, and every committed effective version of a decision is
    in the population, not only its latest projection; a decision still PENDING refuses the sample."""
    w = World(p, decisions=0).seal()
    fm = next(pid for pid, st in sorted(w.state.items()) if st["evaluation"]["arm"].startswith("F-"))
    f = next(pid for pid, st in sorted(w.state.items()) if st["evaluation"]["arm"] == "F")
    for i, pid in enumerate((fm, f, f)):
        aid = _pid(f"hist-{i}", "apr")
        d = OperatorDecision(aid, "SPEC", "GRANT", {}, "sha256:" + "a" * 64).as_dict()
        w.engine.put_record(DECISION_RECORD, aid, d, project_id=pid, actor=dict(OPERATOR), idempotency_key=f"h{i}")
    rid = _pid("hist-2", "apr")
    w.engine.put_record(DECISION_RECORD, rid, {**OperatorDecision(rid, "SPEC", "DENY", {}, "sha256:" + "a" * 64)
                                               .as_dict()}, project_id=f, actor=dict(OPERATOR), idempotency_key="h2b",
                        expected_version=1)
    pop = decision_population(w.engine.store, sorted(w.state))
    assert {(x["record_id"], x["record_version"], x["outcome"]) for x in pop} == {
        (_pid("hist-0", "apr"), 1, "GRANT"), (_pid("hist-1", "apr"), 1, "GRANT"), (rid, 1, "GRANT"), (rid, 2, "DENY")}
    assert any(x["project_id"] == fm for x in pop)
    res = w.resolve()
    assert res.population_digest == audit_sample(pop, batch_id=BATCH).population_digest
    pend = _pid("hist-3", "apr")
    w.engine.put_record(DECISION_RECORD, pend, {**OperatorDecision(pend, "SPEC", "GRANT", {}, "sha256:" + "a" * 64)
                                                .as_dict(), "outcome": "PENDING"}, project_id=fm,
                        actor=dict(OPERATOR), idempotency_key="h3")
    with pytest.raises(ValueError, match="PENDING"):
        w.batch()


# ---------------------------------------------------------------------------------------------- costs (N05)
def test_costs_are_recomputed_from_the_executions_audit_and_qa_preparation(p, good):
    """N05 + protocol v3: QA preparation of a slice is amortised evenly over that slice's F AND F-minus trials, so each
    F-minus arm carries its share; the owner's audit minutes go to F; recovered spend counts beside provider spend."""
    res = good.resolve(good.completion(minutes=20.0))
    f_trials = sum(1 for e in good.pre.inventory if e["arm"] == "F")
    a_trials = sum(1 for e in good.pre.inventory if e["arm"] == "A")
    f = res.records["F"]
    assert f.budget_usd == 1000.0 and f.model_and_infra_usd == pytest.approx(0.75 * f_trials)
    # each slice: 30 minutes over its F trials and its F-minus trials (equal counts) -> 15 to F, 15 to the ablation
    assert dict(f.human_minutes_by) == {"approval_review": 1.0 * f_trials, "fallback_qa": 0.0, "owner_audit": 20.0,
                                        "qa_preparation": pytest.approx(45.0)}
    assert f.human_review_minutes == pytest.approx(f_trials + 20.0 + 45.0)
    for ab in ("F-minus-planning", "F-minus-context-strategy", "F-minus-research-depth"):
        assert res.records[ab].human_minutes_by["qa_preparation"] == pytest.approx(15.0), ab
        assert res.records[ab].human_minutes_by["owner_audit"] == 0.0
    a = res.records["A"]
    assert dict(a.human_minutes_by) == {"approval_review": 2.0 * a_trials, "fallback_qa": 0.0, "owner_audit": 0.0,
                                        "qa_preparation": 0.0}
    r = analyse(p, None, None, resolved=res, **_kw(p))
    assert r["human_cost"]["minutes_by_kind"]["F"]["owner_audit"] == 20.0
    assert "F-minus" in r["human_cost"]["qa_preparation_method"]
    # spend above the preregistered budget refuses the analysis (all components at the protocol rate)
    rich = World(p, body_edit=lambda b: b["usage"].update(model_usd=400.0) if b["arm"] == "B" else None).seal()
    with pytest.raises(PolicyDenied, match="not comparable"):
        analyse(p, None, None, resolved=rich.resolve(), **_kw(p))
    # recovered estimates are charged and reported apart from provider spend (M08)
    rec = World(p, body_edit=lambda b: b["usage"].update(recovered_usd=0.1) if b["arm"] == "C" else None).seal()
    res = rec.resolve()
    c_trials = sum(1 for e in rec.pre.inventory if e["arm"] == "C")
    assert res.records["C"].model_and_infra_usd == pytest.approx((scaling_usd(rec.pre, "C") + 0.35) * c_trials)
    assert {v["recovered_usd"] for t, v in res.executions.items() if ":C:" in t} == {0.1}


# ---------------------------------------------------------------------------------------------- M01 mandatory configuration
@pytest.mark.parametrize("edit, why", [
    (lambda c: c["B"].update(controls=["policy_floor", "sandbox", "secret_isolation"]),
     "arm B: mandatory controls ['protected_tests']"),
    (lambda c: c["C"].update(model="TEST_DOUBLE"), "arm C: model provenance TEST_DOUBLE"),
    (lambda c: c["D"].update(isolation="CONTAINER_NOT_MICROVM"), "arm D: isolation CONTAINER_NOT_MICROVM"),
    (lambda c: c["E"].update(model_id="another-model"), "different model ids"),
    (lambda c: c["A"].update(config_digest="sha256:" + "1" * 64), "arm A: config_digest is not the digest"),
    (lambda c: c["F-minus-planning"].update(arm_configuration({**c["F"]["settings"], "planning": "minimal fixed plan",
                                                               "context_strategy": "none"}, model_id=MODEL_ID)),
     "ablation F-minus-planning: settings are not exactly F's"),
    (lambda c: c["F-minus-planning"].update(arm_configuration(c["F"]["settings"], model_id=MODEL_ID)),
     "ablation F-minus-planning: settings are not exactly F's"),
    (lambda c: c["F-minus-context-strategy"].update(controls=sorted([*c["F"]["controls"], "extra_review"])),
     "ablation F-minus-context-strategy: controls differs"),
])
def test_the_preregistration_meets_the_protocols_mandatory_configuration_whatever_it_declares(p, edit, why):
    """M01: the protocol's minimum (mandatory controls, real provider model, one model id, microVM isolation, and an
    ablation that differs from F only by its registered difference) is enforced on the owner-signed configuration
    itself; a preregistration below it cannot be verified."""
    with pytest.raises(PolicyDenied, match=r"mandatory minimum \(M01\)") as e:
        verify_preregistration(prereg(p, edit=lambda b: edit(b["arm_configurations"])), trust(), p)
    assert why in e.value.detail, e.value.detail


def test_an_execution_below_the_protocol_minimum_never_qualifies_even_if_it_matches_its_preregistration(p):
    """M01: the resolver checks every execution against the protocol minimum directly, not only against the arm
    configuration (a missing mandatory control or another model id is DESCRIPTIVE)."""
    for edit, why in ((lambda b: b.update(controls=["policy_floor", "sandbox"]) if b["arm"] == "E" else None,
                       "mandatory controls"),
                      (lambda b: b.update(model_id="another-model") if b["arm"] == "A" else None, "model id another-model")):
        res = World(p, body_edit=edit).seal().resolve()
        r = analyse(p, None, None, resolved=res, **_kw(p))
        assert r["qualification"] == "DESCRIPTIVE" and why in r["qualification_reason"], r["qualification_reason"]


# ---------------------------------------------------------------------------------------------- M02 environments
def test_one_arm_in_another_environment_is_refused_and_one_trial_is_never_qualified(p):
    """M02: every execution keeps its own environment digest. An arm that ran in another environment than the others
    is not comparable (the analysis is refused); one trial in another environment makes its arm incompatible; a whole
    batch consistently in an environment other than the preregistered one is DESCRIPTIVE."""
    other = "sha256:" + "d" * 64
    b_env = World(p, body_edit=lambda b: b.update(environment_digest=other) if b["arm"] == "B" else None).seal()
    res = b_env.resolve()
    assert res.records["B"].environment_digest == other and res.records["A"].environment_digest == ENV
    assert {v["environment"] for t, v in res.executions.items() if ":B:" in t} == {other}
    with pytest.raises(PolicyDenied, match="not comparable") as e:
        analyse(p, None, None, resolved=res, **_kw(p))
    assert any("different environments" in x for x in e.value.extensions["issues"])
    one = World(p, body_edit=lambda b: b.update(environment_digest=other)
                if b["arm"] == "F" and b["index"] == 2 and b["task"] == "S1-T3" else None).seal()
    res = one.resolve()
    assert res.records["F"].environment_digest.startswith("INCOMPATIBLE:")
    with pytest.raises(PolicyDenied, match="not comparable") as e:
        analyse(p, None, None, resolved=res, **_kw(p))
    assert any("different environments" in x for x in e.value.extensions["issues"])
    allx = World(p, body_edit=lambda b: b.update(environment_digest=other)).seal()
    r = analyse(p, None, None, resolved=allx.resolve(), **_kw(p))
    assert r["qualification"] == "DESCRIPTIVE" and "preregistered environment" in r["qualification_reason"]


# ---------------------------------------------------------------------------------------------- M03 primary endpoint
def test_the_primary_endpoint_is_binary_complete_product_success_from_criterion_grading(p):
    """M03: complete_product_success is 1 only when the product passes every hidden criterion. Arms that pass most
    criteria but never all of them are NOT better than each other however high their coverage; coverage is reported
    separately as DESCRIPTIVE."""
    # F passes 9 of 10 criteria-equivalents (3 of 4 here) on every trial; baselines 2 of 4: fractional 0.75 vs 0.5
    w = World(p, grade=lambda e: 3 if e["arm"].startswith("F") else 2).seal()
    res = w.resolve(state_of=lambda pid: {**w.state[pid], "facts": dict.fromkeys(COMPLETION_FACTS, ""),
                                          "limits": {"outcome": "STALLED", "completed_at": None}})
    assert {v for ts in res.scores.values() for xs in ts.values() for v in xs} == {0.0}
    r = analyse(p, None, None, resolved=res, **_kw(p))
    assert all(c.verdict != "BETTER" for c in r["comparisons"]), [c.verdict for c in r["comparisons"]]
    assert r["criterion_coverage"]["F"] == {"analysis": "DESCRIPTIVE", "mean": 0.75}
    assert r["criterion_coverage"]["A"]["mean"] == 0.5
    # the full default batch: F completes every trial, each baseline one in five -> BETTER on the binary endpoint
    good = World(p).seal()
    r = analyse(p, None, None, resolved=good.resolve(), **_kw(p))
    assert r["qualification"] == "ACCEPTANCE" and all(c.verdict == "BETTER" for c in r["comparisons"])
    assert r["criterion_coverage"]["A"]["mean"] == pytest.approx(0.2 + 0.8 * 0.75)


@pytest.mark.parametrize("edit, why", [
    (lambda g: g.update(grader="another-grader"), "not the frozen grader"),
    (lambda g: g.update(suite_digest="sha256:" + "6" * 64), "not the frozen grader"),
    (lambda g: g.update(task="S1-T9"), "not the frozen grader"),
    (lambda g: g["criteria"].pop("AC4"), "not the frozen grader"),
])
def test_grading_binds_the_frozen_grader_suite_task_and_criteria(p, edit, why):
    w = World(p, body_edit=lambda b: edit(b["grading"]) if b["arm"] == "C" and b["index"] == 1 else None).seal()
    r = analyse(p, None, None, resolved=w.resolve(), **_kw(p))
    assert r["qualification"] == "DESCRIPTIVE" and why in r["qualification_reason"], r["qualification_reason"]


def test_a_signed_score_or_a_grading_without_candidate_is_refused(p):
    with pytest.raises(PolicyDenied, match="signed score"):
        World(p, body_edit=lambda b: b.update(score=1.0)).seal().resolve()
    with pytest.raises(PolicyDenied, match="exact verified product commit"):
        World(p, body_edit=lambda b: b["grading"].update(candidate="") if b["grading"] else None).seal().resolve()
    with pytest.raises(PolicyDenied, match="DONE trial names its verified product"):        # CP18-06
        World(p, body_edit=lambda b: b["grading"].update(candidate=None) if b["outcome"] == "DONE" else None).seal() \
            .resolve()
    with pytest.raises(ValidationError, match="PASS | FAIL"):           # the register refuses it at the write
        World(p, body_edit=lambda b: b["grading"]["criteria"].update(AC1="MOSTLY") if b["grading"] else None)


# ---------------------------------------------------------------------------------------------- M04 register replay
def _rechain(lines: list[dict]) -> list[str]:
    """Re-hash a register file from its first line (what someone rewriting the file would do)."""
    out, prev = [], results.record_digest  # noqa: F841
    from asmh.evals.trials import GENESIS
    prev = GENESIS
    for x in lines:
        x = {k: v for k, v in x.items() if k != "hash"}
        x["prev"] = prev
        x["hash"] = results.record_digest(x)
        prev = x["hash"]
        out.append(json.dumps(x, sort_keys=True))
    return out


def test_a_signed_register_saved_and_reloaded_resolves_to_the_same_batch(p, tmp_path):
    """M04: load replays every line through the same rules as the writes: the registration digest of every trial is
    restored from its start line, the signed head is checked against the rebuilt chain, and the reloaded register
    resolves to the identical batch."""
    path = tmp_path / "register.jsonl"
    w = World(p, path=path).seal()
    loaded = TrialRegister.load(BATCH, path, preregistration=w.pre)
    assert loaded.digest == w.reg.digest and loaded.sealed and len(loaded) == len(w.reg)
    assert {t: e.registration for t, e in loaded.entries.items()} == {t: e.registration for t, e in w.reg.entries.items()}
    a, b = w.resolve(), w.resolve(reg=loaded)
    assert a.digest == b.digest and a.verified and b.verified
    assert analyse(p, None, None, resolved=b, **_kw(p))["qualification"] == "ACCEPTANCE"


@pytest.mark.parametrize("attack, why", [
    ("duplicate start", "already registered"),
    ("line after the seal", "sealed"),
    ("start outside the inventory", "not in the preregistered inventory"),
    ("execution for another registration", "not for trial"),
    ("second finish", "already ended"),
    ("another preregistration", "binds|bound to another"),
])
def test_a_rewritten_register_that_breaks_a_write_rule_is_refused_at_load(p, tmp_path, attack, why):
    path = tmp_path / "r.jsonl"
    w = World(p, path=path).seal()
    lines = [json.loads(x) for x in path.read_text().splitlines()]
    starts = [i for i, x in enumerate(lines) if x["event"] == "start"]
    finishes = [i for i, x in enumerate(lines) if x["event"] == "finish"]
    if attack == "duplicate start":
        lines.insert(starts[1] + 1, dict(lines[starts[0]]))
    elif attack == "line after the seal":
        lines.append({**lines[starts[0]], "trial_id": "late"})
    elif attack == "start outside the inventory":
        lines.insert(starts[0] + 1, {**lines[starts[0]], "trial_id": f"{BATCH}:F:S1-T1:99", "index": 99})
    elif attack == "execution for another registration":
        x = lines[finishes[0]]
        x["execution"]["body"]["registration"] = "sha256:" + "7" * 64
    elif attack == "second finish":
        lines.insert(finishes[0] + 1, dict(lines[finishes[0]]))
    else:
        lines[0]["preregistration"] = "sha256:" + "8" * 64
    path.write_text("\n".join(_rechain(lines)) + "\n")
    with pytest.raises(PolicyDenied, match=why):
        TrialRegister.load(BATCH, path, preregistration=w.pre)


# ---------------------------------------------------------------------------------------------- CP15-01 isolation
from asmh.security.api import FIRECRACKER_SHA256 as FC, KERNEL_SHA256 as KERNEL  # noqa: E402  the real pins


def _iso_record(run_id: str, pid: str, *, signed: Mapping[str, Any] | None = None, **over) -> dict:
    """`signed`: changes made before the identity digest (a consistent record); `over`: changes after it."""
    d = {"run_id": run_id, "project_id": pid, "status": "EXITED", "isolation_class": "MICROVM",
         "executor": "firecracker", "firecracker": {"version": "1.x", "sha256": FC}, "kernel": {"sha256": KERNEL},
         "rootfs": {"sha256": "sha256:" + "0f" * 32, "source_image": "asmh-pi-runtime:dev"},
         "guest_files": {"/init": "sha256:" + "1a" * 32},
         "vm": {"vcpu": 2, "mem_mib": 2048, "network": "none", "boot_args": "ro", "drives": [], "vsock_ports": [1],
                "exposed_host_paths": [f"/srv/runs/{run_id}/workspace"]},
         "config_digest": "sha256:" + "c0" * 32}
    d.update(signed or {})
    d["identity_digest"] = results.record_digest({k: d.get(k) for k in results._ISO_IDENTITY_KEYS})
    d.update(over)
    return d


def test_every_agent_run_is_isolated_by_its_own_authenticated_record():
    """Re-review CP15-01: an agent run counts as MICROVM only from B's sandbox-manager record of what it actually
    booted: written by the manager alone (every version), EXITED, MICROVM on firecracker with the pinned firecracker
    and kernel digests, identity digest recomputing. A run without a record, a record by anyone else, still BOOTING,
    a container class, other artifacts or an edited identity is not MICROVM. Verification in a microVM never makes
    the agent runs so."""
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    pid = _pid("iso")
    mgr = dict(results.SANDBOX_MANAGER)
    R = {n: _pid(n, "run") for n in ("run_ok", "run_ok2", "run_b", "run_c", "run_k", "run_i", "run_n", "run_w", "run_x")}
    cases = {
        "ok": (_iso_record(R["run_ok"], pid), mgr, "MICROVM"),
        "booting": (_iso_record(R["run_b"], pid, status="BOOTING"), mgr, "UNAUTHENTICATED:isolation record status BOOTING"),
        "container": (_iso_record(R["run_c"], pid, isolation_class="CONTAINER_NOT_MICROVM"), mgr, "CONTAINER_NOT_MICROVM"),
        "kernel": (_iso_record(R["run_k"], pid, kernel={"sha256": "sha256:" + "00" * 32}), mgr, "UNAUTHENTICATED:booted"),
        "identity": (_iso_record(R["run_i"], pid, rootfs={"sha256": "sha256:" + "ee" * 32}), mgr,
                     "UNAUTHENTICATED:identity digest"),
        "network": (_iso_record(R["run_n"], pid, signed={"vm": {"vcpu": 2, "mem_mib": 2048, "network": "tap0", "boot_args": "ro",
                                                     "drives": [], "vsock_ports": [1]}}), mgr,
                    "UNAUTHENTICATED:agent VM had a network device"),
        "other writer": (_iso_record(R["run_w"], pid), {"id": "builder", "kind": "service"},
                         "UNAUTHENTICATED:isolation record not written"),
        # CP17-03 item 5: a record that does not list what the run could reach on the host shows no exposure
        "no exposure": (_iso_record(R["run_x"], pid, signed={"vm": {"vcpu": 2, "mem_mib": 2048, "network": "none",
                                                                   "boot_args": "ro", "drives": [],
                                                                   "vsock_ports": [1]}}), mgr,
                        "UNAUTHENTICATED:the isolation record does not list"),
    }
    for n, (data, actor, _) in enumerate(cases.values()):
        eng.put_record(results.RUN_ISOLATION_RECORD, data["run_id"], data, project_id=pid, actor=actor,
                       idempotency_key=f"iso{n}")
    # a later version by another actor taints a record the manager wrote first
    eng.put_record(results.RUN_ISOLATION_RECORD, R["run_ok2"], _iso_record(R["run_ok2"], pid), project_id=pid, actor=mgr,
                   idempotency_key="iso-a")
    eng.put_record(results.RUN_ISOLATION_RECORD, R["run_ok2"], _iso_record(R["run_ok2"], pid), project_id=pid,
                   actor={"id": "mallory", "kind": "service"}, idempotency_key="iso-b", expected_version=1)
    with eng.store.read() as u:
        recs = results._run_isolation_records(u, pid)
    for name, (data, _, want) in cases.items():
        assert results._agent_run_isolation(recs.get(data["run_id"])).startswith(want), name
    assert results._agent_run_isolation(recs[R["run_ok2"]]).startswith("UNAUTHENTICATED:isolation record not written")
    assert results._agent_run_isolation(None) == "UNAUTHENTICATED:no isolation record"
    with mock.patch.object(results, "_microvm_pins", lambda: None):          # no pins composed: fail closed
        assert results._agent_run_isolation(recs[R["run_ok"]]).startswith("UNAUTHENTICATED:booted")


def test_a_verification_job_is_isolated_only_through_its_signed_evidence():
    """Re-review CP15-01: a verification job's isolation is D's executor identity for the environment digest its
    SIGNED evidence binds; the job's own isolation string is never evidence. No store, no evidence, evidence of
    another environment or unreadable evidence: unauthenticated."""
    env = "sha256:" + "ab" * 32
    cp = SimpleNamespace(engine=None)
    iso = lambda engine, pid, d: "MICROVM" if d == env else "UNDECLARED"          # noqa: E731

    class Store:
        def __init__(self, recs):
            self.recs = recs

        def get(self, eid):
            if eid not in self.recs:
                raise KeyError(eid)
            return self.recs[eid]

    job = {"environment_digest": env, "isolation": "MICROVM"}
    obs = {"observed": [{"evidence_id": "ev1"}, {"evidence_id": "ev2"}]}
    good = Store({"ev1": {"environment_digest": env}, "ev2": {"environment_digest": env}})
    assert results._verification_isolation(cp, "p", good, job, obs, iso) == "MICROVM"
    assert results._verification_isolation(cp, "p", None, job, obs, iso).startswith("UNAUTHENTICATED")
    assert results._verification_isolation(cp, "p", good, job, {"observed": []}, iso).startswith("UNAUTHENTICATED")
    other = Store({"ev1": {"environment_digest": env}, "ev2": {"environment_digest": "sha256:" + "cd" * 32}})
    assert "another environment" in results._verification_isolation(cp, "p", other, job, obs, iso)
    assert "unreadable" in results._verification_isolation(cp, "p", Store({"ev1": {"environment_digest": env}}),
                                                           job, obs, iso)


@pytest.mark.parametrize("detail, why", [
    ({"run:run_1": "UNAUTHENTICATED:no isolation record", "verification:t1": "MICROVM"}, "UNAUTHENTICATED"),
    ({"run:run_1": "CONTAINER_NOT_MICROVM", "verification:t1": "MICROVM"}, "CONTAINER_NOT_MICROVM"),
    ({"run:run_1": "MICROVM", "verification:t1": "UNDECLARED"}, "UNDECLARED"),
])
def test_a_microvm_verification_never_qualifies_agent_runs_that_were_not(p, detail, why):
    """CP15-01 at the resolver: one execution of the project that is not authenticated MICROVM keeps the trial
    DESCRIPTIVE, whatever the verification ran in."""
    w = World(p).seal()
    for st in w.state.values():
        st["isolation"], st["isolation_detail"] = sorted(set(detail.values())), dict(detail)
    res = w.resolve()
    assert any("execution isolation" in x and why in x for x in res.problems), res.problems[:3]
    assert analyse(p, None, None, resolved=res, **_kw(p))["qualification"] == "DESCRIPTIVE"


# ------------------------------------------------------------------ authority before execution (checkpoint 16 CP16-03)
def _revoked(identity: str, role: str) -> "R.ReviewerTrust":
    """The trust register after `identity`'s `role` key was revoked (after qualification, before execution)."""
    pairs = [("Prateek", R.OWNER_APPROVER), (SERVICE, R.EVALUATION_SERVICE)]
    got = [_cred(i, r) for i, r in pairs]
    reg = R.ReviewerRegister([e for e, _ in got]).revoke(_cred(identity, role)[0]["key_id"], "compromised",
                                                         now="2026-12-14T08:45:00Z")
    return R.ReviewerTrust(reg, [c for _, c in got])


class SpendRecorder:
    """The launcher of the trial: every launch_all is where model spend would start."""
    def __init__(self):
        self.calls = 0

    def launch_all(self, pid):
        self.calls += 1
        return []


def _registered_project(eng, a, registration="sha256:" + "7" * 64):
    from asmh.core.api import TRIAL_RUNNER
    pid = _pid(a.trial_id + registration)
    eng.create("project", pid, project_id=pid, actor=TRIAL_RUNNER, idempotency_key="c",
               data=k5_project(**{"owner": "olivia", "risk_class": "LOW",
                     "evaluation": {"protocol_digest": a.protocol_digest, "trial_id": a.trial_id, "arm": a.arm,
                                    "registration": registration}}))
    return pid


QA_MANIFEST = {"use": "QUALIFIED", "key": "SHA256:synthetic-qa", "digest": "sha256:" + "5" * 64, "id": "art_qa",
               "manifest_version": 1}      # owner point 8: what D's manifest_attestation reads for a QUALIFIED key


def observed_execution(a, **over) -> dict:
    """CP17-06: the execution context a composed evaluation runtime observes when it is exactly what `a` authorised
    (the running candidate, the recomputed environment, the arm's preregistered configuration, a currently qualified
    microVM runtime, a project budget cap within the authorised budget)."""
    pre = a._authority[2]
    return {"harness_candidate": thaw(a.candidate), "environment_digest": a.environment_digest,
            "config_digest": pre.arm_configurations[a.arm]["config_digest"],
            "runtime": {"isolation": "microvm", "qualified": True, "adapter_digest": "sha256:" + "ad" * 32},
            "budget_usd": min(5.0, a.budget_usd), "protected_roots": a.protected_roots_digest,
            "mechanism": {"kind": "ASMH", "config_digest": pre.arm_configurations[a.arm]["config_digest"],
                          "problems": []}, **over}


def _conductor(eng, pid, a, authority, launcher, *, p, trust_of=None, execution=None, sources=True, **kw):
    """A registered trial's conductor composed as production composes it: the authority recheck derived from the
    verified authorization (current protocol `p`, key register `trust_of`, observed execution). `authority` is an
    extra composed check. The protected-input declaration itself is C's (tested in test_conductor_protected_inputs);
    here it is a stand-in so these tests reach the authority loop."""
    from asmh.evals.conductor import Conductor
    cp = SimpleNamespace(engine=eng, store=eng.store)
    c = Conductor(cp, pid, human=None, launcher=launcher, authorization=a, authority=authority, max_rounds=3,
                  wait=lambda s: None, protocol_of=lambda: p,
                  trust_of=trust_of or (lambda: trust()),
                  execution_of=execution or ((lambda: observed_execution(a)) if a is not None else None),
                  protected_sources={"stand-in": True} if sources else None, **kw)
    c._declare_protected_inputs = lambda: None
    return c


def _records_of(eng, pid):
    with eng.store.read() as u:
        return {t: u.projections.get(f"record:{t}", pid) for t in ("trial_authorization", "trial_limits")}


@pytest.mark.parametrize("revoked", [("Prateek", R.OWNER_APPROVER), (SERVICE, R.EVALUATION_SERVICE)])
def test_a_key_revoked_after_qualification_refuses_the_trial_before_any_model_spend(p, revoked):
    """CP16-03: the owner's or the evaluation service's key is revoked after the slice was qualified and the
    authorization issued, but before execution. Neither a new authorization nor the trial is possible: the register
    refuses to start it, and the conductor refuses before its first round, so the launcher (model spend) is never
    called and nothing about the trial is committed."""
    pre = verify_preregistration(prereg(p), trust(), p)
    e = next(x for x in pre.inventory if x["arm"] == "F")
    a = authorization(p, pre, e)
    assert a.verified and a.recheck(p, trust()) == []
    now = _revoked(*revoked)
    review, quals = authority(p)
    with pytest.raises(PolicyDenied, match="not authorised to start") as x:
        authorize_qualified_trial(p, trial_id=e["trial_id"], review=review, qualifications=quals,
                                  preregistration=pre, trust=now, authorized_at="2026-12-14T08:50:00Z")
    assert any("no longer an ACTIVE" in str(i) for i in x.value.extensions["issues"]), x.value.extensions["issues"]
    assert any("no longer an ACTIVE" in i for i in a.recheck(p, now)), a.recheck(p, now)
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    pid = _registered_project(eng, a)
    spend = SpendRecorder()
    with pytest.raises(PolicyDenied, match="no longer authorised"):
        _conductor(eng, pid, a, lambda: [], spend, p=p, trust_of=lambda: now).run()   # derived recheck, not the callback
    assert spend.calls == 0
    assert _records_of(eng, pid) == {"trial_authorization": None, "trial_limits": None}


def test_a_trial_is_not_eligible_on_a_qualification_observed_on_other_arm_configurations(p):
    """CP17-03 items 1, 4: PRE-execution eligibility. The slice qualification must have been observed on exactly the
    arm configurations this batch preregistered (its configuration digest); a qualification of the same candidate
    and environment observed on other configurations authorises nothing. POST-execution compliance is separate:
    execution_compliance_problems reconciles what each trial ran with the same preregistered configuration."""
    from tests.dev.test_vertical_slice_protocol import all_qualified as quals_on
    pre = verify_preregistration(prereg(p), trust(), p)
    e = next(x for x in pre.inventory if x["arm"] == "F")
    review, good = authority(p)
    assert authorize_qualified_trial(p, trial_id=e["trial_id"], review=review, qualifications=good,
                                     preregistration=pre, trust=trust(), authorized_at="2026-12-14T08:30:00Z").verified
    with pytest.raises(PolicyDenied) as x:
        authorize_qualified_trial(p, trial_id=e["trial_id"], review=review, qualifications=quals_on(p),
                                  preregistration=pre, trust=trust(), authorized_at="2026-12-14T08:30:00Z")
    assert any("CP17-03" in str(i) for i in x.value.extensions["issues"]), x.value.extensions
    body = {"config_digest": pre.arm_configurations["F"]["config_digest"], "isolation": "MICROVM",
            "model": pre.arm_configurations["F"]["model"], "model_id": pre.arm_configurations["F"]["model_id"],
            "controls": list(pre.arm_configurations["F"]["controls"]), "harness_candidate": thaw(pre.harness_candidate),
            "environment_digest": pre.environment_digest}
    assert results.execution_compliance_problems(pre, "F", e["trial_id"], body) == []
    assert results.execution_compliance_problems(pre, "F", e["trial_id"], {**body, "config_digest": "sha256:" + "5" * 64})


def test_a_registered_trial_without_its_authorization_never_starts(p):
    """CP16-03: a bound register starts no trial without its own verified authorization, and the conductor runs no
    round of a registered project without one (or without the authority recheck), or with another trial's."""
    pre = verify_preregistration(prereg(p), trust(), p)
    f = [x for x in pre.inventory if x["arm"] == "F"]
    reg = TrialRegister(BATCH, preregistration=pre)
    with pytest.raises(PolicyDenied, match="no verified trial authorization"):
        reg.start(f[0]["trial_id"], arm="F", task=f[0]["task"], index=f[0]["index"])
    with pytest.raises(PolicyDenied, match="its own authorization"):
        reg.start(f[0]["trial_id"], arm="F", task=f[0]["task"], index=f[0]["index"],
                  authorization=authorization(p, pre, f[1]))
    forged = copy.copy(authorization(p, pre, f[0]))
    object.__setattr__(forged, "budget_usd", 10_000.0)
    with pytest.raises(PolicyDenied, match="no verified trial authorization"):
        reg.start(f[0]["trial_id"], arm="F", task=f[0]["task"], index=f[0]["index"], authorization=forged)
    a = authorization(p, pre, f[0])
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    pid = _registered_project(eng, a)
    for auth, kw, why in ((None, {}, "no verified trial authorization"),
                          (a, {"execution": None, "trust_of": None, "p": None}, "no verified trial authorization"),
                          (forged, {}, "no verified trial authorization"),
                          (authorization(p, pre, f[1]), {}, "not this project's")):
        spend = SpendRecorder()
        c = _conductor(eng, pid, auth, lambda: [], spend, **{"p": p, **kw})
        if "p" in kw:                                   # nothing composed for the recheck at all
            c.protocol_of = c.trust_of = c.execution_of = None
        with pytest.raises(PolicyDenied, match=why):
            c.run()
        assert spend.calls == 0


@pytest.mark.parametrize("change, why", [
    (lambda q: q["budget"].update(human_review_rate=80), "protocol"),
    (lambda q: q["slices"][0]["qa_manifest"].update(digest="sha256:" + "9" * 64), "protocol"),
])
def test_a_superseded_protocol_is_refused_before_the_trial_and_at_every_recheck(p, change, why):
    """CP16-03: an authorization holds only for the exact protocol digest it was issued under: a changed protocol
    (a new digest without its own owner approval) fails the authorization and every later recheck."""
    pre = verify_preregistration(prereg(p), trust(), p)
    e = pre.inventory[0]
    a = authorization(p, pre, e)
    q = copy.deepcopy(thaw(p))
    change(q)
    assert protocol_digest(q) != protocol_digest(p)
    review, quals = authority(p)
    with pytest.raises(PolicyDenied):
        authorize_qualified_trial(q, trial_id=e["trial_id"], review=review, qualifications=quals,
                                  preregistration=pre, trust=trust(), authorized_at="2026-12-14T08:50:00Z")
    assert any(why in x for x in a.recheck(q, trust())), a.recheck(q, trust())


@pytest.mark.parametrize("what", ["candidate", "environment"])
def test_a_trial_on_another_candidate_or_environment_than_qualified_is_never_authorised(p, what):
    """CP16-03: the slice was qualified on one harness candidate and benchmark environment; a preregistration (and
    so a trial) for another one is never authorised."""
    edit = (lambda b: b.update(harness_candidate={"commit": "f0" * 20, "tree": "e1" * 20})) if what == "candidate" \
        else (lambda b: b.update(environment_digest="sha256:" + "4" * 64))
    pre = verify_preregistration(prereg(p, edit=edit), trust(), p)
    e = pre.inventory[0]
    review, quals = authority(p)
    with pytest.raises(PolicyDenied, match="not authorised to start") as x:
        authorize_qualified_trial(p, trial_id=e["trial_id"], review=review, qualifications=quals,
                                  preregistration=pre, trust=trust(), authorized_at="2026-12-14T08:50:00Z")
    assert any(("candidate" if what == "candidate" else "environment") in str(i)
               for i in x.value.extensions["issues"]), x.value.extensions["issues"]


def test_authority_withdrawn_during_a_trial_ends_it_and_it_is_never_a_result(p):
    """CP16-03: the authority is rechecked before every round and before DONE. Withdrawn after the trial started,
    the trial ends AUTHORITY_WITHDRAWN at the next check with no further round (no further spend), a restart keeps
    that outcome, and the resolver never counts it."""
    pre = verify_preregistration(prereg(p), trust(), p)
    e = next(x for x in pre.inventory if x["arm"] == "F")
    a = authorization(p, pre, e)
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    pid = _registered_project(eng, a)
    state = {"trust": trust()}
    spend = SpendRecorder()
    c = _conductor(eng, pid, a, None, spend, p=p, trust_of=lambda: state["trust"])
    c.round = lambda rec: (state.update(trust=_revoked("Prateek", R.OWNER_APPROVER)), spend.launch_all(pid), 1)[-1]
    c._project_state = lambda: "DISCOVERY"
    c.completion_snapshot = lambda: None
    rec = c.run()
    assert rec.outcome == "AUTHORITY_WITHDRAWN" and spend.calls == 1        # the round that ran, then nothing more
    recs = _records_of(eng, pid)
    assert recs["trial_authorization"].data["authorization"]["digest"] == a.digest
    assert recs["trial_limits"].data["outcome"] == "AUTHORITY_WITHDRAWN"
    again = _conductor(eng, pid, a, None, spend, p=p, trust_of=lambda: state["trust"]).run()   # restart keeps it
    assert again.outcome == "AUTHORITY_WITHDRAWN" and spend.calls == 1
    # the resolver: an execution that ended AUTHORITY_WITHDRAWN is never a qualified result
    w = World(p, body_edit=lambda b: b.update(outcome="AUTHORITY_WITHDRAWN") if b["trial_id"] == e["trial_id"]
              else None).seal()
    res = w.resolve()
    assert any("authority was withdrawn" in x for x in res.problems)
    assert analyse(p, None, None, resolved=res, **_kw(p))["qualification"] == "DESCRIPTIVE"


@pytest.mark.parametrize("over, why", [
    ({"harness_candidate": {"commit": "f0" * 20, "tree": "e1" * 20}}, "authorised candidate"),
    ({"environment_digest": "sha256:" + "4" * 64}, "execution environment"),
    ({"config_digest": "sha256:" + "5" * 64}, "arm configuration"),
    ({"runtime": {"isolation": "container", "qualified": True, "adapter_digest": "sha256:" + "ad" * 32}},
     "qualified microVM"),
    ({"runtime": {"isolation": "microvm", "qualified": False, "adapter_digest": "sha256:" + "ad" * 32}},
     "qualified microVM"),
    ({"budget_usd": 10_000.0}, "budget cap"),
    ({"budget_usd": float("nan")}, "budget cap"),
    ({"mechanism": None}, "engineering mechanism"),                                    # CP18-03
    ({"mechanism": {"kind": "STANDALONE", "config_digest": None, "problems": ["arm F is a ASMH arm"]}},
     "engineering mechanism"),
    ({"protected_roots": None}, "protected-root inventory"),                          # CP18-05: missing
    ({"protected_roots": "sha256:" + "6" * 64}, "protected-root inventory"),           # CP18-05: substituted
    (None, "no observed execution context"),
])
def test_a_registered_trial_runs_only_on_the_execution_its_authorization_covers(p, over, why):
    """CP17-06: before any spend and at every round, the composed runtime's observed candidate, environment, arm
    configuration, runtime qualification and budget cap must be what the verified authorization covers. Any other
    execution refuses the trial before its first round (no launch), and nothing about it is committed."""
    pre = verify_preregistration(prereg(p), trust(), p)
    e = next(x for x in pre.inventory if x["arm"] == "F")
    a = authorization(p, pre, e)
    assert results.execution_eligibility_problems(a, observed_execution(a)) == []
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    pid = _registered_project(eng, a)
    spend = SpendRecorder()
    seen = None if over is None else observed_execution(a, **over)
    with pytest.raises(PolicyDenied, match="no longer authorised") as x:
        _conductor(eng, pid, a, None, spend, p=p, execution=lambda: seen).run()
    assert any(why in str(i) for i in x.value.extensions["issues"]), x.value.extensions["issues"]
    assert spend.calls == 0 and _records_of(eng, pid) == {"trial_authorization": None, "trial_limits": None}


def test_a_supplied_callback_never_replaces_the_derived_authority_recheck(p):
    """CP17-06: the recheck comes from the verified authorization (current protocol, key register, observed
    execution); a composed callback that says all is well cannot override a revoked key or a lost qualification,
    and a qualification lost mid-trial ends it AUTHORITY_WITHDRAWN at the next round with no further spend."""
    pre = verify_preregistration(prereg(p), trust(), p)
    e = next(x for x in pre.inventory if x["arm"] == "F")
    a = authorization(p, pre, e)
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    pid = _registered_project(eng, a)
    spend = SpendRecorder()
    with pytest.raises(PolicyDenied, match="no longer authorised"):
        _conductor(eng, pid, a, lambda: [], spend, p=p, trust_of=lambda: _revoked("Prateek", R.OWNER_APPROVER)).run()
    assert spend.calls == 0
    seen = {"x": observed_execution(a)}
    c = _conductor(eng, pid, a, lambda: [], spend, p=p, execution=lambda: seen["x"])
    lost = {**observed_execution(a), "runtime": {"isolation": "microvm", "qualified": False,
                                                 "adapter_digest": "sha256:" + "ad" * 32}}
    c.round = lambda rec: (seen.update(x=lost), spend.launch_all(pid), 1)[-1]
    c._project_state = lambda: "DISCOVERY"
    c.completion_snapshot = lambda: None
    assert c.run().outcome == "AUTHORITY_WITHDRAWN" and spend.calls == 1


def test_a_registered_trial_without_protected_sources_consumes_nothing(p):
    """CP17-06: a registered, authorised trial whose authenticated protected-input sources are not composed never
    starts: no declaration, no authorization record, no round, no launch."""
    pre = verify_preregistration(prereg(p), trust(), p)
    e = next(x for x in pre.inventory if x["arm"] == "F")
    a = authorization(p, pre, e)
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    pid = _registered_project(eng, a)
    spend = SpendRecorder()
    with pytest.raises(PolicyDenied, match="no protected-input sources"):
        _conductor(eng, pid, a, None, spend, p=p, sources=False).run()
    assert spend.calls == 0 and _records_of(eng, pid) == {"trial_authorization": None, "trial_limits": None}


def test_the_resolver_requires_the_authorization_each_trial_started_under(p):
    """CP16-03 at the resolver: every F project's committed record:trial_authorization (written by the trial runner)
    names the authorization of the trial's register start line; anything else keeps the batch DESCRIPTIVE."""
    w = World(p).seal()
    pid = sorted(w.state)[0]
    w.state[pid]["authorization"] = None
    res = w.resolve()
    assert any("record:trial_authorization" in x for x in res.problems)
    w2 = World(p).seal()
    pid = sorted(w2.state)[0]
    w2.state[pid]["authorization"] = {**w2.state[pid]["authorization"], "by_writer": False}
    assert any("record:trial_authorization" in x for x in w2.resolve().problems)
    w3 = World(p).seal()
    pid = sorted(w3.state)[0]
    other = sorted(w3.state)[1]
    w3.state[pid]["authorization"] = w3.state[other]["authorization"]
    assert any("record:trial_authorization" in x for x in w3.resolve().problems)
    assert analyse(p, None, None, resolved=w3.resolve(), **_kw(p))["qualification"] == "DESCRIPTIVE"


def test_the_signed_execution_binds_the_complete_verification_history(p):
    """CP16-01: an F trial's signed execution names the digest of its project's complete verification attempt
    history; a history that changed after signing (an attempt added, removed or reclassified) or an execution that
    names none keeps the batch DESCRIPTIVE."""
    w = World(p).seal()
    pid = sorted(w.state)[0]
    w.state[pid]["verification_history"] = {"digest": record_digest({"project_id": pid, "attempts": "another"}),
                                            "attempts": []}
    res = w.resolve()
    assert any("verification attempt history" in x for x in res.problems)
    assert analyse(p, None, None, resolved=res, **_kw(p))["qualification"] == "DESCRIPTIVE"
    w2 = World(p, body_edit=lambda b: b.update(verification_history=None)).seal()
    assert any("verification attempt history" in x for x in w2.resolve().problems)


@pytest.mark.parametrize("edit, why", [
    (lambda st: st.update(protected_inputs={"declaration": None, "format": None, "scan_problems": []}),
     "no protected-input declaration"),
    (lambda st: st["protected_inputs"].update(format="asmh-protected-inputs/1"), "no protected-input declaration"),
    (lambda st: st["protected_inputs"].update(declaration="sha256:" + "0" * 64), "no protected-input declaration"),
    (lambda st: st["protected_inputs"].update(scan_problems=["run run_x: no context-scan evidence"]),
     "no context-scan evidence"),
])
def test_a_trial_without_its_authenticated_protected_input_declaration_never_qualifies(p, edit, why):
    """CP16-06 at the resolver: an F project's declaration must be the one resolved from authenticated records
    (format 2), named by the trial's authorization record, and every worker run's context scan must be bound to it."""
    from asmh.context import protected_inputs
    assert results.PROTECTED_INPUTS_FORMAT == protected_inputs.FORMAT
    w = World(p).seal()
    edit(w.state[sorted(w.state)[0]])
    res = w.resolve()
    assert any(why in x and "CP16-06" in x for x in res.problems), res.problems[:3]
    assert analyse(p, None, None, resolved=res, **_kw(p))["qualification"] == "DESCRIPTIVE"


def test_a_trial_that_ends_before_any_verified_product_is_an_unsuccessful_trial_with_its_cost(p):
    """CP18-06: an arm whose engineering stopped before a verified product existed (here one F trial and one plain
    agent trial) is signed with no product commit (None, never a fabricated one) and every hidden criterion FAIL. It
    resolves without a provenance problem, scores complete_product_success 0 (not excluded like an infrastructure
    failure) and keeps its spend in the arm's cost."""
    pre = verify_preregistration(prereg(p), trust(), p)
    f = next(e["trial_id"] for e in pre.inventory if e["arm"] == "F")
    a = next(e["trial_id"] for e in pre.inventory if e["arm"] == "A")
    w = World(p, no_product={f, a}).seal()
    res = w.resolve()
    mine = [x for x in res.problems if f in x or a in x]
    assert mine == [], mine
    for t in (f, a):
        e = pre.entry(t)
        assert res.scores[e["arm"]][e["task"]][e["index"]] == 0.0
        assert res.outcomes[e["arm"]].get("STALLED", 0) >= 1
        assert res.executions[t]["provider_usd"] > 0
    good = World(p).seal().resolve()
    assert res.records["F"].model_and_infra_usd == good.records["F"].model_and_infra_usd     # its cost is kept


@pytest.mark.parametrize("edit, why", [
    (lambda b: b["grading"]["criteria"].update({CRITERIA[0]: "PASS"}), "passes no hidden criterion"),
    (lambda b: b.update(outcome="DONE"), "DONE trial names its verified product"),
    (lambda b: b["grading"].update(candidate="HEAD"), "exact verified product commit"),
    (lambda b: b["grading"].update(candidate=""), "exact verified product commit"),
])
def test_a_no_product_result_cannot_claim_success_or_a_fabricated_commit(p, edit, why):
    """CP18-06: no product means outcome not DONE and every criterion FAIL; a named product is a real commit."""
    pre = verify_preregistration(prereg(p), trust(), p)
    e = next(x for x in pre.inventory if x["arm"] == "F")
    conf = pre.arm_configurations["F"]
    body = execution_body(batch_id=BATCH, trial=e, registration="reg", config_digest=conf["config_digest"],
                          environment_digest=ENV, outcome="STALLED", infrastructure_failure=False,
                          grading={"grader": GRADER, "suite_digest": SUITE, "task": e["task"], "candidate": None,
                                   "criteria": dict.fromkeys(CRITERIA, "FAIL")},
                          isolation=conf["isolation"], model=conf["model"], model_id=conf["model_id"],
                          controls=conf["controls"], usage={"model_usd": 0.02}, human_minutes={},
                          project_id=_pid(e["trial_id"]), service=SERVICE, completed_at="2026-12-15T02:00:00Z",
                          harness_candidate=HARNESS, verification_history="sha256:" + "9" * 64)
    assert verify_execution(_sign(SERVICE, R.EVALUATION_SERVICE, EXECUTION_FORMAT, body), trust())["grading"][
        "candidate"] is None
    edit(body)
    with pytest.raises(PolicyDenied, match=why):
        verify_execution(_sign(SERVICE, R.EVALUATION_SERVICE, EXECUTION_FORMAT, body), trust())


@pytest.mark.parametrize("manifest, why", [
    ({**QA_MANIFEST, "use": "DEVELOPMENT"}, "DEVELOPMENT, not by a QUALIFIED QA key"),
    ({**QA_MANIFEST, "use": "UNSIGNED", "key": None}, "UNSIGNED, not by a QUALIFIED QA key"),
    (None, "no QA-attested runtime manifest"),
])
def test_a_trial_on_a_synthetic_or_unsigned_qa_manifest_is_never_qualified(p, manifest, why):
    """Owner point 8 (CR-0016 rev 2 decisions): a DEVELOPMENT (synthetic) or unsigned QA attestation, or none for a
    DONE trial, is named as a problem: the batch stays DESCRIPTIVE."""
    w = World(p).seal()
    pid = next(iter(w.state))
    w.state[pid]["qa_manifest"] = manifest
    res = w.resolve()
    assert any(why in x and w.trial_of(pid) in x for x in res.problems), res.problems
    assert analyse(p, None, None, resolved=res, **_kw(p))["qualification"] == "DESCRIPTIVE"
