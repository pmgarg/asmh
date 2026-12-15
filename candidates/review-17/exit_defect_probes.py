"""Checkpoint 17 review, EXIT findings: behavioural probes that show the original defect on the reviewed candidate
(main f1704c8) and its absence on the correction. Run from the repository root of the worktree under test:

    PYTHONPATH=<worktree> python candidates/review-17/exit_defect_probes.py > <out>.json

Each probe prints DEFECT_PRESENT or DEFECT_ABSENT with what it observed. Each exercises the unauthorised behaviour
through whatever interface the candidate offers (on the correction the old call shape is refused, which is the
semantic fix, not a missing API). Synthetic data and synthetic keys only (the test fixtures); no model."""
from __future__ import annotations

import json
from types import SimpleNamespace

from asmh.core.api import InMemoryStateStore, PolicyDenied, TransitionEngine


class Launcher:
    def __init__(self):
        self.calls = 0

    def launch_all(self, pid):
        self.calls += 1
        return []


def _conductor(eng, pid, launcher, **kw):
    from asmh.evals.conductor import Conductor
    c = Conductor(SimpleNamespace(engine=eng, store=eng.store), pid, human=None, launcher=launcher, max_rounds=1,
                  wait=lambda s: None, **kw)
    c.round = lambda rec: (launcher.launch_all(pid), 0)[1]
    c._project_state = lambda: "DISCOVERY"
    c.completion_snapshot = lambda: None
    c.live_runs = lambda: []
    c.no_progress_reason = lambda rec: "STALLED"
    c.blockers = lambda: []
    c._declare_protected_inputs = lambda: None          # C's declaration is not what these probes are about
    return c


def _authorised():
    from tests.dev import test_trial_results as TR
    from asmh.evals.results import verify_preregistration
    p = TR._ten(TR._ready(TR.proto()))
    pre = verify_preregistration(TR.prereg(p), TR.trust(), p)
    e = next(x for x in pre.inventory if x["arm"] == "F")
    a = TR.authorization(p, pre, e)
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    return TR, p, a, eng, TR._registered_project(eng, a)


def cp17_06_callback_replaces_the_derived_recheck() -> dict:
    """The owner's key is revoked after authorization; the composed authority callback says all is well. Does the
    registered trial reach the launcher (model spend)?"""
    from asmh.evals import reviewers as R
    TR, p, a, eng, pid = _authorised()
    revoked = TR._revoked("Prateek", R.OWNER_APPROVER)
    launcher = Launcher()
    kw = {"authorization": a, "authority": lambda: [], "protected_sources": {"stand-in": True}}
    try:     # on the correction the recheck is derived; compose it as production does, with the revoked register
        c = _conductor(eng, pid, launcher, protocol_of=lambda: p, trust_of=lambda: revoked,
                       execution_of=lambda: TR.observed_execution(a), **kw)
    except TypeError:                                   # the reviewed candidate has no such ports
        c = _conductor(eng, pid, launcher, **kw)
    try:
        c.run()
        refused = None
    except PolicyDenied as e:
        refused = str(e.detail)
    return {"verdict": "DEFECT_PRESENT" if launcher.calls else "DEFECT_ABSENT", "launcher_calls": launcher.calls,
            "refusal": refused}


def cp17_06_registered_trial_without_protected_sources_runs() -> dict:
    """An authorised registered trial with no protected-input sources: does it reach the launcher?"""
    TR, p, a, eng, pid = _authorised()
    launcher = Launcher()
    try:
        c = _conductor(eng, pid, launcher, authorization=a, authority=lambda: [], protocol_of=lambda: p,
                       trust_of=TR.trust, execution_of=lambda: TR.observed_execution(a))
    except TypeError:
        c = _conductor(eng, pid, launcher, authorization=a, authority=lambda: [])
    try:
        c.run()
        refused = None
    except PolicyDenied as e:
        refused = str(e.detail)
    return {"verdict": "DEFECT_PRESENT" if launcher.calls else "DEFECT_ABSENT", "launcher_calls": launcher.calls,
            "refusal": refused}


def cp17_02_aborted_undeclared_attempt_counts_as_declared() -> dict:
    """An ABORTED verification attempt whose executor has no registered identity, declaring MICROVM: which isolation
    does the resolver give it?"""
    from asmh.evals import results
    a = {"status": "ABORTED", "problems": [],
         "data": {"executor": {"id": "some-executor"}, "environment_digest": "sha256:" + "e" * 64,
                  "isolation": "MICROVM", "evidence_ids": {}}}
    got = results._attempt_isolation(SimpleNamespace(engine=None), "prj_x", None, a,
                                     lambda engine, pid, env: "UNDECLARED")
    return {"verdict": "DEFECT_PRESENT" if got == "MICROVM" else "DEFECT_ABSENT", "isolation": got}


def cp17_02_evidence_of_another_obligation_binds_the_attempt() -> dict:
    """An EXECUTED attempt names, for obligation A, signed evidence of the same project and environment that was
    produced for obligation B (or names no obligation). Does the attempt resolve?"""
    from asmh.evals import results
    env = "sha256:" + "e" * 64
    store = {"ev1": {"project_id": "prj_x", "environment_digest": env, "obligation_id": "obl_B"},
             "ev2": {"project_id": "prj_x", "environment_digest": env}}
    out = {}
    for name, eid in (("other_obligation", "ev1"), ("no_obligation", "ev2")):
        a = {"status": "EXECUTED", "problems": [],
             "data": {"executor": {"id": "fc"}, "environment_digest": env, "isolation": "MICROVM",
                      "evidence_ids": {"obl_A": eid}}}
        out[name] = results._attempt_isolation(SimpleNamespace(engine=None), "prj_x", store, a,
                                               lambda engine, pid, e: "MICROVM")
    bad = [k for k, v in out.items() if v == "MICROVM"]
    return {"verdict": "DEFECT_PRESENT" if bad else "DEFECT_ABSENT", "isolation": out}


def cp17_03_store_probe_from_agent_runs() -> dict:
    """Does the hidden-variants-frozen predicate accept a report that shows only location and permissions (no probe
    from microVMs booted as agent runs boot)?"""
    from asmh.evals.protocol import qualification_report_verdict
    from tests.dev import test_vertical_slice_protocol as V
    p = V._ready(V.proto())
    s = p["slices"][0]
    obs = V.observations(p, s, "hidden-variants-frozen")
    obs.pop("store_probe", None)
    try:
        rep = V.producer_report(p, s["id"], "hidden-variants-frozen", obs=obs)
        verdict, why = qualification_report_verdict(p, s["id"], "hidden-variants-frozen", rep)
    except (PolicyDenied, TypeError, KeyError) as e:
        verdict, why = "REFUSED", repr(e)[:300]
    return {"verdict": "DEFECT_PRESENT" if verdict == "PASS" else "DEFECT_ABSENT", "predicate": verdict, "why": why}


if __name__ == "__main__":
    out = {}
    for f in (cp17_06_callback_replaces_the_derived_recheck, cp17_06_registered_trial_without_protected_sources_runs,
              cp17_02_aborted_undeclared_attempt_counts_as_declared,
              cp17_02_evidence_of_another_obligation_binds_the_attempt, cp17_03_store_probe_from_agent_runs):
        try:
            out[f.__name__] = f()
        except Exception as e:                        # a probe that cannot run says so; it never passes silently
            out[f.__name__] = {"verdict": "PROBE_ERROR", "error": repr(e)[:400]}
    print(json.dumps(out, indent=1, sort_keys=True))
