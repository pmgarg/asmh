"""CP19-01 drill, run as TWO separate processes by tests/dev/test_cp19_durable_human_wait.py (never collected alone).

`ASMH_DRILL_STATE` (0700): the trial's whole state on disk: the SQLite state store, B's evidence stores, D's persistent
protected store, the product repository and work tree, the review folder, the synthetic development keys
(ASMH_DEV_KEY_ROOT under it) and `carry.pickle` (the project id, the world's clock and the scripted model double's
memory: what the real provider would keep in its own process). Nothing else crosses from one process to the next.

- test_start: the scripted trial runs until the human source review is the only open work; nobody answers, the
  conductor ends AWAITING_HUMAN and the process exits.
- test_resume: a new process composes a fresh plane on the same files, C02.7 recovery first, and drives the SAME
  project on with the person's signed decision (if any) read from the review folder.
Each writes `result-<phase>.json` (outcome and counts) for the parent test to judge."""
import json
import os
import pickle
from pathlib import Path

from asmh.core.api import SqliteStateStore, thaw
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
from asmh.evals.source_review import SourceReviewPort
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's fixtures; keys kept in the state)
from tests.dev.test_integration_flow import Evidence, carried, trial
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture; used with ASMH_DRILL_PI)

STATE = Path(os.environ.get("ASMH_DRILL_STATE", "/nonexistent"))
WAIT = {"human_wait_s": 0.0, "durable_limits": True}
# ASMH_DRILL_PI=1: every agent task on C's real Pi runtime (containers, B's gateway with the scripted model behind it),
# carried exactly as tests/dev/kvm_real_model_trial.py carries a real-model trial (no model-double memory)
PI = os.environ.get("ASMH_DRILL_PI") == "1"


def _carry(p, agents):
    if not PI:
        return {k: v for k, v in carried(p, agents).items() if k != "protected"}
    return {"project": p.prj, "clock": p.clock,
            "agents": {"repos": dict(p.repos), "done": set(), "outputs": {}, "results": {}}}


def _kw(request):
    return {"pi": True} if PI else {}
ROUNDS = 1500 if os.environ.get("ASMH_DRILL_PI") == "1" else 200


def counts(store, prj):
    with store.read() as u:
        P = u.projections
        lim = P.get("record:trial_limits", prj)
        return {"projects": [x.entity_id for x in P.list("project")],
                "runs": len(P.list("execution_run")),
                "tasks": {t.entity_id: [t.state, t.data.get("kind"), t.data.get("attempt")] for t in P.list("task")},
                "budget_accounts": sorted(b.entity_id for b in P.list("record:budget_account")),
                "rework": len(P.list("record:stage_rework")) + len(P.list("record:test_rework")),
                "limits": thaw(lim.data) if lim is not None else None,
                "judged": [thaw(j.data).get("status") for j in P.list("record:judged_review")],
                "decided_by": [(thaw(j.data).get("decided_by") or {}).get("id") for j in P.list("record:judged_review")],
                "merge_requests": [thaw(m.data).get("status") for m in P.list("record:merge_request")],
                # checkpoint 28: what merge_invariant_problems judges (each request, its task's current candidate as
                # the verification controller recorded it, and the commit each MERGE intent merged)
                "merge_request_records": [{"id": m.entity_id, **{k: thaw(m.data).get(k) for k in
                                                               ("status", "task", "requested_commit", "refusal")}}
                                          for m in P.list("record:merge_request")],
                "candidates": {t.entity_id: (thaw(t.data).get("verification_job") or {}).get("candidate")
                               for t in P.list("task") if t.data.get("kind") == "IMPLEMENTATION"},
                "merged_commits": [(thaw(i.data).get("params") or {}).get("commit")
                                   for i in P.list("side_effect_intent")
                                   if i.data.get("kind") == "MERGE" and i.state == "CONFIRMED"],
                "integration_returns": [r.data.get("merge_request") for r in P.list("record:integration_return")],
                "merges": len(P.list("side_effect_intent")),
                # verified INCREMENT baselines (merges); checkpoint 29: the Pi trial records baseline 0 (CR-0010, the
                # owner-accepted intake) before its first build, counted apart
                "baselines": len([b for b in P.list("record:verified_baseline") if b.data.get("sequence") != 0]),
                "intake_baselines": len([b for b in P.list("record:verified_baseline") if b.data.get("sequence") == 0]),
                "system": [x.state for x in P.list("record:system_verification")]}


def merge_invariant_problems(a: dict, b: dict) -> list[str]:
    """Checkpoint 28 (CI run 51006703182): what a resumed trial's merge requests must show, given the start process's
    counts `a` and the resume's `b`. Before the human wait a builder's candidate may be replaced: a tool call that
    missed the K1 permission window is a logged fail-closed DENY (NFR-PF-01: slower decisions time out to deny), so the
    run commits WITHOUT that file, and then either
    - the protected suite fails the candidate, the task retries (FR-SM-04, T13/T14) and the earlier run's request is
      closed SUPERSEDED (N4-03: no longer for the task's current candidate), or
    - the merge tree's product validation fails (FR-VR-37/K04, e.g. INSTALL without install.sh): the request is REFUSED
      for a reason inherent to the candidate, its task INVALIDATED and returned to planning (integration return).
    Only a verified, current candidate is merged (LLD merge authorisation). So: exactly one request MERGED, by one
    confirmed MERGE intent, of its SUCCEEDED task's current candidate; every other request SUPERSEDED or REFUSED as
    above, saying why; and no request was made, and none refused, after the decision (a replacement needs an agent
    run). Empty: it holds."""
    problems = []
    recs, cand, tasks = b.get("merge_request_records") or [], b.get("candidates") or {}, b.get("tasks") or {}
    state = {t: (v[0] if v else None) for t, v in tasks.items()}
    merged = [r for r in recs if r["status"] == "MERGED"]
    if len(merged) != 1 or b.get("merges") != 1 or b.get("merged_commits") != [m["requested_commit"] for m in merged]:
        problems.append(f"not exactly one MERGED request merged by one MERGE intent: {recs} {b.get('merged_commits')}")
    for r in merged:
        if not r["requested_commit"] or cand.get(r["task"]) != r["requested_commit"] \
                or state.get(r["task"]) != "SUCCEEDED":
            problems.append(f"merged request {r['id']} is not for its SUCCEEDED task's current candidate "
                            f"{cand.get(r['task'])}")
    before = {r["id"]: r["status"] for r in a.get("merge_request_records") or ()}
    for r in recs:
        why = [str(x) for x in r.get("refusal") or ()]
        cur, st = cand.get(r["task"]), state.get(r["task"])
        if r["status"] == "MERGED":
            continue
        if r["status"] == "SUPERSEDED":
            replaced = bool(cur) and cur != r["requested_commit"] and any(
                f"current candidate is {cur[:12]}, not the requested commit {str(r['requested_commit'])[:12]}" in x
                for x in why)
            ended = st in ("CANCELLED", "INVALIDATED", "FAILED_TERMINAL") and any(
                f"task {r['task']} is {st}" in x for x in why)
            if not (replaced or ended):
                problems.append(f"request {r['id']} is SUPERSEDED but neither replaced by its task's current "
                                f"candidate nor its task ended: {r} (task {st}, candidate {cur})")
        elif r["status"] == "REFUSED":
            if not why or st != "INVALIDATED" or r["id"] not in (b.get("integration_returns") or ()) \
                    or before.get(r["id"]) != "REFUSED":
                problems.append(f"request {r['id']} is REFUSED without its task returned to planning before the "
                                f"decision: {r} (task {st}, before {before.get(r['id'])})")
        else:
            problems.append(f"request {r['id']} is {r['status']}: neither merged, superseded nor refused: {r}")
    if {r["id"] for r in recs} != set(before):
        problems.append(f"merge requests changed after the decision: {sorted(before)} -> {[r['id'] for r in recs]}")
    return problems


def _port():
    reg = ReviewerRegister.load(STATE / "reviewers.json")
    return SourceReviewPort(STATE / "reviews" / "run-1", ReviewerTrust(reg), log=lambda line: None)


def _plane(producer, verifier):  # noqa: F811
    (STATE / "evidence").mkdir(mode=0o700, exist_ok=True)
    return SqliteStateStore(STATE / "trial.db"), Evidence(producer, verifier, STATE / "evidence")


def test_start(base_registry, producer, verifier, request):  # noqa: F811
    if PI:
        request.getfixturevalue("pi_image")
    store, ev = _plane(producer, verifier)
    try:
        p, rec, op, agents = trial(store, evidence=ev, rounds=ROUNDS, work=STATE / "w", merges=True,
                                   policy_registry=base_registry, persistent=True, source_review=_port(),
                                   conductor_opts=WAIT, **_kw(request))
        assert PI or carried(p, agents)["protected"] == {}     # D's persistent store: nothing of the plane is carried
        (STATE / "carry.pickle").write_bytes(pickle.dumps(_carry(p, agents)))
        out = {"outcome": rec.outcome, "errors": [str(e) for e in rec.errors], "project": p.prj,
               "waiting": p.source_reviewer.waiting(), "blockers": rec.blockers[:20],
               "actions": [f"r{a['round']} {a['actor']}: {str(a['action'])[:300]}" for a in rec.actions][-40:],
               **counts(store, p.prj)}
    finally:
        ev.close()
        store.close()
    (STATE / "result-start.json").write_text(json.dumps(out, default=str))


def test_resume(base_registry, producer, verifier, request):  # noqa: F811
    if PI:
        request.getfixturevalue("pi_image")
    carry = pickle.loads((STATE / "carry.pickle").read_bytes())
    store, ev = _plane(producer, verifier)
    try:
        p, rec, op, agents = trial(store, evidence=ev, rounds=ROUNDS, work=STATE / "w", merges=True,
                                   policy_registry=base_registry, persistent=True, resume=carry,
                                   source_review=_port(), conductor_opts=WAIT, **_kw(request))
        sr = p.source_reviewer
        out = {"outcome": rec.outcome, "errors": [str(e) for e in rec.errors], "project": p.prj,
               "completion": {k: v for k, v in rec.completion.items() if v},
               "chain_ok": bool(p.recovery.chain_ok), "read_only": bool(p.recovery.read_only),
               "decided": sr.decided, "refused": sr.refused, "chain_verifies": bool(store.verify_chain().ok),
               **counts(store, p.prj)}
    finally:
        ev.close()
        store.close()
    (STATE / "result-resume.json").write_text(json.dumps(out, default=str))
