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

STATE = Path(os.environ.get("ASMH_DRILL_STATE", "/nonexistent"))
WAIT = {"human_wait_s": 0.0, "durable_limits": True}
ROUNDS = 200


def counts(store, prj):
    with store.read() as u:
        P = u.projections
        lim = P.get("record:trial_limits", prj)
        return {"projects": [x.entity_id for x in P.list("project")],
                "runs": len(P.list("run")),
                "tasks": {t.entity_id: [t.state, t.data.get("kind"), t.data.get("attempt")] for t in P.list("task")},
                "budget_accounts": sorted(b.entity_id for b in P.list("record:budget_account")),
                "rework": len(P.list("record:stage_rework")) + len(P.list("record:test_rework")),
                "limits": thaw(lim.data) if lim is not None else None,
                "judged": [thaw(j.data).get("status") for j in P.list("record:judged_review")],
                "decided_by": [(thaw(j.data).get("decided_by") or {}).get("id") for j in P.list("record:judged_review")],
                "merge_requests": [thaw(m.data).get("status") for m in P.list("record:merge_request")],
                "merges": len(P.list("side_effect_intent")),
                "baselines": len(P.list("record:verified_baseline")),
                "system": [x.state for x in P.list("record:system_verification")]}


def _port():
    reg = ReviewerRegister.load(STATE / "reviewers.json")
    return SourceReviewPort(STATE / "reviews" / "run-1", ReviewerTrust(reg), log=lambda line: None)


def _plane(producer, verifier):  # noqa: F811
    (STATE / "evidence").mkdir(mode=0o700, exist_ok=True)
    return SqliteStateStore(STATE / "trial.db"), Evidence(producer, verifier, STATE / "evidence")


def test_start(base_registry, producer, verifier):  # noqa: F811
    store, ev = _plane(producer, verifier)
    try:
        p, rec, op, agents = trial(store, evidence=ev, rounds=ROUNDS, work=STATE / "w", merges=True,
                                   policy_registry=base_registry, persistent=True, source_review=_port(),
                                   conductor_opts=WAIT)
        carry = carried(p, agents)
        assert carry["protected"] == {}           # D's persistent store: nothing of the plane is carried
        (STATE / "carry.pickle").write_bytes(pickle.dumps({k: v for k, v in carry.items() if k != "protected"}))
        out = {"outcome": rec.outcome, "errors": [str(e) for e in rec.errors], "project": p.prj,
               "waiting": p.source_reviewer.waiting(), **counts(store, p.prj)}
    finally:
        ev.close()
        store.close()
    (STATE / "result-start.json").write_text(json.dumps(out, default=str))


def test_resume(base_registry, producer, verifier):  # noqa: F811
    carry = pickle.loads((STATE / "carry.pickle").read_bytes())
    store, ev = _plane(producer, verifier)
    try:
        p, rec, op, agents = trial(store, evidence=ev, rounds=ROUNDS, work=STATE / "w", merges=True,
                                   policy_registry=base_registry, persistent=True, resume=carry,
                                   source_review=_port(), conductor_opts=WAIT)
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
