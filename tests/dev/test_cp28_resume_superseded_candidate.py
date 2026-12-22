"""Checkpoint 28: CI run 51006703182 (shard 7) failed the CP19-01 durable-wait drill on the Pi runtime with merge
requests ['SUPERSEDED', 'MERGED'] where the test expected exactly ['MERGED'] (outcome DONE, no errors).

Root cause (reproduced here deterministically; no production change): the K1 permission decision of one builder tool
call missed its window on a loaded runner, so the B2 endpoint settled it as the logged DENY fail_closed endpoint_timeout
(CP27-03) and the runtime's `write_file` failed closed. The scripted builder went on, committed WITHOUT that file and
proposed merge.request for that commit (request 1). The verification controller failed the candidate against the
protected suite (SERVICE_NOT_READY: no server), the task went T13 FAILED_RETRYABLE (LOCAL_DEFECT) and T14 to a second
run (FR-SM-04, attempt 1 of 3), which committed the complete product and proposed request 2. The integration worker
then closed request 1 SUPERSEDED (N4-03: "current candidate is <run 2's commit>, not the requested commit <run 1's>"),
all BEFORE the human wait; after the decision request 2 merged and no agent ran. Production is correct (a stale
candidate is never merged, LLD merge authorisation: only a verified, current candidate); the drill's exact-list
assertion assumed no tool call is ever late. It now checks the invariant (cp19_resume_drill.merge_invariant_problems).
The same late decision has a second correct outcome, seen on an unloaded 4-core host in the plain CP19-01 Pi drill:
run 1's `install.sh` write was late, the candidate passed the protected suite but its merge tree failed INSTALL in
product validation (FR-VR-37/K04), so request 1 was REFUSED, its task INVALIDATED and returned to planning
(record:integration_return), and a new plan and build made request 2; the invariant accepts that too, and only that.

The slow decision is injected from outside the plane (tests/dev/cp28_resume_drill_slow_decision.py wraps the composed
RunPermissionDecider with a sleep past PERMISSION_TIMEOUT_S for ONE request: the first builder `write_file server.py`),
in the start process only. Everything else is the CP19-01 Pi drill unchanged. No model spend (scripted model)."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.core.api import SqliteStateStore, thaw
from tests.dev.cp19_resume_drill import merge_invariant_problems
from tests.dev.test_cp19_durable_human_wait import _sign_open_packets, _state
from tests.dev.test_integration_flow import needs_grader

ROOT = Path(__file__).resolve().parents[2]
DRILL = "tests/dev/cp28_resume_drill_slow_decision.py"
SLOW = "write_file:server.py"


def _phase(state: Path, test: str, slow: str = "") -> dict:
    env = {**os.environ, "ASMH_DRILL_STATE": str(state), "ASMH_DEV_KEY_ROOT": str(state / "keys"),
           "PYTHONPATH": str(ROOT), "ASMH_DRILL_PI": "1", "ASMH_DRILL_SLOW_TOOL": slow,
           "ASMH_DRILL_SLOWED": str(state / "slowed.txt")}
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"{DRILL}::{test}"],
                       cwd=ROOT, env=env, capture_output=True, text=True, timeout=1500)
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-2000:]
    return json.loads((state / f"result-{test.split('_', 1)[1]}.json").read_text())


def _late_denials(db: Path, run_id: str) -> list[tuple]:
    """The logged decisions of `run_id`'s tool calls that were settled DENY fail_closed (tool, path, cause)."""
    store = SqliteStateStore(db)
    try:
        out = []
        for e in store.iter_events():
            if thaw(e.envelope).get("type") != "policy.decided":
                continue
            pl = thaw(e.payload)
            inp = pl.get("input_redacted") or {}
            act, subj = inp.get("action") or {}, inp.get("subject") or {}
            if subj.get("run_id") == run_id and pl.get("decision") == "DENY" and "fail_closed" in pl.get("reasons", ()):
                out.append((act.get("target"), (act.get("params") or {}).get("path"), pl["reasons"][-1]))
        return out
    finally:
        store.close()


@needs_grader
def test_a_builder_run_retried_before_the_wait_leaves_one_superseded_request_and_the_resume_merges_the_current_one(
        tmp_path):
    state, creds = _state(tmp_path, "owner-test-verifier")
    a = _phase(state, "test_start", SLOW)
    tool, path, run1 = (state / "slowed.txt").read_text().split()
    assert (tool, path) == ("write_file", "server.py")
    # the late decision is the request's ONE logged decision: DENY fail_closed endpoint_timeout (CP27-03), not an ALLOW
    assert ("write_file", "server.py", "endpoint_timeout") in _late_denials(state / "trial.db", run1)
    assert a["outcome"] == "AWAITING_HUMAN" and not a["errors"] and a["merges"] == 0, a
    impl = [t for t, v in a["tasks"].items() if v[1] == "IMPLEMENTATION"]
    # at least the injected retry of the same task (T13/T14); a loaded host may time out another builder decision,
    # which is the same correct path once more (FR-SM-04: at most 3 attempts)
    assert len(impl) == 1 and 1 <= a["tasks"][impl[0]][2] <= 2, a["tasks"]
    # before the wait: every earlier request is closed SUPERSEDED by the later candidate; the last one waits for review
    n = len(a["merge_requests"])
    assert n == a["tasks"][impl[0]][2] + 1, a["merge_request_records"]
    assert a["merge_requests"] == ["SUPERSEDED"] * (n - 1) + ["AWAITING_VERIFICATION"], a["merge_request_records"]
    first, second = a["merge_request_records"][0], a["merge_request_records"][-1]
    assert first["task"] == second["task"] == impl[0] and a["candidates"][impl[0]] == second["requested_commit"]
    assert first["requested_commit"] != second["requested_commit"]
    assert any("current candidate is " in x and f"not the requested commit {first['requested_commit'][:12]}" in x
               for x in first["refusal"]), first
    assert _sign_open_packets(state, creds["owner-test-verifier"])
    b = _phase(state, "test_resume")
    assert b["outcome"] == "DONE" and not b["errors"] and not b["completion"], b
    # what CI saw: the exact-list assertion the CP19-01 test had (["MERGED"]) does not hold in this correct trial
    assert b["merge_requests"] == ["SUPERSEDED"] * (n - 1) + ["MERGED"], b["merge_request_records"]
    assert not merge_invariant_problems(a, b), merge_invariant_problems(a, b)
    assert b["merged_commits"] == [second["requested_commit"]] and b["baselines"] >= 1, b
    assert b["runs"] == a["runs"] and b["tasks"] == a["tasks"], "no agent ran again after the decision"


# ---------------------------------------------------------------- the invariant itself rejects what must not happen
MR1 = {"id": "art_1", "status": "SUPERSEDED", "task": "tsk_1", "requested_commit": "a" * 40,
       "refusal": [f"task tsk_1's current candidate is {'b' * 12}, not the requested commit {'a' * 12}"]}
MR2 = {"id": "art_2", "status": "MERGED", "task": "tsk_1", "requested_commit": "b" * 40, "refusal": []}
# the other natural path (seen on this host): run 1's install.sh write was late, so the merge tree's INSTALL failed
REFUSED = {"id": "art_0", "status": "REFUSED", "task": "tsk_0", "requested_commit": "c" * 40,
           "refusal": ["FR-VR-37/K04: merge-tree session pvs-1 is FAIL; open defects []"]}


def _counts(*recs, merged=None, cand="b" * 40, returns=("art_0",), tasks=None):
    m = [r for r in recs if r["status"] == "MERGED"]
    return {"merge_request_records": [dict(r) for r in recs], "candidates": {"tsk_1": cand, "tsk_0": "c" * 40},
            "merges": len(m), "integration_returns": list(returns),
            "tasks": tasks or {"tsk_1": ["SUCCEEDED", "IMPLEMENTATION", 1],
                               "tsk_0": ["INVALIDATED", "IMPLEMENTATION", 0]},
            "merged_commits": [r["requested_commit"] for r in m] if merged is None else merged}


def test_the_merge_invariant_holds_for_a_replaced_candidate_and_the_merged_current_one():
    waiting = dict(MR2, status="AWAITING_VERIFICATION")
    assert merge_invariant_problems(_counts(MR1, waiting), _counts(MR1, MR2)) == []
    assert merge_invariant_problems(_counts(waiting), _counts(MR2)) == []
    assert merge_invariant_problems(_counts(REFUSED, MR1, waiting), _counts(REFUSED, MR1, MR2)) == []


@pytest.mark.parametrize("case", ["made after the decision", "merged a stale candidate", "superseded without reason",
                                  "superseded but still current", "two merged", "intent of another commit",
                                  "nothing merged", "refused after the decision", "refused without a return",
                                  "refused task not returned to planning", "refused without reasons", "still waiting",
                                  "merged task not succeeded"])
def test_the_merge_invariant_rejects(case):
    waiting = dict(MR2, status="AWAITING_VERIFICATION")
    a, b = _counts(REFUSED, MR1, waiting), _counts(REFUSED, MR1, MR2)
    if case == "made after the decision":            # a new request after the decision: an agent ran again
        a = _counts(REFUSED, waiting)
    elif case == "merged a stale candidate":
        b = _counts(REFUSED, MR1, MR2, cand="d" * 40)
    elif case == "superseded without reason":
        b = _counts(REFUSED, dict(MR1, refusal=["superseded"]), MR2)
    elif case == "superseded but still current":
        b = _counts(REFUSED, dict(MR1, requested_commit="b" * 40), MR2)
    elif case == "two merged":
        b = _counts(REFUSED, dict(MR1, status="MERGED"), MR2)
    elif case == "intent of another commit":
        b = _counts(REFUSED, MR1, MR2, merged=["a" * 40])
    elif case == "nothing merged":
        b = _counts(REFUSED, MR1, waiting)
    elif case == "refused after the decision":       # a refusal after the decision needs a new plan and run
        a = _counts(dict(REFUSED, status="AWAITING_VERIFICATION"), MR1, waiting)
    elif case == "refused without a return":
        b = _counts(REFUSED, MR1, MR2, returns=())
    elif case == "refused task not returned to planning":
        b = _counts(REFUSED, MR1, MR2, tasks={"tsk_1": ["SUCCEEDED", "IMPLEMENTATION", 1],
                                              "tsk_0": ["SUCCEEDED", "IMPLEMENTATION", 0]})
    elif case == "refused without reasons":
        b = _counts(dict(REFUSED, refusal=[]), MR1, MR2)
    elif case == "still waiting":
        b = _counts(REFUSED, dict(MR1, status="AWAITING_VERIFICATION"), MR2)
    elif case == "merged task not succeeded":
        b = _counts(REFUSED, MR1, MR2, tasks={"tsk_1": ["VERIFYING", "IMPLEMENTATION", 1],
                                              "tsk_0": ["INVALIDATED", "IMPLEMENTATION", 0]})
    assert merge_invariant_problems(a, b), case
