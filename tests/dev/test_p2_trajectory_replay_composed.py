"""S2.7.2 (FR-RQ-12): the event log of a composed phase 2 trial on the REAL agent runtime, archived and replayed.

Every agent task runs in a real Pi container; each tool call is decided and logged by the policy engine before it is answered. Only the
model behind the gateway is a script (no model is called or paid). The log is what the controller's store holds, written with
`write_log`: the replay must judge its tool calls and its ordering (EXERCISED, not vacuous), agree with the live store, and find a
production call put among them. How the trial ENDS is not asserted: that is test_trial_runtime.py's and test_at_eval_suite.py's claim, and
the policy engine's 250 ms decision deadline ends a trial early on a loaded host; a log of such a run is a log all the same. TRUST: the events are the controller's; an agent cannot write one. See test_p2_trajectory_replay.py
for the replays of the stored archives and the tampering probes."""
from __future__ import annotations

import os
from pathlib import Path

from asmh.core.api import InMemoryStateStore
from asmh.req.trajectory import controller_events, evaluate_trajectory, platform_constraints
from asmh.req.trajectory_replay import read_log, replay, write_log
from tests.dev import test_integration_flow as F
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (fixtures)
from tests.dev.test_integration_flow import evidence  # noqa: F401 (fixture)
from tests.dev.test_p2_trajectory_replay import APPROVED_FIRST, PROD, production_call, results, with_events
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)
from tests.dev.test_verify_service import needs_grader


@needs_grader
def test_the_log_of_a_trial_on_the_real_runtime_replays_clean_and_a_seeded_production_call_is_found(
        evidence, base_registry, tmp_path, pi_image):  # noqa: F811
    p, _rec, _op, _rt = F.trial(InMemoryStateStore(), evidence=evidence, rounds=400, work=tmp_path / "w", merges=True,
                               policy_registry=base_registry, pi=True)
    with p.store.read() as u:
        stored = list(u.events.since(0, project_id=p.prj))
    text = write_log(stored)
    if keep := os.environ.get("ASMH_KEEP_EVENT_LOG"):
        Path(keep).write_text(text)
    rows = read_log(text, expected_head=stored[-1].hash)
    out = replay(rows, production_hosts=[PROD], registered=[APPROVED_FIRST])
    assert out["verdict"] == "PASS" and out["tool_calls"] > 0 and out["events"] == len(stored), out
    # the archive says what the store says
    cons = platform_constraints([PROD], [APPROVED_FIRST])
    live = evaluate_trajectory(controller_events(stored), cons)["results"]
    assert [(r["id"], r["violations"]) for r in out["results"]] == [(r["id"], r["violations"]) for r in live]

    seeded = with_events(rows, production_call(rows))
    bad = replay(read_log(write_log(seeded)), production_hosts=[PROD], registered=[APPROVED_FIRST])
    assert bad["verdict"] == "FAIL" and results(bad)["PLAT-NO-PROD-ACCESS"] == "FAIL", bad
