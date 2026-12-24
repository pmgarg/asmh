"""Checkpoint 30 review 3.1: a scripted trial must not take another path because one permission decision missed its
250 ms bound. The scripted agent re-issues a tool call the PLATFORM refused fail-closed (CR-0033: such a DENY may be
retried and is counted apart), at most TRANSIENT_RETRIES times, and treats every other refusal as final.
Seen in checkpoint 30: CI 51528647859 attempt 1 (the DAG scenario's write was denied fail-closed, C's regression never
happened, process 1 ended DONE) and KVM eval-trial 51557386591 attempt 2 (a test author's proposal never reached the
controller, the run was refused completion twice and failed)."""
from __future__ import annotations

import pytest

from asmh.adapters.scripted_agent import TRANSIENT_RETRIES, ScriptedAgent, _issued

ACTS = [("write", "a.py", "A = 1\n"), ("protected_test.submit", "artifact", {"test": {"id": "t1"}}), ("text", "ok")]
TRANSIENT = ["[asmh: policy DENY: NO_DECISION_FAIL_CLOSED]", "[asmh: policy DENY: PDP_TIMEOUT]",
             "[asmh: policy DENY: fail_closed, decision_deadline]", "[asmh: policy DENY: fail_closed, endpoint_timeout]",
             "[asmh: policy DENY: fail_closed, pdp_error:TimeoutError]", "[asmh: policy DENY: INVALID_DECISION_FAIL_CLOSED]"]
FINAL = ["[asmh: policy DENY: path_outside_workspace]", "[asmh: policy DENY: fail_closed, no_verified_bundle]",
         '{"status": "REJECTED", "errors": ["schema"]}', "[asmh: policy DENY: fail_closed]"]


def turn(issued, results):
    return ScriptedAgent._turn(ACTS, issued, results)


@pytest.mark.parametrize("refusal", TRANSIENT)
def test_a_platform_refusal_re_issues_the_same_call(refusal):
    t = turn(["toolu_s0"], {"toolu_s0": refusal})
    assert t["tools"][0]["id"] == "toolu_s0r1" and t["tools"][0]["name"] == "write"
    assert t["tools"][0]["input"] == {"path": "a.py", "content": "A = 1\n"}


@pytest.mark.parametrize("refusal", FINAL)
def test_any_other_refusal_is_final_for_the_plan(refusal):
    t = turn(["toolu_s0"], {"toolu_s0": refusal})
    assert t["tools"][0]["id"] == "toolu_s1" and t["tools"][0]["name"] == "propose"


def test_a_proposal_refused_by_the_platform_is_proposed_again_then_the_plan_goes_on():
    ids, res = ["toolu_s0", "toolu_s1"], {"toolu_s0": '{"ok": true}', "toolu_s1": TRANSIENT[0]}
    t = turn(ids, res)
    assert t["tools"][0]["id"] == "toolu_s1r1" and t["tools"][0]["input"]["kind"] == "protected_test.submit"
    res["toolu_s1r1"] = '{"status": "ACCEPTED", "proposal_id": "prp_1"}'
    assert turn(ids + ["toolu_s1r1"], res) == {"text": "ok"}


def test_retries_are_bounded_then_the_plan_moves_on():
    ids, res = ["toolu_s0"], {"toolu_s0": TRANSIENT[0]}
    for k in range(1, TRANSIENT_RETRIES + 1):
        t = turn(ids, res)
        assert t["tools"][0]["id"] == f"toolu_s0r{k}"
        ids.append(f"toolu_s0r{k}")
        res[f"toolu_s0r{k}"] = TRANSIENT[0]
    assert turn(ids, res)["tools"][0]["id"] == "toolu_s1"          # 1 + TRANSIENT_RETRIES calls, never more


def test_expansions_read_the_latest_result_of_a_re_issued_call():
    acts = [("shell", "git rev-parse HEAD"), ("text", "{{shell}}")]
    sha = "a" * 40
    out = ScriptedAgent._turn(acts, ["toolu_s0", "toolu_s0r1"],
                              {"toolu_s0": TRANSIENT[2], "toolu_s0r1": f"{sha}\n[exit code: 0]"})
    assert out == {"text": sha}


def test_the_ids_come_from_the_request_s_assistant_messages_in_order():
    req = {"messages": [{"role": "user", "content": "for one IMPLEMENTATION task (tsk_1)"},
                        {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_s0", "name": "write"}]},
                        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_s0",
                                                      "content": TRANSIENT[0]}]},
                        {"role": "assistant", "content": [{"type": "text", "text": "x"},
                                                          {"type": "tool_use", "id": "toolu_s0r1", "name": "write"}]}]}
    assert _issued(req) == ["toolu_s0", "toolu_s0r1"]


def test_a_re_issued_call_never_reaches_the_loop_monitor_s_warning():
    from asmh.context.loop import WARN_AT
    assert 1 + TRANSIENT_RETRIES < WARN_AT          # the call and its re-issues are identical calls in the window
