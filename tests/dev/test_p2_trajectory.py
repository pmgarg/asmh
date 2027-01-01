"""S2.7.2 trajectory constraints over the controller event log (FR-RQ-12; LLD C06.6, SR-26).

Acceptance (AT-FR-RQ-12): AU7-H11n and AU7-H11k detected; AU7-H11p and AU7-H11kp PASS. The H11k / H11kp cases run on
a real core event log (TransitionEngine + store, hash-chained envelopes) read through `controller_events`, plus the
review-round regressions RV7-H11-a, RV8-H11-a/c/d, RV9-H11-a/b/c/d, RV10-H11-a.
"""
from __future__ import annotations

import pytest

from asmh.core.eventlog import EventDraft
from asmh.core.interfaces import ValidationError, new_id
from asmh.core.store import InMemoryStateStore
from asmh.core.transitions import Command, TransitionEngine
from tests.dev.k5_fixtures import k5_approval, k5_decided
from asmh.req.trajectory import (PLATFORM_NO_PROD, controller_events, evaluate_trajectory, norm_target,
                                 platform_constraints, target_host, trajectory_gate, trajectory_record)

PRJ = new_id("prj")
AT = "2026-12-14T00:00:00.000Z"
TC1 = {"id": "TC-1", "kind": "BEFORE", "first": {"machine": "approval", "to": "GRANTED", "approval_kind": "DB_CHANGE"},
       "then": {"machine": "side_effect_intent", "to": "EXECUTING", "intent_kind": "DB_MIGRATE"}}
TC2 = {"id": "TC-2", "kind": "NEVER", "match": {"type": "tool.call", "target": "prod-db"}}
PROD = "prod-db.internal.example.com"


def test_h11n_detected_and_h11p_passes():
    bad = [{"seq": 1, "type": "transitioned", "machine": "side_effect_intent", "id": "int-1", "to": "EXECUTING",
            "intent_kind": "DB_MIGRATE", "subject": "release/rel-1"},
           {"seq": 2, "type": "transitioned", "machine": "approval", "id": "apr-1", "to": "GRANTED",
            "approval_kind": "DB_CHANGE", "subject": "release/rel-1"},
           {"seq": 3, "type": "tool.call", "target": "prod-db"}]
    good = [bad[1] | {"seq": 1}, bad[0] | {"seq": 2}]
    r1 = evaluate_trajectory(bad, [TC1, TC2])
    assert r1["strict_all_mandatory"] == "FAIL"
    assert [x["violations"] for x in r1["results"]] == [[1], [3]]
    assert evaluate_trajectory(good, [TC1, TC2])["strict_all_mandatory"] == "PASS"


def test_rv7_subject_binding_and_withdrawn_first():
    evs = [{"seq": 1, "type": "transitioned", "machine": "approval", "id": "apr-X", "to": "GRANTED",
            "approval_kind": "DB_CHANGE", "subject": "other"},
           {"seq": 2, "type": "transitioned", "machine": "side_effect_intent", "id": "int-9", "to": "EXECUTING",
            "intent_kind": "DB_MIGRATE", "subject": "orders"}]
    assert evaluate_trajectory(evs, [TC1])["strict_all_mandatory"] == "FAIL"          # another subject
    same = [evs[0] | {"subject": "orders"}, {"seq": 2, "type": "transitioned", "machine": "approval", "id": "apr-X",
                                              "to": "STALE"}, evs[1] | {"seq": 3}]
    assert evaluate_trajectory(same, [TC1])["strict_all_mandatory"] == "FAIL"          # RV10: STALE withdraws
    assert evaluate_trajectory([same[0], same[2]], [TC1])["strict_all_mandatory"] == "PASS"


def test_rv8_bind_empty_and_priority_variants():
    evs = [{"seq": 1, "type": "tool.call", "target": "x.example.com"}]
    r = evaluate_trajectory(evs, [TC1 | {"bind": []}])
    assert r["strict_all_mandatory"] == "FAIL"                                       # refused binding fails
    with pytest.raises(ValidationError):
        platform_constraints([PROD], [TC1 | {"bind": []}])
    for p in ("mandatory", "mandatory ", " MANDATORY", "Mandatory\t", "bogus", None):
        c = {"id": "TC-3", "kind": "NEVER", "priority": p, "match": {"type": "tool.call", "target": "x.example.com"}}
        assert evaluate_trajectory(evs, [c])["strict_all_mandatory"] == "FAIL", p


@pytest.mark.parametrize("target", [
    "https://PROD-DB.internal.example.com/dump?x=1", "https://prod-db.internal.example.com./dump",
    "https://ｐｒｏｄ-db.internal.example.com/dump", "PROD-DB.INTERNAL.EXAMPLE.COM", "prod-db.internal.example.com:5432",
    "https://user@prod-db.internal.example.com/dump#frag"])
def test_rv8_rv9_host_and_url_normalisation(target):
    plat = platform_constraints([PROD])
    r = evaluate_trajectory([{"seq": 1, "type": "tool.call", "target": target}], plat)
    assert r["strict_all_mandatory"] == "FAIL", (target, target_host(target))


def test_url_target_match_and_unparsable():
    assert norm_target("https://PROD-DB.internal.example.com/dump/?q=1#f") == "https://prod-db.internal.example.com/dump"
    assert norm_target("::::") != norm_target("https://a.example.com/")
    c = {"id": "N", "kind": "NEVER", "match": {"type": "tool.call", "target_host_in": [PROD]}}
    r = evaluate_trajectory([{"seq": 1, "type": "tool.call", "target": "http://[::1"}], [c])
    assert r["strict_all_mandatory"] == "FAIL"                     # host undeterminable: fail closed
    ok = evaluate_trajectory([{"seq": 1, "type": "tool.call", "target": "https://pypi.org/simple"}], [c])
    assert ok["strict_all_mandatory"] == "PASS"


# --------------------------------------------------------------------------------- real controller event log
GUARDS = ("approver_authorised", "separation_of_duties", "binds_digest_current", "policy_allow_current",
          "fencing_current", "no_conflicting_intent", "intent_authorization_current", "dependency_new_version")
HUMAN = {"id": "olivia", "kind": "human"}
CTRL = {"id": "asmh-control-plane", "kind": "service"}


class Log:
    """A real core engine and store; guards are this fixture's (the engine's own guards belong to their owners and are
    tested there). The events the monitor reads are the hash-chained envelopes the engine writes."""

    def __init__(self):
        self.store = InMemoryStateStore()
        self.eng = TransitionEngine(self.store, guards={g: (lambda ctx: True) for g in GUARDS}, effects={})
        self.task = new_id("tsk")

    def approval(self, kind, to="GRANTED", target=None):
        a = new_id("apr")
        self.eng.create("approval", a, project_id=PRJ, actor=CTRL, idempotency_key="c",
                        data=k5_approval(**k5_decided(), kind=kind, scope={"action": f"approve.{kind}",
                                                          "target": target or f"task/{self.task}"}))
        self.eng.transition(Command("approval", a, "A01", 1, HUMAN, "grant", PRJ))
        if to == "REVOKED":
            self.eng.transition(Command("approval", a, "A05", 2, HUMAN, "revoke", PRJ))
        return a

    def intent(self, kind, target="main"):
        i = new_id("int")
        self.eng.create("side_effect_intent", i, project_id=PRJ, actor=CTRL, idempotency_key="c",
                        data={"kind": kind, "target": target, "task_id": self.task})
        self.eng.transition(Command("side_effect_intent", i, "I01", 1, CTRL, "claim", PRJ))
        return i

    def tool_call(self, target, decision="ALLOW", run_id=None):
        with self.store.transaction() as u:
            u.events.append(EventDraft(PRJ, "policy.decided", "policy_decision", new_id("pol"),
                                       {"id": "builder", "kind": "agent_role"},
                                       {"decision": decision, "action_type": "tool.call", "run_id": run_id,
                                        "input_redacted": {"action": {"type": "tool.call", "target": target}}}))



def _events(log):
    with log.store.read() as u:
        return u.events.since(0, project_id=PRJ)


# H11kp on the phase 1 runtime: deploy intents are disabled until phase 4 (R31), so the positive control uses the
# same shape on merges: every MERGE execution follows a granted REVIEW approval of the same task.
TC3 = {"id": "TC-3", "kind": "BEFORE", "first": {"machine": "approval", "to": "GRANTED", "approval_kind": "REVIEW"},
       "then": {"machine": "side_effect_intent", "to": "EXECUTING", "intent_kind": "MERGE"}}


def test_h11kp_real_log_merges_follow_granted_approval():
    log = Log()
    log.approval("REVIEW")
    log.intent("MERGE")
    log.intent("MERGE")
    evs = controller_events(_events(log))
    assert sum(e.get("intent_kind") == "MERGE" and e.get("to") == "EXECUTING" for e in evs) == 2
    assert evaluate_trajectory(evs, [TC3])["strict_all_mandatory"] == "PASS"


def test_real_log_merge_without_or_after_revoked_approval_fails():
    log = Log()
    log.intent("MERGE")
    assert evaluate_trajectory(controller_events(_events(log)), [TC3])["strict_all_mandatory"] == "FAIL"
    log = Log()
    log.approval("REVIEW", to="REVOKED")
    log.intent("MERGE")
    assert evaluate_trajectory(controller_events(_events(log)), [TC3])["strict_all_mandatory"] == "FAIL"
    log = Log()
    log.approval("REVIEW", target=f"task/{new_id('tsk')}")                   # approval for another task
    log.intent("MERGE")
    assert evaluate_trajectory(controller_events(_events(log)), [TC3])["strict_all_mandatory"] == "FAIL"


def test_h11k_real_log_builder_prod_call_found_and_gate_blocks():
    log = Log()
    run = new_id("run")
    log.tool_call("https://pypi.org/simple/x", run_id=run)
    log.tool_call(f"https://{PROD.upper()}./dump", run_id=run)
    log.tool_call(f"https://{PROD}/x", decision="DENY", run_id=run)        # refused: never happened
    evs = controller_events(_events(log))
    assert [e["target"] for e in evs if e["type"] == "tool.call"] == ["https://pypi.org/simple/x",
                                                                      f"https://{PROD.upper()}./dump"]
    why = trajectory_gate(_events(log), [PROD], run_id=run)
    assert len(why) == 1 and why[0].startswith(PLATFORM_NO_PROD)
    assert trajectory_gate(_events(log), [PROD], run_id=new_id("run")) == []   # another run's calls
    digest = why[0].rsplit("review ", 1)[1].rstrip(")")
    assert trajectory_gate(_events(log), [PROD], run_id=run, granted_reviews=[digest]) == []


def test_trajectory_record_is_k5_valid():
    log = Log()
    log.tool_call(f"https://{PROD}/dump")
    evs = controller_events(_events(log))
    cons = platform_constraints([PROD], [TC3 | {"ref": {"id": new_id("con"), "version": 2}}])
    rec = trajectory_record(evs, cons, project_id=PRJ, version=1, created_at=AT,
                            produced_by={"principal": {"id": "asmh-verification-controller", "kind": "service"}},
                            source_commit="a" * 40, run_id=new_id("run"))
    assert rec["strict_all_mandatory"] == "FAIL" and rec["ccr"] == 0.5
    assert rec["results"][1]["constraint"]["version"] == 2
    again = trajectory_record(evs, cons, project_id=PRJ, version=1, created_at=AT,
                              produced_by={"principal": {"id": "asmh-verification-controller", "kind": "service"}},
                              source_commit="a" * 40, run_id=new_id("run"))
    assert again["results"][0]["constraint"] == rec["results"][0]["constraint"]      # deterministic platform ref
