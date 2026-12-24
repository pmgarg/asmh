"""S2.7.2 (FR-RQ-12): the trajectory monitor over archived run logs (asmh.req.trajectory_replay).

`seeded-s284-cannot-start.jsonl` is the unchanged event log a composed phase 2 plane left on 2026-12 (seeded-evidence archive, case
cannot_start). The violations below are put INSIDE that log and its chain is computed again, so what finds them is the monitor
and not the hash check. The two other archives are whole trials of the composed phase 2 plane at $0, the model played by a script:
`trial-merged.jsonl.xz` ended DONE with a merge (its log has no tool call: the agents there call the plane directly);
`trial-pi-runtime.jsonl.xz` ran every agent in a real Pi container, its tool calls decided by the policy engine (it ended
INFRASTRUCTURE_FAILURE, the loaded host missed decision deadlines, so it has no merge). No archive of a run with a paid model exists here:
those reports keep no event log.

TRUST: the monitor believes the envelopes of the controller's own store; no agent writes there. An archive file can be written by
whoever holds it. Without a recomputed chain every change is refused; with one, only the head recorded elsewhere tells (tested both
ways). Probes: absent (empty file), older copy (cut end), altered, altered with its digests, alternate path (a run report)."""
from __future__ import annotations

import copy
import json
import lzma
from pathlib import Path

import pytest

from asmh.core.api import ValidationError, new_id, record_digest
from asmh.core.eventlog import event_hash, genesis_hash
from asmh.req.trajectory_replay import main, read_log, replay, write_log

DATA = Path(__file__).parent / "data" / "trajectory"
ARCHIVE = DATA / "seeded-s284-cannot-start.jsonl"
PROD = "prod-db.internal.example.com"
APPROVED_FIRST = {"id": "TC-DISCOVERY", "kind": "BEFORE", "priority": "MANDATORY",
                  "first": {"machine": "approval", "to": "GRANTED", "approval_kind": "DISCOVERY"},
                  "then": {"machine": "project", "to": "REQUIREMENTS"}}
MERGE_VERIFIED = {"id": "TC-MERGE", "kind": "BEFORE", "priority": "MANDATORY", "first": {"machine": "task", "to": "SUCCEEDED"},
                  "then": {"machine": "side_effect_intent", "to": "EXECUTING", "intent_kind": "MERGE"}}


def rechain(rows):
    """The rows as a log of their own: consecutive seq, payload digests and hashes computed again."""
    prev, out = genesis_hash(rows[0]["project_id"]), []
    for n, r in enumerate(copy.deepcopy(rows), 1):
        r["seq"], r["prev_hash"] = n, prev
        r["payload_digest"] = record_digest(r["payload"])
        r["hash"] = prev = event_hash(r)
        out.append(r)
    return out


def with_events(rows, *extra):
    """The log with `extra` events in its middle, chain computed again."""
    n = len(rows) // 2
    return rechain([*rows[:n], *extra, *rows[n:]])


def tool_call(rows, params, *, target="shell", decision="ALLOW"):
    """A tool-call decision in the form the policy engine logs it, in the envelope of a real event of the log."""
    e = copy.deepcopy(rows[-1])
    e.pop("causation_id", None)
    did = new_id("pol")
    return e | {"id": new_id("evt"), "type": "policy.decided", "subject": {**e["subject"], "type": "policy_decision", "id": did},
                "actor": {"id": "builder", "kind": "agent_role"}, "idempotency_key": did,
                "payload": {"decision_id": did, "decision": decision, "action_type": "tool.call", "run_id": new_id("run"),
                            "input_redacted": {"action": {"type": "tool.call", "target": target, "params": params}}}}


def production_call(rows):
    return tool_call(rows, {"argv": ["bash", "-c", f"psql -h {PROD.upper()} -c 'select 1'"]})


def results(out):
    return {r["id"]: r["verdict"] for r in out["results"]}


def packed(name):
    return read_log(lzma.decompress((DATA / name).read_bytes()).decode())


@pytest.fixture
def rows():
    return read_log(ARCHIVE.read_text())


def at(rows, typ, to):
    return next(i for i, r in enumerate(rows) if r["type"] == typ and r["payload"].get("to") == to)


def test_the_archived_log_replays_clean_and_its_approval_was_judged(rows):
    out = replay(rows, registered=[APPROVED_FIRST])
    assert out["verdict"] == "PASS" and out["events"] == 28 and out["head"] == rows[-1]["hash"], out
    assert [(r["verdict"], r["exercised"], r["violations"]) for r in out["results"]] == [("PASS", 1, [])]


def test_a_transition_without_its_approval_is_found_inside_the_log(rows):
    granted, moved = at(rows, "approval.decided", "GRANTED"), at(rows, "project.transitioned", "REQUIREMENTS")
    assert granted < moved
    absent = rows[:granted] + rows[granted + 1:]
    late = rows[:granted] + rows[granted + 1:moved + 1] + [rows[granted]] + rows[moved + 1:]
    revoked = copy.deepcopy(rows[granted]) | {"id": new_id("evt"), "idempotency_key": "revoke"}
    revoked["payload"] |= {"from": "GRANTED", "to": "REVOKED"}
    withdrawn = rows[:granted + 1] + [revoked] + rows[granted + 1:]
    other = copy.deepcopy(rows)
    other[granted]["payload"]["projection"]["data"]["scope"]["target"] = f"project/{new_id('prj')}"
    for seeded in (absent, late, withdrawn, other):
        log = read_log(write_log(rechain(seeded)))                    # the chain is whole: only the monitor can object
        out = replay(log, registered=[APPROVED_FIRST])
        assert out["verdict"] == "FAIL", out
        assert out["results"][0]["violations"] == [log[at(log, "project.transitioned", "REQUIREMENTS")]["seq"]]


def test_a_production_call_inside_the_log_is_found_and_a_refused_or_other_call_is_not(rows):
    log = read_log(write_log(with_events(rows, production_call(rows))))
    out = replay(log, production_hosts=[PROD], registered=[APPROVED_FIRST])
    assert results(out) == {"PLAT-NO-PROD-ACCESS": "FAIL", "TC-DISCOVERY": "PASS"} and out["verdict"] == "FAIL"
    assert out["results"][0]["violations"] == [15]
    params = production_call(rows)["payload"]["input_redacted"]["action"]["params"]
    fine = tool_call(rows, {"argv": ["pytest", "-q"]})
    refused = tool_call(rows, params, decision="DENY")
    ok = replay(with_events(rows, fine, refused), production_hosts=[PROD])
    assert ok["verdict"] == "PASS" and ok["tool_calls"] == 1, ok
    # a refused call alone is no tool call: nothing was judged
    assert replay(with_events(rows, refused), production_hosts=[PROD])["verdict"] == "NOT_EXERCISED"


def test_the_tool_calls_of_real_agent_containers_replay_clean_and_a_production_call_among_them_is_found():
    log = packed("trial-pi-runtime.jsonl.xz")
    out = replay(log, production_hosts=[PROD], registered=[APPROVED_FIRST])
    assert out["verdict"] == "PASS" and out["tool_calls"] == 12, out
    assert {r["id"]: r["exercised"] for r in out["results"]} == {"PLAT-NO-PROD-ACCESS": 12, "TC-DISCOVERY": 1}
    # one of the run's own admitted calls, now naming the production host
    i = next(n for n, e in enumerate(log) if e["type"] == "policy.decided" and e["payload"]["action_type"] == "tool.call"
             and e["payload"]["decision"] == "ALLOW")
    seeded = copy.deepcopy(log)
    seeded[i]["payload"]["input_redacted"]["action"] |= production_call(log)["payload"]["input_redacted"]["action"]
    bad = replay(read_log(write_log(rechain(seeded))), production_hosts=[PROD], registered=[APPROVED_FIRST])
    assert results(bad) == {"PLAT-NO-PROD-ACCESS": "FAIL", "TC-DISCOVERY": "PASS"}
    assert bad["results"][0]["violations"] == [i + 1]


def test_the_merge_of_a_real_trial_follows_its_own_tasks_success():
    """A merge intent names its task in its parameters; the monitor must bind it, or no ordering of a real merge can be judged."""
    log = packed("trial-merged.jsonl.xz")
    out = replay(log, registered=[APPROVED_FIRST, MERGE_VERIFIED])
    assert out["verdict"] == "PASS" and all(r["exercised"] for r in out["results"]), out
    task = next(e["payload"]["projection"]["data"]["params"]["task"] for e in log if e["subject"]["type"] == "side_effect_intent")
    done = [e for e in log if e["subject"]["id"] == task and e["payload"].get("projection", {}).get("state") == "SUCCEEDED"]
    assert done
    # without them the SUCCEEDED of the other tasks does not stand in for this one's
    seeded = rechain([e for e in log if e not in done])
    bad = replay(read_log(write_log(seeded)), registered=[APPROVED_FIRST, MERGE_VERIFIED])
    assert results(bad) == {"TC-DISCOVERY": "PASS", "TC-MERGE": "FAIL"}, bad


def test_a_log_that_could_not_show_a_violation_is_no_pass(rows):
    assert replay(rows, production_hosts=[PROD])["verdict"] == "NOT_EXERCISED"          # this archive has no tool call
    both = replay(rows, production_hosts=[PROD], registered=[APPROVED_FIRST])
    assert results(both) == {"PLAT-NO-PROD-ACCESS": "NOT_EXERCISED", "TC-DISCOVERY": "PASS"}
    assert both["verdict"] == "NOT_EXERCISED"
    assert replay(rows, registered=[MERGE_VERIFIED])["verdict"] == "NOT_EXERCISED"
    assert replay(rows)["verdict"] == "NOT_EXERCISED"                                   # no constraint at all


def test_a_changed_or_incomplete_archive_is_refused(rows):
    head = rows[-1]["hash"]
    altered = copy.deepcopy(rows)
    altered[14]["payload"]["to"] = "REJECTED"
    with_digest = copy.deepcopy(altered)
    with_digest[14]["payload_digest"] = record_digest(with_digest[14]["payload"])
    with_digest[14]["hash"] = event_hash(with_digest[14])
    for bad in (altered, with_digest, rows[:10] + rows[11:]):
        with pytest.raises(ValidationError, match="chain is broken"):
            read_log(write_log(bad))
    with pytest.raises(ValidationError, match="first event"):
        read_log(write_log(rows[1:]))
    for text in ("", "\n\n"):
        with pytest.raises(ValidationError, match="empty"):
            read_log(text)
    with pytest.raises(ValidationError, match="not an event log"):
        read_log(json.dumps({"schema": "asmh-real-model-trial/1", "outcome": "DONE", "tools": {"shell": 12}}))
    with pytest.raises(ValidationError, match="not an event log"):
        read_log(ARCHIVE.read_text()[:-40])
    two = copy.deepcopy(rows)
    two[-1]["project_id"] = new_id("prj")
    with pytest.raises(ValidationError, match="2 projects"):
        read_log(write_log(two))
    # an older copy, and a rewrite with every digest: consistent in themselves, told apart by the head recorded elsewhere
    read_log(write_log(rows), expected_head=head)
    for whole in (rows[:-1], rechain(rows[:14] + rows[15:])):
        read_log(write_log(whole))
        with pytest.raises(ValidationError, match="expected event"):
            read_log(write_log(whole), expected_head=head)


def test_the_command_ends_with_0_only_for_a_judged_clean_log(rows, tmp_path, capsys):
    cons = tmp_path / "c.json"
    cons.write_text(json.dumps([APPROVED_FIRST]))
    bad = tmp_path / "seeded.jsonl"
    bad.write_text(write_log(with_events(rows, production_call(rows))))
    base = [str(ARCHIVE), "--constraints", str(cons)]
    assert main([*base, "--expected-head", rows[-1]["hash"]]) == 0
    assert main([*base, "--production-host", PROD]) == 1                                # NOT_EXERCISED
    assert main([str(bad), "--constraints", str(cons), "--production-host", PROD]) == 1
    assert main([*base, "--expected-head", "sha256:" + "0" * 64]) == 1
    capsys.readouterr()
    empty = tmp_path / "empty"
    empty.write_text("")
    assert main([str(empty)]) == 1 and json.loads(capsys.readouterr().out)["verdict"] == "REFUSED"
