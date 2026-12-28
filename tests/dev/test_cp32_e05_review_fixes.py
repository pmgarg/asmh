"""Cold review CP31 of the phase 1 exit gate E05 (tests/dev/e05_sdlc.py): the checks E05 runs, each on its own and on
inputs where the old E05 code passed what it must refuse.

* F2: every process of E05 asserts which CheckpointControlPlane stand-ins it used (the PiTrial composition: none) and
  the report names every stand-in and test port of the harness plane (MergePolicy, the constant policy digest,
  qa_register, the synthetic evidence keys, the trial ports E05 does not compose);
* F4: the brownfield DAG is a diamond (bf-a; bf-b(a); bf-c(a); bf-d(b, c)) with the regression in bf-b only, and bf-d's
  start baseline must hold both of its dependencies' merges;
* F5: zero charge reconciles every run's usage records against the budget ledger (reconcile_run, usage_records_of):
  a settled call without its usage record, or any provider reservation claim, is a problem;
* F6: a replay of the sealed archive refuses one altered byte, and a replaced policy digest whether or not the archive
  is re-sealed; the archive summary names the harness's code commit and tree;
* F12: platform fail-closed DENYs are counted per run from the policy log;
* F13: the dependency reader fails on a git error (never "no dependency"), so no_dependency_downgrade is not vacuous.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.dev import e05_sdlc as E
from tests.dev import test_integration_flow as IF
from tests.dev.test_task_run_machines import store  # noqa: F401 (fixture)

ROOT = Path(__file__).resolve().parents[2]


# ------------------------------------------------------------------------------------------------ F2 stand-ins
def test_e05_stand_ins_are_listed_labelled_and_name_every_test_port_of_the_harness_plane():
    names = [s["name"] for s in E.STAND_INS]
    assert len(names) == len(set(names))
    assert all(s.get("label") and s.get("where") and s.get("kind") for s in E.STAND_INS), E.STAND_INS
    # the review's list of test ports on the harness plane, each named in the report
    for port in ("MergePolicy", "constant policy digest", "qa_register", "synthetic evidence keys",
                 "ScriptedAgent", "TrialRequirementReviewer", "TrialSourceReviewer", "dev_qa_register",
                 "scripted_qa_closes_pending_review_tickets", "owner second request", "synthetic clock",
                 "evaluation operator", "per-test archive seal key", "approved package registry"):
        assert any(port in n for n in names), port
    # the trial ports E05 leaves out are real parameters of the harness trial, and E05 passes none of them
    import inspect
    params = set(inspect.signature(IF.trial).parameters)
    assert set(E.NOT_COMPOSED) == {"log_anchor", "data_protection", "registration", "requirement_review",
                                   "source_review", "test_review"}
    assert set(E.NOT_COMPOSED) <= params


def test_a_process_that_used_an_unlisted_checkpoint_stand_in_fails_its_check():
    E.check_standins(set(), "process 1")                       # the PiTrial composition: no guard is stood in
    with pytest.raises(AssertionError, match="runtime_negotiable"):
        E.check_standins({"runtime_negotiable"}, "process 2")  # NEGATIVE: a C run guard stood in on this process


def test_standins_of_records_what_one_process_used_and_restores_the_others():
    IF.USED_STANDINS.add("earlier-test")
    try:
        with E.standins_of("process 1") as used:
            assert "earlier-test" not in IF.USED_STANDINS       # cleared at the process's start
            IF.USED_STANDINS.add("proposals_settled")
        assert used == {"proposals_settled"}
        assert "earlier-test" in IF.USED_STANDINS
    finally:
        IF.USED_STANDINS.discard("earlier-test")
        IF.USED_STANDINS.discard("proposals_settled")


# ------------------------------------------------------------------------------------------------ F4 the diamond
def test_the_brownfield_dag_is_a_diamond_with_the_regression_in_bf_b_only(monkeypatch):
    dag = dict(E.BF_DAG)
    assert dag == {"bf-a": (), "bf-b": ("bf-a",), "bf-c": ("bf-a",), "bf-d": ("bf-b", "bf-c")}
    assert any(len(deps) >= 2 for deps in dag.values())                          # a node with two parents
    assert [r for r, d in dag.items() if d == ("bf-a",)] == ["bf-b", "bf-c"]     # siblings
    monkeypatch.setattr(E, "start_checkpoints_of", lambda p, tid: [])
    for ref in dag:
        t = SimpleNamespace(entity_id=f"tsk-{ref}", data={"client_ref": ref, "acceptance_criteria_refs": ["C.AC1"]})
        files = {a[1]: a[2] for a in E.e05_build(None, t) if a[0] == "write"}
        assert (files["server.py"] == E.REGRESSED_SERVER) == (ref == "bf-b"), ref
        assert f"{ref.replace('-', '_')}_feature.py" in files


def _bl(seq, ev_seq, commit):
    return {"id": f"bl-{seq}", "sequence": seq, "seq": ev_seq, "commit": commit}


def test_a_join_that_started_before_both_of_its_dependencies_merged_is_a_problem():
    bls = [_bl(0, 1, "c0"), _bl(1, 2, "c1"), _bl(2, 10, "ca"), _bl(3, 20, "cc"), _bl(4, 30, "cb"), _bl(5, 40, "cd")]
    merged = {"bf-a": 2, "bf-c": 3, "bf-b": 4, "bf-d": 5}

    def start(bl, lease):
        return {"verified_baseline": {"id": bl["id"]}, "head": bl["commit"], "lease_seq": lease}
    good = {"bf-a": start(bls[1], 5), "bf-b": start(bls[2], 11), "bf-c": start(bls[2], 12), "bf-d": start(bls[4], 31)}
    assert E.diamond_start_problems(good, bls, merged, green_id="bl-1") == []
    # NEGATIVE (the old chain): the join started on one dependency's merge only
    chain = dict(good, **{"bf-d": start(bls[3], 21)})
    assert any("bf-d" in x and "bf-b" in x for x in E.diamond_start_problems(chain, bls, merged, green_id="bl-1"))
    # NEGATIVE: a sibling started before bf-a's merge
    early = dict(good, **{"bf-c": start(bls[1], 6)})
    assert any("bf-c" in x for x in E.diamond_start_problems(early, bls, merged, green_id="bl-1"))
    # NEGATIVE: leased before its baseline was recorded
    racing = dict(good, **{"bf-d": start(bls[4], 29)})
    assert any("bf-d" in x for x in E.diamond_start_problems(racing, bls, merged, green_id="bl-1"))


# ------------------------------------------------------------------------------------------------ F13 the reader
def _git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True).stdout.strip()


def _repo(tmp_path):
    repo = tmp_path / "product"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "README").write_text("x\n")
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@e", "commit", "-qm", "one")
    bare = _git(repo, "rev-parse", "HEAD")
    (repo / "asmh.deps.json").write_text(json.dumps({"format": "asmh-deps/1", "dependencies": [
        {"name": "asmhdemo", "version": "1.0.0"}]}))
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@e", "commit", "-qm", "two")
    return repo, bare, _git(repo, "rev-parse", "HEAD")


def test_the_dependency_reader_reads_a_declaration_and_fails_on_a_git_error(tmp_path):
    repo, bare, declared = _repo(tmp_path)
    assert E._deps_of(repo, bare) == []                                    # a commit that declares none
    assert E._deps_of(repo, declared) == [{"name": "asmhdemo", "version": "1.0.0"}]
    # NEGATIVE: an unknown commit (the old reader answered [] for any git error, so a downgrade check passed)
    with pytest.raises(RuntimeError, match="git"):
        E._deps_of(repo, "0" * 40)
    with pytest.raises(RuntimeError, match="git"):
        E._deps_of(tmp_path / "no-such-repo", declared)


def test_a_removed_or_lowered_dependency_is_a_downgrade():
    before = [{"name": "asmhdemo", "version": "1.0.0"}, {"name": "asmhdep", "version": "2.0.0"}]
    assert E.downgrades(before, before) == []
    assert E.downgrades(before, before[:1]) == ["asmhdep 2.0.0 -> None"]
    assert E.downgrades(before, [before[0], {"name": "asmhdep", "version": "1.9.0"}]) == ["asmhdep 2.0.0 -> 1.9.0"]


# ------------------------------------------------------------------------------------------------ F12 fail-closed
def test_platform_fail_closed_denials_are_counted_per_run():
    from asmh.policy.engine import enforcement
    plat = {"decision": "DENY", "reasons": ["fail_closed", "decision_deadline"], "run_id": "run-1",
            "enforcement": enforcement("pdp_error")}
    evs = [SimpleNamespace(type="policy.decided", payload=plat),
           SimpleNamespace(type="policy.decided", payload={**plat, "run_id": "run-2"}),
           SimpleNamespace(type="policy.decided", payload={**plat}),
           # an ordinary DENY of the policy, an ALLOW and another event type are not platform fail-closed
           SimpleNamespace(type="policy.decided", payload={"decision": "DENY", "reasons": ["write_outside_ws"],
                                                           "run_id": "run-1"}),
           SimpleNamespace(type="policy.decided", payload={"decision": "ALLOW", "reasons": [], "run_id": "run-1"}),
           SimpleNamespace(type="task.updated", payload=plat)]
    got = E.fail_closed_denials(evs)
    assert got == {"total": 3, "runs": {"run-1": {"count": 2, "causes": {"decision_deadline": 2}},
                                        "run-2": {"count": 1, "causes": {"decision_deadline": 1}}}}, got


# ------------------------------------------------------------------------------------------------ F6 the archive
def test_the_code_identity_is_the_checkouts_commit_and_tree():
    c = E.code_identity(ROOT)
    assert len(c["commit"]) == 40 and len(c["tree"]) == 40 and isinstance(c["dirty"], list)
    assert c["tree"] == _git(ROOT, "rev-parse", "HEAD^{tree}")
    with pytest.raises(RuntimeError, match="git"):
        E.code_identity(Path("/nonexistent-checkout"))


# ------------------------------------------------------------------------------------------------ F5 zero charge
def _usage_world(store, feed=None):
    from tests.dev.test_cp27_cr0028_usage_settlement import body, forward, usage, world
    w, ctl, run = world(store)
    forward(w, ctl, run, [(body(), usage(inp=20, out=12)), (body(), usage(inp=30, out=5))], feed=feed)
    return w, run


def _reconciled(w, runs, claims=None):
    from asmh.core.api import ReadView
    from tests.dev.test_cp27_cr0028_usage_settlement import plane_profiles
    with w.store.read() as u:
        return E.zero_charge_reconciliation(ReadView(u), runs, profiles=plane_profiles(), claims=claims or {})


@pytest.mark.usefixtures("replay_gate_stand_in")
def test_zero_charge_reconciles_every_runs_usage_records_against_the_budget_ledger(store):  # noqa: F811
    w, run = _usage_world(store)
    z = _reconciled(w, [run])
    assert z["problems"] == [], z
    r = z["runs"][run]
    assert r["calls"] == 2 and r["synthetic_usd"] > 0 and r["synthetic_usd"] == pytest.approx(r["ledger_usd"], abs=1e-12)
    assert z["calls"] == 2 and z["provider_charge_usd"] == 0.0 and z["unreconciled_calls"] == 0


@pytest.mark.usefixtures("replay_gate_stand_in")
def test_a_settled_call_without_its_usage_record_or_a_provider_claim_is_a_zero_charge_problem(store):  # noqa: F811
    # NEGATIVE: the second call's records never reach the usage producer (the old zero_charge never looked)
    w, run = _usage_world(store, feed=lambda i, new: new if i == 0 else [])
    z = _reconciled(w, [run])
    assert z["unreconciled_calls"] >= 1 and any("has no usage record" in x for x in z["problems"]), z
    # NEGATIVE: a run named by no one is still reconciled: every run with a model reservation on the plane
    assert _reconciled(w, [])["problems"], "a run left out of the list must still be reconciled"


@pytest.mark.usefixtures("replay_gate_stand_in")
def test_a_reservation_claimed_for_a_paid_call_is_a_provider_charge(store):  # noqa: F811
    # NEGATIVE: a paid call claimed a reservation in the runner-local registry: the provider charge is not 0
    w, run = _usage_world(store)
    z = _reconciled(w, [run], claims={"res-1": {"pid": 1}})
    assert z["provider_charge_usd"] is None and any("provider" in x for x in z["problems"]), z


# ------------------------------------------------------------------------------------------------ F6 tampering
from tests.dev.test_cp20_replay_authority import _archive, _evidence, run, seal_key  # noqa: E402,F401 (fixtures)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: E402,F401 (B's synthetic-key fixtures)


def test_a_replay_refuses_an_altered_byte_and_a_replaced_policy_digest_sealed_or_not(run):  # noqa: F811
    from asmh.evals import run_archive as RA
    from tests.dev.test_evidence import POL as EV_POL
    run.ev.append_evidence(_evidence(run.producer))
    d = _archive(run, "e05")
    assert RA.archive_problems(d) == []
    t = E.tamper_checks(run.tmp / "archive", d, policy_digest=EV_POL)
    assert t.pop("policy_digest_files") == ["evidence.json"]
    assert set(t) == {"altered_byte", "policy_digest_replaced", "policy_digest_replaced_resealed"}, t
    for k, x in t.items():
        assert x["refused"] and x["problems"], (k, x)
    assert any("differs from its sealed digest" in p for p in t["altered_byte"]["problems"])
    assert any("differs from its sealed digest" in p for p in t["policy_digest_replaced"]["problems"])
    assert t["policy_digest_replaced_resealed"]["problems"] != t["policy_digest_replaced"]["problems"]
    assert RA.archive_problems(d) == []                                 # restored byte for byte afterwards
    # NEGATIVE: a digest the archive does not hold is not a tamper check (never vacuous)
    with pytest.raises(AssertionError, match="policy digest"):
        E.tamper_checks(run.tmp / "archive", d, policy_digest="sha256:" + "e" * 64)


def test_permission_timing_records_each_answer_unchanged_and_summarises(monkeypatch):
    """Checkpoint 32 diagnostics: the wrapped permission handler returns the original reply object and records one
    timing row per permission answer (none for other endpoints); the summary counts answers over the budget."""
    from asmh.adapters.endpoints import RunEndpoints
    from tests.dev.e05_sdlc import permission_timing, timing_summary

    class R:
        status, body = 200, {"decision": "ALLOW"}
    reply = R()
    monkeypatch.setattr(RunEndpoints, "handle", lambda self, endpoint, run_id, **kw: reply)
    sink: dict = {}
    permission_timing(monkeypatch, sink)
    ep = object.__new__(RunEndpoints)
    assert RunEndpoints.handle(ep, "permission", "run_x", token="t", idempotency_key="k", body={}) is reply
    assert RunEndpoints.handle(ep, "heartbeat", "run_x", token="t", idempotency_key="k", body={}) is reply
    (row,) = sink["runs"]["run_x"]
    assert row["status"] == 200 and row["decision"] == "ALLOW" and row["ms"] >= 0
    assert timing_summary(sink)["calls"] == 1 and timing_summary({})["calls"] == 0
    sink["runs"]["run_y"] = [{"ms": 300.0}, {"ms": 160.0}]
    s = timing_summary(sink)
    assert s["over_220_ms"] == 1 and s["over_150_ms"] == 2 and s["max_ms"] == 300.0


def test_the_second_request_keeps_the_requirements_prohibitions_and_target():
    """KVM 51647524400: the changed requirement carried the request's prohibitions; its new version must keep them
    (and an NFR target), or the request coverage check refuses the spec."""
    from tests.dev.e05_sdlc import SECOND_REQUEST, changed_body
    d = {"title": "t", "kind": "NON_FUNCTIONAL", "priority": "MANDATORY", "source_refs": ["S6"], "assumption_ids": [],
         "statement": "No other endpoints, no persistence, no authentication.",
         "acceptance_criteria": [{"id": "R.C1", "given": "g", "when": "w", "then": "t"}],
         "prohibitions": [{"id": "R.PR1", "rule": "no persistence"}, {"id": "R.PR2", "rule": "no authentication"}],
         "quality_characteristic": "security", "target": {"metric": "m"}}
    b = changed_body(d)
    assert b["prohibitions"] == ["no persistence", "no authentication"]
    assert b["statement"].endswith(SECOND_REQUEST)
    assert b["acceptance_criteria"] == [{"given": "g", "when": "w", "then": "t"}]
    assert (b["quality_characteristic"], b["target"]) == ("security", {"metric": "m"})
    assert "prohibitions" not in changed_body({**d, "prohibitions": []})


def test_only_a_task_whose_work_was_accepted_before_the_stop_may_end_without_a_finished_run():
    """KVM run 52198108671: the restart cut off the research run after its plan was accepted. The scheduler ends such a task and does not
    repeat it (asmh.sched.accepted_work); every other end than SUCCEEDED stays a failure of E05."""
    why = "its work was accepted before its run run_1 was lost"

    def ends(state, reason=None, run="run_1", run_state="EXPIRED"):
        t = SimpleNamespace(entity_id="tsk_1", state=state, data={"kind": "RESEARCH", "current_run_id": run, "cancel_reason": reason})
        return E.unfinished_tasks(SimpleNamespace(tasks=lambda: [t], state=lambda kind, i: run_state), ["run_1"])
    assert ends("SUCCEEDED") == {} == ends("CANCELLED", why)
    assert ends("CANCELLED", "its discovery report is approved")                             # a discovery's reason, on a research task
    assert ends("CANCELLED", "the owner cancelled it") and ends("CANCELLED") and ends("FAILED_TERMINAL", why) and ends("INVALIDATED", why)
    assert ends("CANCELLED", why, run_state="FAILED")                                       # not lost with the stop
    assert ends("CANCELLED", "its work was accepted before its run run_2 was lost", run="run_2")     # not a run the stop cut off
