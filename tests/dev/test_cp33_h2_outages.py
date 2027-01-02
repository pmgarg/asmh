"""Internal review of phases 0 to 2, class SW2: an outage or one unexpected input stops one turn, never the trial."""
from __future__ import annotations

import dataclasses
import json

import pytest

from asmh.core.api import Conflict, Outage, PolicyDenied, Unavailable, new_id, thaw
from asmh.evals import conductor as C
from asmh.verify import product_deps
from asmh.verify.api import ExecutorUnavailable
import tests.dev.test_integration_flow as F
from tests.dev.test_cp26_runtime_stall import _conductor, _plane
from tests.dev.test_dep_controller import AGENT, LOCK, env, publish  # noqa: F401


def _drive(fault, until_s, **kw):
    """The composed plane with one worker that raises ``fault`` until ``until_s`` seconds of plane time have passed."""
    p, _impl, clock = _plane()
    t0, waits, calls = clock.dt(), [], []

    def worker(pid):
        calls.append((clock.dt() - t0).total_seconds())
        if calls[-1] < until_s:
            raise fault
        return []
    clock_s = lambda: (clock.dt() - t0).total_seconds()  # noqa: E731
    c = _conductor(p, clock, waits, workers={"verification": worker}, monotonic=clock_s, human_wait_s=0.0, **kw)
    return c.run(), waits, calls


# ------------------------------------------------------------------------------------------------------------ SW2-03
@pytest.mark.parametrize("fault", [ExecutorUnavailable("docker restarts"), OSError(28, "No space left on device")])
def test_sw2_03_a_short_outage_is_waited_out(fault):
    rec, waits, calls = _drive(fault, 60)
    assert rec.outcome != "INFRASTRUCTURE_FAILURE" or not any(
        e.get("infrastructure") for e in rec.errors if e["round"] == rec.rounds)
    assert calls[-1] >= 60 and waits[:3] == list(C.INFRA_PAUSES_S[:3])      # seen again after it ended


def test_sw2_03_an_outage_that_lasts_ends_the_trial_as_an_infrastructure_failure():
    rec, waits, calls = _drive(ExecutorUnavailable("docker is gone"), 10 ** 9)
    assert rec.outcome == "INFRASTRUCTURE_FAILURE"
    assert calls[-1] >= C.INFRA_OUTAGE_S - max(C.INFRA_PAUSES_S) and rec.rounds < 30
    assert any("docker is gone" in str(b.get("error")) for b in rec.blockers)


def test_sw2_03_a_round_limit_reached_inside_an_outage_is_no_result_of_the_product():
    p, _impl, _clock = _plane()

    def down(pid):
        raise ExecutorUnavailable("docker is gone")
    rec = C.Conductor(p.cp, p.prj, human=object(), wait=lambda s: None, workers={"verification": down}, human_wait_s=0.0,
                      max_rounds=5).run()                                       # the pauses return at once: these rounds count
    assert rec.rounds == 5 and rec.outcome == "INFRASTRUCTURE_FAILURE"


def test_sw2_03_rounds_waited_out_in_an_outage_do_not_use_up_the_round_limit():
    rec, _waits, calls = _drive(ExecutorUnavailable("docker is gone"), 10 ** 9, max_rounds=5)       # P0A-07: the outage limit ends it
    assert rec.outcome == "INFRASTRUCTURE_FAILURE" and rec.rounds > 5 and calls[-1] >= C.INFRA_OUTAGE_S - max(C.INFRA_PAUSES_S)


def test_sw2_03_a_wait_that_returns_early_never_stretches_the_outage():
    p, _impl, clock = _plane()

    def down(pid):
        raise ExecutorUnavailable("docker is gone")
    rec = C.Conductor(p.cp, p.prj, human=object(), wait=lambda s: None, workers={"verification": down},
                      human_wait_s=0.0).run()
    assert rec.outcome == "INFRASTRUCTURE_FAILURE" and rec.rounds < 30


def test_sw2_03_an_unavailable_dependency_is_waited_for_before_the_trial_is_called_stalled():
    _rec, waits, calls = _drive(Unavailable("signer restarts"), 60)
    assert calls[-1] >= 60


@pytest.mark.parametrize("fault", [UnicodeDecodeError("utf-8", b"\xe9", 0, 1, "bad"), RecursionError("deep"), ValueError("NaN")])
def test_sw2_03_an_unexpected_exception_ends_one_turn_not_the_trial(fault):
    rec, _waits, calls = _drive(fault, 10 ** 9)
    assert len(calls) > 1 and rec.outcome not in ("DONE", "RUNNING")
    errs = [e for e in rec.errors if e.get("unexpected")]
    assert len(errs) == len(calls) and type(fault).__name__ in errs[0]["error"]
    if rec.outcome == "STALLED":
        assert any(b.get("unexpected_error") == "verification" for b in rec.blockers)


def test_sw2_03_a_process_stop_still_leaves_the_loop():
    with pytest.raises(KeyboardInterrupt):
        _drive(KeyboardInterrupt(), 10 ** 9)


# ----------------------------------------------------------------------------------------------------------- V-H2-03
def _full_disk(monkeypatch, until_s, **kw):
    """The store refuses the conductor's own writes (its limits record) until ``until_s`` seconds have passed."""
    import sqlite3
    p, _impl, clock = _plane()
    t0, waits, refused = clock.dt(), [], []
    real = p.cp.engine.put_record

    def put(kind, *a, **k):
        if kind == C.LIMITS_RECORD and k.get("expected_version") and (clock.dt() - t0).total_seconds() < until_s:
            refused.append(k["idempotency_key"])
            raise sqlite3.OperationalError("database or disk is full")
        return real(kind, *a, **k)
    monkeypatch.setattr(p.cp.engine, "put_record", put)
    clock_s = lambda: (clock.dt() - t0).total_seconds()  # noqa: E731
    c = _conductor(p, clock, waits, monotonic=clock_s, human_wait_s=0.0, durable_limits=True, **kw)
    rounds, real_round = [], c.round
    monkeypatch.setattr(c, "round", lambda rec: rounds.append(rec.rounds) or real_round(rec))
    return p, c, c.run(), waits, refused, rounds


def test_v_h2_03_a_full_disk_that_refuses_the_conductors_own_writes_is_waited_out(monkeypatch):
    p, c, rec, waits, refused, rounds = _full_disk(monkeypatch, 60)
    assert refused and waits[:3] == list(C.INFRA_PAUSES_S[:3])
    assert rounds == list(range(1, len(rounds) + 1))              # a round that was never committed is not used up
    assert rec.outcome not in ("RUNNING", "INFRASTRUCTURE_FAILURE") or not any(
        e["actor"] == "conductor" for e in rec.errors if e["round"] == rec.rounds)
    lim = thaw(c._limits_record().data)
    assert (lim["rounds"], lim["round_open"], lim["wait_open_at"]) == (rec.rounds, None, None)


def test_v_h2_03_a_disk_that_stays_full_ends_the_trial_with_an_outcome_not_the_process(monkeypatch):
    p, c, rec, waits, _refused, rounds = _full_disk(monkeypatch, 10 ** 9)
    assert rec.outcome == "INFRASTRUCTURE_FAILURE" and rounds == []
    assert sum(waits) >= C.INFRA_OUTAGE_S and len(waits) < 30
    assert "disk is full" in str(rec.blockers) and any(rec.completion.values())
    assert rec.as_dict()["errors"][-1]["infrastructure"]


def test_v_h2_03_a_commit_whose_answer_was_lost_is_not_done_twice(monkeypatch):
    p, _impl, clock = _plane()
    real, lost = p.cp.engine.put_record, []

    def put(kind, *a, **k):
        out = real(kind, *a, **k)
        if kind == C.LIMITS_RECORD and k.get("expected_version") and len(lost) < 3:
            lost.append(1)
            raise OSError(5, "I/O error after the commit")
        return out
    monkeypatch.setattr(p.cp.engine, "put_record", put)
    c = _conductor(p, clock, [], human_wait_s=0.0, durable_limits=True)
    rec = c.run()
    assert len(lost) == 3 and rec.outcome not in ("RUNNING", None)
    assert thaw(c._limits_record().data)["rounds"] == rec.rounds


# ------------------------------------------------------------------------------------------------------------ SW2-04
def _down(kind):
    import http.client

    def get(self, url, **k):
        if kind == "refused":
            raise ConnectionRefusedError(111, "Connection refused")
        if kind == "cut":
            raise http.client.IncompleteRead(b"{", 900)
        return {"503": (503, b"upstream error", url), "429": (429, b"slow down", url),
                "html": (200, b"<html>maintenance</html>", url)}[kind]
    return get


@pytest.mark.parametrize("kind", ["refused", "cut", "503", "429", "html", "dns"])
def test_sw2_04_an_outage_of_the_package_index_is_no_fault_of_the_product(env, tmp_path, monkeypatch, kind):  # noqa: F811
    ctl, reg, _w, _ = env
    publish(reg)
    out = ctl.request(LOCK, root="asmhdemo", subject=AGENT)
    ca = ctl.admissions.load(out.admission_id)
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "asmh.deps.json").write_text(json.dumps({"format": "asmh-deps/1", "dependencies": [
        {"name": a.name, "version": a.version, "sha256": a.sha256, "admission_id": out.admission_id} for a in ca.artifacts]}))
    with monkeypatch.context() as m:
        if kind == "dns":
            m.setattr(reg, "dns", {})
        else:
            m.setattr(type(ctl.registry.fetcher), "get", _down(kind))
        with pytest.raises(Outage):
            product_deps.install_declared(tree, {}, ctl.install, tmp_path / "down", subject=AGENT)
        with pytest.raises(Outage):
            ctl.merge_check(tree, subject=AGENT)
        with pytest.raises(Outage):
            ctl.request(LOCK, root="asmhdemo", subject=AGENT)
    assert product_deps.install_declared(tree, {}, ctl.install, tmp_path / "up", subject=AGENT).admissions
    assert ctl.merge_check(tree, subject=AGENT) == []           # nothing of the outage was recorded against it


def test_sw2_04_a_refusal_by_the_index_is_still_a_refusal(env, monkeypatch):  # noqa: F811
    ctl, reg, _w, _ = env
    publish(reg)
    monkeypatch.setattr(type(ctl.registry.fetcher), "get", lambda self, url, **k: (403, b"no", url))
    with pytest.raises(PolicyDenied):
        ctl.request(LOCK, root="asmhdemo", subject=AGENT)


def test_sw2_04_the_merge_decision_waits_out_the_outage_and_the_claim_recheck_refuses(tmp_path):
    from tests.dev import test_integration_controller as TIC
    w = TIC.World(tmp_path)
    sha = w.repo.commit("work", {"calc/x.py": "X = 1\n"})
    task = new_id("tsk")
    mr = w.ctl.request(task, {"source_branch": "work", "target_branch": "main", "commit": sha}, requester=TIC.BUILDER)

    def down(task_id, tree):
        raise Outage("the index is down")
    w.ctl.checks = dataclasses.replace(w.ctl.checks, dependencies=down)
    with pytest.raises(Outage):
        w.ctl._dependency_problems(w.ctl.checks, task, w.repo.host.tree_of(sha))
    r = w.ctl._get(mr)
    r.status, r.binding = "AUTHORISED", {"merge_request": mr}
    w.ctl._put(r, "a")
    w.ctl.merge_decision = lambda i: down(None, None)
    assert "cannot be taken again now" in w.ctl.recheck({"merge_request": mr})[0]


def test_v_rd_04_a_merge_tree_with_a_link_out_of_it_is_a_finding_and_no_failed_check(tmp_path):
    from tests.dev import test_integration_controller as TIC
    w = TIC.World(tmp_path)
    (w.repo.wc / "data").symlink_to("/etc/passwd")
    tree = w.repo.host.tree_of(w.repo.commit("work", {"calc/x.py": "X = 1\n"}))
    w.ctl.checks = dataclasses.replace(w.ctl.checks, dependencies=lambda task, tree: [])
    (problem,), errored = w.ctl._dependency_problems(w.ctl.checks, new_id("tsk"), tree)
    assert not errored and "keep every link inside the repository" in problem


def test_sw2_04_an_outage_ends_the_trial_as_an_infrastructure_failure_only_when_it_lasts():
    rec, waits, calls = _drive(Outage("the index is down"), 10 ** 9)
    assert rec.outcome == "INFRASTRUCTURE_FAILURE" and calls[-1] > 400


# ------------------------------------------------------------------------------------------------------------ SW2-06
@pytest.mark.parametrize("answer", ["silent", "deny"])
def test_sw2_06_a_job_that_keeps_failing_is_logged_and_asked_about_once(monkeypatch, caplog, answer):
    p, _impl, clock = _plane()
    monkeypatch.setattr(p.cp, "_projection_consistency", lambda: (_ for _ in ()).throw(OSError(28, "No space left")))
    jobs = p.cp.maintenance(p.prj)

    def asks():
        return [a for a in p.listing("approval") if a.state == "REQUESTED" and a.data["kind"] == "ESCALATION"]
    with caplog.at_level("WARNING"):
        jobs.run_due()
    assert "projection_consistency" in caplog.text and "No space left" in caplog.text
    for _ in range(2):
        assert asks() == []                                 # a short outage of the job is nobody's question
        clock.advance(seconds=301)
        jobs.run_due()
    for _ in range(4):
        clock.advance(seconds=301)
        jobs.run_due()
    assert len(asks()) == 1 and not p.proj("project", p.prj).data.get("on_hold")
    # V-RD-03: the question is about the plane, not about the product: it never keeps a finished product open
    (ask,) = asks()
    assert ask.entity_id not in C.completion_facts(p.cp, p.prj).get("no_open_approvals", "")
    other = p.cp.waits.escalate(p.prj, "verifier-gap:x", "a gap of the verifier", hold=False)["escalation"]
    assert other in C.completion_facts(p.cp, p.prj)["no_open_approvals"]         # any other open question still does
    p.approvals.deny(other, F.OWNER)
    if answer == "deny":
        p.approvals.deny(ask.entity_id, F.OWNER)
        assert {d["escalation"] for d in p.cp.waits.denied(p.prj)} == {ask.entity_id, other}
    monkeypatch.undo()
    clock.advance(seconds=301)
    p.cp.maintenance(p.prj).run_due()
    assert jobs.state("projection_consistency")[1]["failures"] == 0
    # and it is withdrawn when the job works again
    assert asks() == [] and p.state("approval", ask.entity_id) == ("DENIED" if answer == "deny" else "STALE")
    assert [d["escalation"] for d in p.cp.waits.denied(p.prj)] == [other]
    clock.advance(days=9)
    p.cp.maintenance(p.prj).run_due()
    assert asks() == []                                         # nothing asks about it again


def test_v_rd_03_a_withdrawal_that_fails_is_tried_again_and_a_new_streak_asks_anew(monkeypatch):
    p, _impl, clock = _plane()
    run = lambda: p.cp.maintenance(p.prj).run_due()  # noqa: E731

    def asks():
        return [a for a in p.listing("approval") if a.state == "REQUESTED" and a.data["kind"] == "ESCALATION"]

    def fail():
        monkeypatch.setattr(p.cp, "_projection_consistency", lambda: (_ for _ in ()).throw(OSError(28, "No space left")))
        clock.advance(days=8)
        for _ in range(5):
            clock.advance(seconds=301)
            run()
        monkeypatch.undo()
    fail()
    (first,) = asks()
    monkeypatch.setattr(p.cp.waits, "withdraw", lambda *a: (_ for _ in ()).throw(Conflict("busy")))
    clock.advance(seconds=301)
    assert run()["projection_consistency"] == "RAN" and asks() == [first]
    monkeypatch.undo()
    clock.advance(seconds=301)
    run()
    assert asks() == []
    fail()
    (second,) = asks()
    assert second.entity_id != first.entity_id
