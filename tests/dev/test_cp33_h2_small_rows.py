"""Internal review of phases 0 to 2, the smaller rows on the composed plane: SW3-06 (one run that cannot start),
SW3-10 (the verification environment changed), SW3-11 (a side effect whose outcome differs)."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

import tests.dev.test_integration_flow as F
from asmh.adapters.runflow import RunLauncher
from asmh.core.api import InMemoryStateStore, PolicyDenied, Unavailable
from tests.dev.test_cp22d_env_currency import FakeExecutor
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import OWNER, evidence  # noqa: F401
from tests.dev.test_verification_plane import _ports


@pytest.fixture
def p():
    return F.Platform(InMemoryStateStore())


# ------------------------------------------------------------------ SW3-06: one run that cannot start
def _requested(p, gone):
    """The REQUESTED runs of a fresh IMPLEMENTATION, each with its runtime chosen; `gone(i)`: that build is no longer
    registered (the adapter was rebuilt between T03 and R01)."""
    F.to_implementation(p)
    p.tick()
    runs = sorted((r for r in p.listing("execution_run") if r.state == "REQUESTED"),            # the build tasks first
                  key=lambda r: (p.proj("task", r.data["task_id"]).data["kind"] != "IMPLEMENTATION", r.entity_id))
    assert len(runs) > 1
    for i, r in enumerate(runs):
        p.eng.record_data("execution_run", r.entity_id, {"runtime": {
            "name": "pi", "version": "1", "adapter_digest": "sha256:" + ("bb" if gone(i) else "aa") * 32}},
            expected_version=r.version, project_id=p.prj, actor=F.RUNTIME, note="selected")
    cat = SimpleNamespace(declaration=lambda d: d if "aa" in d else None,
                          qualification_problem=lambda d: None if d else "not registered")
    return RunLauncher(p.eng, cat), [r.entity_id for r in runs]


def test_sw3_06_a_run_that_cannot_start_keeps_no_other_from_starting_and_its_lease_ends_it(p):
    launcher, (bad, *good) = _requested(p, lambda i: i == 0)
    assert launcher.launch_all(p.prj) == sorted(good)
    assert {p.state("execution_run", r) for r in good} == {"NEGOTIATING"} and p.state("execution_run", bad) == "REQUESTED"
    with pytest.raises(PolicyDenied, match="not registered"):                # nothing left but the refused one: said so
        launcher.launch_all(p.prj)
    tid = p.proj("execution_run", bad).data["task_id"]
    assert p.leases.reap(p.prj) == [] and p.state("task", tid) == "LEASED"   # its lease still runs
    p.clock.advance(hours=1)
    assert tid in p.leases.reap(p.prj)
    assert p.state("execution_run", bad) == "EXPIRED" and p.state("task", tid) == "READY"
    assert p.proj("task", tid).data["lease_expiries"] == 1 and p.leases.reap(p.prj) == []
    p.cp.dispatcher.drain()                                                  # R01's negotiation finds an ended run
    assert p.state("execution_run", bad) == "EXPIRED"
    p.tick()
    new = p.proj("task", tid).data["current_run_id"]
    assert p.state("task", tid) == "LEASED" and new != bad and not p.proj("execution_run", new).data.get("runtime")


def test_sw3_06_a_run_that_never_starts_ends_at_the_infrastructure_limit_and_an_outage_ends_the_turn(p, monkeypatch):
    launcher, (bad, *_) = _requested(p, lambda i: False)
    tid = p.proj("execution_run", bad).data["task_id"]
    for _ in range(12):                                                      # nobody can launch anything
        p.clock.advance(hours=1)
        p.leases.reap(p.prj)
        if p.state("task", tid) == "FAILED_TERMINAL":
            break
        p.tick()
    d = p.proj("task", tid).data
    assert p.state("task", tid) == "FAILED_TERMINAL" and d["last_failure_class"] == "INFRASTRUCTURE"

    def down(rid):
        raise Unavailable("the store is down")
    monkeypatch.setattr(launcher, "launch", down)
    monkeypatch.setattr(launcher, "requested", lambda pid: ["a", "b"])
    with pytest.raises(Unavailable):
        launcher.launch_all(p.prj)


# ------------------------------------------------------------------ SW3-10: the verification environment changed
@pytest.fixture
def ep(evidence, tmp_path):  # noqa: F811
    """A project with a build task that is VERIFYING, on the composed plane, its environment pinned."""
    from asmh.sched.integration.plane import verification_plane
    p = F.Platform(InMemoryStateStore(), evidence=evidence)
    _, p.impl = F.to_implementation(p)
    p.tick()
    p.ex, p.lock = FakeExecutor(), tmp_path / "requirements.txt"
    p.lock.write_text("pytest==9.1.1\n")
    p.plane = verification_plane(p.cp, p.prj, **_ports(p, evidence, tmp_path, executor=p.ex, environment_ttl_s=0,
                                                       dependency_lockfile=p.lock))
    p.plane.environment.verification_identity()                              # the first verification pins it
    p.pinned = p.plane.environment.pin()["digest"]
    return p


def rounds(p, n=1):
    return [a["action"] for _ in range(n) for w in p.plane.workers().values() for a in w(p.prj)]


def env_asks(p):
    rows = [a for a in p.listing("approval") if a.data["kind"] == "ESCALATION" and a.data["project_id"] == p.prj]
    return sorted(rows, key=lambda a: (a.data["created_at"], a.entity_id))


def test_sw3_10_the_owner_accepts_a_changed_verification_environment_from_the_running_project(ep):
    p = ep
    assert rounds(p) == [] and env_asks(p) == []
    p.ex.ident["image_id"] = "sha256:" + "b" * 64                            # the verifier image was patched
    assert rounds(p, 30) == ["WAITING"] * 30                                 # one question, no other wait counted
    (ask,) = env_asks(p)
    assert ask.state == "REQUESTED" and not p.proj("project", p.prj).data.get("on_hold")
    p.ex.ident["image_id"] = "sha256:" + "c" * 64                            # yet another one: another question
    assert rounds(p) == ["WAITING"] and len(env_asks(p)) == 2
    p.grant(ask.entity_id)                                                   # the answer to the first counts only for it
    assert rounds(p) == ["WAITING"] and p.plane.environment.pin()["digest"] == p.pinned
    p.ex.ident["image_id"] = "sha256:" + "b" * 64
    assert rounds(p)[0] == "ENVIRONMENT_REPINNED"
    pin = p.plane.environment.pin()
    assert pin["digest"] != p.pinned and pin["by"]["id"] == OWNER["id"] and ask.entity_id in pin["reason"]
    assert p.plane.environment.problem() is None and "ENVIRONMENT_REPINNED" not in rounds(p, 2)


def test_sw3_10_a_refused_change_waits_for_the_pinned_environment_and_the_limit_is_said(ep):
    p = ep
    p.ex.ident["image_id"] = "sha256:" + "b" * 64
    rounds(p)
    p.approvals.deny(env_asks(p)[0].entity_id, OWNER)
    assert rounds(p, 3) == ["WAITING"] * 3 and len(env_asks(p)) == 1 and p.cp.waits.denied(p.prj)
    p.ex.ident["image_id"] = "sha256:" + "a" * 64                            # brought back: verified again, nothing pending
    assert "WAITING" not in rounds(p) and p.plane.environment.pin()["digest"] == p.pinned
    assert p.cp.waits.denied(p.prj) == []
    for i in "123":                                                          # MAX_REPINS changes, each accepted
        p.ex.ident["image_id"] = "sha256:" + i * 64
        rounds(p)
        p.grant(env_asks(p)[-1].entity_id)
        assert rounds(p)[0] == "ENVIRONMENT_REPINNED"
    last, p.ex.ident["image_id"] = p.plane.environment.pin()["digest"], "sha256:" + "4" * 64
    rounds(p)
    ask = env_asks(p)[-1]
    esc = p.proj("record:persistent_wait", ask.data["subject"]["id"]).data["escalation"]
    assert "change request" in esc["reason"]
    p.grant(ask.entity_id)                                                   # no decision goes past the limit
    assert rounds(p, 3) == ["WAITING"] * 3 and p.plane.environment.pin()["digest"] == last


def test_sw3_10_a_recovery_cut_short_by_a_crash_is_completed(ep, monkeypatch):
    from asmh.verify import env_currency as EC
    p = ep
    p.ex.ident["image_id"] = "sha256:" + "b" * 64
    rounds(p)
    p.grant(env_asks(p)[0].entity_id)
    done = []
    monkeypatch.setattr(EC, "recover_environment", lambda cur, who, why, human_roles: (
        cur.repin(who, why, human_roles=human_roles), (_ for _ in ()).throw(KeyboardInterrupt()))[0])
    with pytest.raises(KeyboardInterrupt):                                   # the process stops right after the re-pin
        rounds(p)
    monkeypatch.undo()
    real = EC.recover_environment
    monkeypatch.setattr(EC, "recover_environment", lambda *a, **kw: done.append(1) or real(*a, **kw))
    rounds(p, 3)
    assert done == [1]                                                       # completed once


# ------------------------------------------------------------------ SW3-11: a side effect whose outcome differs
def test_sw3_11_the_owner_settles_a_mismatched_intent_through_the_api(monkeypatch):
    from asmh.core.api import submit_intent
    from asmh.evals.conductor import Conductor
    from tests.dev.test_at_gates_api import Target
    from tests.dev.test_cp30_threat_model_ops import _plane, _post
    p, app = _plane()
    target = Target()
    target.observe = lambda intent: ("DIFFERENT", {"head": "moved"})         # somebody else moved the branch meanwhile
    target.plan = ["TIMEOUT_LOST"]
    p.cp.external_operations({"MERGE": target})
    for guard in ("policy_allow_current", "intent_authorization_current"):   # I01's own: not what this test is about
        monkeypatch.setitem(p.eng.guards, guard, lambda ctx: (True, ""))
    p.clock.advance(days=30)                                                 # the outbox row carries the store's wall time
    iid = submit_intent(p.eng, "MERGE", "branch/main", {"expected_head": "1" * 40, "commit": "2" * 40}, project_id=p.prj,
                        actor=F.SVC, origin="merge:1", idempotency_key="m1")
    for _ in range(4):
        p.cp.dispatcher.drain()
        p.clock.advance(minutes=10)
    assert p.state("side_effect_intent", iid) == "MISMATCH"
    (ask,) = [a for a in p.listing("approval") if a.data["kind"] == "ESCALATION"]
    path, says = f"/v1/projects/{p.prj}/intents/{iid}:resolve", {"observed": "ABSENT", "observation_ref": "git log main",
                                                               "rationale": "the merge is not on main"}
    assert _post(app, path, "t-pat", says).status == 403                     # not an owner
    assert _post(app, path.replace(p.prj, F.new_id("prj")), "t-olivia", says).status in (403, 404)
    assert _post(app, path, "t-olivia", {"observed": "MAYBE"}).status == 400
    r = _post(app, path, "t-olivia", says)                                   # before the grant: kept, the ask is named
    assert r.status == 202 and r.body["id"] == ask.entity_id and r.body["state"] == "REQUESTED"
    assert p.state("side_effect_intent", iid) == "MISMATCH"

    def pending():
        return [x["kind"] for x in Conductor(p.cp, p.prj, human=None, clock=p.clock.dt).pending_human()]
    assert pending() == ["ESCALATION"]
    p.grant(ask.entity_id)
    assert pending() == ["INTENT_MISMATCH"]                                  # granted: the statement is still owed, shown
    r = _post(app, path, "t-olivia", says)
    assert r.status == 202 and r.body["state"] == "GRANTED" and p.state("side_effect_intent", iid) == "RECONCILED"
    assert p.proj("side_effect_intent", iid).data["resolution"]["observed"] == "ABSENT" and pending() == []
    assert sum(target.calls.values()) == 1                                   # never tried again by itself
    assert _post(app, path, "t-olivia", says).status == 409                  # settled once


# ------------------------------------------------------------------ SW3-09: a new version replaces the old requirement
def test_sw3_09_an_approved_new_version_supersedes_the_old_one_and_sends_the_project_back_once(p):
    rid, impl = F.to_implementation(p)
    p.tick()
    assert p.cp.triggers.advance(p.prj) == []
    new = F.approved_new_version(p, rid)                                     # the owner approved the changed rule
    fired = p.cp.triggers.advance(p.prj)
    assert ("requirement", rid, "Q04") in fired and ("project", p.prj, "P06") in fired
    assert fired.index(("requirement", rid, "Q04")) < fired.index(("project", p.prj, "P06"))
    assert p.state("requirement", rid) == "SUPERSEDED" and p.state("requirement", new) == "APPROVED"
    assert p.state("task", impl) == "INVALIDATED"                            # the build of the old rule ended
    assert p.state("project", p.prj) in ("RESEARCH", "DESIGN")               # and the new rule is designed
    for _ in range(3):
        p.tick()
        assert not [f for f in p.cp.triggers.advance(p.prj) if f[2] in ("P06", "Q04")]      # once per change
    with p.store.read() as u:
        assert len([e for e in u.events.since(0, project_id=p.prj) if e.transition_id == "P06"]) == 1


def test_sw3_09_a_withdrawal_during_the_build_sends_the_project_back_and_one_before_it_does_not(p):
    elic = F.to_requirements(p)
    rid, apr = F.approved_requirement(p, elic)
    extra = p.req.draft({**F.thaw(elic.data), "id": elic.entity_id}, {
        "title": "Export expenses", "statement": "A manager can export the expenses.", "kind": "FUNCTIONAL",
        "priority": "OPTIONAL", "acceptance_criteria": [F.crit("the export file is returned")], "assumption_ids": [],
        "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}]}, idempotency_key="d-extra")

    def withdraw(r):
        p.eng.transition(F.Command("requirement", r, "Q05", p.proj("requirement", r).version, F.OWNER, f"q05-{r}", p.prj,
                                   guard_inputs={"session": True}))
    withdraw(extra)                                                          # before anything rests on it
    p.grant(apr)
    fired = [t for _ in range(3) for _, _, t in p.cp.triggers.advance(p.prj)]
    assert p.state("project", p.prj) in ("RESEARCH", "DESIGN") and "P06" not in fired
    withdraw(rid)                                                            # now the design rests on it
    assert "P06" in [t for _, _, t in p.cp.triggers.advance(p.prj)] and p.state("project", p.prj) == "REQUIREMENTS"
    assert p.cp.triggers.advance(p.prj) == []
