"""Internal review of phases 0 to 2, the smaller rows, on the composed plane where the row is one of the plane: SW3-06 (one
run that cannot start), SW3-09, SW3-10 (the verification environment changed), SW3-11 (a side effect whose outcome differs),
CORE2-02 to CORE2-06 and CORE2-08."""
from __future__ import annotations

import dataclasses
import json
import subprocess
from types import SimpleNamespace

import pytest

import tests.dev.test_integration_flow as F
from asmh.adapters import tools as TOOLS
from asmh.adapters.container.adapter import ContainerAdapter
from asmh.adapters.runflow import RunLauncher
from asmh.adapters.trial import PiTrial
from asmh.context.bundle import BundleStore
from asmh.context.task_context import TaskContext
from asmh.core.api import InMemoryStateStore, PolicyDenied, PreconditionFailed, Unavailable, thaw
from asmh.evals.conductor import Conductor, HumanDecision
from asmh.sched.integration.controller import INTEGRATION_CONTROLLER
from tests.dev.test_cp22d_env_currency import FakeExecutor
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import OWNER, ended_runs, evidence  # noqa: F401
from tests.dev.test_pi_adapter import PROFILE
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


def test_v_sdd_03_a_change_that_was_undone_leaves_no_question_open(ep):
    p = ep
    for image in "bc":                                                       # two changes, each asked about; nobody answers
        p.ex.ident["image_id"] = "sha256:" + image * 64
        rounds(p)
    assert [a.state for a in env_asks(p)] == ["REQUESTED"] * 2
    p.ex.ident["image_id"] = "sha256:" + "a" * 64
    assert "WAITING" not in rounds(p)
    p.cp.restale_approvals(p.prj)                                            # the approval_restale job
    assert [a.state for a in env_asks(p)] == ["STALE"] * 2                   # before: REQUESTED, and never DONE
    p.ex.ident["image_id"] = "sha256:" + "b" * 64                            # changed again: asked again
    assert rounds(p) == ["WAITING"] and env_asks(p)[-1].state == "REQUESTED" and len(env_asks(p)) == 3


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
    assert r.status == 200 and r.body["id"] == ask.entity_id and r.body["state"] == "REQUESTED"
    assert p.state("side_effect_intent", iid) == "MISMATCH"

    def pending():
        return [x["kind"] for x in Conductor(p.cp, p.prj, human=None, clock=p.clock.dt).pending_human()]
    assert pending() == ["ESCALATION"]
    p.grant(ask.entity_id)
    assert pending() == ["INTENT_MISMATCH"]                                  # granted: the statement is still owed, shown
    r = _post(app, path, "t-olivia", says)
    assert r.status == 200 and r.body["state"] == "GRANTED" and p.state("side_effect_intent", iid) == "RECONCILED"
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


# ------------------------------------------------------ CORE2-05: the ask of a verifier capability gap is never lost
PLANNER = {"id": "planner:run_01J00000000000000000000002", "kind": "agent_role"}


def _in_design(p):
    rid, spec = F.approved_requirement(p, F.to_requirements(p))
    p.grant(spec, OWNER)
    p.fire("requirement", rid, "Q02")
    F.to_design(p)


def _design(p, content):
    did = F.new_id("art")
    p.eng.put_record("design_compilation", did, {"project_id": p.prj, "content": content, "submitted_by": PLANNER},
                     project_id=p.prj, actor=PLANNER, idempotency_key="dc-1")


def test_core2_05_a_gap_whose_ask_was_not_made_is_asked_the_next_round(p, monkeypatch):
    _in_design(p)
    c = F.compilation(p)
    c["test_obligations"][0]["contract"] = dict(c["test_obligations"][0]["contract"], trigger={"kind": "EVENT", "ref": "order placed"})
    _design(p, c)
    asks = lambda: [a for a in p.listing("approval") if a.data["kind"] == "ESCALATION"]                # noqa: E731
    real, calls = p.cp.waits.escalate, []

    def refused_once(*a, **k):
        calls.append(a)
        if len(calls) == 1:
            raise Unavailable("the store is busy")
        return real(*a, **k)
    monkeypatch.setattr(p.cp.waits, "escalate", refused_once)
    with pytest.raises(Unavailable):
        p.cp.design_stage.step(p.prj)
    (gap,) = p.listing("record:verifier_capability_gap")
    assert not gap.data.get("approval") and not asks()                        # stopped between the record and the ask
    p.cp.design_stage.step(p.prj)
    (gap,), (ask,) = p.listing("record:verifier_capability_gap"), asks()
    assert gap.data["approval"] == ask.entity_id and ask.state == "REQUESTED"
    for _ in range(3):
        p.cp.design_stage.step(p.prj)
    assert len(asks()) == 1 and len(calls) == 2                               # and only once


# ------------------------------------------------- CORE2-06: the words of a denial reach the work that answers it
def _shown(p, kind, **kw):
    ctx = TaskContext(p.cp.store, bundles=BundleStore(), model_of=lambda t: ("m", {}), gateway_allows=lambda c: True,
                      proposal_kinds_of=lambda r, k: (), **kw)
    task = [t for t in p.tasks() if t.data["kind"] == kind and t.data.get("reason")][-1]
    with p.cp.store.read() as u:
        return ctx, ctx._withhold_quotes(p.prj, ctx._rework(u, p.prj, kind, {**thaw(task.data), "id": task.entity_id}))


def _conductor_denies(p, kind, words):
    human = SimpleNamespace(decide=lambda a: HumanDecision(False, OWNER if a["required_role"] == "owner" else F.REVIEWER,
                                                           reason=words) if a["kind"] == kind else None)
    out = Conductor(p.cp, p.prj, human=human, clock=p.clock.dt)._answer_approvals()
    assert any(x.startswith("denied") for x in out), out


def test_core2_06_a_denied_design_comes_back_with_the_owners_words_and_a_quote_of_a_test_is_withheld(p, ended_runs):
    words = "Keep the units in one table.\nDo not add a second service."
    _in_design(p)
    _design(p, F.compilation(p))
    p.cp.design_stage.step(p.prj)
    _conductor_denies(p, "REVIEW", words)
    assert any("rework DESIGN task" in x for x in p.cp.design_stage.step(p.prj))
    ctx, items = _shown(p, "DESIGN", protected_of=lambda pid: [])
    text = {i.ref: i.text for i in items}
    (apr,) = [a for a in p.listing("approval") if a.state == "DENIED"]
    assert words in text[f"rework/{apr.entity_id}/approver-words"] and "records no reasons" not in "".join(text.values())
    assert "decision_notes" not in p.approvals.record(apr.entity_id)          # not a K5 field of the approval
    body = "def test_units(client):\n    assert client.get('/units/kilogram').json()['table'] == 'measurement_units'\n"
    assert len(ctx._withhold_quotes(p.prj, items)) == 2
    ctx.protected_of = lambda pid: [body]
    # V-SDD-04: told in other words, it is withheld too; the approved requirements' own values are not
    for said in ('client.get("/units/kilogram")\n  .json()["table"] is what it reads', "the hidden test expects MEASUREMENT_UNITS",
                 "see test_units", "look at the key `kilogram_x` of /units/kilogram"):
        told = [dataclasses.replace(i, text=i.text + "\n" + said) if i.ref.endswith("approver-words") else i for i in items]
        assert "withheld" in "".join(i.text for i in ctx._withhold_quotes(p.prj, told)), said
        public = "withheld" not in "".join(i.text for i in ctx._withhold_quotes(p.prj, told, [body]))
        assert public is ("test_units" not in said), said                    # a test's name is never public
    assert "withheld" not in "".join(i.text for i in ctx._withhold_quotes(p.prj, items))
    told = [dataclasses.replace(i, text=i.text + "\n" + body) if i.ref.endswith("approver-words") else i for i in items]
    kept = {i.ref: i.text for i in ctx._withhold_quotes(p.prj, told)}
    assert "withheld" in kept[f"rework/{apr.entity_id}/approver-words"] and body not in "".join(kept.values())
    # V-UC-07: only the sentence is withheld, the rest tells the agent what to correct
    note = kept[f"rework/{apr.entity_id}/approver-words"]
    assert "in their own words" in note and "Keep the units in one table." in note and "Do not add a second" in note
    assert kept[f"rework/{apr.entity_id}"] == text[f"rework/{apr.entity_id}"]                    # the denial itself stays


def test_core2_06_a_denied_requirement_carries_the_words_too(p, ended_runs):
    rid, _ = F.approved_requirement(p, F.to_requirements(p))
    _conductor_denies(p, "SPEC", "Say who approves above 500 EUR.")
    p.cp.triggers.advance(p.prj)
    assert any("rework ELICITATION task" in x for x in p.cp.design_stage.step(p.prj))
    _, items = _shown(p, "ELICITATION", protected_of=lambda pid: [])
    assert any("Say who approves above 500 EUR." in i.text and rid in i.text for i in items), items


# ----------------------------------------------- CORE2-08: a nested repository does not make a restart impossible
@pytest.mark.parametrize("committed", [False, True])
def test_core2_08_a_checkpoint_is_restored_over_a_nested_repository(tmp_path, committed):
    def git(d, *a):
        return subprocess.run(["git", "-C", str(d), "-c", "user.name=x", "-c", "user.email=x@example.invalid", *a],
                              capture_output=True, text=True, check=True).stdout.strip()
    git(tmp_path, "init", "-q")
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / ".gitignore").write_text("cache/\n")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-qm", "checkpoint")
    head = git(tmp_path, "rev-parse", "HEAD")
    web = tmp_path / "web"
    web.mkdir()
    git(web, "init", "-q")
    (web / "index.js").write_text("1\n")
    git(web, "add", "-A")
    git(web, "commit", "-qm", "scaffold")
    if committed:
        git(tmp_path, "add", "-A")
        git(tmp_path, "commit", "-qm", "with the scaffold")
    (tmp_path / "a.py").write_text("x = 2\n")
    (tmp_path / "cache").mkdir()
    (tmp_path / "cache" / "kept").write_text("ignored files stay\n")
    ContainerAdapter._restore_checkpoint(tmp_path, head)
    assert sorted(x.name for x in tmp_path.iterdir()) == [".git", ".gitignore", "a.py", "cache"]
    assert (tmp_path / "a.py").read_text() == "x = 1\n" and (tmp_path / "cache" / "kept").exists()


# ------------------------------------------------------------------- CORE2-03, CORE2-04: the builder's file tools
def _tool(root, tool, **args):
    return TOOLS.run_tool(root, tool, args)


def test_core2_03_an_added_line_is_no_lint_finding_and_one_that_breaks_the_files_own_indentation_is(tmp_path):
    f = tmp_path / "two.py"
    f.write_text("import os\n\ndef f(x):\n  if x:\n    return os.sep\n  return undefined_before\n")
    assert _tool(tmp_path, "edit", path="two.py", old="import os\n", new="import os\nimport sys\n")["applied"]
    assert _tool(tmp_path, "edit", path="two.py", old="  if x:", new="  if not x:")["applied"]
    assert _tool(tmp_path, "edit", path="two.py", edits=[[1, 0, "# a first line"]])["applied"]
    more = _tool(tmp_path, "edit", path="two.py", old="  return undefined_before\n",       # V-SDD-06: the file's own style
                 new="  return undefined_before\n\ndef g():\n  return 1\n")
    assert more["applied"], more
    before = f.read_bytes()
    odd = _tool(tmp_path, "edit", path="two.py", old="def g():\n  return 1\n", new="def g():\n  return 1\n\ndef h():\n   return 2\n")
    assert not odd["applied"] and odd["findings"] == [("E111", "return 2")] and f.read_bytes() == before
    four = tmp_path / "four.py"
    four.write_text("def f():\n    return 1\n")
    more = _tool(tmp_path, "edit", path="four.py", edits=[[2, 2, "    return 1\n\n\ndef g():\n  return 1"]])
    assert not more["applied"] and more["findings"] == [("E111", "return 1")]
    name = _tool(tmp_path, "edit", path="two.py", old="return os.sep", new="return undefined_now")
    assert not name["applied"] and name["findings"] == [("F821", "undefined_now")] and f.read_bytes() == before


def test_core2_04_a_file_keeps_its_own_line_endings(tmp_path):
    f = tmp_path / "run.bat"
    f.write_bytes(b"echo 1\r\necho 2\r\necho 3")
    assert _tool(tmp_path, "view", path="run.bat")["lines"] == ["1:echo 1", "2:echo 2", "3:echo 3"]
    assert _tool(tmp_path, "edit", path="run.bat", old="echo 1\necho 2", new="echo 1\necho two\necho 2b")["applied"]
    assert f.read_bytes() == b"echo 1\r\necho two\r\necho 2b\r\necho 3"
    assert _tool(tmp_path, "write", path="run.bat", content="echo 9\necho 8\n")["applied"]
    assert f.read_bytes() == b"echo 9\r\necho 8\r\n"
    mixed = tmp_path / "mixed.txt"
    mixed.write_bytes(b"a\r\nb\nc\r\nd\n")
    assert _tool(tmp_path, "edit", path="mixed.txt", edits=[[2, 2, "B\nB2"]])["applied"]
    assert mixed.read_bytes() == b"a\r\nB\nB2\nc\r\nd\n"
    lf = tmp_path / "lf.txt"
    lf.write_bytes(b"a\nb\n")
    assert _tool(tmp_path, "edit", path="lf.txt", old="b", new="c")["applied"] and lf.read_bytes() == b"a\nc\n"
    # the permission request names the lines as the tool shows them
    assert TOOLS.permission_requests(TOOLS.reader(tmp_path), "edit", {"path": "run.bat", "edits": [[1, 2, "x"]]}) == [
        ("edit_file", {"path": "run.bat", "old": "echo 9\necho 8", "new": "x"})]


def test_core2_04_correct_files_are_written_and_viewed_and_wrong_ones_still_refused(tmp_path):
    good = {"tsconfig.json": '{\n  // strict\n  "url": "https://a//b", /* x */\n  "strict": true,\n}\n',
            ".vscode/settings.json": '{ "a": [1, 2,], } // end\n',
            "SConstruct": "env = Environment()\nenv.Program('a.c')\n",
            "a.ipynb": json.dumps({"cells": [{"cell_type": "code", "source": "display(1)"}]})}
    for name, text in good.items():
        assert _tool(tmp_path, "write", path=name, content=text)["applied"], name
    bad = {"tsconfig.build.json": '{ "strict": true // no end\n', "package.json": '{ // no comments here\n "a": 1 }',
           "SConscript": "env = (\n", "b.ipynb": json.dumps({"cells": [{"cell_type": "code", "source": "nothing(1)"}]}),
           "c.py": "display(1)\n"}
    for name, text in bad.items():
        assert not _tool(tmp_path, "write", path=name, content=text)["applied"], name
    (tmp_path / "lat.txt").write_bytes("caf\xe9 \n".encode("latin-1"))
    assert _tool(tmp_path, "view", path="lat.txt")["lines"][0] == "1:caf\ufffd "


# ------------------------------------------------- CORE2-02: who only reads the product reads what was merged last
def test_core2_02_a_planner_after_a_merge_reads_the_merged_product_and_keeps_its_checkout(p, tmp_path):
    src, bare = tmp_path / "src", tmp_path / "product.git"

    def git(d, *a):
        return subprocess.run(["git", "-C", str(d), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a],
                              check=True, capture_output=True, text=True).stdout.strip()
    subprocess.run(["git", "init", "-q", "-b", "main", str(src)], check=True)
    git(src, "commit", "-q", "--allow-empty", "-m", "empty")
    subprocess.run(["git", "clone", "-q", "--bare", str(src), str(bare)], check=True)
    _in_design(p)
    p.tick()
    design = p.task_of("DESIGN")
    planner = {**thaw(design.data), "id": design.entity_id}
    trial = PiTrial(root=tmp_path / "trial", model_profiles=[PROFILE], probe=False, require_qualification=False)
    trial.cp, trial._repo_of = p.cp, lambda pid: bare
    port = lambda **kw: trial._task_workspace({**planner, "current_run_id": None, **kw})                 # noqa: E731

    def merged(n, name, text, actor=INTEGRATION_CONTROLLER):
        (src / name).write_text(text)
        git(src, "add", "-A")
        git(src, "commit", "-q", "-m", name)
        git(src, "push", "-q", str(bare), "HEAD:refs/heads/main")
        p.eng.put_record("verified_baseline", F.new_id("art"), {
            "project_id": p.prj, "commit": git(src, "rev-parse", "HEAD"), "tree": git(src, "rev-parse", "HEAD^{tree}"),
            "verified_commit": git(src, "rev-parse", "HEAD"), "sequence": n, "target_branch": "main", "evidence": ["ev_1"],
            "build_artifacts": {}, "config_digest": "sha256:" + "1" * 64, "capability_register_digest": "sha256:" + "2" * 64},
            project_id=p.prj, actor=dict(actor), idempotency_key=f"b{n}")
    assert port() == {"ref": f"projects/{p.prj}", "mode": "ro"}                       # nothing merged yet
    merged(1, "server.py", "print(1)\n")
    ws = port()
    assert ws == {"ref": f"inc/{design.entity_id}", "mode": "ro"}
    assert (tmp_path / "trial" / ws["ref"] / "server.py").read_text() == "print(1)\n"
    merged(2, "second.py", "print(2)\n")
    assert port() == ws and not (tmp_path / "trial" / ws["ref"] / "second.py").exists()      # this task keeps what it read
    assert thaw(p.proj("record:increment_workspace", design.entity_id).data)["view"] is True
    assert trial.task_workspace_path(design.entity_id) == tmp_path / "trial" / ws["ref"]
    (tmp_path / "trial" / ws["ref"]).rename(tmp_path / "trial" / "gone")
    with pytest.raises(PreconditionFailed, match="is gone"):                               # never silently another tree
        port()


def test_core2_02_a_baseline_the_integration_controller_did_not_write_is_not_read(p, tmp_path):
    _in_design(p)
    p.eng.put_record("verified_baseline", F.new_id("art"), {
        "project_id": p.prj, "commit": "a" * 40, "tree": "b" * 40, "sequence": 1, "evidence": ["ev_1"]},
        project_id=p.prj, actor=PLANNER, idempotency_key="forged")
    p.tick()
    task = p.task_of("DESIGN").entity_id
    with pytest.raises(PreconditionFailed, match="not written once by the integration"):
        p.cp.baseline_view(task, repo=tmp_path, workspace=tmp_path / "w")
