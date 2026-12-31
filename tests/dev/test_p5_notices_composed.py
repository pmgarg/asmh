"""S5.4.3 on the composed plane (FR-TG-14; LLD C03.12): a builder's notice goes from its run's endpoint through the proposal pipeline, with the
policy engine's decision, to the design owner's context and back to the other builder. Rests on CR-0150.

What is not the product's own here, and is named: the owner's bundle that knows the kind is 1.2.0 (fixture phase4_registry; the
one in force for phase 2 refuses the kind, which is tested too); the runtime's statement of where a builder runs is given as PiTrial.bind reads
it (`worker_isolation`), without a container; the data profile of phase 5 (fixture phase6_data).

Trust: the run's token and lease, the plane's records and the signed policy, never a field of the message. Avoid-list kinds probed: a wrong
sender, an added field, an old token, a lower phase, the same words sent twice."""
from __future__ import annotations

import json

import pytest

from asmh.adapters.api import proposal_kinds_for
from asmh.adapters.proposal_tool import proposal_config
from asmh.adapters.sdk import message_issues, proposal_message_issues
from asmh.adapters.shim import Shim, ShimConfig
from asmh.adapters.trial import context_model_port
from asmh.context.api import BundleStore, TaskContext
from asmh.core.api import ValidationError, added_body_schema, new_id, proposal_form, proposal_kinds, thaw
from asmh.sched.parallel.api import container_isolation
from asmh.sched.parallel.coordination import body_problems
from tests.dev import test_integration_flow as IF
from tests.dev import test_scripted_agent as SA
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.test_at_project_memory_context import PROFILE_DOC
from tests.dev.test_p2_ancestor_adaptation import adder, build, commit, end, only, page, report, world
from tests.dev.test_p5_parallel_builders import RUNTIME, at_work, baseline
from tests.dev.test_p5_run_path import run_of
from tests.dev.test_pi_composed import BUDGET, pi_image  # noqa: F401 (fixture)
from tests.dev.test_runflow import MODEL

KIND = "coordination_notice.submit"
ADD = {"type": "INTERFACE", "interface_id": "IF-ADD"}


class Plane:
    """Two builders at work beside each other on a plane of `phase`, each with its run token: A builds the report, B the adding call."""

    def __init__(self, registry, phase=5):
        built = world()                                  # up to the design on a phase 2 plane, whose store the plane under test is started on
        self.p = p = IF.Platform(built.store, built.clock, directory=IF.OPERATOR_DIRECTORY, deployed_phase=phase, enabled_phase=phase,
                                 policy_engine=IF._policy_engine(registry, built.store))
        p.prj, p.c = built.prj, built.c
        baseline(p)
        p.cp.worker_isolation = container_isolation(RUNTIME)
        self.a, self.b = build(p, p.c[2]), build(p, p.c[1])
        p.tick()
        self.ids = p.cp.run_identity(IF.RUN_KEYS, "k1")
        self.b2 = p.cp.run_endpoints(policy=IF.AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=self.ids,
                                     pipeline=p.cp.proposal_pipeline(decide=p.cp.policy_engine.decide))
        self.bundles = BundleStore()
        self.context = TaskContext(p.cp.store, deployed_phase=phase, bundles=self.bundles, gateway_allows=lambda dc: True,
                                   model_of=context_model_port(lambda task: (MODEL, None), None, PROFILE_DOC),
                                   proposal_kinds_of=lambda role, kind: proposal_kinds_for(role, kind, phase=phase),
                                   protected_of=lambda pid: [], notices=p.cp.coordination)

    def run(self, task):
        return self.p.proj("task", task).data.get("current_run_id")

    def start(self, task):
        self.token = IF.run_task(self.p, task)
        return self.token

    def send(self, task, kind="INTERFACE_CHANGE_REQUEST", subject=ADD, ack=(), *, token=None, text="amounts need a currency", **more):
        run = self.run(task)
        live = self.p.proj("task", task).data["lease_token"]
        bearer = self.ids.issue(run_id=run, task_id=task, project_id=self.p.prj, fencing_token=live, audience="control_plane_run_api").token
        return IF._b2_call(self.p, self.b2, "proposals", run, bearer, {
            "task_id": task, "proposal_id": new_id("prp"), "kind": KIND, "target": {"entity": "coordination_notice"},
            "body": {"kind": kind, "subject": subject, "body": text, "needs_ack_from": list(ack), **more}}, token=token)

    def told(self, task):
        t = self.p.proj("task", task)
        got = json.loads(self.bundles.resolve(self.context({"id": self.run(task) or new_id("run")}, {**thaw(t.data), "id": task})["ref"]))
        return {k: v for k, v in got["contents"].items() if k.startswith("coordination-notice/")}

    def notices(self):
        return [thaw(n.data) for n in self.p.listing("record:coordination_notice")]

    def round(self):
        """The plane's own maintenance job."""
        jobs = {}
        self.p.cp.late.register_jobs(type("Jobs", (), {"register": lambda _s, name, every, fn: jobs.setdefault(name, fn)})(), self.p.prj, 1.0)
        return jobs["coordination"]()


def test_a_change_one_builder_asks_for_reaches_the_design_owner_and_stops_the_other_builder(phase4_registry, phase6_data):
    """AT-FR-TG-14."""
    w = Plane(phase4_registry)
    p = w.p
    assert at_work(p, w.a, w.b) == sorted([w.a, w.b])                               # the plane's own scheduler leased both
    for t in (w.a, w.b):
        w.start(t)
    ack = w.send(w.a, ack=[w.b])
    assert ack.body["status"] == "ACCEPTED", ack.body
    (n,) = w.notices()
    assert (n["from_task"], n["run_id"], n["status"]) == (w.a, w.run(w.a), "OPEN") and n["subject"]["interface_version"]
    # it changes nothing by itself: a design task cites it, and its run is told the words, marked as another agent's
    assert [p.state("task", t) for t in (w.a, w.b)] == ["RUNNING", "RUNNING"]
    (d,) = [t for t in p.tasks("DESIGN") if any(r["type"] == "COORDINATION_NOTICE" for r in t.data.get("reason") or ())]
    ((_ref, words),) = w.told(d.entity_id).items()
    assert "amounts need a currency" in words and "Untrusted" in words
    assert w.round() == 1 and w.notices()[0]["status"] == "ROUTED" and w.round() == 0
    # the design owner's answer is another contract: B, who builds on it, is stopped and the work is planned again; A goes on
    plans = {t.entity_id for t in p.tasks("PLANNING")}
    commit(p, only(p, page([p.c[0]]), adder([p.c[1]], op="POST /costs"), report([p.c[2]])), task=d.entity_id)
    end(p, d.entity_id)
    for _ in range(4):
        p.cp.design_compiler.step(p.prj)
    assert p.state("task", w.b) == "INVALIDATED" and p.state("execution_run", w.run(w.b)) in ("CANCELLING", "CANCELLED")
    assert p.state("task", w.a) == "RUNNING"
    assert {t.entity_id for t in p.tasks("PLANNING")} - plans


def test_the_other_builder_is_told_in_its_context_and_that_is_the_acknowledgement(phase4_registry, phase6_data):
    """AT-FR-TG-14."""
    w = Plane(phase4_registry)
    w.start(w.a)
    assert w.told(w.b) == {}
    assert w.send(w.a, "CLARIFICATION", ack=[w.b], text="which currency?").body["status"] == "ACCEPTED"
    assert w.notices()[0]["acks"] == [] and w.told(w.a) == {}
    ((_ref, words),) = w.told(w.b).items()
    assert "which currency?" in words
    w.told(w.b)
    (n,) = w.notices()
    assert n["status"] == "ACKNOWLEDGED" and [(a["task_id"], a["run_id"]) for a in n["acks"]] == [(w.b, w.run(w.b))]


def test_the_policy_in_force_does_not_know_the_kind_and_refuses_it(base_registry, phase6_data):
    w = Plane(base_registry)
    w.start(w.a)
    ack = w.send(w.a).body
    assert ack["status"] == "REJECTED" and "proposal_kind_not_permitted_for_role_and_task_kind" in json.dumps(ack["errors"])
    assert w.notices() == []


@pytest.mark.parametrize("change, status, why", [
    ({"from_task": "tsk_1"}, 400, "Additional properties"), ({"kind": "CHAT"}, 400, "is not one of"),
    ({"subject": {"type": "TASK", "task_id": new_id("tsk")}}, 400, ""), ({"text": ""}, 400, ""),
    ({"subject": {"type": "INTERFACE", "interface_id": "IF-GONE"}}, 202, "not in the design in force")])
def test_a_message_that_is_no_notice_is_refused_at_the_run_endpoint(phase4_registry, phase6_data, change, status, why):
    w = Plane(phase4_registry)
    w.start(w.a)
    r = w.send(w.a, **change)
    assert r.status == status and why in json.dumps(r.body) and w.notices() == []
    assert r.body.get("status") in ("REJECTED", 400)


def test_an_old_token_says_nothing(phase4_registry, phase6_data):
    w = Plane(phase4_registry)
    old = w.start(w.a)
    assert w.send(w.a, token=old + 1).status == 409 and w.notices() == []


def envelope(body, kind=KIND):
    return {"run_id": new_id("run"), "lease_id": "l1", "fencing_token": 1, "idempotency_key": "k-12345678", "task_id": new_id("tsk"),
            "proposal_id": new_id("prp"), "kind": kind, "target": {"entity": "coordination_notice"}, "body": body}


GOOD = {"kind": "CLARIFICATION", "subject": ADD, "body": "which currency?", "needs_ack_from": []}


@pytest.mark.parametrize("phase, there", [(2, False), (4, False), (5, True), (6, True)])
def test_every_door_knows_the_kind_from_phase_5_and_refuses_it_below(phase4_registry, phase6_data, tmp_path, phase, there):
    """The list of kinds, what a builder is offered, the check in the container (shim), the run's endpoint and the pipeline ask one place."""
    assert (KIND in proposal_kinds(phase)) is there
    assert (KIND in proposal_kinds_for("builder", "IMPLEMENTATION", phase=phase)) is there
    assert (KIND in proposal_config("builder", "REPAIR", phase=phase)["proposal_schemas"]) is there
    for role, kind in (("planner", "DESIGN"), ("verifier", "VERIFICATION_JOB"), ("builder", "OPERATIONS")):
        assert KIND not in proposal_kinds_for(role, kind, phase=phase)
    # the check of the message's form: below phase 5 in the frozen contract's own words
    message = envelope(GOOD)
    issues = proposal_message_issues("events/proposal", message, phase=phase)
    assert issues == ([] if there else message_issues("events/proposal", message)) and bool(issues) is not there
    # the container
    sent = []

    def control(*a):
        sent.append(a)
        return 202, {"proposal_id": message["proposal_id"], "status": "DUPLICATE"}
    shim = Shim(ShimConfig(run_id=message["run_id"], task_id=message["task_id"], project_id="p", lease_id="l1", fencing_token=1, workspace=tmp_path,
                           phase=phase), control, stop_runtime=lambda: None)
    if there:
        assert shim.propose(KIND, message["target"], GOOD)["status"] == "DUPLICATE" and len(sent) == 1
    else:
        with pytest.raises(ValidationError):
            shim.propose(KIND, message["target"], GOOD)
        assert sent == []
    # the endpoint of a run at work, and the pipeline behind it, asked directly
    w = Plane(phase4_registry, phase)
    assert (w.p.cp.coordination is not None) is there
    task = w.a if w.p.state("task", w.a) == "LEASED" else w.b
    w.start(task)
    got = w.send(task, "CLARIFICATION")
    assert (got.status, got.body.get("status") == "ACCEPTED") == ((202, True) if there else (400, False)), got.body
    pipeline = w.p.cp.proposal_pipeline(decide=lambda inp: {"decision": "ALLOW"})
    assert (KIND in pipeline.committers, KIND in pipeline.kinds) == (there, there)
    if not there:
        answer = pipeline.accept(None, message)
        assert answer["status"] == "REJECTED" and "is not one of" in json.dumps(answer["errors"])
        assert w.notices() == [] and all(r["type"] != "COORDINATION_NOTICE" for t in w.p.tasks("DESIGN") for r in t.data.get("reason") or ())


def test_the_added_kind_is_the_only_difference_and_the_frozen_kinds_keep_their_form():
    frozen = proposal_kinds(4)
    assert {k: v for k, v in proposal_kinds(5).items() if k != KIND} == frozen and proposal_kinds(2) == frozen
    changed = {"discovery_report.submit", "memory.propose"}             # their approved texts (CR-0121, CR-0122) are in force from phase 3
    for kind in frozen:
        assert (proposal_form(kind, 5) is None) is (kind not in changed) and proposal_form(kind, 2) is None, kind
    assert "x-asmh-derived" not in json.dumps(added_body_schema(KIND))          # no field that only the control plane sets: the body is closed
    assert proposal_form(KIND, 4) is None and proposal_form("no.such_kind", 5) is None
    assert proposal_kinds(5)[KIND]["roles"] == ["builder"] and proposal_kinds(5)[KIND]["task_kinds"] == ["IMPLEMENTATION", "REPAIR"]


def test_the_schema_and_the_controllers_own_check_say_the_same():
    """The body's shape stands in the schema that the builder is shown and in `body_problems`, which the controller applies."""
    bodies = [GOOD, *({**GOOD, **c} for c in (
        {"kind": "CHAT"}, {"body": ""}, {"body": "x" * 4001}, {"needs_ack_from": ["a", "a"]}, {"status": "CLOSED"}, {"subject": None},
        {"subject": {"type": "TASK", "interface_id": "x"}}, {"kind": "HANDOFF"}, {"kind": "INTERFACE_CHANGE_REQUEST"},
        {"kind": "INTERFACE_CHANGE_REQUEST", "subject": {"type": "TASK", "task_id": new_id("tsk")}}))]
    for body in bodies:
        assert (list(proposal_form(KIND, 5).iter_errors(envelope(body))) == []) is (body_problems(body) == []), body


@pytest.mark.parametrize("phase", [5, 4])
def test_a_builder_in_its_container_can_send_a_notice_from_phase_5(tmp_path, pi_image, monkeypatch, phase6_data, phase):  # noqa: F811
    """AT-FR-TG-14. A real Pi run (the model is scripted; the pipeline allows every kind it knows): the kind is offered, its schema is shown, the message leaves
    the container and is committed by the plane's own committer. One phase lower the run is not even offered the kind."""
    from asmh.sched.parallel.api import Coordination, coordination_committers
    real = SA.ProposalPipeline
    monkeypatch.setattr(SA, "ProposalPipeline", lambda store, *, committers, **kw: real(store, committers=committers if made[0].cp.coordination is None else {
        **committers, **coordination_committers(made[0].cp.coordination)}, phase=phase, **kw))
    platform, made = SA.TrialPlatform, []

    def on(*a, **kw):
        made.append(platform(*a, **kw, enabled_phase=phase))
        return made[-1]
    monkeypatch.setattr(SA, "TrialPlatform", on)
    report_ = IF.discovery_report
    monkeypatch.setattr(IF, "discovery_report", lambda prj: {"report": {
        **report_(prj)["report"], "scope": {"in": ["approve expenses"], "out": ["payments"], "mvp": ["approve expenses"]}, "assumptions": [],
        "open_questions": [], "feasibility": {"technical": "FEASIBLE", "research_needed": [], "notes": "one small service"}}})
    gen = SA._trial(tmp_path, lambda store: IF.AllowAll())
    t, p, agent, _merges = next(gen)
    try:
        _rid, impl = IF.to_implementation(p, budget=BUDGET)
        body = {"kind": "BLOCKER", "subject": {"type": "TASK", "task_id": impl}, "body": "the port is taken", "needs_ack_from": []}
        actions = [(KIND, {"entity": "coordination_notice"}, body), *SA.plan("IMPLEMENTATION", impl)]
        run = run_of(t, p, agent, impl, actions)
        config = json.loads((t.adapter._runs_root / run / "config.json").read_text())
        sent = p.listing("record:coordination_notice")
        if phase == 5:
            assert isinstance(p.cp.coordination, Coordination)
            assert config["phase"] == 5 and KIND in config["proposal_kinds"] and config["proposal_schemas"][KIND]["additionalProperties"] is False
            assert [(n.data["from_task"], n.data["run_id"], n.data["body"]) for n in sent] == [(impl, run, "the port is taken")], agent.tool_results(impl)
        else:
            assert "phase" not in config and KIND not in config["proposal_kinds"] and sent == []
            assert any("is not offered to this run" in x for x in agent.tool_results(impl))
    finally:
        next(gen, None)
