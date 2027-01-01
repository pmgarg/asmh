"""Greenfield pre-build flow on the composed control plane with a real Pi runtime (workstream C; A-PRN-1).

A project with an accepted request goes DISCOVERY -> ELICITATION -> RESEARCH -> DESIGN -> PLANNING; every stage's task is run
by a real Pi container whose only way to change state is a proposal (`propose` tool) through A's ProposalPipeline
and the owners' committers (C: discovery, requirements, elicitation, constraints; A: design records, task graph).
Between stages the driver plays the humans and the not-yet-composed services, and says so in the report:

* the owner grants the DISCOVERY approval, each SPEC approval and the design REVIEW (B's approval service, synthetic
  identities olivia / rita);
* the requirement review result attached by submit_spec is the integration-flow stand-in REVIEW (D's independent
  requirement review job is not composed here);
* the capability register and this cycle's objectives are defined from the approved requirements (A's SR-24 API),
  before the PLANNING run;
* a new product needs level 2 research (A's C09.1 depth selector): P03, then the RESEARCH run (CR-0014: it works
  in its own read-only context store) proposes the research plan, a reviewer grants a REVIEW bound to the plan's
  digest (the expert-review route of the capability-availability fallback), then P05;
* K6 `proposal.commit` is a stand-in that allows (B's PolicyEngine needs the signed policy bundle registry).

Test helper only (tests/dev/test_pi_greenfield.py). The trial driver is EXIT's asmh/evals/conductor.py with C's PiTrial."""
from __future__ import annotations

import json
import time
from typing import Any

from asmh.adapters.api import proposal_kinds_for, workspace_mode
from asmh.adapters.container.stores import expected_workspace
from asmh.context.api import BundleStore, TaskContext
from asmh.core.api import ReadView, new_id, thaw
from asmh.req.api import proposal_committers, request_ref_of
from asmh.sched import design_stage as DS
from asmh.sched.proposals import ProposalPipeline, design_committers, planner_committers
from tests.dev.test_integration_flow import OWNER, REVIEW, quality_review, REVIEWER, ROOT, SVC, fire_project
from tests.dev.test_pi_composed import BUDGET, PiPlatform, wait_for
from tests.dev.test_runflow import MODEL
from tests.dev.k5_fixtures import admit_synthetic, k5_project

PROFILE_DOC = {**MODEL, "data_class_permissions": ["SPEC", "SOURCE_CODE", "PROJECT_MEMORY", "TEST_DATA"],
               "max_output_tokens": 128000, "context_window": 1000000}   # run 20: Pi limits come from it
STAGES = ("DISCOVERY", "ELICITATION", "RESEARCH", "DESIGN", "PLANNING")


class AllowStandIn:
    """K6 proposal.commit stand-in (see module doc); records every input it was asked."""

    def __init__(self):
        self.inputs: list[dict[str, Any]] = []

    def __call__(self, inp):
        self.inputs.append(inp)
        return {"decision": "ALLOW", "reasons": ["driver stand-in: B's PolicyEngine is not composed here"]}


def platform(store, clock, root, script, **pi_kw) -> PiPlatform:
    """PiPlatform with the task context port (C12 TaskContext over a BundleStore), role workspace modes and A's
    ProposalPipeline with A's and C's committers."""
    bundles, decide = BundleStore(), AllowStandIn()

    def context(plat):
        plat.task_context = TaskContext(store, bundles=bundles, model_of=lambda t: (MODEL, PROFILE_DOC),
                                        gateway_allows=lambda dc: True, proposal_kinds_of=proposal_kinds_for,
                                        protected_of=_protected_of(plat, store))
        return plat.task_context

    def pipeline(plat):
        cs = planner_committers(plat.eng, plat.leases)
        cs.update(design_committers(plat.eng, lambda: clock.at))
        cs.update(proposal_committers(plat.req))
        return ProposalPipeline(store, committers=cs, decide=decide, clock=lambda: clock.at)

    def workspace(t):                     # CR-0014: research works in its own read-only context store
        want = expected_workspace(t["role"], str(t.get("current_run_id")))
        return want if "ref" in want else {"ref": "wt/1", "mode": workspace_mode(t["role"])}

    p = PiPlatform(store, clock, root, script, bundles=bundles, context=context, pipeline=pipeline,
                   workspace_port=lambda plat: workspace, **pi_kw)
    p.decide = decide
    return p


def start_project(p, request_text: str, *, title: str = "Greenfield product", budget=None) -> str:
    """A GREENFIELD project with an accepted request (as the API's accept handler records it), in DISCOVERY."""
    p.prj = new_id("prj")
    rid = new_id("art")
    accepted = p.eng.put_record("project_request", rid, {"artifact_type": "PROJECT_REQUEST", "project_id": p.prj,
                                                         "status": "ACCEPTED", "title": title, "text": request_text},
                                project_id=p.prj, actor=SVC, idempotency_key="req")
    p.eng.create("project", p.prj, project_id=p.prj, actor=SVC, idempotency_key="c",
                 data=k5_project(**{"project_id": p.prj, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                       "budget": dict(budget or BUDGET), "kind": "GREENFIELD",
                       "request_ref": request_ref_of(accepted)}))       # K5 artifactRef
    admit_synthetic(p.cp, p.prj)        # checkpoint 27 CP26-02: phase 1 runs only on owner-admitted synthetic data
    fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
    p.tick()
    return rid


def run_stage(p, kind: str, *, timeout: float = 600) -> dict[str, Any]:
    """Run the project's leased task of `kind` on the real runtime until its run ends."""
    t = p.task_of(kind)
    assert t.state == "LEASED", (kind, t.state)
    run = t.data["current_run_id"]
    p.tokens["wl-" + run] = run
    p.launcher.launch(run)
    p.cp.dispatcher.drain()
    t0 = time.monotonic()
    wait_for(lambda: p.state("execution_run", run) not in ("STARTING", "RUNNING", "RESUMING")
             or not p.adapter.alive(run), timeout=timeout)
    wait_for(lambda: p.state("execution_run", run) not in ("STARTING", "RUNNING", "RESUMING"), timeout=20)
    p.adapter.finished(run)
    acks = [thaw(a.data) for a in p.listing("record:proposal_ack") if a.data.get("run_id") == run]
    return {"stage": kind, "task": t.entity_id, "run": run, "run_state": p.state("execution_run", run),
            "task_state": p.state("task", t.entity_id), "wall_s": round(time.monotonic() - t0, 1),
            "acks": [{"kind": a.get("kind"), "status": a.get("status"),
                      **({"errors": [e.get("message", "")[:500] for e in (a.get("ack") or {}).get("errors") or ()]}
                         if a.get("status") == "REJECTED" else {})} for a in acks]}


def after_discovery(p) -> list[str]:
    """Owner grants the DISCOVERY approval; P02 -> REQUIREMENTS; the ELICITATION task is leased."""
    done = []
    for a in p.listing("approval"):
        if (a.data.get("kind") == "DISCOVERY" and a.state == "REQUESTED"
                and (a.data.get("scope") or {}).get("target") == f"project/{p.prj}"):
            p.grant(a.entity_id, OWNER)
            done.append(f"owner granted DISCOVERY {a.entity_id}")
    fire_project(p.eng, p.prj, "P02", actor=SVC, key="p02")
    p.tick()
    return done


def requirements(p, state=None) -> list:
    return [r for r in p.listing("requirement")
            if r.data.get("project_id") == p.prj and (state is None or r.state == state)]


def after_elicitation(p) -> list[str]:
    """Every drafted requirement gets the stand-in review and SPEC submission; the owner grants each SPEC approval
    (Q02); P04 -> DESIGN; the DESIGN task is leased."""
    done = []
    drafts = requirements(p, "DRAFT")
    for i, r in enumerate(drafts):
        p.req.submit_spec(r.entity_id, review=p.req.current_review(r.entity_id), elicitation_report=None, idempotency_key=f"spec-{i}")
    if drafts:
        quality_review(p)                       # cp22 F-runtime-02: the owner's human REQUIREMENT_REVIEW of the set
        done.append("human REQUIREMENT_REVIEW of the requirement set (all 29148 items PASS) granted by the owner")
    for i, r in enumerate(drafts):
        apr = p.proj("requirement", r.entity_id).data["pending_spec_approval"]
        p.grant(apr, OWNER)
        p.fire("requirement", r.entity_id, "Q02")
        done.append(f"stand-in review + owner SPEC grant for {r.entity_id}")
    fire_project(p.eng, p.prj, "P03", actor=SVC, key="p03")   # a new product needs level 2 research (C09.1)
    done.append("P03 -> RESEARCH")
    p.tick()
    return done


def after_research(p) -> list[str]:
    """Expert-review route of level 2 research (capability-availability fallback): a reviewer grants a REVIEW of each
    research plan the RESEARCH run proposed, bound to its current digest; P05 -> DESIGN; the DESIGN task is leased."""
    from asmh.sched.design_stage import RESEARCH_PLAN, content_digest
    done = []
    for rec in [r for r in p.listing(f"record:{RESEARCH_PLAN}") if r.data.get("project_id") == p.prj]:
        apr = p.approvals.request(project_id=p.prj, kind="REVIEW", scope={"action": "approve.REVIEW",
                                  "target": f"artifact/{rec.entity_id}"},
                                  binds={"artifact_digests": [content_digest(rec.data)]},
                                  subject=("artifact", rec.entity_id), requested_by=SVC, required_role="reviewer")
        p.grant(apr, REVIEWER)
        done.append(f"reviewer granted REVIEW of research plan {rec.entity_id}")
    fire_project(p.eng, p.prj, "P05", actor=SVC, key="p05")
    p.tick()
    return done


def design_compilation(p, kind: str = "API_OPERATION") -> dict[str, Any]:
    """The K5 design compilation the DESIGN run proposes for the project's APPROVED criteria (the real P07 checks
    it): one interface of `kind` realising every criterion, its tier-2 test obligation, one implementation step."""
    base = json.loads((ROOT / "asmh/schemas/examples/artifacts/design-compilation/valid-min.json").read_text())
    with p.store.read() as u:
        crits = DS.approved_criteria(ReadView(u), p.prj)
        rid = sorted(crits)[0].rsplit(".", 1)[0]
        req = u.projections.get("requirement", rid)
        # A's P07 refuses a compilation whose requirement_versions differ from the APPROVED versions (ws-a-core
        # be0b545): A's own reader where composed (ws-a-core 63ac443), else the same facts read here
        reader = getattr(DS, "approved_requirement_versions", None)
        versions = reader(ReadView(u), p.prj) if reader is not None else {
            r.entity_id: r.data.get("version", r.version) for r in u.projections.list("requirement")
            if r.data.get("project_id") == p.prj and r.state == "APPROVED"}
    # each node names a real requirement of the project (the example's placeholder id is refused as dangling)
    base["nodes"] = [dict(n, requirement={**n["requirement"], "id": rid, "version": req.data.get("version", req.version)})
                     for n in base["nodes"]]
    iface, ob = dict(base["interfaces"][0], id="IF-APPROVE", realises=crits), base["test_obligations"][0]
    if kind:
        iface = dict(iface, kind=kind, semantics=dict(iface["semantics"], operation="POST /expenses/{id}/approve"),
                     signature={"operation": "POST /expenses/{id}/approve"})
    base.update(project_id=p.prj, interfaces=[iface],
                requirement_versions=[{"id": k, "version": v} for k, v in sorted(versions.items())],
                # a CALL on the interface (the K5 example's EVENT trigger has no black-box route in D's capability
                # register, which A's design committer now consults at submit)
                test_obligations=[dict(ob, id="TO-APPROVE", interfaces=["IF-APPROVE"], criteria=crits, tier=2,
                                       contract=dict(ob["contract"], trigger={"kind": "CALL", "ref": "IF-APPROVE"}))],
                implementation_order=[{"interfaces": ["IF-APPROVE"], "layer": "api", "step": 1}])
    return base


def design_controller(p):
    """A's design-stage controller: the plane's own (cp.design_stage) where composed, else the same class."""
    return getattr(p.cp, "design_stage", None) or DS.DesignStageController(p.eng, p.approvals, p.clock.dt)


def after_design(p) -> list[str]:
    """A's design-stage controller asks for the REVIEW of the current design record (the DESIGN run is its author);
    the reviewer grants it; the next step registers the architecture checks; D's protected store holds the tier-2
    tests where the plane composes it (SR-15); P07 -> PLANNING (the real design predicates decide); the capability
    register and this cycle's objectives are defined from the approved requirements; the PLANNING task is leased."""
    ctl = design_controller(p)
    done = list(ctl.step(p.prj))
    recs = [r for r in p.listing("record:design_compilation") if r.data.get("project_id") == p.prj]
    ids = {r.entity_id for r in recs}
    for a in p.listing("approval"):
        d = thaw(a.data)
        if d.get("kind") == "REVIEW" and a.state == "REQUESTED" and (d.get("subject") or {}).get("id") in ids:
            p.grant(a.entity_id, REVIEWER)
            done.append(f"reviewer granted REVIEW of design record {d['subject']['id']}")
    if hasattr(p, "protected_store"):
        from tests.dev.test_integration_flow import protected_tests
        for rec in recs:
            protected_tests(p, thaw(rec.data).get("content") or {})
    done += ctl.step(p.prj)
    from tests.dev.methods_signed import sign_methods
    sign_methods(p.store, p.approvals, p.prj)
    fire_project(p.eng, p.prj, "P07", actor=SVC, key="p07")
    p.tick()
    approved = requirements(p, "APPROVED")[:3]
    caps = [{"id": f"CAP-{i + 1}", "name": thaw(r.data).get("title", r.entity_id)[:80],
             "requirement_refs": [{"id": r.entity_id, "version": r.data["version"]}]} for i, r in enumerate(approved)]
    p.cp.capabilities.define(p.prj, caps, actor=SVC, idempotency_key="caps-0")
    sig = {"importance": 0.9, "severity": 0.0, "dependency_criticality": 0.5, "repair_cost": 0.3,
           "regression_history": 0.0, "budget_fit": 1, "expected_gain": 0.9, "evidence_uncertainty": 0.1}
    sel = p.cp.capabilities.plan_cycle(p.prj, [{"objective": f"deliver {c['id']}", "class": "GROWTH",
                                                "capability": c["id"], "signals": sig} for c in caps],
                                       actor=SVC, idempotency_key="plan-1")
    done.append(f"capability register defined ({len(caps)}), cycle objectives {sel}")
    return done


def flow(p, request_text: str, *, stages=STAGES, timeout: float = 600, before=None, budget=None) -> dict[str, Any]:
    """Run the stages in order; stop at the first stage whose run does not complete or whose follow-up fails.
    `before(p, kind)` runs before each stage (the scripted test feeds the model double there)."""
    report: dict[str, Any] = {"project": None, "stages": [], "driver": []}
    start_project(p, request_text, budget=budget)
    report["project"] = p.prj
    follow = {"DISCOVERY": after_discovery, "ELICITATION": after_elicitation, "RESEARCH": after_research,
              "DESIGN": after_design}
    for kind in stages:
        if before is not None:
            before(p, kind)
        st = run_stage(p, kind, timeout=timeout)
        report["stages"].append(st)
        if st["run_state"] != "COMPLETED":
            report["stopped"] = f"{kind} run ended {st['run_state']}"
            break
        if kind in follow and kind != stages[-1]:
            try:
                report["driver"] += follow[kind](p)
            except Exception as e:  # noqa: BLE001 - reported: the model's artifacts did not let the flow advance
                report["stopped"] = f"after {kind}: {type(e).__name__}: {e} {getattr(e, 'extensions', '')}"[:2000]
                break
    report["project_state"] = p.state("project", p.prj)
    report["requirements"] = {r.entity_id: r.state for r in requirements(p)}
    report["tasks"] = [{"kind": t.data.get("kind"), "state": t.state, "objective": t.data.get("objective")}
                       for t in p.tasks() if t.data.get("project_id") == p.prj]
    report["k6_asked"] = [i["action"]["params"]["kind"] for i in p.decide.inputs]
    return report


def _protected_of(plat, store):
    """C4: the plane's protected material (D's store through the composed control plane, when it has one)."""
    from asmh.context.api import plane_protected_of
    from asmh.verify.api import CONTROLLER
    return plane_protected_of(store, lambda pid: plat.cp.protected_store_of(pid), CONTROLLER,   # read when used
                              qa_reference_of=lambda pid: [], grader_material_of=lambda pid: [])   # none held here
