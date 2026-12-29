"""S2.4.1, S2.4.2, S2.6.4: the phase 2 design evaluation set (evals/design/phase2-dev) on the composed phase 2 plane.

`run_case` takes one case from an accepted request to the committed build tasks. Real: the control plane, the proposal pipeline with
the signed policy bundle, the repository index of the case's files, the design compiler, the owner's questions, P07 and the planner
admission. People are played: the owner approves what the case states and answers each question, a reviewer grants the reviews, an
expert's research plan and decisions are recorded. The design and the plan come from the ``designer`` only:

    designer.design(task) -> the body's `compilation` of design_compilation.submit
    designer.plan(task)   -> the body of task_graph.update

``task`` is what a DESIGN or PLANNING run sees: the exact context the plane builds for it, and after a refusal its reasons. A designer
never gets the case's reference. `ModelDesigner(complete)` turns any text completion function into a designer (design_eval_model.py).

The observation returned is read from the plane's records after the last step, never from the designer."""
from __future__ import annotations

import copy
import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Mapping

from asmh.core.api import InMemoryStateStore, PreconditionFailed, ReadView, new_id, thaw
from asmh.sched import phase2_design as PD
from asmh.sched.design_stage import content_digest
from asmh.sched.integration.githost import init_bare
from asmh.sched.phase2_gates import EVALUATION, VERIFIER
from asmh.sched.phase2_repo import RepositoryUnderstanding, provenance_problem
from asmh.sched.project import fire_project
from tests.dev import test_integration_flow as IF
from tests.dev.repo_fixture import git

SET = Path(__file__).resolve().parents[2] / "evals/design/phase2-dev"
MAX_ATTEMPTS = 3
SIGNALS = {"importance": 0.9, "severity": 0.0, "dependency_criticality": 0.5, "repair_cost": 0.3, "regression_history": 0.0,
           "budget_fit": 1, "expected_gain": 0.9, "evidence_uncertainty": 0.1}


@dataclass
class EvalTask:
    """What the designer is given. `keys`: the case's own names of the approved criteria (R1.AC1 -> its id in the project)."""
    kind: str
    project_id: str
    context: Mapping[str, str]
    keys: Mapping[str, str]
    platform: Any
    findings: list[str] = field(default_factory=list)


def _requirement(p, case, r, elic, parent=None):
    crits = [{k: c[k] for k in ("given", "when", "then")} for c in r["criteria"]]
    if parent is not None:
        t = p.task_of("DESIGN")
        return p.req.derive({**thaw(t.data), "id": t.entity_id}, {
            "parent": {"id": parent, "version": 1}, "title": r["title"], "statement": r["statement"], "kind": r["kind"],
            "priority": r["priority"], "rationale": "split by the design", "acceptance_criteria": [dict(c, parent_criteria=[]) for c in crits]},
            idempotency_key=f"derive-{r['key']}")
    nfr = {"quality_characteristic": r["target"]["characteristic"], "target": r["target"]["target"]} if r.get("target") else {}
    return p.req.draft({**thaw(elic.data), "id": elic.entity_id}, {
        "title": r["title"], "statement": r["statement"], "kind": r["kind"], "priority": r["priority"], "acceptance_criteria": crits,
        "source_refs": r["sources"], "assumption_ids": [], **nfr}, idempotency_key=f"draft-{r['key']}")


def _approve(p, rids):
    for rid in rids:
        p.req.submit_spec(rid, review=p.req.current_review(rid), elicitation_report=None, idempotency_key=f"spec-{rid}")
    IF.quality_review(p)
    for rid in rids:
        p.grant(p.proj("requirement", rid).data["pending_spec_approval"], IF.OWNER)
        p.fire("requirement", rid, "Q02")


def _project(case, registry):
    """The project in DESIGN with the case's approved requirements; returns (platform, {requirement key: id})."""
    store = InMemoryStateStore()
    p = IF.Platform(store, policy_engine=IF._policy_engine(registry, store), deployed_phase=2)
    pid, mint = new_id("prj"), IF.new_id
    IF.REQUEST_TEXT[pid] = case["request"]
    IF.new_id = lambda kind, *a, **k: pid if kind == "prj" else mint(kind, *a, **k)
    try:
        elic = IF.to_requirements(p)
    finally:
        IF.new_id = mint
    ids = {}
    first = [r for r in case["requirements"] if not r.get("parent")]
    for r in first:
        ids[r["key"]] = _requirement(p, case, r, elic)
    _approve(p, [ids[r["key"]] for r in first])
    IF.to_design(p)
    p.tick()
    for r in case["requirements"]:                        # C10.1: a child the design adds behaviour with, approved by the owner
        if r.get("parent"):
            ids[r["key"]] = _requirement(p, case, r, elic, ids[r["parent"]])
            _approve(p, [ids[r["key"]]])
    return p, ids


def _repository(p, case, work):
    src = Path(case["folder"]) / "repository"
    if not src.is_dir():
        return
    from tests.dev.test_phase2_repo import baseline
    repo = work / "repo"
    shutil.copytree(src, repo)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "baseline")
    baseline(p, repo, git(repo, "rev-parse", "HEAD").strip(), 1)
    ru = RepositoryUnderstanding(p.eng, p.prj, repo_of=lambda _p: repo, workdir=work / "index", clock=p.clock.iso)
    p.cp.register_repository(ru)
    ru.step()


def _decisions(p, case):
    """Each decision as an expert's ADR over a reviewed claim ledger, accepted by the design controller (SR-04)."""
    from asmh.sched import design_stage as DS
    from tests.dev.test_design_stage import example
    who = {"id": "eve", "kind": "human"}
    for n, d in enumerate(case.get("decisions") or ()):
        led = copy.deepcopy(example("artifacts", "claim-ledger", "valid-full"))
        led.update(project_id=p.prj, claims=[dict(led["claims"][0], id="CLM-1", status="SUPPORTED")])
        rec = DS.put_artifact(p.eng, DS.CLAIM_LEDGER, led, project_id=p.prj, actor=who, idempotency_key=f"ledger-{n}")
        p.grant(p.approvals.request(
            project_id=p.prj, kind="REVIEW", scope={"action": "approve.REVIEW", "target": f"artifact/{rec.entity_id}"},
            binds={"artifact_digests": [DS.content_digest(rec.data)]}, subject=("artifact", rec.entity_id), requested_by=IF.SVC,
            required_role="reviewer"), IF.REVIEWER)
        a = copy.deepcopy(example("entities", "architecture-decision", "valid-full"))
        a.pop("risk_acceptance_approval", None)
        a.update(id=new_id("adr"), project_id=p.prj, status="PROPOSED", unresolved_limitations=[], title=d["title"], choice="first",
                 checks=[{"kind": c["kind"], "ref": c.get("ref") or "json:" + json.dumps(c["rule"])} for c in d["checks"]],
                 evidence_refs=[{"id": rec.entity_id, "version": rec.version}],
                 options=[dict(a["options"][0], name="first", evidence_claims=["CLM-1"]),
                          dict(a["options"][1], name="second", evidence_claims=[])])
        out = DS.submit_adr(p.eng, a, project_id=p.prj, actor=who, idempotency_key=f"adr-{n}")
        DS.accept_adr(p.eng, out.entity_id, now=p.clock.dt(), idempotency_key=f"adr-{n}-accepted")


def _context(p, task) -> dict[str, str]:
    """The bundle the plane builds for the task's run, from the ports the trial composes (asmh.adapters.trial)."""
    from asmh.context.bundle import BundleStore
    from asmh.context.task_context import TaskContext
    from tests.dev.test_runflow import MODEL
    bundles = BundleStore()
    ctx = TaskContext(p.store, bundles=bundles, gateway_allows=lambda _c: True, proposal_kinds_of=lambda _r, _k: (),
                      model_of=lambda _t: (MODEL, {**MODEL, "data_class_permissions": ["SPEC", "SOURCE_CODE"]}),
                      protected_of=lambda _pid: (), source_texts=p.cp.design_compiler.source_texts)
    ref = ctx({"id": task.data["current_run_id"]}, {**thaw(task.data), "id": task.entity_id})
    got = json.loads(bundles.resolve(ref["ref"]))["contents"]
    return {str(k): v if isinstance(v, str) else json.dumps(v) for k, v in (got.items() if isinstance(got, dict) else enumerate(got))}


def _propose(p, task_id, token, kind, body, key):
    """One proposal of the running task through the control plane's pipeline; returns (accepted, reasons)."""
    try:
        content_digest(body)
    except ValueError as e:                               # half a surrogate pair, a number out of range: no digest, so no proposal (FR-17-5)
        return False, [f"the {kind} cannot be recorded as canonical JSON: {e}"]
    t = p.proj("task", task_id)
    run = SimpleNamespace(run_id=t.data["current_run_id"], task_id=task_id, lease_id=t.data["lease_id"], fencing_token=token,
                          project_id=p.prj, revoked=False)
    ack = p.cp.proposal_pipeline(decide=p.cp.policy_engine.decide).accept(run, {
        "run_id": run.run_id, "lease_id": run.lease_id, "fencing_token": token, "idempotency_key": key, "task_id": task_id,
        "proposal_id": new_id("prp"), "kind": kind, "target": {"entity": "task" if kind == "task_graph.update" else "artifact"}, "body": body})
    return ack["status"] == "ACCEPTED", [] if ack["status"] == "ACCEPTED" else [json.dumps(ack, default=str)[:3000]]


def _attempts(p, task, kind, make: Callable[[EvalTask], Any], wrap, keys, attempts):
    token, findings = IF.run_task(p, task.entity_id), []
    ctx = _context(p, p.proj("task", task.entity_id))
    refusals: list[str] = []
    for n in range(attempts):
        body = make(EvalTask(task.data["kind"], p.prj, ctx, keys, p, findings))
        if not isinstance(body, Mapping):
            refusals.append(f"the designer returned no {kind}")
            findings = [refusals[-1]]
            continue
        ok, findings = _propose(p, task.entity_id, token, kind, wrap(body), f"{kind}-{n + 1:04d}")
        if ok:
            return True, refusals
        refusals += findings
    return False, refusals


def _design_record(p):
    with p.store.read() as u:
        return PD.current_design_record(ReadView(u), p.prj)


def _questions(p):
    """The source of every extraction the plane asked the owner about."""
    out = {}
    for a in p.listing("approval"):
        x = p.proj(f"record:{PD.EXTRACTION}", a.data["subject"]["id"]) if a.data["subject"]["type"] == "artifact" else None
        if x is not None and a.data["required_role"] == "owner":
            out[a.entity_id] = str(x.data["source_id"])
    return out


def run_case(case: Mapping[str, Any], designer: Any, work: Path, registry: Any, *, attempts: int = MAX_ATTEMPTS) -> dict[str, Any]:
    work.mkdir(parents=True, exist_ok=True)
    p, ids = _project(case, registry)
    try:
        keys = {c["key"]: f"{ids[r['key']]}.AC{n}" for r in case["requirements"] for n, c in enumerate(r["criteria"], 1)}
        seen: dict[str, Any] = {"case": case["id"], "case_digest": case["digest"], "requirements": ids}
        _repository(p, case, work)
        _decisions(p, case)
        _ok, seen["refusals"] = _attempts(p, p.task_of("DESIGN"), "design_compilation.submit", designer.design,
                                          lambda b: {"compilation": dict(b)}, keys, attempts)
        rec = _design_record(p)
        if rec is not None:
            _after_design(p, case, designer, seen, ids, keys, attempts, work)
        with p.store.read() as u:
            approved = set(IF.DS.approved_criteria(ReadView(u), p.prj))
        seen["criteria"] = {k: c for k, c in keys.items() if c in approved}
        return json.loads(json.dumps(seen, default=str))
    finally:
        IF.REQUEST_TEXT.pop(p.prj, None)
        p.store.close()


def _after_design(p, case, designer, seen, ids, keys, attempts, work):
    seen["low_confidence"] = thaw(_design_record(p).data)["content"]["low_confidence_extractions"]
    p.cp.design_stage.step(p.prj)
    asked = _questions(p)
    seen["asked"] = sorted(set(asked.values()))
    for a in asked:                                       # the owner answers: yes, that is what it says
        p.grant(a, IF.OWNER)
    p.cp.design_stage.step(p.prj)
    IF.review_compiled_design(p, _design_record(p).entity_id)
    comp = seen["compilation"] = thaw(_design_record(p).data)["content"]
    gates = p.cp.phase2.gates
    with p.store.read() as u:
        view = ReadView(u)
        adrs, specs, problems = gates.rules(view, p.prj)
    seen["rules"] = {"adrs": adrs, "specs": specs, "problems": problems}
    IF.protected_tests(p, comp)
    try:
        fire_project(p.eng, p.prj, "P07", actor=IF.SVC, key="p07")
    except PreconditionFailed as e:
        seen["plan_refusals"] = [f"P07: {f}" for f in e.extensions["failed"]]
        return
    p.tick()
    planner = p.task_of("PLANNING")
    p.cp.capabilities.define(p.prj, [{"id": "CAP-1", "name": "the product", "requirement_refs": [
        {"id": r, "version": 1} for r in ids.values()]}], actor=IF.SVC, idempotency_key="caps-0")
    p.cp.capabilities.plan_cycle(p.prj, [{"objective": "o1", "class": "GROWTH", "capability": "CAP-1", "signals": SIGNALS}],
                                 actor=IF.SVC, idempotency_key="plan-1")
    _ok, seen["plan_refusals"] = _attempts(p, planner, "task_graph.update", designer.plan, dict, keys, attempts)
    seen["tasks"] = [{"ref": t.entity_id, "criteria": thaw(t.data["acceptance_criteria_refs"]), "depends_on": thaw(t.data.get("depends_on") or [])}
                     for t in p.tasks("IMPLEMENTATION")]
    if seen["tasks"] and (Path(case["folder"]) / "trees/good").is_dir():
        seen["quality"] = _quality(p, seen["tasks"][0]["ref"], Path(case["folder"]) / "trees/good", work / "increment")


def _quality(p, task_id, tree, work):
    """The quality gate's own record of the case's increment: `trees/good` is committed to a Git host as the change of the first build
    task, the plane's gate checks that tree as it checks a merge tree, and its evaluation is read back from the store. What is played is
    the merge request (nobody built or tested the tree); the gate measures, judges and stores by itself. None: it stored nothing."""
    host, gates = init_bare(work / "host.git"), p.cp.phase2.gates
    shutil.copytree(tree, work / "tree")
    git(work / "tree", "init", "-q", "-b", "main")
    git(work / "tree", "commit", "-qm", "empty", "--allow-empty")
    target = git(work / "tree", "rev-parse", "HEAD")
    git(work / "tree", "add", "-A")
    git(work / "tree", "commit", "-qm", "increment")
    git(work / "tree", "push", "-q", str(host.repo), "main:main")
    commit = host.head("main")
    mr = SimpleNamespace(id=new_id("art"), task=task_id, requested_commit=commit,
                         integration=SimpleNamespace(attempt_id=None, record={"tree": host.tree_of(commit), "target_revision": target}))
    p.eng.put_record("merge_request", mr.id, {"project_id": p.prj, "task": task_id, "requested_commit": commit, "integration": {"attempt_id": None, "record": mr.integration.record}},
                     project_id=p.prj, actor=IF.SVC, idempotency_key=f"mr:{mr.id}")
    gates.attach(p.prj, host=host, environment=SimpleNamespace(current_digest=lambda: None))          # no run measured anything, in no environment
    gates.check(p.prj, mr, p.cp.phase2.files(host, host.tree_of(commit)), work / "tree")
    with p.store.read() as u:
        rows = [r for r in ReadView(u).projections(f"record:{EVALUATION}") if r.data.get("project_id") == p.prj and r.data["merge_request"] == mr.id]
        if len(rows) != 1 or provenance_problem(ReadView(u), EVALUATION, rows[0].entity_id, VERIFIER):
            return None
        return thaw(rows[0].data)


# ------------------------------------------------------------------------------------------------ a designer over a model
class ModelDesigner:
    """A designer over any text completion function. The prompt is the plane's own context for the task and the K5 schema of the body;
    the answer is the last JSON object of the text, or nothing (which the plane is then not asked to accept)."""

    def __init__(self, complete: Callable[[str], str]):
        self.complete = complete

    def _ask(self, task: EvalTask, what: str, schema: str) -> Any:
        from asmh.schemas.registry import k5
        prompt = "\n\n".join([*(f"## {k}\n{v}" for k, v in task.context.items()),
                              f"The project id is {task.project_id}. Answer with one JSON object and nothing else: {what}, valid against\n"
                              + json.dumps(k5().validator(schema).schema),
                              *(["The control plane refused your last answer:\n" + "\n".join(task.findings)] if task.findings else [])])
        text = self.complete(prompt)
        m = re.search(r"\{.*\}", text, re.S)
        try:
            return json.loads(m.group(0)) if m else None
        except ValueError:
            return None

    def design(self, task: EvalTask) -> Any:
        return self._ask(task, "the design compilation", "artifacts/design-compilation.schema.json")

    def plan(self, task: EvalTask) -> Any:
        return self._ask(task, "the task graph update", "proposals/task-graph-update.schema.json")
