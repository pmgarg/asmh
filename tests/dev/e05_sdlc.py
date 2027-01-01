"""Phase 1 exit gate E05, "$0 full product SDLC" (independent review, checkpoint 30): ONE composed plane (PiTrial on
the real Pi runtime with C's ScriptedAgent the only double, D's verification and integration plane composed by
production code, B's signed evidence, D's persistent protected store, one SQLite store) takes ONE project through:

1. greenfield: the accepted request, the discovery / spec / review / test-review approvals (the CR-0012 evaluation
   operator and the labelled DEVELOPMENT stand-ins every scripted trial uses), planning, a build in a real Pi sandbox,
   D's verification, the merge through the integration controller, MERGE_CANDIDATE product validation (the product's
   build.sh, install.sh, service start, readiness, health and black-box journeys), system verification: DONE;
2. a wait and a restart: process 1 stops at the top of a launcher turn while an approval of the project is REQUESTED
   (nothing after that point runs, everything committed stays on disk); process 2 is a fresh plane on the same files
   (C02.7 recovery through ControlPlane.start) that decides that approval and finishes the greenfield;
3. brownfield / DAG: the owner's second request on the SAME project (a new version of an approved requirement, Q04
   with A's replanner fan-out, then the owner's P06 change: REQUIREMENTS again), process 3 drives it: re-elicitation,
   re-design, re-planning of a four-task diamond DAG on the existing product (A, B(A), C(A), D(B, C); cold review
   CP31 F4); B and C may start only on a verified baseline holding A's merge; B's first build breaks the protected add
   test that passed in the signed integration verification of that baseline, so D routes a PASS_TO_PASS regression
   (C02 start checkpoint, D held), B's repair RESTARTs from the checkpoint, D starts only on a verified baseline holding
   both B's repair and C's merge; DONE again;
4. protected evidence: every criterion of the final system verification has signed PASS evidence (verified with B's
   verifier); the project is archived (asmh.evals.run_archive, sealed with a per-test key) and the current checks are
   replayed over the archive at no model cost (the replay of tools/replay_checks.py): ok, complete, bound positives;
   one altered byte and a replaced policy digest (unsealed, and re-sealed with the runner's key) are each refused;
   the summary names the harness's code commit and tree (F6);
5. zero charge: every run's usage records reconciled against the budget ledger (asmh.api.api reconcile_run: synthetic
   USD equal, every call exactly, no unreconciled call; F5), no paid call claimed a reservation in the runner-local
   registry (provider charge 0), every run's recorded model provenance is TEST_DOUBLE and the scripted double answered
   the model calls; no dependency downgrade: the greenfield build declares one admitted dependency (asmhdemo and its
   closure, admitted by B's controller from the approved registry, F13) in the product's asmh.deps.json, compared at
   the greenfield and the final baseline (a git error fails), and the harness's own uv.lock across the run.

Also recorded: the platform's fail-closed DENYs per run from the policy log (e05["fail_closed_retries"], F12; the
scripted agent re-issues each once) and process 1's conductor errors and blockers (asserted none, F15).

Each scenario is recorded on its own in the report's "E05" object: SUCCESS, UNSUCCESSFUL (with the reason: an
ordinary fail-closed event of the platform that stopped it is recorded so, never counted as success) or NOT_RUN; the
test fails unless every scenario is SUCCESS. Composed as tests/dev/kvm_eval_trial.py composes the phase 1 trial
(`microvm`: every agent run in B's Firecracker microVM and every verification step on D's microVM executor), or with
microvm=None on Docker (the local development composition: Pi containers, the container verifier).

Stand-ins (cold review CP31 F2: every one, and every test port of the harness plane, is listed in STAND_INS and
recorded in e05["stand_ins"]; each process asserts the CheckpointControlPlane guard stand-ins it used, none): the model (ScriptedAgent), the human reviewers of a scripted
trial (TrialSourceReviewer, TrialRequirementReviewer, dev_qa_register: DEVELOPMENT), the evaluation operator's rule
decisions, the human QA decision closing a ticket that only records the merge tree's pending source review
(tests/dev/test_cp30_dag_regression.scripted_qa_closes_pending_review_tickets), the owner's second request (made here
through the plane's own requirement service and engine as the owner principal), the synthetic clock; the test ports
MergePolicy, the constant policy digest POL, qa_register, the synthetic evidence keys, the per-test seal key and the
local approved package registry; and log_anchor, data_protection, registration, requirement_review, source_review and
test_review are not composed. E05 runs on the test harness plane (tests/dev/test_integration_flow.trial), not through
QualifiedTrialRunner.

Production defects E05 found on this path (fixed at the root, each failing first on unchanged source):
1. the design stage escalated the superseded design record of a change as a VERIFIER_CAPABILITY_GAP (its obligations
   cover criteria no longer approved): an open owner ESCALATION that held the finished change out of DONE
   (tests/dev/test_cr0022_capability_gap.py test_a_design_compiled_against_a_superseded_requirement_version_*);
2. no build of the change could start: the warm start judged the delivered baseline's evidence against the versions in
   force, where the superseded requirement version is not, so every record read STALE
   (tests/dev/test_cp31_e05_baseline_after_change.py)."""
from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from asmh.core.api import SqliteStateStore, thaw
from asmh.sched.task_effects import RUN_TERMINAL
from tests.dev import test_integration_flow as IF
from tests.dev.test_cp30_dag_regression import (CLOSED_BY_SCRIPTED_QA, REGRESSED_SERVER, ProcessLost, baselines_of, files_of, record,
                                                scripted_qa_closes_pending_review_tickets, start_checkpoints_of)

ROOT = Path(__file__).resolve().parents[2]
FORMAT = "asmh-e05/1"
SCENARIOS = ("greenfield", "wait_restart", "brownfield_dag", "regression_routed", "protected_evidence",
             "archive_replay", "zero_charge", "no_dependency_downgrade")
# cold review CP31 F4: a diamond (two siblings on bf-a, a join on both), the regression in bf-b
BF_DAG = (("bf-a", ()), ("bf-b", ("bf-a",)), ("bf-c", ("bf-a",)), ("bf-d", ("bf-b", "bf-c")))
SECOND_REQUEST = " Second request: the service also ships one feature module per planned increment."


# ------------------------------------------------------------------ the agent side (real Pi, scripted model)
def e05_build(p, t):
    """The scripted builder of every build task (the model double's tool calls): the whole product, for a brownfield
    task its own feature module, commit, merge.request. B's FIRST build (before its regression is recorded) breaks the
    add endpoint's JSON `sum` (the protected tests' Then) and adds a stray module; its repair (once C02 recorded the
    start checkpoint) writes the good product and its module only."""
    from tests.dev import test_verify_service as TVS
    ref = t.data.get("client_ref")
    files = {"calc/__init__.py": TVS.GOOD, "tests/test_calc.py": TVS.VISIBLE, **IF.TRIAL_FILES}
    deps = []
    if ref not in dict(BF_DAG) and E05Runtime.registry is not None:
        deps = dependency_acts(E05Runtime.registry)
    if ref in dict(BF_DAG):
        files[f"{ref.replace('-', '_')}_feature.py"] = f"FEATURE = {ref!r}\n"
    if ref == "bf-b" and not start_checkpoints_of(p, t.entity_id):
        files["server.py"] = REGRESSED_SERVER
        files["regressed_extra.py"] = "STRAY = 1\n"
    acts = deps + [("write", k, v) for k, v in files.items()] + [("commit", f"build {ref} {t.entity_id}")]
    acts.append(("merge.request", None, {"source_branch": f"task/{t.entity_id}", "target_branch": "main",
                                         "commit": "{{commit}}"}))
    crit = thaw(t.data["acceptance_criteria_refs"])[0]
    return acts + [("claim", crit, "a manager can approve a pending expense"), ("text", f"Built {ref}.")]


def _dep(reg, name, version, *, direct):
    f = reg.projects[name][version]["file"]
    return {"ecosystem": "pypi", "name": name, "version": version, "registry": "pypi-proxy",
            "integrity_hash": "sha256:" + f["digests"]["sha256"], "direct": direct,
            "reason": "the add service declares asmhdemo" if direct else "required by asmhdemo"}


def dependency_acts(reg) -> list:
    """Cold review CP31 F13: the greenfield builder declares one admitted third-party dependency, as
    tests/dev/kvm_dep_mediation.py's builder does: `dependency.add` of asmhdemo 1.0.0 and its closure member asmhdep
    2.0.0 through the proposal pipeline (B's dependency controller admits them, product scope), then the admission in
    the product's asmh.deps.json (admission id from the proposal's ack)."""
    sha = {n: "sha256:" + reg.projects[n][v]["file"]["digests"]["sha256"] for n, v in DEPENDENCY}
    return [("dependency.add", {"entity": "dependency"}, _dep(reg, "asmhdep", "2.0.0", direct=False)),
            ("dependency.add", {"entity": "dependency"}, _dep(reg, "asmhdemo", "1.0.0", direct=True)),
            ("write", "asmh.deps.json", json.dumps(
                {"format": "asmh-deps/1", "dependencies": [
                    {"name": n, "version": v, "sha256": sha[n], "admission_id": "{{ack:committed.id}}"}
                    for n, v in DEPENDENCY]}, indent=1) + "\n")]


DEPENDENCY = (("asmhdemo", "1.0.0"), ("asmhdep", "2.0.0"))


class E05Runtime(IF.PiRuntime):
    """The trial's PiRuntime (real Pi sandboxes, ScriptedAgent the only double) with E05's builds. A build plan is fixed
    when its run is launched (a repair run of the same task gets a fresh plan from committed state). At the top of
    every launcher turn `observe(rt)` sees the plane and `stop(rt) -> reason | None` is the process dying there."""
    stop = None
    observe = None
    registry = None             # the approved package registry of the greenfield build's dependency (F13)

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.planned: dict = {}

    def launch_all(self, pid):
        if E05Runtime.observe is not None:
            E05Runtime.observe(self)
        why = E05Runtime.stop(self) if E05Runtime.stop is not None else None
        if why:
            raise ProcessLost(why)
        scripted_qa_closes_pending_review_tickets(self.p)
        for t in self.p.tasks():
            run = t.data.get("current_run_id")
            if t.state == "LEASED" and run and self.planned.get(t.entity_id) not in (None, run):
                self.plans.pop(t.entity_id, None)              # a new run of the task: plan it afresh
                if self.agent is not None:
                    for k in [k for k in self.agent._plans if k[1] == t.entity_id]:
                        self.agent._plans.pop(k)
        return super().launch_all(pid)

    def plan(self, t):
        if t.data.get("kind") == "IMPLEMENTATION":
            self.planned[t.entity_id] = t.data.get("current_run_id")
            return e05_build(self.p, t)
        return super().plan(t)


def brownfield_script(change_seq: int, planned: list):
    """The scripted planner of the second request. Its capability is REGRESSED by the change (the delivered
    criteria's requirement was superseded), so SR-24 derives the cycle's class REPAIR. Once a DESIGN of the change
    (completed after it) exists and the DAG is not yet in the graph: the three-task DAG on the existing product;
    otherwise (a planning run opened by the change before its design, or after the DAG was admitted) the same cycle
    with no new task."""
    def planning(p, t):
        designs = sorted((d for d in p.tasks("DESIGN") if d.state == "SUCCEEDED" and d.last_seq > change_seq),
                         key=lambda d: d.last_seq)
        admitted = any(x.data.get("client_ref") in dict(BF_DAG) for x in p.tasks("IMPLEMENTATION"))
        design = designs[-1] if designs else max(p.tasks("DESIGN"), key=lambda d: d.last_seq)
        refs = thaw(design.data["requirement_refs"])
        items = []
        if designs and not admitted:
            planned.append(t.entity_id)
            items = [dict(IF.build_item(refs[0]["id"], getattr(p, "task_budget", IF.BUDGET)), client_ref=ref,
                          depends_on=list(deps), requirement_refs=refs, acceptance_criteria_refs=sorted(p.criteria()),
                          completion_check=f"{ref}: the add service's protected tests pass") for ref, deps in BF_DAG]
        sig = {"importance": 0.9, "severity": 0.0, "dependency_criticality": 0.5, "repair_cost": 0.3,
               "regression_history": 0.0, "budget_fit": 1, "expected_gain": 0.9, "evidence_uncertainty": 0.1}
        return [("task_graph.update", "task", {
            "objectives": ["o1"], "add_tasks": items, "remove_task_ids": [],
            "capabilities": [{"id": "CAP-1", "name": "approve expense", "requirement_refs": refs}],
            "planning_cycle": {"candidates": [{"objective": "o1", "class": "REPAIR", "capability": "CAP-1",
                                               "signals": sig}]}})]
    return {**IF.TRIAL_SCRIPT, "PLANNING": planning}


# ------------------------------------------------------------------ the owner's second request (brownfield)
def changed_body(d: dict) -> dict:
    """The new version's draft body: the approved requirement's whole content (criteria, prohibitions, NFR target,
    dependencies) with the second request added to its statement. KVM 51647524400 picked the requirement carrying the
    request's prohibitions (requirement ids are time ordered, so the pick varied by run); a body without them left
    S6.a-c uncovered and the spec submit was refused (CR-0021), which is the coverage check working, not a defect."""
    body = {k: d.get(k) for k in ("title", "kind", "priority", "source_refs", "assumption_ids")}
    body["statement"] = d["statement"] + SECOND_REQUEST
    body["acceptance_criteria"] = [{k: c[k] for k in ("given", "when", "then")} for c in d["acceptance_criteria"]]
    if d.get("prohibitions"):
        body["prohibitions"] = [x["rule"] for x in d["prohibitions"]]
    for k in ("quality_characteristic", "target", "depends_on"):
        if k in d:
            body[k] = d[k]
    return body


def second_request(p) -> dict:
    """The owner's change on the delivered project: a new version of one APPROVED requirement (C's new_version from the
    elicitation task, the SPEC submit, the human REQUIREMENT_REVIEW and the owner's SPEC grant, Q02), the old version
    SUPERSEDED by Q04 (A's replanner fans out in the same transaction) and the owner's P06 (requirement.change_needed):
    the project is back in REQUIREMENTS."""
    from tests.dev.kvm_real_model_trial import _protected_tests
    approved = sorted((r for r in p.listing("requirement") if r.state == "APPROVED"), key=lambda r: r.entity_id)
    # a delivered requirement that no protected test is bound to (its criteria are verified as further criteria of the
    # design's joint obligation): a protected test bound to a superseded version is not re-authored (not covered)
    bound = {str(t.get("criterion") or "").rsplit(".", 1)[0] for t in _protected_tests(p)["tests"]}
    # a requirement without prohibitions, so every run makes the same change: a mandatory prohibition is a critical
    # item of the runtime manifest's JUDGED source review, so changing one leaves the slice template inexact and the
    # operator leaves the new manifest to a human QA (CR-0012 amendment 3), which a $0 unattended run never has (local
    # E05 on 9471d1b1 waited 200 rounds on "no ACTIVE runtime manifest bound to the current requirements")
    free = [r for r in approved if r.entity_id not in bound]
    old = ([r for r in free if not r.data.get("prohibitions")] or free)[0]
    d = thaw(old.data)
    elic = max(p.tasks("ELICITATION"), key=lambda t: t.last_seq)
    task = {**thaw(elic.data), "id": elic.entity_id}
    body = changed_body(d)
    new = p.req.new_version(old.entity_id, task, body, idempotency_key=f"e05-v-{old.entity_id}")
    assert p.req.submit_spec(new, review=p.req.current_review(new), elicitation_report=None,
                             idempotency_key=f"e05-s-{new}") == "PROPOSED"
    IF.quality_review(p)
    p.grant(p.proj("requirement", new).data["pending_spec_approval"], IF.OWNER)
    p.fire("requirement", new, "Q02")
    p.fire("requirement", old.entity_id, "Q04", IF.OWNER)
    p.fire("project", p.prj, "P06", IF.OWNER)
    assert p.state("project", p.prj) == "REQUIREMENTS", p.state("project", p.prj)
    return {"superseded": old.entity_id, "new_version": new, "project_state": "REQUIREMENTS",
            "requirements_with_a_bound_protected_test": sorted(bound),
            "invalidated": sorted(f"{t.data.get('kind')}:{t.entity_id}" for t in p.tasks() if t.state == "INVALIDATED")}


# ------------------------------------------------------------------ readers
def build_tasks(p) -> dict:
    return {t.data.get("client_ref"): t for t in p.tasks("IMPLEMENTATION")}


def _approvals(p) -> dict:
    return {a.entity_id: {"kind": a.data.get("kind"), "state": a.state, "seq": a.last_seq}
            for a in p.listing("approval") if a.data.get("project_id") == p.prj}


def _product_sessions(p) -> list:
    out = []
    for r in p.listing("record:product_validation_session"):
        d = thaw(r.data)
        if d.get("project_id") != p.prj:
            continue
        rec = d.get("record") or {}
        out.append({"order": d.get("order"), "stage": rec.get("stage"), "verdict": rec.get("verdict"),
                    "phases": rec.get("phases"), "journeys": [(j.get("id"), j.get("verdict"))
                                                              for j in rec.get("journeys") or [] if isinstance(j, dict)]})
    return sorted(out, key=lambda s: s["order"] or 0)


def unfinished_tasks(p, cut_off_runs) -> dict:
    """The tasks that did not end as they must: SUCCEEDED. One other end is right, after the restart only: the stop of process 1 cut off
    the task's run (`cut_off_runs`), the run EXPIRED, and the scheduler ended the task because that run's work was accepted before
    (asmh.sched.accepted_work: the same work is not done, and the owner not asked, a second time)."""
    out = {}
    for t in p.tasks():
        run = t.data.get("current_run_id")
        kept = (t.state == "CANCELLED" and run in cut_off_runs and p.state("execution_run", run) == "EXPIRED"
                and t.data.get("cancel_reason") in (f"its work was accepted before its run {run} was lost",
                                                    *(["its discovery report is approved"] if t.data.get("kind") == "DISCOVERY" else ())))
        if t.state != "SUCCEEDED" and not kept:
            out[f"{t.data.get('kind')}:{t.entity_id}"] = {"state": t.state, "reason": t.data.get("cancel_reason")}
    return out


def _system_verifications(p) -> list:
    return sorted((thaw(r.data) for r in p.listing("record:system_verification") if r.data.get("project_id") == p.prj),
                  key=lambda d: str(d.get("verified_at")))


def _git_out(repo, *args) -> str:
    import subprocess
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed in {repo}: {r.stderr.strip()[:400]}")
    return r.stdout


def _deps_of(repo, commit) -> list:
    """The product's declared third-party dependencies at a commit (asmh.deps.json, B's asmh-deps/1; a commit without
    the file declares none). Cold review CP31 F13: any git failure (an unknown commit, no repository) raises, never
    "no dependency", so a downgrade check cannot pass on a commit it could not read."""
    _git_out(repo, "rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}")
    if not _git_out(repo, "ls-tree", "--name-only", str(commit), "--", "asmh.deps.json").strip():
        return []
    doc = json.loads(_git_out(repo, "show", f"{commit}:asmh.deps.json"))
    return list(doc.get("dependencies") or doc.get("entries") or [])


def _version_key(v: str):
    return tuple(int(x) if x.isdigit() else x for x in str(v).replace("-", ".").split("."))


def downgrades(before: list, after: list) -> list:
    """A dependency removed or at a lower version after the change (by name)."""
    now = {d["name"]: d.get("version") for d in after}
    return [f"{d['name']} {d.get('version')} -> {now.get(d['name'])}" for d in before
            if d["name"] not in now or _version_key(now[d["name"]]) < _version_key(d.get("version"))]


def _lock_digest() -> str:
    return "sha256:" + hashlib.sha256((ROOT / "uv.lock").read_bytes()).hexdigest()


def _diagnose(e05: dict, world: list, name: str) -> None:
    """What a failed process's plane holds (runs, tasks, isolation, outbox, run events), recorded in the report before
    its store is closed (tests/dev/kvm_eval_trial._diagnostics); never hides the failure."""
    if not world:
        return
    try:
        from tests.dev.kvm_eval_trial import _diagnostics
        p = world[-1][0]
        e05.setdefault("diagnostics", {})[name] = _diagnostics(p, [p.work])
    except Exception as exc:                                      # noqa: BLE001
        e05.setdefault("diagnostics", {})[name] = {"error": repr(exc)}


def _close(e05: dict, world: list, name: str, ev, sstore) -> None:
    """A process's end: diagnosed first when it is ending on a failure, then its evidence and state stores closed."""
    if sys.exc_info()[0] is not None and not isinstance(sys.exc_info()[1], ProcessLost):
        _diagnose(e05, world, name)
    ev.close()
    sstore.close()


def _trial_errors(rec) -> dict:
    return {"outcome": rec.outcome, "final_state": rec.final_state, "errors": list(rec.errors)[-20:],
            "blockers": list(rec.blockers)}


# ------------------------------------------------------------------ stand-ins and test ports (cold review CP31 F2)
# The CheckpointControlPlane guard and effect stand-ins (tests/dev/test_integration_flow USED_STANDINS) any E05 process
# may use: none. The PiTrial composition runs C's run guards on the real runtime, as the other Pi trials assert
# (test_integration_flow test_trial_on_the_real_runtime_* and test_trial_runtime); each process asserts it.
E05_GUARD_STANDINS: frozenset = frozenset()
# The harness trial's ports E05 does not compose (each a real parameter of tests/dev/test_integration_flow.trial).
NOT_COMPOSED = ("log_anchor", "data_protection", "registration", "requirement_review", "source_review", "test_review")
# Every stand-in and test port of the plane E05 runs on, labelled in the report (e05["stand_ins"]). E05 runs on the
# test harness plane (tests/dev/test_integration_flow.trial: Platform on CheckpointControlPlane), not through
# asmh.evals QualifiedTrialRunner: whether that is "the actual production composition" is the reviewer's decision.
STAND_INS = (
    {"name": "harness plane (tests/dev/test_integration_flow.trial, CheckpointControlPlane)", "kind": "HARNESS",
     "where": "tests/dev/test_integration_flow.py Platform / CheckpointControlPlane",
     "label": "TEST HARNESS: not asmh.evals QualifiedTrialRunner; guard/effect stand-ins asserted none per process"},
    {"name": "model: ScriptedAgent", "kind": "MODEL", "where": "asmh.adapters.api ScriptedAgent behind the budgeted "
     "gateway, ScriptedTransport (paid=False), synthetic ledger tests/dev/test_pi_adapter LEDGER/LEDGER_RUN",
     "label": "TEST_DOUBLE"},
    {"name": "TrialRequirementReviewer", "kind": "HUMAN", "where": "tests/dev/test_integration_flow.py",
     "label": "DEVELOPMENT stand-in for the human REQUIREMENT_REVIEW"},
    {"name": "TrialSourceReviewer", "kind": "HUMAN", "where": "tests/dev/test_integration_flow.py",
     "label": "DEVELOPMENT stand-in for the human source review"},
    {"name": "dev_qa_register", "kind": "HUMAN", "where": "tests/dev/test_integration_flow.py",
     "label": "DEVELOPMENT QA stand-in registering the runtime manifest"},
    {"name": "scripted_qa_closes_pending_review_tickets", "kind": "HUMAN",
     "where": "tests/dev/test_cp30_dag_regression.py", "label": "DEVELOPMENT stand-in for the human QA decision"},
    {"name": "evaluation operator (CR-0012 rule decisions)", "kind": "HUMAN", "where": "asmh.evals.operator",
     "label": "CR-0012 evaluation operator, not a person"},
    {"name": "owner second request (fired by the harness as the owner principal)", "kind": "HUMAN",
     "where": "tests/dev/e05_sdlc.second_request (p.grant / Q04 / P06 as IF.OWNER)",
     "label": "harness-fired owner decisions, not an owner-signed request"},
    {"name": "synthetic clock", "kind": "HARNESS", "where": "tests/dev/test_integration_flow.Clock",
     "label": "advances with the runner's wall time while the conductor waits"},
    {"name": "MergePolicy (policy_allows)", "kind": "TEST_PORT", "where": "tests/dev/test_integration_flow.MergePolicy",
     "label": "test port: the base bundle's asmh.merge rule (kind MERGE, branch main), not the PolicyEngine"},
    {"name": "constant policy digest (POL)", "kind": "TEST_PORT",
     "where": "tests/dev/test_integration_flow.POL (verification_versions, system_evidence, verification plane)",
     "label": "test port: a constant sha256:55... digest, not the active bundle's"},
    {"name": "qa_register (qa_signers)", "kind": "TEST_PORT", "where": "tests/dev/test_integration_flow.qa_register",
     "label": "test port: not asmh.evals.deployment ProtectedQaSigners"},
    {"name": "synthetic evidence keys", "kind": "TEST_PORT", "where": "tests/dev/test_evidence producer/verifier",
     "label": "test port: per-test signing keys, not the deployed project signer"},
    {"name": "per-test archive seal key", "kind": "TEST_PORT", "where": "a temp runner-config dir ($ASMH_RUN_ARCHIVE_KEY)",
     "label": "test port: the run archive is sealed with a key made for this test"},
    {"name": "approved package registry (local test registry)", "kind": "TEST_PORT",
     "where": "tests/dev/test_dep_controller Registry/ORG, tests/dev/test_dependency_admission DOC",
     "label": "test port: a local PyPI proxy on 127.0.0.1 reached through the guarded fetcher"},
) + tuple({"name": f"not composed: {n}", "kind": "NOT_COMPOSED", "where": f"tests/dev/test_integration_flow.trial({n}=)",
           "label": "left out of E05's composition"} for n in NOT_COMPOSED)


def check_standins(used: set, process: str) -> None:
    """A process of E05 used exactly the listed guard/effect stand-ins (E05_GUARD_STANDINS: none)."""
    assert set(used) == set(E05_GUARD_STANDINS), \
        f"{process} ran on unlisted stand-ins: {sorted(set(used) - set(E05_GUARD_STANDINS))}"


@contextmanager
def standins_of(process: str):
    """USED_STANDINS cleared at a process's start; yields the set this process used (filled at its end); the earlier
    entries are put back, as test_integration_flow's Pi trial does."""
    earlier = set(IF.USED_STANDINS)
    IF.USED_STANDINS.clear()
    used: set = set()
    try:
        yield used
    finally:
        used |= set(IF.USED_STANDINS)
        IF.USED_STANDINS.update(earlier)


# ------------------------------------------------------------------ the diamond's start baselines (F4)
def diamond_start_problems(starts: dict, bls: list, merged: dict, *, green_id: str) -> list:
    """Each brownfield build started on a verified baseline holding every one of its dependencies' merges (merged:
    ref -> the baseline sequence its merge recorded), at that baseline's head, leased after it was recorded; bf-a on
    the delivered greenfield baseline."""
    by_id = {b["id"]: b for b in bls}
    out = []
    for ref, deps in BF_DAG:
        s = starts.get(ref) or {}
        bl = by_id.get((s.get("verified_baseline") or {}).get("id"))
        if bl is None:
            out.append(f"{ref} has no recorded start baseline: {s}")
            continue
        if not deps and bl["id"] != green_id:
            out.append(f"{ref} did not start on the delivered greenfield baseline {green_id}: {bl['id']}")
        for dep in deps:
            if dep not in merged or bl["sequence"] < merged[dep]:
                out.append(f"{ref} started on baseline {bl['sequence']}, which does not hold {dep}'s merge "
                           f"(baseline {merged.get(dep)})")
        if s.get("head") != bl["commit"]:
            out.append(f"{ref} started at head {s.get('head')}, not its baseline's commit {bl['commit']}")
        if not (s.get("lease_seq") or 0) > (bl.get("seq") or 0):
            out.append(f"{ref} was leased at {s.get('lease_seq')}, before its baseline was recorded at {bl.get('seq')}")
    return out


# ------------------------------------------------------------------ zero charge (F5)
def zero_charge_reconciliation(view, run_ids, *, profiles, claims: dict) -> dict:
    """Every run's usage records against the budget ledger (asmh.api.api reconcile_run, usage_records_of): the runs
    given AND every run the plane's model reservations, usage records or usage gaps name (a run left out of the list
    is still reconciled). Per run the synthetic USD of its records equals the ledger's settled model spend and every
    call reconciles exactly. The provider charge is 0 only when no paid call claimed a reservation in the runner-local
    registry (B's gateway claims one before the first paid call); a claim makes it unknown (None), a problem."""
    from asmh.api.api import ledger_model_spend, reconcile_run, usage_records_of
    from asmh.api.usage import GAP_RECORD, RESERVATION_RECORD, USAGE_RECORD
    runs = set(run_ids)
    for kind in (USAGE_RECORD, GAP_RECORD, RESERVATION_RECORD):
        for r in view.projections(f"record:{kind}"):
            if isinstance(r.data.get("run_id"), str) and (kind != RESERVATION_RECORD or r.data.get("purpose") == "model"):
                runs.add(r.data["run_id"])
    out: dict = {"runs": {}, "problems": [], "calls": 0, "unreconciled_calls": 0}
    for rid in sorted(runs):
        recs = usage_records_of(view, rid)
        ledger = ledger_model_spend(view, rid)
        rc = reconcile_run(view, rid, profiles=profiles)
        synthetic = sum(float(r["cost_usd"]) for r in recs)
        out["runs"][rid] = {"calls": len(recs), "synthetic_usd": synthetic, "ledger_usd": ledger, "ok": rc.ok,
                            "problems": list(rc.problems)}
        out["calls"] += len(recs)
        out["unreconciled_calls"] += len(rc.problems)
        out["problems"] += [f"run {rid}: {x}" for x in rc.problems]
        if abs(synthetic - ledger) > 1e-9:
            out["problems"].append(f"run {rid}: usage records {synthetic} USD, ledger {ledger} USD")
    paid = {k: v for k, v in (claims or {}).items() if v}
    out["provider_claims"] = sorted(paid)
    out["provider_charge_usd"] = 0.0 if not paid else None
    if paid:
        out["problems"].append(f"a paid provider call claimed reservations {sorted(paid)}: the provider charge is "
                               "not 0")
    out["synthetic_usd"] = sum(r["synthetic_usd"] for r in out["runs"].values())
    out["ledger_usd"] = sum(r["ledger_usd"] for r in out["runs"].values())
    return out


# ------------------------------------------------------------------ fail-closed DENYs (F12)
def fail_closed_denials(events) -> dict:
    """Every logged policy DENY whose first reason is fail_closed (the platform refused, the policy did not decide),
    counted per run with its causes: the ordinary fail-closed events the scripted agent re-issues once
    (asmh.adapters.scripted_agent TRANSIENT_RETRIES), recorded so, never absorbed."""
    runs: dict = {}
    for ev in events:
        if ev.type != "policy.decided":
            continue
        d = ev.payload or {}
        reasons = list(d.get("reasons") or ())
        if d.get("decision") != "DENY" or not reasons or reasons[0] != "fail_closed":
            continue
        rid = d.get("run_id") or ((d.get("input_redacted") or {}).get("subject") or {}).get("run_id") or "(no run)"
        row = runs.setdefault(rid, {"count": 0, "causes": {}})
        row["count"] += 1
        cause = str(reasons[1]) if len(reasons) > 1 else "(none)"
        row["causes"][cause] = row["causes"].get(cause, 0) + 1
    return {"total": sum(r["count"] for r in runs.values()), "runs": runs}


# ------------------------------------------------------------------ the archive's binding (F6)
def code_identity(repo) -> dict:
    """The harness checkout the replay ran: HEAD commit, its tree, and the paths that differ from it."""
    return {"commit": _git_out(repo, "rev-parse", "HEAD").strip(),
            "tree": _git_out(repo, "rev-parse", "HEAD^{tree}").strip(),
            "dirty": sorted(x[3:] for x in _git_out(repo, "status", "--porcelain").splitlines() if x.strip())}


def tamper_checks(root, d, *, policy_digest: str) -> dict:
    """The sealed archive `d` (under `root`) altered three ways, each replayed (asmh.evals.run_archive replay) and
    put back byte for byte: one byte of projections.jsonl flipped; the policy digest the archive holds replaced by
    another; the same replacement re-sealed with the runner's own key (only the inventory's committed digest is left
    to refuse it). Each must be refused (replay not ok, the archive ARCHIVE_INCOMPLETE)."""
    from asmh.evals import run_archive as RA
    d = Path(d)
    keep = {f: f.read_bytes() for f in sorted(d.iterdir()) if f.is_file()}
    other = "sha256:" + ("0" if not policy_digest.endswith("0" * 64) else "f") * 64
    holding = [f for f, b in keep.items() if f.name != RA.SEAL and policy_digest.encode() in b]
    assert holding, f"the archive holds no policy digest {policy_digest}: nothing to replace"

    def refused(edit) -> dict:
        try:
            edit()
            r = RA.replay(Path(root))
            inc = [x for x in r["incomplete"] if x.get("archive") == d.name]
            return {"refused": (not r["ok"]) and bool(inc) and r["archives"] == 0,
                    "problems": [p for x in inc for p in x.get("problems") or ()]}
        finally:
            for f in [x for x in d.iterdir() if x.is_file() and x not in keep]:
                f.unlink()
            for f, b in keep.items():
                if f.read_bytes() != b:
                    f.write_bytes(b)

    def flip():
        f = d / "projections.jsonl"
        b = bytearray(keep[f])
        b[len(b) // 2] ^= 0x01
        f.write_bytes(bytes(b))

    def replace():
        for f in holding:
            f.write_bytes(keep[f].replace(policy_digest.encode(), other.encode()))

    def replace_resealed():
        replace()
        key, why = RA._seal_key(create=False)
        assert key is not None, why
        RA._seal(d, RA._seal_run(d), key)
    out = {"altered_byte": refused(flip), "policy_digest_replaced": refused(replace),
           "policy_digest_replaced_resealed": refused(replace_resealed)}
    assert RA.archive_problems(d) == [], "the archive was not restored after its tamper checks"
    out["policy_digest_files"] = [f.name for f in holding]
    return out


class Scenarios:
    """Each E05 scenario's outcome, recorded on its own: SUCCESS, UNSUCCESSFUL (with the reason) or NOT_RUN."""

    def __init__(self, out: dict):
        self.out = out
        for n in SCENARIOS:
            out[n] = {"outcome": "NOT_RUN"}

    @contextmanager
    def run(self, name):
        d = self.out[name]
        d["outcome"] = "RUNNING"
        try:
            yield d
        except BaseException as e:
            d.update(outcome="UNSUCCESSFUL", reason=f"{type(e).__name__}: {e}"[:6000])
            raise
        d["outcome"] = "SUCCESS"


def permission_timing(monkeypatch, sink: dict) -> None:
    """Checkpoint 32 diagnostics (test side only): the wall time, the process and the request thread's CPU time of
    every B2 permission answer, per run in arrival order, into the report (`e05["permission_timing"]`). The KVM eval
    trial failed twice on permission answers released past the server's budget (fail closed, unconfirmed_release):
    this records how long each answer took on the runner, and whether the time was the request's own work or other
    threads'. Production code is unchanged; the wrapped handler returns exactly what it returned."""
    import threading
    import time as _t
    from asmh.adapters.endpoints import RunEndpoints
    orig = RunEndpoints.handle
    local = threading.local()
    runs = sink.setdefault("runs", {})

    def handle(self, endpoint, run_id, **kw):
        if endpoint != "permission" or getattr(local, "on", False):
            return orig(self, endpoint, run_id, **kw)
        local.on = True
        w0, p0, t0 = _t.perf_counter(), _t.process_time(), _t.thread_time()
        reply = None
        try:
            reply = orig(self, endpoint, run_id, **kw)
            return reply
        finally:
            local.on = False
            calls = runs.setdefault(str(run_id), [])
            if len(calls) < 60:
                body = getattr(reply, "body", None)
                calls.append({"ms": round((_t.perf_counter() - w0) * 1000, 1),
                              "process_cpu_ms": round((_t.process_time() - p0) * 1000, 1),
                              "thread_cpu_ms": round((_t.thread_time() - t0) * 1000, 1),
                              "threads": threading.active_count(), "status": getattr(reply, "status", None),
                              "decision": body.get("decision") if isinstance(body, dict) else None})
    monkeypatch.setattr(RunEndpoints, "handle", handle)


def timing_summary(sink: dict) -> dict:
    """Median, slowest and count over the budget of the recorded permission answers (permission_timing)."""
    ms = sorted(c["ms"] for calls in (sink.get("runs") or {}).values() for c in calls)
    if not ms:
        return {"calls": 0}
    return {"calls": len(ms), "median_ms": ms[len(ms) // 2], "p90_ms": ms[int(len(ms) * 0.9)], "max_ms": ms[-1],
            "over_150_ms": sum(1 for m in ms if m > 150), "over_220_ms": sum(1 for m in ms if m > 220)}


# ------------------------------------------------------------------ the E05 run
def run_e05(*, producer, verifier, policy_bundle, monkeypatch, microvm=None, report: dict | None = None) -> dict:
    """E05 on one composed plane (see the module docstring). `microvm` as tests/dev/kvm_eval_trial.py composes it
    (None: Docker). Returns the "E05" report object; raises on the first UNSUCCESSFUL scenario."""
    from asmh.evals import run_archive as RA
    from asmh.evals.api import trial_state
    from asmh.security import reservation_registry as RR
    from asmh.verify.api import CONTROLLER
    e05 = report if report is not None else {}
    e05.update(format=FORMAT, composition={"agents": "pi+microvm" if microvm else "pi+container",
                                           "verification": "microvm" if microvm else "container",
                                           "model": "ScriptedAgent (TEST_DOUBLE)", "store": "sqlite"})
    e05["stand_ins"] = [dict(x) for x in STAND_INS]
    e05["stand_ins_used"] = {}
    sc = Scenarios(e05.setdefault("scenarios", {}))
    base = Path(tempfile.mkdtemp(prefix="asmh-e05-"))     # short: every AF_UNIX socket path stays <= 107 bytes
    db, work, evd = base / "trial.db", base / "w", base / "ev"
    evd.mkdir()
    monkeypatch.setenv(RA.SEAL_KEY_ENV, str(base / "runner-config" / "asmh" / "run-archive-seal.key"))
    monkeypatch.setattr(IF, "PiRuntime", E05Runtime)
    permission_timing(monkeypatch, e05.setdefault("permission_timing", {}))
    # F15: the conductor's record of every process (process 1's is lost with its ProcessLost otherwise)
    from asmh.evals import conductor as CONDUCTOR
    records: list = []

    class _Recorded(CONDUCTOR.TrialRecord):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            records.append(self)
    monkeypatch.setattr(CONDUCTOR, "TrialRecord", _Recorded)
    # F13: the approved package registry the greenfield build's dependency is admitted from (a local test registry;
    # tests/dev/kvm_dep_mediation.py composes it the same way), reached on the plane's clock
    from asmh.sched.composition import ControlPlane
    from tests.dev.test_dep_controller import ORG, Registry, publish
    from tests.dev.test_dependency_admission import DOC
    reg = Registry(base / "registry")
    publish(reg)
    real_controller = ControlPlane.dependency_controller
    dep_checks: list = []

    def controller(self, pid, **k):
        ctl = real_controller(self, pid, **{**k, "registry": reg.pypi(clock=self.clock.dt)})
        check = ctl.merge_check

        def merge_check(tree, *, subject, **more):
            out = check(tree, subject=subject, **more)
            dep_checks.append(list(out or []))
            return out
        ctl.merge_check = merge_check
        return ctl
    monkeypatch.setattr(ControlPlane, "dependency_controller", controller)
    E05Runtime.registry = reg
    lock0 = _lock_digest()
    world: list = []
    kw = dict(rounds=900, work=work, merges=True, policy_bundle=policy_bundle, pi=True, persistent=True,
              microvm=microvm, world=world,
              dependencies={"registry": None, "org": ORG, "admission_policy": DOC, "wheelhouse": base / "wheelhouse"},
              # a scripted run that stops answering ends the trial STALLED after 30 minutes, not at the wall limit
              # (an orphaned run of the stopped process is recovered at its lease expiry on the plane clock first)
              conductor_opts={"wall_limit_s": 3600.0, "idle_limit_s": 1800.0})
    assert not set(kw) & set(NOT_COMPOSED), sorted(set(kw) & set(NOT_COMPOSED))     # F2: as the report says
    E05Runtime.stop = E05Runtime.observe = None
    CLOSED_BY_SCRIPTED_QA.clear()
    try:
        # ------------------------------------------------------------ process 1: greenfield, dies while waiting
        waited: dict = {}

        def waiting(rt):
            req = {a: x for a, x in _approvals(rt.p).items() if x["state"] == "REQUESTED"}
            if not req:
                return None
            aid = min(req, key=lambda a: req[a]["seq"])
            waited.update(approval=aid, kind=req[aid]["kind"], project_state=rt.p.state("project", rt.p.prj))
            return f"the plane stops while approval {aid} ({req[aid]['kind']}) is REQUESTED"
        E05Runtime.stop = waiting
        with sc.run("wait_restart") as w:
            sstore, ev = SqliteStateStore(db), IF.Evidence(producer, verifier, evd)
            try:
                n0 = len(records)
                with standins_of("process 1") as used1:
                    try:
                        _, rec1, _, _ = IF.trial(sstore, evidence=ev, **kw)
                    except ProcessLost as lost:
                        p1, _ = lost.trial_plane
                    else:
                        raise AssertionError(f"process 1 never waited on an approval: {_trial_errors(rec1)}")
                e05["stand_ins_used"]["process 1"] = sorted(used1)
                check_standins(used1, "process 1")
                (rec1,) = records[n0:]               # F15: the conductor's record up to the process's end
                w["process_1"] = _trial_errors(rec1)
                prj = p1.prj
                assert _approvals(p1)[waited["approval"]]["state"] == "REQUESTED"
                w["stopped"] = dict(waited)
                # the runs that the stop cuts off: only a task of one of these may end without a run that succeeded
                w["cut_off_runs"] = sorted(r.entity_id for r in p1.listing("execution_run") if r.state not in RUN_TERMINAL)
                carry = {"project": prj, "clock": p1.clock,
                         "agents": {"repos": dict(p1.repos), "done": set(), "outputs": {}, "results": {}}}
            finally:
                _close(e05, world, "process 1", ev, sstore)
            del p1
            # -------------------------------------------------------- process 2: a fresh plane on the same files
            E05Runtime.stop = None
            sstore, ev = SqliteStateStore(db), IF.Evidence(producer, verifier, evd)
            try:
                with standins_of("process 2") as used2:
                    p, rec2, _, _ = IF.trial(sstore, evidence=ev, resume=carry, **kw)
                e05["stand_ins_used"]["process 2"] = sorted(used2)
                check_standins(used2, "process 2")
                assert p.recovery.chain_ok and not p.recovery.read_only, p.recovery
                after = _approvals(p)[waited["approval"]]["state"]
                w["after_restart"] = after
                # E05-2: REQUESTED when the plane stopped, decided by the restarted plane
                assert after == "GRANTED", after
            except BaseException:
                _close(e05, world, "process 2", ev, sstore)
                raise
        try:
            with sc.run("greenfield") as g:
                g["trial"] = _trial_errors(rec2)
                # F15: the greenfield ran in two processes: process 1's platform errors and blockers count too
                g["process_1"] = _trial_errors(rec1)
                assert not rec1.errors and not rec1.blockers, g["process_1"]
                assert not rec2.errors, rec2.errors
                assert rec2.outcome == "DONE" and rec2.final_state == "VERIFICATION", g["trial"]
                kinds = {f"{t.data.get('kind')}:{t.entity_id}": t.state for t in p.tasks()}
                g["tasks"] = kinds
                g["unfinished_tasks"] = unfinished_tasks(p, sc.out["wait_restart"]["cut_off_runs"])
                assert kinds and not g["unfinished_tasks"], g["unfinished_tasks"]
                (mr,) = [m for m in p.listing("record:merge_request") if m.data.get("project_id") == prj]
                assert mr.data["status"] == "MERGED", thaw(mr.data)
                gbls = baselines_of(p)
                assert [x["sequence"] for x in gbls] == [0, 1], gbls
                gb = gbls[-1]
                assert gb["verified_commit"] == mr.data["requested_commit"], (gb, thaw(mr.data))
                sessions = _product_sessions(p)
                g["product_validation"] = sessions
                ok = [x for x in sessions if x["verdict"] == "PASS" and all(
                    (x["phases"] or {}).get(ph) == "PASS" for ph in ("BUILD", "INSTALL", "START", "READY", "HEALTH"))]
                assert ok and ok[-1]["stage"] == "MERGE_CANDIDATE", sessions
                # E05-1: the merge candidate built (build.sh), installed (install.sh), started, ready and healthy in
                # D's product sandbox; the merged main's system verification ran the protected black-box suite of
                # every criterion against the launched service (level 2) and passed
                svs = _system_verifications(p)
                g["system_verification"] = [{k: x.get(k) for k in ("outcome", "candidate", "level2_criteria")}
                                            for x in svs]
                assert svs and svs[-1]["outcome"] == "PASS" and svs[-1]["level2_criteria"], g["system_verification"]
                g["baseline"] = {k: gb.get(k) for k in ("sequence", "commit", "verified_commit")}
                g["source_provenance"] = _source_provenance(p)
                green = {"baseline": gb, "deps": _deps_of(p.product_repo, gb["commit"])}
                # F13: the delivered product declares one admitted dependency (its closure), admitted by B's
                # controller in product scope, and the merge boundary rechecked the merge tree's admissions
                from asmh.security.dep_install import ADMISSION_RECORD
                adm = {r.entity_id: thaw(r.data) for r in p.listing(f"record:{ADMISSION_RECORD}")}
                g["dependencies"] = {"declared": green["deps"], "merge_checks": list(dep_checks),
                                     "admissions": {i: {k: a.get(k) for k in ("decision", "scope")} | {
                                         "artifacts": sorted(x.get("name") for x in a.get("artifacts") or ())}
                                         for i, a in adm.items()}}
                assert sorted((x["name"], x["version"]) for x in green["deps"]) == sorted(DEPENDENCY), green["deps"]
                for x in green["deps"]:
                    a = adm.get(x.get("admission_id")) or {}
                    assert a.get("scope") == "product" and x["name"] in {y.get("name") for y in a.get("artifacts")
                                                                         or ()}, (x, a)
                assert dep_checks and not any(dep_checks), dep_checks
            # ------------------------------------------------------------ the owner's second request, same project
            b = sc.out["brownfield_dag"]
            try:
                b["second_request"] = second_request(p)
            except BaseException as e:
                b.update(outcome="UNSUCCESSFUL", reason=f"second request: {type(e).__name__}: {e}"[:6000])
                raise
            with p.store.read() as u:
                change_seq = u.events.last_seq()
            carry = {"project": prj, "clock": p.clock,
                     "agents": {"repos": dict(p.repos), "done": set(), "outputs": {}, "results": {}}}
        finally:
            _close(e05, world, "process 2", ev, sstore)
        del p
        # ------------------------------------------------------------ process 3: the brownfield DAG
        seen: dict = {}

        def observe(rt):
            bt = build_tasks(rt.p)
            bb = bt.get("bf-b")
            if bb is None or "regression" in seen or not start_checkpoints_of(rt.p, bb.entity_id):
                return
            dd = bt.get("bf-d")              # the join: it waits for bf-b's repair (and bf-c's merge)
            seen["regression"] = {"last_failure": thaw(bb.data).get("last_failure"),
                                  "start_checkpoints": start_checkpoints_of(rt.p, bb.entity_id),
                                  "regressed_run": bb.data.get("current_run_id"),
                                  "regressed_start": record(rt.p, "record:start_tree", bb.entity_id),
                                  "dependant": {"state": dd.state if dd else None,
                                                "start_tree": record(rt.p, "record:start_tree", dd.entity_id)
                                                if dd else None}}
        E05Runtime.observe = observe
        planned: list = []
        sstore, ev = SqliteStateStore(db), IF.Evidence(producer, verifier, evd)
        try:
            with sc.run("brownfield_dag") as b:
                with standins_of("process 3") as used3:
                    p, rec3, _, rt3 = IF.trial(sstore, evidence=ev, resume=carry,
                                               script=brownfield_script(change_seq, planned), **kw)
                e05["stand_ins_used"]["process 3"] = sorted(used3)
                check_standins(used3, "process 3")
                b["scripted_qa_closed"] = list(CLOSED_BY_SCRIPTED_QA)
                b["trial"] = _trial_errors(rec3)
                b["planned_by"] = list(planned)
                assert rec3.outcome == "DONE" and rec3.final_state == "VERIFICATION", b["trial"]
                assert not rec3.errors, rec3.errors
                T = {r: t.entity_id for r, t in build_tasks(p).items()}
                b["tasks"] = {r: p.state("task", tid) for r, tid in T.items()}
                assert set(T) == {"impl-1"} | set(dict(BF_DAG)) and all(
                    p.state("task", T[r]) == "SUCCEEDED" for r, _ in BF_DAG), b["tasks"]
                bls = baselines_of(p)
                b["baselines"] = [{k: x.get(k) for k in ("sequence", "commit", "merge_request")} for x in bls]
                assert [x["sequence"] for x in bls] == list(range(2 + len(BF_DAG))), bls
                by_mr = {x["sequence"]: record(p, "record:merge_request", x["merge_request"])["task"] for x in bls[2:]}
                merged = {r: next(q for q, tid in by_mr.items() if tid == T[r]) for r, _ in BF_DAG
                          if T[r] in by_mr.values()}
                b["merged_at"] = merged
                # F4: one merge per build; bf-a first, the join bf-d last; the siblings bf-b and bf-c in between, in
                # whichever order they were verified
                assert sorted(by_mr.values()) == sorted(T[r] for r, _ in BF_DAG), by_mr
                assert merged["bf-a"] == 2 and merged["bf-d"] == 1 + len(BF_DAG), merged
                starts = {r: record(p, "record:start_tree", T[r]) for r, _ in BF_DAG}
                b["start_trees"] = {r: {"baseline": (s.get("verified_baseline") or {}).get("id"), "head": s.get("head"),
                                        "lease_seq": s.get("lease_seq")} for r, s in starts.items()}
                # the brownfield builds start on the delivered product; each dependant only on a verified baseline
                # holding every one of its dependencies' merges: bf-d's holds both bf-b's and bf-c's
                probs = diamond_start_problems(starts, bls, merged, green_id=green["baseline"]["id"])
                assert not probs, probs
                dstart = bls[[x["id"] for x in bls].index(starts["bf-d"]["verified_baseline"]["id"])]
                dfiles = files_of(p.product_repo, dstart["commit"])
                b["join_start_files"] = sorted(x for x in dfiles if x.endswith("_feature.py"))
                assert {"bf_a_feature.py", "bf_b_feature.py", "bf_c_feature.py"} <= dfiles \
                    and "bf_d_feature.py" not in dfiles and "regressed_extra.py" not in dfiles, dfiles
                final = bls[-1]
                fl = files_of(p.product_repo, final["commit"])
                assert {f"{r.replace('-', '_')}_feature.py" for r, _ in BF_DAG} <= fl and "regressed_extra.py" not in fl
                svs = _system_verifications(p)
                assert svs and svs[-1]["outcome"] == "PASS" and svs[-1]["candidate"] == final["commit"], svs[-1:]
                b["system_verification"] = "PASS"
            with sc.run("regression_routed") as r:
                got = seen.get("regression")
                r["observed"] = got
                assert got is not None, "the regression never happened: no start checkpoint of bf-b was recorded"
                lf = got["last_failure"] or {}
                rb = lf.get("regression_baseline") or {}
                # D confirmed a PASS_TO_PASS regression against verified history of what B started on: the signed
                # integration verification of A's merge baseline, or A's own verified candidate that B's checkout
                # holds (CR-0026: a single dependency's verified tree); the restore point is B's start checkpoint
                assert "PASS_TO_PASS_FAILED" in (lf.get("observed") or ()) and lf.get("pass_to_pass"), lf
                b_start = ((got.get("regressed_start") or {}).get("verified_baseline") or {}).get("id")
                r["regressed_start_baseline"] = b_start
                assert (rb.get("kind") == "INTEGRATION" and rb.get("verified_baseline") in (b_start, bls[2]["id"])) or \
                    (rb.get("kind") == "START" and rb.get("task_id") == T["bf-a"]), rb
                assert (rb.get("restore") or {}).get("run_id") == got["regressed_run"], rb
                assert got["dependant"]["state"] in ("PENDING", "BLOCKED") and got["dependant"]["start_tree"] is None, \
                    got["dependant"]
                (cpt,) = got["start_checkpoints"]
                c = thaw(p.proj("task", T["bf-b"]).data)
                with p.store.read() as u:
                    created = u.events.of_subject("execution_run", c["current_run_id"])[0]
                repair = thaw(created.envelope["payload"]["projection"]["data"])
                r["repair"] = {k: repair.get(k) for k in ("mode", "restart_of", "checkpoint_seq")}
                assert (repair["mode"], repair["restart_of"], repair["checkpoint_seq"]) == \
                    ("RESTART", got["regressed_run"], cpt["seq"]), repair
            # ---------------------------------------------------------- protected evidence, archive and $0 replay
            with sc.run("protected_evidence") as pe:
                sv = _system_verifications(p)[-1]
                pe["criteria"] = len(sv["criteria"])
                assert sv["criteria"] and not sv.get("criteria_without_evidence"), sv.get("criteria_without_evidence")
                signed: dict = {}
                signers: set = set()
                for eid in sorted(set(sv["evidence"].values())):
                    v = verifier.verify_evidence(ev.store(prj).envelope(eid))      # B's verifier: raises if forged
                    signers.add(v.signer_identity)
                    if v.record["result"]["outcome"] == "PASS":
                        crit = ((v.record.get("subject") or {}).get("requirement") or {}).get("criterion_id")
                        signed.setdefault(crit, []).append(eid)
                missing = sorted(set(sv["criteria"]) - set(signed))
                from asmh.evals.api import isolation_problems
                det = trial_state(p.cp, prj)["isolation_detail"]
                iso = sorted(set(det.values()))
                pe.update(signed_criteria=len(signed), missing=missing, signers=sorted(signers), isolation=iso, isolation_detail=det)
                # CP33-IR01: every execution is authenticated wherever it ran, and on KVM every one of them ran in a microVM: agent
                # runs, verification attempts and the whole-product sessions
                assert not [k for k, v in det.items() if v.startswith("UNAUTHENTICATED")], det
                if microvm:
                    bad = isolation_problems(det, needs=("run", "attempt", "verification", "product-session"))
                    assert bad == [], bad
                assert signers and all(signers), signers
                assert not missing, missing
            with sc.run("archive_replay") as ar:
                root = base / "archive"
                d = RA.write_archive(root, "e05", p.store, prj, p.cp.protected_store_of(prj), CONTROLLER,
                                     evidence_store=ev.store(prj))
                a = RA.load(d)
                assert a["project_id"] == prj and a["tests"] and a["seal"]["status"] == "SEALED", a.get("seal")
                rr = RA.replay(root)
                # F6: the summary binds the replay to the harness code that ran it (commit and tree of the checkout)
                ar.update(summary=dict(RA.public_summary(rr), code=code_identity(ROOT), archive=d.name))
                assert len(ar["summary"]["code"]["commit"]) == 40 and len(ar["summary"]["code"]["tree"]) == 40, \
                    ar["summary"]["code"]
                cases = rr["runs"][0]["tests"]
                ar["classifications"] = sorted({(t["classification"], bool(t["bound_positive"])) for t in cases})
                assert rr["ok"] and not rr["incomplete"] and rr["archives"] == 1 and not rr["vacuous"], ar["summary"]
                assert not rr["false_refusals"] and rr["bound_positives"] >= 1, ar["summary"]
                # every bound positive (signed, current PASS evidence bound to its test) is still accepted today; the
                # superseded version's cases are replayed too (classified, never a regression)
                assert all(t["classification"] == "ACCEPTED" for t in cases if t["bound_positive"]), \
                    [(t["handle"], t["classification"]) for t in cases]
                # F6 negatives: one altered byte, and the policy digest replaced (unsealed, and re-sealed with the
                # runner's key): the replay refuses each; put back, the archive replays as before
                # the policy digest the archived signed evidence carries (the active signed bundle's, not IF.POL)
                pols = sorted({(r.get("policy_bundle") or {}).get("digest")
                               for r in ((a.get("evidence") or {}).get("records") or {}).values()})
                ar["policy_digests"] = pols
                assert len(pols) == 1 and str(pols[0]).startswith("sha256:"), pols
                ar["tampered"] = tamper_checks(root, d, policy_digest=pols[0])
                assert all(ar["tampered"][k]["refused"] for k in ("altered_byte", "policy_digest_replaced",
                                                                  "policy_digest_replaced_resealed")), ar["tampered"]
                again = RA.replay(root)
                assert again["ok"] and again["bound_positives"] == rr["bound_positives"], RA.public_summary(again)
            with sc.run("zero_charge") as z:
                st = trial_state(p.cp, prj)
                claims = RR.claims()
                # F5: every run's usage records against the budget ledger: synthetic USD equal, every call
                # reconciled exactly, provider charge 0 (no paid call claimed a reservation)
                from asmh.core.api import ReadView
                with p.store.read() as u:
                    runs = [r.entity_id for r in u.projections.list("execution_run") if r.data.get("project_id") == prj]
                    rz = zero_charge_reconciliation(ReadView(u), runs, profiles=rt3.profiles, claims=claims)
                z["reconciliation"] = rz
                z.update(model_provenance=sorted(set(st["model_provenance"].values())), reservation_claims=claims,
                         scripted_requests=len(rt3.agent.requests) if rt3.agent is not None else None,
                         synthetic_ledger_usd=st["model_usd"],
                         note="the scripted route is priced synthetically against the trial's own budget ledger; "
                              "no provider is reachable from it (models.scripted.invalid, ScriptedTransport)")
                assert st["model_provenance"] and set(st["model_provenance"].values()) == {"TEST_DOUBLE"}, \
                    st["model_provenance"]
                assert not claims or not any(claims.values()), claims      # no paid call claimed a reservation
                assert rt3.agent is not None and rt3.agent.requests
                assert not st["open_reservations"], st["open_reservations"]
                assert not rz["problems"] and rz["unreconciled_calls"] == 0, rz["problems"]
                assert rz["calls"] > 0 and rz["provider_charge_usd"] == 0.0, rz
                assert abs(rz["synthetic_usd"] - rz["ledger_usd"]) <= 1e-9, rz
            with sc.run("no_dependency_downgrade") as nd:
                after = _deps_of(p.product_repo, final["commit"])
                down = downgrades(green["deps"], after)
                nd.update(greenfield=green["deps"], brownfield=after, downgrades=down,
                          lock_before=lock0, lock_after=_lock_digest(),
                          note="the greenfield build declares one admitted dependency (asmhdemo 1.0.0 and its closure "
                               "member asmhdep 2.0.0, asmh.deps.json); the brownfield builds keep it")
                assert green["deps"] and after, (green["deps"], after)       # never vacuous (F13)
                assert not down, down
                assert nd["lock_before"] == nd["lock_after"]
        finally:
            if world:                                  # F12: the platform's fail-closed DENYs of every run, all processes
                try:
                    e05["fail_closed_retries"] = fail_closed_denials(world[-1][0].store.iter_events())
                except Exception as exc:                   # noqa: BLE001
                    e05["fail_closed_retries"] = {"error": repr(exc)}
            _close(e05, world, "process 3", ev, sstore)
        fc = e05.get("fail_closed_retries") or {}
        assert isinstance(fc.get("total"), int) and "error" not in fc, fc     # F12: counted, never left out
        e05["permission_timing"]["summary"] = timing_summary(e05["permission_timing"])
        e05["verdict"] = "E05_OK"
        shutil.rmtree(base, ignore_errors=True)
        return e05
    except BaseException:
        e05["permission_timing"]["summary"] = timing_summary(e05["permission_timing"])
        e05["verdict"] = "E05_UNSUCCESSFUL"
        e05["work"] = str(base)
        raise
    finally:
        E05Runtime.stop = E05Runtime.observe = E05Runtime.registry = None
        reg.close()

def _source_provenance(p) -> dict:
    """NFR-SE-09, phase 1 part (AT-NFR-SE-09: "a merge on a protected branch without the controller's source provenance
    record is refused"), on this composed plane and its real product repository: every move of the protected main
    branch carries the integration controller's source provenance record (written by the controller's own event),
    the current head is one of them, and a move of main WITHOUT a record (a commit on the head with the same tree) is
    refused by the protected-branch guard with the branch unchanged."""
    from asmh.core.api import PolicyDenied
    from asmh.sched.integration.githost import GitHost
    from asmh.security.source_track import RECORD, guarded_update
    host = GitHost(p.product_repo)
    track = p.cp.merge_adapter(host, project_id=p.prj, repo="asmh-product", protected={"main"}).source
    head = host.head("main")
    recs = [thaw(r.data) for r in p.listing(f"record:{RECORD}")]
    main = [r for r in recs if r.get("repo") == "asmh-product" and r.get("branch") == "main"]
    by_controller = [track.log.recorded_by_controller(r) for r in main]
    assert main and head in {r["new"] for r in main} and all(by_controller), (head, main)
    rogue = host.commit_tree(host.tree_of(head), [head], "a move of main without source provenance\n")
    refused = None
    try:
        guarded_update(track.guard, host.update_branch, repo="asmh-product", branch="main", new=rogue,
                       expected_old=head)
    except PolicyDenied as e:
        refused = str(e)
    assert refused and "no source provenance record" in refused and host.head("main") == head, refused
    return {"merges_recorded": len(main), "head_recorded": True, "recorded_by_controller": all(by_controller),
            "unrecorded_move": "REFUSED", "reason": refused[:200]}
