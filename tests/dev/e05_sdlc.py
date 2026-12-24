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
   re-design, re-planning of a three-task DAG on the existing product (A, B(A), C(B)); B may start only on the verified
   baseline holding A's merge; B's first build breaks the protected add test that passed in the signed integration
   verification of that baseline, so D routes a PASS_TO_PASS regression (C02 start checkpoint, C held), B's repair
   RESTARTs from the checkpoint, C starts only on the baseline holding B's repair; DONE again;
4. protected evidence: every criterion of the final system verification has signed PASS evidence (verified with B's
   verifier); the project is archived (asmh.evals.run_archive, sealed with a per-test key) and the current checks are
   replayed over the archive at no model cost (the replay of tools/replay_checks.py): ok, complete, bound positives;
5. zero charge: no paid call claimed a reservation in the runner-local registry (B's gateway claims one before the
   first paid call), every run's recorded model provenance is TEST_DOUBLE and the scripted double answered the model
   calls; no dependency downgrade: the product's dependency declaration (asmh.deps.json, the only way a candidate
   declares a third-party dependency) at the greenfield and the final baseline, and the harness's own uv.lock across
   the run.

Each scenario is recorded on its own in the report's "E05" object: SUCCESS, UNSUCCESSFUL (with the reason: an
ordinary fail-closed event of the platform that stopped it is recorded so, never counted as success) or NOT_RUN; the
test fails unless every scenario is SUCCESS. Composed as tests/dev/kvm_eval_trial.py composes the phase 1 trial
(`microvm`: every agent run in B's Firecracker microVM and every verification step on D's microVM executor), or with
microvm=None on Docker (the local development composition: Pi containers, the container verifier).

Stand-ins (all labelled where the trial records them): the model (ScriptedAgent), the human reviewers of a scripted
trial (TrialSourceReviewer, TrialRequirementReviewer, dev_qa_register: DEVELOPMENT), the evaluation operator's rule
decisions, the human QA decision closing a ticket that only records the merge tree's pending source review
(tests/dev/test_cp30_dag_regression.scripted_qa_closes_pending_review_tickets), the owner's second request (made here
through the plane's own requirement service and engine as the owner principal), the synthetic clock.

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
from tests.dev import test_integration_flow as IF
from tests.dev.test_cp30_dag_regression import (CLOSED_BY_SCRIPTED_QA, REGRESSED_SERVER, ProcessLost, baselines_of, files_of, record,
                                                scripted_qa_closes_pending_review_tickets, start_checkpoints_of)

ROOT = Path(__file__).resolve().parents[2]
FORMAT = "asmh-e05/1"
SCENARIOS = ("greenfield", "wait_restart", "brownfield_dag", "regression_routed", "protected_evidence",
             "archive_replay", "zero_charge", "no_dependency_downgrade")
BF_DAG = (("bf-a", ()), ("bf-b", ("bf-a",)), ("bf-c", ("bf-b",)))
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
    if ref in dict(BF_DAG):
        files[f"{ref.replace('-', '_')}_feature.py"] = f"FEATURE = {ref!r}\n"
    if ref == "bf-b" and not start_checkpoints_of(p, t.entity_id):
        files["server.py"] = REGRESSED_SERVER
        files["regressed_extra.py"] = "STRAY = 1\n"
    acts = [("write", k, v) for k, v in files.items()] + [("commit", f"build {ref} {t.entity_id}")]
    acts.append(("merge.request", None, {"source_branch": f"task/{t.entity_id}", "target_branch": "main",
                                         "commit": "{{commit}}"}))
    crit = thaw(t.data["acceptance_criteria_refs"])[0]
    return acts + [("claim", crit, "a manager can approve a pending expense"), ("text", f"Built {ref}.")]


class E05Runtime(IF.PiRuntime):
    """The trial's PiRuntime (real Pi sandboxes, ScriptedAgent the only double) with E05's builds. A build plan is fixed
    when its run is launched (a repair run of the same task gets a fresh plan from committed state). At the top of
    every launcher turn `observe(rt)` sees the plane and `stop(rt) -> reason | None` is the process dying there."""
    stop = None
    observe = None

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
    old = [r for r in approved if r.entity_id not in bound][0]
    d = thaw(old.data)
    elic = max(p.tasks("ELICITATION"), key=lambda t: t.last_seq)
    task = {**thaw(elic.data), "id": elic.entity_id}
    body = {k: d.get(k) for k in ("title", "kind", "priority", "source_refs", "assumption_ids")}
    body["statement"] = d["statement"] + SECOND_REQUEST
    body["acceptance_criteria"] = [{k: c[k] for k in ("given", "when", "then")} for c in d["acceptance_criteria"]]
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


def _system_verifications(p) -> list:
    return sorted((thaw(r.data) for r in p.listing("record:system_verification") if r.data.get("project_id") == p.prj),
                  key=lambda d: str(d.get("verified_at")))


def _deps_of(repo, commit) -> list:
    """The product's declared third-party dependencies at a commit (asmh.deps.json, B's asmh-deps/1; absent: none)."""
    import subprocess
    r = subprocess.run(["git", "-C", str(repo), "show", f"{commit}:asmh.deps.json"], capture_output=True, text=True)
    if r.returncode != 0:
        return []
    return list(json.loads(r.stdout).get("dependencies") or json.loads(r.stdout).get("entries") or [])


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
    sc = Scenarios(e05.setdefault("scenarios", {}))
    base = Path(tempfile.mkdtemp(prefix="asmh-e05-"))     # short: every AF_UNIX socket path stays <= 107 bytes
    db, work, evd = base / "trial.db", base / "w", base / "ev"
    evd.mkdir()
    monkeypatch.setenv(RA.SEAL_KEY_ENV, str(base / "runner-config" / "asmh" / "run-archive-seal.key"))
    monkeypatch.setattr(IF, "PiRuntime", E05Runtime)
    lock0 = _lock_digest()
    world: list = []
    kw = dict(rounds=900, work=work, merges=True, policy_bundle=policy_bundle, pi=True, persistent=True,
              microvm=microvm, world=world,
              # a scripted run that stops answering ends the trial STALLED after 30 minutes, not at the wall limit
              # (an orphaned run of the stopped process is recovered at its lease expiry on the plane clock first)
              conductor_opts={"wall_limit_s": 3600.0, "idle_limit_s": 1800.0})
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
                try:
                    _, rec1, _, _ = IF.trial(sstore, evidence=ev, **kw)
                except ProcessLost as lost:
                    p1, _ = lost.trial_plane
                else:
                    raise AssertionError(f"process 1 never waited on an approval: {_trial_errors(rec1)}")
                prj = p1.prj
                assert _approvals(p1)[waited["approval"]]["state"] == "REQUESTED"
                w["stopped"] = dict(waited)
                carry = {"project": prj, "clock": p1.clock,
                         "agents": {"repos": dict(p1.repos), "done": set(), "outputs": {}, "results": {}}}
            finally:
                _close(e05, world, "process 1", ev, sstore)
            del p1
            # -------------------------------------------------------- process 2: a fresh plane on the same files
            E05Runtime.stop = None
            sstore, ev = SqliteStateStore(db), IF.Evidence(producer, verifier, evd)
            try:
                p, rec2, _, _ = IF.trial(sstore, evidence=ev, resume=carry, **kw)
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
                assert not rec2.errors, rec2.errors
                assert rec2.outcome == "DONE" and rec2.final_state == "VERIFICATION", g["trial"]
                kinds = {f"{t.data.get('kind')}:{t.entity_id}": t.state for t in p.tasks()}
                g["tasks"] = kinds
                assert set(kinds.values()) == {"SUCCEEDED"}, kinds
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
                green = {"baseline": gb, "deps": _deps_of(p.product_repo, gb["commit"])}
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
            cc = bt.get("bf-c")
            seen["regression"] = {"last_failure": thaw(bb.data).get("last_failure"),
                                  "start_checkpoints": start_checkpoints_of(rt.p, bb.entity_id),
                                  "regressed_run": bb.data.get("current_run_id"),
                                  "dependant": {"state": cc.state if cc else None,
                                                "start_tree": record(rt.p, "record:start_tree", cc.entity_id)
                                                if cc else None}}
        E05Runtime.observe = observe
        planned: list = []
        sstore, ev = SqliteStateStore(db), IF.Evidence(producer, verifier, evd)
        try:
            with sc.run("brownfield_dag") as b:
                p, rec3, _, rt3 = IF.trial(sstore, evidence=ev, resume=carry,
                                           script=brownfield_script(change_seq, planned), **kw)
                b["scripted_qa_closed"] = list(CLOSED_BY_SCRIPTED_QA)
                b["trial"] = _trial_errors(rec3)
                b["planned_by"] = list(planned)
                assert rec3.outcome == "DONE" and rec3.final_state == "VERIFICATION", b["trial"]
                assert not rec3.errors, rec3.errors
                T = {r: t.entity_id for r, t in build_tasks(p).items()}
                b["tasks"] = {r: p.state("task", tid) for r, tid in T.items()}
                assert set(T) == {"impl-1", "bf-a", "bf-b", "bf-c"} and all(
                    p.state("task", T[r]) == "SUCCEEDED" for r, _ in BF_DAG), b["tasks"]
                bls = baselines_of(p)
                b["baselines"] = [{k: x.get(k) for k in ("sequence", "commit", "merge_request")} for x in bls]
                assert [x["sequence"] for x in bls] == [0, 1, 2, 3, 4], bls
                by_mr = {x["sequence"]: record(p, "record:merge_request", x["merge_request"])["task"] for x in bls[2:]}
                assert by_mr == {2: T["bf-a"], 3: T["bf-b"], 4: T["bf-c"]}, by_mr
                starts = {r: record(p, "record:start_tree", T[r]) for r, _ in BF_DAG}
                b["start_trees"] = {r: {"baseline": (s.get("verified_baseline") or {}).get("id"), "head": s.get("head"),
                                        "lease_seq": s.get("lease_seq")} for r, s in starts.items()}
                # the brownfield builds start on the delivered product; each dependant only on its dependency's merge
                assert starts["bf-a"]["verified_baseline"]["id"] == green["baseline"]["id"], starts["bf-a"]
                for ref, dep_seq in (("bf-b", 2), ("bf-c", 3)):
                    bl = bls[dep_seq]
                    assert starts[ref]["verified_baseline"]["id"] == bl["id"] and starts[ref]["head"] == bl["commit"] \
                        and starts[ref]["lease_seq"] > bl["seq"], (ref, starts[ref], bl)
                final = bls[-1]
                fl = files_of(p.product_repo, final["commit"])
                assert {"bf_a_feature.py", "bf_b_feature.py", "bf_c_feature.py"} <= fl and "regressed_extra.py" not in fl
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
                assert (rb.get("kind") == "INTEGRATION" and rb.get("verified_baseline") == bls[2]["id"]) or \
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
                iso = trial_state(p.cp, prj)["isolation"]
                pe.update(signed_criteria=len(signed), missing=missing, signers=sorted(signers), isolation=iso)
                if microvm:     # KVM: the agent runs and the verification behind this evidence ran in microVMs
                    assert "MICROVM" in iso and "CONTAINER_NOT_MICROVM" not in iso, iso
                assert signers and all(signers), signers
                assert not missing, missing
            with sc.run("archive_replay") as ar:
                root = base / "archive"
                d = RA.write_archive(root, "e05", p.store, prj, p.cp.protected_store_of(prj), CONTROLLER,
                                     evidence_store=ev.store(prj))
                a = RA.load(d)
                assert a["project_id"] == prj and a["tests"] and a["seal"]["status"] == "SEALED", a.get("seal")
                rr = RA.replay(root)
                ar.update(summary=RA.public_summary(rr))
                cases = rr["runs"][0]["tests"]
                ar["classifications"] = sorted({(t["classification"], bool(t["bound_positive"])) for t in cases})
                assert rr["ok"] and not rr["incomplete"] and rr["archives"] == 1 and not rr["vacuous"], ar["summary"]
                assert not rr["false_refusals"] and rr["bound_positives"] >= 1, ar["summary"]
                # every bound positive (signed, current PASS evidence bound to its test) is still accepted today; the
                # superseded version's cases are replayed too (classified, never a regression)
                assert all(t["classification"] == "ACCEPTED" for t in cases if t["bound_positive"]), \
                    [(t["handle"], t["classification"]) for t in cases]
            with sc.run("zero_charge") as z:
                st = trial_state(p.cp, prj)
                claims = RR.claims()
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
            with sc.run("no_dependency_downgrade") as nd:
                after = _deps_of(p.product_repo, final["commit"])
                down = downgrades(green["deps"], after)
                nd.update(greenfield=green["deps"], brownfield=after, downgrades=down,
                          lock_before=lock0, lock_after=_lock_digest(),
                          note="the trial product is standard library only (TRIAL_REQUEST): no third-party "
                               "dependency is declared at either baseline")
                assert not down, down
                assert nd["lock_before"] == nd["lock_after"]
        finally:
            _close(e05, world, "process 3", ev, sstore)
        e05["verdict"] = "E05_OK"
        shutil.rmtree(base, ignore_errors=True)
        return e05
    except BaseException:
        e05["verdict"] = "E05_UNSUCCESSFUL"
        e05["work"] = str(base)
        raise
    finally:
        E05Runtime.stop = E05Runtime.observe = None
