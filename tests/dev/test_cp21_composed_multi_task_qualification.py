"""Cold review P2-10 (b), CP20-02 on the COMPOSED trial: the qualification test-review packet of a multi-task product,
driven end to end by the conductor on the plane the production runner uses (tests/dev/test_integration_flow.py
`trial(...)` with merges: D's production verification plane asmh/sched/integration/plane.py `verification_plane`,
D's real isolated verifier (Docker), B's signed evidence, D's integration controller merging into the product
repository, D's system verification of each merged product). Nothing is hand-built: the planner's task graph, the
builds, the merges, the baselines, the system verifications and the return to IMPLEMENTATION are the composed plane's.

The scripted planner (an extension of TRIAL_SCRIPT, the model is the only double) plans build tasks with separate
obligation sets: the first carries every criterion of the API obligations, the second (depending on the first) only
the criterion of the launch-setting obligation (CR-0020: $PORT; its requirement is PREFERRED, so CR-0019 lets a later
task carry it, see _elicitation). Each is verified on its own candidate and merged (a dependent task built on the
merged work, see BuildsOnMergedWork). A third task (API criteria again, after the second) renames the server's port
setting (REGRESSED_SERVER): its own obligations, its merge tree and the MERGE_CANDIDATE product validation (all on the
default port) pass, and the SYSTEM verification of the merged product FAILS on the $PORT obligation (the service never
listens on the port the setting names: SERVICE_NOT_READY).

CP20-02 residual (cold review 2): K2 P11 (verification.failed) is now stated by its production source, not by this
test. The plane's system verification hands its failed record to A's ControlPlane.route_system_failure (composed by
plane.py), which fires P11 as the control plane for the controller's repairable C13.10 diagnosis (SERVICE_NOT_READY ->
INTERFACE_MISMATCH, LOCAL_DEFECT / REPAIR); the guard re-reads the record. P11's PLANNING task cites the failed record,
the scripted planner plans a REPAIR task of the $PORT criterion, which is built, verified, merged and system-verified
PASS on the composed plane. The qualification test review then builds ONE packet for the repaired product that covers
BOTH obligation sets, each obligation with its own product evidence and its protected tests (never the failed run's),
and no generation is made for the failing product; the trial completes once the person reviews it. (The earlier
version fired P11 by hand AFTER a passing, reviewed product to show a generation 2; production cannot reach that, since
P11 needs a failed system verification of the current request and a PASS ends verification. Generation supersession
after the product moves is covered by tests/dev/test_cp20_qualification_recovery.py.)

tests/dev/test_cp21_product_qualification_packet.py is the hand-built counterpart; tests/dev/
test_cp19_qualification_test_review.py the single-task composed one; tests/dev/test_cp21_system_failure_route.py the
P11 route itself.

What this composed run found in production code earlier (fixed with it): P10's trace report never completed for a
multi-task increment (A's ControlPlane._trace_versions now judges each criterion's evidence against the task that
verifies it), and after P11 P10 fired again at once (before the planner planned the repair) and later on the repair's
SUCCEEDED before its merge (A's increment_tasks_succeeded waits for open planning tasks and, cold review N2-16, for a
MERGED request of every SUCCEEDED build task's candidate)."""
from __future__ import annotations

import json

import pytest

from asmh.core.api import thaw
from asmh.evals.reviewers import INDEPENDENT_VERIFIER, ReviewerRegister, ReviewerTrust, _provision_ssh, load_credential
from asmh.evals.source_review import reviewer_principals
from asmh.evals.test_review_packet import (DECISION_FILE, PACKET_FILE, QUALIFICATION_SUBJECT, QualificationTestReview,
                                           confirmation_phrase, decision_body, sign_decision)
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import evidence, store, trial  # noqa: F401 (fixtures)
from tests.dev.test_verify_service import needs_grader

WAIT = {"human_wait_s": 0.0, "durable_limits": True}
SIGNALS = {"importance": 0.9, "severity": 0.0, "dependency_criticality": 0.5, "repair_cost": 0.3,
           "regression_history": 0.0, "budget_fit": 1, "expected_gain": 0.9, "evidence_uncertainty": 0.1}


@pytest.fixture
def owner(tmp_path):
    cred = tmp_path / "keys" / "owner-test-verifier.json"
    cred.parent.mkdir(mode=0o700)
    entry = _provision_ssh(cred, "owner-test-verifier", INDEPENDENT_VERIFIER, now=None, passphrase="")
    return load_credential(cred), ReviewerTrust(ReviewerRegister([entry]))


# ------------------------------------------------------------------------------- the scripted planner and builder
def _obligation_split(p) -> tuple[list[str], list[str]]:
    """The criteria of the design's obligations without a launch setting (task 1) and of those with one (task 2)."""
    comp = p.cp._compilation(p.prj)
    plain = sorted({c for o in comp["test_obligations"] if not o.get("launch_settings") for c in o["criteria"]})
    launch = sorted({c for o in comp["test_obligations"] if o.get("launch_settings") for c in o["criteria"]})
    assert plain and launch and not set(plain) & set(launch), comp["test_obligations"]
    return plain, launch


def _planning(p, t):
    """The planner's task graph. First cycle: IMPLEMENTATION tasks with separate obligation sets (the second extends
    the merged product of the first; the third, API criteria again, extends the second's). After the system-level
    failure (P11's PLANNING task, which cites the failed system verification): one REPAIR task of the $PORT criterion,
    its planning cycle candidate a derived REPAIR (blocker severity, SR-24)."""
    refs = thaw(p.task_of("DESIGN").data["requirement_refs"])
    plain, launch = _obligation_split(p)
    caps = [{"id": "CAP-1", "name": "add service", "requirement_refs": refs}]
    built = [x for x in p.tasks() if x.data.get("kind") in ("IMPLEMENTATION", "REPAIR")]

    def item(ref, kind, objective, criteria, depends_on=()):
        return dict(IF.build_item(refs[0]["id"], getattr(p, "task_budget", IF.BUDGET)), client_ref=ref, kind=kind,
                    objective=objective, requirement_refs=refs, acceptance_criteria_refs=list(criteria),
                    completion_check=f"{ref}: the protected tests of its obligations pass",
                    depends_on=list(depends_on))
    if not built:
        tasks = [item("impl-1", "IMPLEMENTATION", "o1", plain),
                 item("impl-2", "IMPLEMENTATION", "o1", launch, depends_on=["impl-1"]),
                 item("impl-3", "IMPLEMENTATION", "o1", plain, depends_on=["impl-2"])]
        cycle = [{"objective": "o1", "class": "GROWTH", "capability": "CAP-1", "signals": SIGNALS}]
        objectives = ["o1"]
    else:
        tasks = [item("repair-1", "REPAIR", "r1", launch)]
        cycle = [{"objective": "r1", "class": "REPAIR", "capability": "CAP-1",
                  "signals": dict(SIGNALS, severity=0.9)}]
        objectives = ["r1"]
    return [("task_graph.update", "task", {"objectives": objectives, "add_tasks": tasks, "remove_task_ids": [],
                                           "capabilities": caps, "planning_cycle": {"candidates": cycle}})]


# The third build's regression: the server reads its port from SERVICE_PORT instead of PORT (a rename). Its own
# obligations and the product validation run on the default port and cannot see it; the $PORT obligation's protected
# test on the merged product (PORT=9090) does: the service never listens there.
REGRESSED_SERVER = IF.TRIAL_SERVER.replace('int(os.environ.get("PORT", "8080"))',
                                           'int(os.environ.get("SERVICE_PORT", "8080"))')
assert REGRESSED_SERVER != IF.TRIAL_SERVER


def _build(p, t):
    """The builder's run (as TRIAL_SCRIPT's, test_integration_flow._build): the add service committed on the task's
    branch in its own clone of the product repository, pushed, and proposed for merge into main. Each build also
    writes its own change note, so a later task that starts from the merged product still has a change to commit.
    The third task (API criteria, after the launch-setting task) ships REGRESSED_SERVER; the REPAIR restores it."""
    from tests.dev import test_verify_service as TVS
    ws, branch = p.work / t.entity_id, f"task/{t.entity_id}"
    TVS.git(p.work, "clone", "-q", str(p.product_repo), str(ws))
    TVS.git(ws, "checkout", "-q", "-B", branch, "origin/main")
    kind = t.data.get("kind")
    third = (kind == "IMPLEMENTATION" and t.data.get("depends_on")
             and sorted(thaw(t.data["acceptance_criteria_refs"])) == _obligation_split(p)[0])
    files = {"calc/__init__.py": TVS.GOOD, "tests/test_calc.py": TVS.VISIBLE, **IF.TRIAL_FILES,
             **({"server.py": REGRESSED_SERVER} if third else {}),
             f"changes/{t.entity_id}.txt": f"{kind} {t.data.get('objective')}: "
                                           f"{', '.join(thaw(t.data['acceptance_criteria_refs']))}\n"}
    for k, v in files.items():
        (ws / k).parent.mkdir(parents=True, exist_ok=True)
        (ws / k).write_text(v)
    TVS.git(ws, "add", "-A")
    TVS.git(ws, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", f"{kind.lower()} {t.entity_id}")
    TVS.git(ws, "push", "-q", "origin", branch)
    sha = TVS.git(ws, "rev-parse", "HEAD")
    p.repos[t.data["current_run_id"]] = ws
    crit = thaw(t.data["acceptance_criteria_refs"])[0]
    return [("merge.request", "task", {"source_branch": branch, "target_branch": "main", "commit": sha}),
            ("result", None, {"commit": sha, "claims": [f"{crit}: the add service answers it"]})]


def _elicitation(p, t):
    """TRIAL_SCRIPT's elicitation of the trial request with the $PORT requirement PREFERRED instead of MANDATORY.
    CR-0019 (asmh/sched/admission.py first_increment_errors): before the first merge one IMPLEMENTATION task must
    carry every MANDATORY criterion and every other one depend on it, so with every criterion mandatory the first
    task's obligation set is the whole design and no second task can have a separate one. A PREFERRED requirement is
    still in scope (system verification and the product qualification cover every APPROVED requirement)."""
    out = []
    for kind, target, body, *rest in IF.TRIAL_SCRIPT["ELICITATION"](p, t):
        if kind == "requirement.draft" and body.get("title") == "Port setting":
            body = dict(body, priority="PREFERRED")
        out.append((kind, target, body, *rest))
    return out


SCRIPT = {**IF.TRIAL_SCRIPT, "ELICITATION": _elicitation, "PLANNING": _planning, "IMPLEMENTATION": _build,
          "REPAIR": _build}


class BuildsOnMergedWork(IF.ScriptedAgents):
    """The scripted agents of the trial, with a builder that takes longer than its dependencies' merges: a build task
    that depends on other build tasks starts its run only once their verified candidates are on main (a verified
    baseline names them), so it builds on, and asks to merge into, the product they made. (A scripted run otherwise
    completes in the round its task is leased, before the merge of the task it depends on; its merge request then names
    a target that moves under it, which the integration controller refuses for good: reported with this change.)"""

    def launch_all(self, pid):
        with self.p.store.read() as u:
            merged = {x.data.get("verified_commit") for x in u.projections.list("record:verified_baseline")
                      if x.data.get("project_id") == pid}
            tasks = {t.entity_id: t for t in u.projections.list("task") if t.data.get("project_id") == pid}
        deferred = set()
        for tid, t in tasks.items():
            deps = [tasks.get(d) for d in t.data.get("depends_on") or ()]
            if tid not in self.done and t.data.get("kind") in ("IMPLEMENTATION", "REPAIR") and any(
                    d is None or (d.data.get("verification_job") or {}).get("candidate") not in merged for d in deps):
                deferred.add(tid)                        # not this round
        self.done |= deferred
        try:
            return super().launch_all(pid)
        finally:
            self.done -= deferred


# ------------------------------------------------------------------------------------------------ helpers
def _sign(cred, packet):
    body = decision_body(packet, {t["handle"]: "APPROVE" for t in packet["tests"]}, identity=cred.identity,
                         role=cred.role, key_id=cred.key_id)
    return sign_decision(body, cred, lambda summary: confirmation_phrase(body))


def _approvals(p, state=None):
    return [a for a in p.listing("approval") if (a.data.get("subject") or {}).get("type") == QUALIFICATION_SUBJECT
            and (state is None or a.state == state)]


def _packet(p, port):
    gen = port.generation(p.prj)
    return gen, json.loads((port._gen_dir(p.prj, gen) / PACKET_FILE).read_text())


def _baselines(p):
    with p.cp.store.read() as u:
        return sorted((thaw(x.data) for x in u.projections.list("record:verified_baseline")
                       if x.data.get("project_id") == p.prj), key=lambda d: d["sequence"])


def _system_records(p):
    with p.cp.store.read() as u:
        return sorted((thaw(x.data) | {"id": x.entity_id} for x in u.projections.list("record:system_verification")
                       if x.data.get("project_id") == p.prj), key=lambda d: (d["verified_at"], d["id"]))


def _check_packet(p, port, packet, gen, scope):
    """One packet for the product: every obligation of the product with its own current evidence and its protected
    tests; each test the person reviews (the critical ones, FR-VR-06) with its own obligation's evidence."""
    assert packet["candidate"] == scope["candidate"] == gen["candidate"] == _baselines(p)[-1]["commit"]
    assert packet["product_digest"] == scope["digest"] == gen["basis"]
    obs = {o["id"]: o for o in packet["product"]["obligations"]}
    assert sorted(obs) == sorted(o["id"] for o in scope["obligations"])
    for ob, o in obs.items():
        assert o["evidence_ids"] == scope["evidence"][ob] and o["evidence_ids"] and o["tests"], (ob, o)
    store_ = p.cp.protected_store_of(p.prj)
    for t in packet["tests"]:
        ob = t["obligation_id"]
        assert t["evidence_ids"] == scope["evidence"][ob] and t["evidence_ids"], (ob, t["evidence_ids"])
        assert t["handle"] in obs[ob]["tests"] and t["vacuity"]["status"] == "OK"
        assert store_.qualification_evidence(t["handle"]) == scope["evidence"][ob]
    return obs


@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_the_composed_multi_task_product_fails_system_verification_is_repaired_through_p11_and_qualified_as_one(
        store, evidence, base_registry, tmp_path, owner, monkeypatch):  # noqa: F811
    cred, trust = owner
    monkeypatch.setattr(IF, "ScriptedAgents", BuildsOnMergedWork)
    port = {}

    def test_review(p, inner):          # the review as the runner composes it; the trial binds its plane's reader
        port["it"] = QualificationTestReview(p.cp, tmp_path / "reviews", trust, criterion_of=p.cp._criterion,
                                             inner=inner, log=lambda m: None)   # N3-05: vacuity from p.cp
        return port["it"]
    test_review.principals = reviewer_principals(trust)
    p, rec, op, agents = trial(store, script=SCRIPT, evidence=evidence, rounds=600, work=tmp_path / "w", merges=True,
                               policy_registry=base_registry, conductor_opts=WAIT, test_review=test_review,
                               plane_kw={"deployed_phase": 1})      # the scripted planner splits a phase 1 design record
    port = port["it"]
    assert port.product_reader(p.prj) is p.plane.product_qualification          # bound per project (P2-10 a)
    assert rec.outcome == "AWAITING_HUMAN", (rec.outcome, rec.blockers, rec.errors[-3:],
                                             [a for a in agents.acks if a[0] in ("PLANNING", "IMPLEMENTATION")])

    # three build tasks from the planner: the API obligations (first and third) and the $PORT obligation (second),
    # separate obligation sets, each verified on its own candidate and merged
    builds = p.tasks("IMPLEMENTATION")
    assert len(builds) == 3 and {t.state for t in builds} == {"SUCCEEDED"}, [(t.entity_id, t.state) for t in builds]
    plain, launch = _obligation_split(p)
    sets = {tuple(sorted(t.data["acceptance_criteria_refs"])): sorted(e["id"] for e in t.data["obligation_set"]["expected"])
            for t in builds}
    assert set(sets) == {tuple(plain), tuple(launch)}
    a, b = sets[tuple(plain)], sets[tuple(launch)]
    assert a and b and not set(a) & set(b), sets
    by_crit = {tuple(plain): a, tuple(launch): b}
    merged = _baselines(p)
    impl_candidates = {t.data["verification_job"]["candidate"] for t in builds}
    assert {x["verified_commit"] for x in merged} >= impl_candidates             # every build task reached main
    system = _system_records(p)
    assert len(system) == 2, [(x["outcome"], x["candidate"]) for x in system]

    # the merged product of the three tasks FAILED system verification on the $PORT obligation (the third task's
    # regression), with the controller-observed failure class; no qualification generation was made for it
    failed = system[0]
    before_repair = [x for x in merged if x["verified_commit"] in impl_candidates]
    assert failed["outcome"] == "FAIL" and failed["candidate"] == before_repair[-1]["commit"], failed
    assert {f["failure_class"] for f in failed["failures"]} == {"SERVICE_NOT_READY"}, failed["failures"]
    assert {f["obligation_id"] for f in failed["failures"]} == set(b), failed["failures"]

    # P11 by its production source: the plane's system worker routed the failure (as the control plane), and P11's
    # PLANNING task cites the failed record; the test states nothing
    routed = [x["action"] for x in rec.actions if x["actor"] == "system" and x["action"].split()[0].startswith("P11")]
    assert routed == ["P11"], [x for x in rec.actions if x["actor"] == "system"]
    replan = [t for t in p.tasks("PLANNING") if t.data.get("created_by_transition") == "P11"]
    assert len(replan) == 1 and thaw(replan[0].data["reason"]) == [{"type": "SYSTEM_VERIFICATION", "id": failed["id"]}]
    (repair,) = p.tasks("REPAIR")
    assert repair.state == "SUCCEEDED" and sorted(e["id"] for e in repair.data["obligation_set"]["expected"]) == b
    assert merged[-1]["verified_commit"] == repair.data["verification_job"]["candidate"]
    assert system[1]["candidate"] == merged[-1]["commit"] and system[1]["outcome"] == "PASS", system[1]

    # generation 1: ONE packet for the repaired product covering both obligation sets, each with its own evidence of
    # the passing system run (never the failed run's)
    scope = port.product(p.prj)
    assert scope["qualifying"], scope["problems"]
    gen1, packet1 = _packet(p, port)
    assert gen1["generation"] == 1 and gen1["candidate"] == merged[-1]["commit"] != failed["candidate"]
    obs = _check_packet(p, port, packet1, gen1, scope)
    assert set(obs) == set(a) | set(b)
    ev = {ob: set(scope["evidence"][ob]) for ob in obs}
    assert not set.intersection(*ev.values())                               # each obligation its own evidence
    assert not set.union(*ev.values()) & set(failed["evidence"].values())
    # the person reviews the critical tests (MANDATORY requirements; FR-VR-06): the API obligation's. The $PORT
    # obligation's test (a PREFERRED requirement, not critical) is listed with its evidence, as not human-reviewed
    critical, other = set(by_crit[tuple(plain)]), set(by_crit[tuple(launch)])
    assert {t["obligation_id"] for t in packet1["tests"]} == critical
    assert set(packet1["not_reviewable"]) == {h for ob in other for h in obs[ob]["tests"]}
    asked = _approvals(p, "REQUESTED")
    assert {x.data["subject"]["id"] for x in asked} == {t["handle"] for t in packet1["tests"]}
    assert all("no qualifying human TEST_REVIEW" in x for x in port.problems(p.prj))

    # the person signs generation 1; the review's human port applies it and the trial completes on it
    (port._gen_dir(p.prj, gen1) / DECISION_FILE).write_text(json.dumps(_sign(cred, packet1)))
    port.decide(dict(asked[0].data, id=asked[0].entity_id))
    assert len(_approvals(p, "GRANTED")) == len(packet1["tests"]) and port.problems(p.prj) == [], port.problems(p.prj)
    done = p.conductor.run()
    assert done.outcome == "DONE", (done.outcome, done.blockers, done.errors[-3:])
    assert port.problems(p.prj) == [] and port.generation(p.prj)["generation"] == 1
