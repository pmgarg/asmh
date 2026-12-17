"""Cold review P2-10 (b), CP20-02 on the COMPOSED trial: the qualification test-review packet of a multi-task product,
driven end to end by the conductor on the plane the production runner uses (tests/dev/test_integration_flow.py
`trial(...)` with merges: D's production verification plane asmh/sched/integration/plane.py `verification_plane`,
D's real isolated verifier (Docker), B's signed evidence, D's integration controller merging into the product
repository, D's system verification of each merged product). Nothing is hand-built: the planner's task graph, the
builds, the merges, the baselines and the system verifications are the composed plane's.

The scripted planner (an extension of TRIAL_SCRIPT, the model is the only double) plans TWO build tasks with separate
obligation sets: the first carries every criterion of the API obligation, the second (depending on the first) only
the criterion of the launch-setting obligation (CR-0020: $PORT; its requirement is PREFERRED, so CR-0019 lets a later
task carry it, see _elicitation). Each is verified on its own candidate and merged (the second built on the merged
first, see BuildsOnMergedWork), and the merged product is system-verified; the qualification test review then builds
ONE packet for the product that covers BOTH obligation sets, each obligation with its own product evidence and its
protected tests, each critical test the person reviews with its own obligation's evidence
(tests/dev/test_cp21_product_qualification_packet.py is the hand-built counterpart;
tests/dev/test_cp19_qualification_test_review.py the single-task composed one).

After the person's signed decision is applied, a system-level failure (K2 P11 verification.failed) sends the project
back to IMPLEMENTATION with a new PLANNING task; the scripted planner plans a REPAIR task, which is built, verified,
merged and system-verified on the composed plane. The repaired product makes generation 2 of the packet, the person's
earlier grants stop qualifying, and the trial completes once the person reviews generation 2.

What this composed run found in production code (fixed with it): P10's trace report never completed for a multi-task
increment (the evidence of every earlier build task was judged against the LATEST task's candidate; A's
ControlPlane._trace_versions now judges each criterion's evidence against the task that verifies it, as the
capability register does), and after P11 P10 fired again at once (before the planner planned the repair) and later on
the repair's SUCCEEDED before its merge (A's increment_tasks_succeeded now waits for open planning tasks and open merge
requests of SUCCEEDED build tasks).

P11 is an event trigger that "stays with its source" (asmh/sched/triggers.py) and no composed component states it yet:
the test fires it as the control-plane service with a repairable system failure as its trigger facts (the one step
here that is not the plane's own; reported with this change)."""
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
    """The planner's task graph. First cycle: two IMPLEMENTATION tasks with separate obligation sets (the second
    extends the merged product of the first). After a system-level failure (P11's PLANNING task): one REPAIR task of
    the first task's criteria, its planning cycle candidate a derived REPAIR (blocker severity, SR-24)."""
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
                 item("impl-2", "IMPLEMENTATION", "o1", launch, depends_on=["impl-1"])]
        cycle = [{"objective": "o1", "class": "GROWTH", "capability": "CAP-1", "signals": SIGNALS}]
        objectives = ["o1"]
    else:
        tasks = [item("repair-1", "REPAIR", "r1", plain)]
        cycle = [{"objective": "r1", "class": "REPAIR", "capability": "CAP-1",
                  "signals": dict(SIGNALS, severity=0.9)}]
        objectives = ["r1"]
    return [("task_graph.update", "task", {"objectives": objectives, "add_tasks": tasks, "remove_task_ids": [],
                                           "capabilities": caps, "planning_cycle": {"candidates": cycle}})]


def _build(p, t):
    """The builder's run (as TRIAL_SCRIPT's, test_integration_flow._build): the add service committed on the task's
    branch in its own clone of the product repository, pushed, and proposed for merge into main. Each build also
    writes its own change note, so a later task that starts from the merged product still has a change to commit."""
    from tests.dev import test_verify_service as TVS
    ws, branch = p.work / t.entity_id, f"task/{t.entity_id}"
    TVS.git(p.work, "clone", "-q", str(p.product_repo), str(ws))
    TVS.git(ws, "checkout", "-q", "-B", branch, "origin/main")
    kind = t.data.get("kind")
    files = {"calc/__init__.py": TVS.GOOD, "tests/test_calc.py": TVS.VISIBLE, **IF.TRIAL_FILES,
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
def test_the_composed_multi_task_product_is_qualified_as_one_and_a_later_repair_needs_generation_2(
        store, evidence, base_registry, tmp_path, owner, monkeypatch):  # noqa: F811
    cred, trust = owner
    monkeypatch.setattr(IF, "ScriptedAgents", BuildsOnMergedWork)
    port = {}

    def test_review(p, inner):          # the review as the runner composes it; the trial binds its plane's reader
        port["it"] = QualificationTestReview(p.cp, tmp_path / "reviews", trust, criterion_of=p.cp._criterion,
                                             vacuity_executor=p.cp.vacuity_executor, inner=inner, log=lambda m: None)
        return port["it"]
    test_review.principals = reviewer_principals(trust)
    p, rec, op, agents = trial(store, script=SCRIPT, evidence=evidence, rounds=400, work=tmp_path / "w", merges=True,
                               policy_registry=base_registry, conductor_opts=WAIT, test_review=test_review)
    port = port["it"]
    assert port.product_reader(p.prj) is p.plane.product_qualification          # bound per project (P2-10 a)
    assert rec.outcome == "AWAITING_HUMAN", (rec.outcome, rec.blockers, rec.errors[-3:],
                                             [a for a in agents.acks if a[0] in ("PLANNING", "IMPLEMENTATION")])

    # two build tasks from the planner, separate obligation sets, each verified on its own candidate and merged
    builds = sorted((t for t in p.tasks("IMPLEMENTATION")), key=lambda t: t.data["acceptance_criteria_refs"][0])
    assert len(builds) == 2 and {t.state for t in builds} == {"SUCCEEDED"}, [(t.entity_id, t.state) for t in builds]
    sets = {t.entity_id: [e["id"] for e in t.data["obligation_set"]["expected"]] for t in builds}
    (a, b) = sets.values()
    assert a and b and not set(a) & set(b), sets
    plain, launch = _obligation_split(p)
    by_crit = {tuple(sorted(t.data["acceptance_criteria_refs"])): sets[t.entity_id] for t in builds}
    assert set(by_crit) == {tuple(plain), tuple(launch)}
    merged = _baselines(p)
    assert len(merged) >= 2, merged                                         # both tasks reached main
    system = _system_records(p)
    assert system and system[-1]["candidate"] == merged[-1]["commit"] and system[-1]["outcome"] == "PASS"

    # generation 1: ONE packet for the merged product covering both obligation sets, each with its own evidence
    scope = port.product(p.prj)
    assert scope["qualifying"], scope["problems"]
    gen1, packet1 = _packet(p, port)
    assert gen1["generation"] == 1
    obs = _check_packet(p, port, packet1, gen1, scope)
    assert set(obs) == set(a) | set(b)
    ev = {ob: set(scope["evidence"][ob]) for ob in obs}
    assert not set.intersection(*ev.values())                               # each obligation its own evidence
    # the person reviews the critical tests (MANDATORY requirements; FR-VR-06): the API obligation's. The $PORT
    # obligation's test (a PREFERRED requirement, not critical) is listed with its evidence, as not human-reviewed
    critical, other = set(by_crit[tuple(plain)]), set(by_crit[tuple(launch)])
    assert {t["obligation_id"] for t in packet1["tests"]} == critical
    assert set(packet1["not_reviewable"]) == {h for ob in other for h in obs[ob]["tests"]}
    asked = _approvals(p, "REQUESTED")
    assert {x.data["subject"]["id"] for x in asked} == {t["handle"] for t in packet1["tests"]}
    assert all("no qualifying human TEST_REVIEW" in x for x in port.problems(p.prj))

    # the person signs generation 1; the review's human port applies it: the gate opens
    (port._gen_dir(p.prj, gen1) / DECISION_FILE).write_text(json.dumps(_sign(cred, packet1)))
    port.decide(dict(asked[0].data, id=asked[0].entity_id))
    granted1 = {x.entity_id for x in _approvals(p, "GRANTED")}
    assert len(granted1) == len(packet1["tests"]) and port.problems(p.prj) == [], port.problems(p.prj)

    # a repairable system-level failure (P11; see the module docstring) -> PLANNING -> the planner's REPAIR task
    assert p.proj("project", p.prj).state == "VERIFICATION"
    p.fire("project", p.prj, "P11", IF.SVC, guard_inputs={"system_outcome": "FAIL", "failure_class": "TEST_ASSERTION"})
    assert p.proj("project", p.prj).state == "IMPLEMENTATION"
    again = p.conductor.run()
    assert again.outcome == "AWAITING_HUMAN", (again.outcome, again.blockers, again.errors[-3:])
    (repair,) = p.tasks("REPAIR")
    assert repair.state == "SUCCEEDED" and [e["id"] for e in repair.data["obligation_set"]["expected"]] == by_crit[
        tuple(plain)]
    merged2 = _baselines(p)
    assert len(merged2) > len(merged) and merged2[-1]["commit"] != merged[-1]["commit"]
    system2 = _system_records(p)
    assert system2[-1]["candidate"] == merged2[-1]["commit"] and system2[-1]["outcome"] == "PASS"

    # generation 2: the repaired product, both obligations again, with the re-verification's evidence
    scope2 = port.product(p.prj)
    assert scope2["qualifying"] and scope2["digest"] != gen1["basis"], scope2["problems"]
    gen2, packet2 = _packet(p, port)
    assert gen2["generation"] == 2 and gen2["candidate"] == merged2[-1]["commit"] != gen1["candidate"]
    obs2 = _check_packet(p, port, packet2, gen2, scope2)
    assert set(obs2) == set(obs)
    for t in packet2["tests"]:
        assert not set(t["evidence_ids"]) & set(gen1["evidence"][t["obligation_id"]])
    # the earlier grants are still GRANTED but no longer qualify: they were not shown the repaired product's evidence
    assert {x.entity_id for x in _approvals(p, "GRANTED")} == granted1
    probs = port.problems(p.prj)
    assert len(probs) == len(packet2["tests"]) and all(
        "was not shown candidate evidence" in x or "superseded" in x or "no qualifying human TEST_REVIEW" in x
        for x in probs), probs

    # the person reviews generation 2: the trial completes on it
    (port._gen_dir(p.prj, gen2) / DECISION_FILE).write_text(json.dumps(_sign(cred, packet2)))
    done = p.conductor.run()
    assert done.outcome == "DONE", (done.outcome, done.blockers, done.errors[-3:])
    assert port.problems(p.prj) == [] and len(_approvals(p, "GRANTED")) == len(granted1) + len(packet2["tests"])
