"""S3.3.2 product validation plan (FR-RQ-14, AT-FR-RQ-14, mandatory control) on the composed plane: the plan declared in the discovery
report, acceptance through the real approval service, gate item PVP-1 through the real gate service, readings after release.

STAND-INS, none of which counts for acceptance: the two CR-0121 texts (not approved) are applied by the test exactly as the loader would;
the release machine is walked by an engine whose guards all say yes (its guards are phase 4 work); the wiring asked of the owner of
asmh/sched/composition.py (review hook, binds provider, gate check) is set here."""
from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from asmh.core.api import (Command, PolicyDenied, PreconditionFailed, ReadView, TransitionEngine, ValidationError, new_id, projection, record_digest,
                           thaw)
from asmh.api.cli import main as cli
from asmh.api.api import serve_in_thread
from asmh.context.task_context import TaskContext
from asmh.discovery import api as discovery
from asmh.gates import catalogue as C
from asmh.gates.api import ApplicabilityContext, GateInputs, core_catalogue
from asmh.policy.api import Directory, HumanToken
from asmh.schemas import overlays
from asmh.schemas.registry import SchemaSet, load_k5_files
from asmh.thread.api import CurrentVersions
from asmh.verify.api import compiled_validation, release_run
from asmh.verify.test_plan import project_test_plan
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_gates_composed import GART, GCOMMIT, GSUITE, gate_evidence
from tests.dev.test_p3_discovery import Plane

TEXTS = Path(__file__).resolve().parents[2] / "candidates" / "phase3"
PEOPLE = {"olivia": ["owner"], "omar": ["owner"], "rita": ["reviewer"], "eva": ["reviewer"], "carl": []}
SVC, YES = IF.SVC, lambda ctx: (True, "")
STANDARD = "WCAG 2.2 AA"
PLAN = {"acceptance_roles": ["finance manager"], "accessibility": [{"standard": STANDARD, "journey_ids": ["J1"]}],
        "usability": [{"criterion": "a manager finds and approves a claim without help", "journey_ids": ["J1"]}],
        "outcome_measures": [{"id": "O1", "metric_id": "M1", "owner": "finance manager", "baseline": "3 days", "reading_window_days": 30}]}


@pytest.fixture
def approved_texts(monkeypatch):
    files = {k: overlays.k5_with_overlays().schema(k) for k in overlays.k5_with_overlays().keys()}
    text = json.loads((TEXTS / "CR-0121.k5-validation-plan.json").read_text())
    for patch in text["patches"]:
        ov = {"cr": text["cr"], "status": text["status"], **patch}
        files[ov["overlay_key"]] = overlays.apply_schema_patch(load_k5_files()[ov["base_schema"]], ov)
    planned = SchemaSet(files)
    monkeypatch.setattr(overlays, "k5_with_overlays", lambda: planned)
    monkeypatch.setattr(C, "KNOWN_CHECKS", C.KNOWN_CHECKS | {discovery.CHECK})


class World(Plane):
    def __init__(self, tmp, ev):
        directory = Directory({**{k: {"kind": "human", "roles": v} for k, v in PEOPLE.items()},
                               "bot": {"kind": "agent_role", "roles": ["owner"]}})
        self.ev = ev
        super().__init__(tmp, directory=directory, evidence=ev)
        cp = self.p.cp
        self.profiles = ["web-saas"]
        self.pv = discovery.ProductValidation(self.p.eng, self.p.approvals, clock=self.p.clock.iso, human_roles=cp.directory.human_roles,
                                              profiles_of=lambda view, pid: self.profiles,
                                              compiled=lambda view, pid, commit: compiled_validation(release_run(view, pid, commit)))
        self.p.req.discovery_review = self.pv.review
        for kind in (discovery.SUBJECT, discovery.EVALUATION, discovery.UPDATE):
            cp.subject_binds[kind] = lambda view, i, kind=kind: self.pv.binds(view, i, kind)
        k2 = self.p.eng.k2
        self.release_engine = TransitionEngine(self.p.store, guards={g: YES for g in self._names(k2, "pre")}, 
                                               effects={e: lambda ctx: None for e in self._names(k2, "effects")
                                                        if k2.effect_registry[e].get("timing") == "in_txn"}, enabled_phase=8)

    @staticmethod
    def _names(k2, what):
        return {g.split("(")[0] for t in k2.transitions.values() if t.machine == "release" for g in getattr(t, what)}

    def report(self, **over):
        return super().report(**{"stakeholders": [
            {"id": "S1", "role": "finance manager", "interest": "fast approvals", "contact_ref": "rita"},
            {"id": "S2", "role": "clerk", "interest": "less typing"}], "product_validation_plan": PLAN, **over})

    def approved(self, **over):
        self.grant(self.submit(self.report(**over)), "ASM-1", "ASM-2")
        self.to_requirements("p02")
        return self

    def release(self, digest="1", until="STAGING_VERIFIED"):
        rid = new_id("rel")
        gates = [{"gate": g, "stage": "PRE_STAGING", "state": "PENDING", "evidence_ids": [], "evaluated_at": "2026-12-28T00:00:00.000Z"}
                 for g in ("REQUIREMENTS", "ARCHITECTURE", "FUNCTIONALITY", "REGRESSION", "QUALITY", "SECURITY", "SUPPLY_CHAIN", "DATA",
                           "COMPLIANCE", "OPERATIONS")]
        self.release_engine.create("release", rid, project_id=self.p.prj, actor=SVC, idempotency_key="r", data={
            "project_id": self.p.prj, "name": "1.0", "source_commit": "a" * 40, "gates": gates, "artifacts": [
                {"name": "app", "digest": "sha256:" + digest * 64, "signature_ref": "s", "provenance_ref": "p", "sbom_ref": "b"}]})
        for tid, state in (("L01", "CANDIDATE"), ("L02", "PRE_STAGING_CHECKS"), ("L03", "STAGING_AUTHORIZED"), ("L05", "DEPLOYING_STAGING"),
                           ("L06", "STAGING_VERIFYING"), ("L07", "STAGING_VERIFIED")):
            self.move(rid, tid)
            if state == until:
                break
        return rid

    def move(self, rid, tid):
        r = self.p.proj("release", rid)
        self.release_engine.transition(Command("release", rid, tid, r.version, SVC, f"{tid}:{r.version}", self.p.prj))

    def plan_of_tests(self):
        """The project's test plan, as the verification of the whole product takes it."""
        with self.p.store.read() as u:
            return project_test_plan(self.p.eng, ReadView(u), self.p.prj, self.profiles, validation=self.pv.compile)

    def verified(self, rid, without=()):
        """STAND-IN for the run of the whole product at the release's commit: what its record holds of the test plan."""
        ids = [o.id for o in self.plan_of_tests().plan.obligations if o.ref not in without]
        self.p.eng.put_record("system_verification", new_id("art"), {
            "by": "asmh-verification-controller", "candidate": self.p.proj("release", rid).data["source_commit"], "verified_at": self.p.clock.iso(),
            "outcome": "PASS", "test_plan": {"obligations": ids}}, project_id=self.p.prj, actor=SVC, idempotency_key="v")

    def obligations(self):
        with self.p.store.read() as u:
            return {o["kind"]: o["id"] for o in self.pv.compile(ReadView(u), self.p.prj)}

    def asked(self, **about):
        return [i for i in self.pv.ask(self.p.prj) if all(i.get(k) == v for k, v in about.items())]

    def evaluated(self, who="eva", yes=True, only=None):
        for i in self.pv.ask(self.p.prj):
            if "obligation" in i and "approval" in i and only in (None, i["obligation"]):
                self.answer(i["approval"], who, yes=yes)

    def judged(self, rid):
        """Everything PVP-1 wants of this release but the acceptance."""
        self.quality(rid)
        self.verified(rid)
        self.evaluated()

    def quality(self, rid, state="PASS"):
        p = self.p.proj("record:gate_status", rid)
        self.p.eng.put_record("gate_status", rid, {"subject_id": rid, "gates": {"QUALITY": {"state": state}}}, project_id=self.p.prj,
                              actor=SVC, idempotency_key=f"{state}:{0 if p is None else p.version}", expected_version=0 if p is None else p.version)

    def deployed(self, rid, environment="PRODUCTION", percent=100, state="HEALTHY", at=None):
        self.p.eng.put_record("deployment", new_id("dep"), {
            "project_id": self.p.prj, "data_class": "EVIDENCE_AUDIT", "created_at": at or self.p.clock.iso(), "created_by": SVC,
            "release_ref": {"id": rid, "version": 1}, "environment": environment, "target": "local", "artifact_digests": ["sha256:" + "1" * 64],
            "rollout": {"strategy": "CANARY", "stage_percent": percent, "state": state}, "verification_decision_id": "d",
            "intent_id": new_id("int")}, project_id=self.p.prj, actor=SVC, idempotency_key="d")

    def check(self, *release):
        with self.p.store.read() as u:
            return self.pv.check(ReadView(u), self.p.prj, self.p.clock.dt(), *release)

    def answer(self, approval, who, yes=True):
        rec = self.p.approvals.record(approval)
        person = {"id": who, "kind": "human"}
        return (self.p.approvals.grant(approval, person, rec["binds_digest"]) if yes
                else self.p.approvals.deny(approval, person, notes="the export is missing"))


@pytest.fixture
def world(tmp_path, producer, verifier, approved_texts, phase6_data):  # noqa: F811
    ev = IF.Evidence(producer, verifier, tmp_path)
    yield World(tmp_path, ev)
    ev.close()


# ------------------------------------------------------------------------------------------------ intake
@pytest.mark.parametrize("over,why", [
    ({"product_validation_plan": None}, "declares no product_validation_plan"),
    ({"product_validation_plan": {**PLAN, "accessibility": []}}, "J1 has no WCAG 2.2 AA obligation"),
    ({"product_validation_plan": {**PLAN, "acceptance_roles": ["clerk"]}}, "exactly one stakeholder with a contact_ref"),
    ({"product_validation_plan": {**PLAN, "outcome_measures": []}}, "invalid"),
    ({"stakeholders": [{"id": "S1", "role": "finance manager", "interest": "i", "contact_ref": "carl"}]}, "nobody can accept as 'carl'"),
    ({"stakeholders": [{"id": "S1", "role": "finance manager", "interest": "i", "contact_ref": "bot"}]}, "nobody can accept as 'bot'"),
    ({"stakeholders": [{"id": "S1", "role": "finance manager", "interest": "i", "contact_ref": "x"}]}, "the project's owner 'olivia'"),
])
def test_a_report_without_a_complete_plan_is_refused_at_intake(world, over, why):
    r = world.report(**over)
    if r["product_validation_plan"] is None:
        del r["product_validation_plan"]
    with pytest.raises(ValidationError, match=why):
        world.submit(r)
    assert "discovery_report" not in world.project()
    world.approved()
    assert world.project()["discovery_summary"]["accepts_each_increment"] == [{"role": "finance manager", "person": "rita"}]


def test_before_the_change_text_is_approved_no_report_can_declare_a_plan(tmp_path):
    plane = Plane(tmp_path)
    with pytest.raises(ValidationError, match="invalid"):
        plane.submit(plane.report(product_validation_plan=PLAN))


# ------------------------------------------------------------------------------------------------ acceptance and the gate
def _gate(world, rid):
    pid = world.p.prj
    current = CurrentVersions(source_commit=GCOMMIT, artifact_digests=frozenset(GART), suites={"arch-checks": GSUITE},
                              environment_digest=IF.ENV, policy_bundle_digest=IF.POL)
    inputs = GateInputs("STAGING_VERIFIED", ApplicabilityContext("MEDIUM", {"CODE"}, deploy_targets={"staging"}), current, required_artifacts=GART)
    catalogue = C.apply_gate_item_overlay(core_catalogue(), json.loads((TEXTS / "CR-0121.gate-product-validation.json").read_text()))
    svc = world.p.cp.gates(pid, inputs=lambda sid: inputs, evidence_store=world.ev.store(pid), catalogue=catalogue)
    svc.checks = {**svc.checks, discovery.CHECK: world.pv.check}
    for item in ("OPS-1", "OPS-2", "OPS-3", "APV-3"):
        rec = gate_evidence(pid, item, "PASS")
        rec["subject"]["gate_item"]["gate"] = "OPERATIONS"
        world.ev.store(pid).append_evidence(world.ev.producer.produce(rec))
    return lambda: svc.evaluate(rid, "OPERATIONS")


def test_an_increment_nobody_accepted_is_not_promoted_and_an_accepted_one_is(world):
    world.approved()
    rid = world.release()
    world.judged(rid)
    gate = _gate(world, rid)
    before = gate()
    assert before.state == "FAIL" and any("PVP-1" in r for r in before.reasons), before.reasons
    assert "no recorded acceptance by rita (finance manager)" in world.check()[1]
    (item,) = world.pv.ask(world.p.prj)
    assert world.pv.ask(world.p.prj) == [item]                                   # asked once
    asked = world.p.proj("approval", item["approval"]).data
    shown = world.p.proj("record:" + discovery.SUBJECT, asked["subject"]["id"]).data
    assert (asked["kind"], asked["required_role"], shown["person"], shown["release"]) == ("REVIEW", "reviewer", "rita", rid)
    assert gate().state == "FAIL"
    world.answer(item["approval"], "rita")
    assert gate().state == "PASS" and world.pv.ask(world.p.prj) == []


def test_only_the_named_person_accepts(world):
    world.approved(stakeholders=[{"id": "S1", "role": "finance manager", "interest": "i", "contact_ref": "omar"}])
    world.judged(world.release())
    for n in range(2):
        (item,) = world.pv.ask(world.p.prj)
        with pytest.raises(PreconditionFailed):
            world.answer(item["approval"], "rita")
        world.answer(item["approval"], "olivia", yes=not n)                      # another owner: her yes and her no both count for nothing
        assert world.check()[0] == "FAIL"
    (item,) = world.pv.ask(world.p.prj)
    assert "approval" not in item and "only omar can answer" in item["why"]


def test_another_build_needs_another_acceptance_and_a_no_stands(world):
    world.approved()
    first = world.release("1")
    world.judged(first)
    (item,) = world.pv.ask(world.p.prj)
    world.answer(item["approval"], "rita", yes=False)
    (open_,) = world.pv.ask(world.p.prj)
    assert open_["why"].startswith("rita refused this increment") and world.check()[0] == "FAIL"
    world.move(first, "L16")
    second = world.release("2")
    world.judged(second)
    (item,) = world.pv.ask(world.p.prj)
    assert item["release"] == second
    world.answer(item["approval"], "rita")
    assert world.check()[0] == "PASS"
    third = world.release("3")
    world.judged(third)
    result, why = world.check()
    assert result == "FAIL" and third in why                                     # the gate that names its release reads only that one
    assert world.check(second)[0] == "PASS" and world.check(third)[0] == "FAIL" and world.check(new_id("rel"))[0] == "FAIL"


def test_a_lapsed_question_or_grant_is_asked_again(world):
    world.approved()
    rid = world.release()
    world.judged(rid)
    (one,) = world.asked(person="rita")
    world.deployed(rid, environment="STAGING")                                   # shown when it is asked again
    world.p.clock.advance(days=8)
    (two,) = world.asked(person="rita")
    assert two["approval"] != one["approval"]
    asked = world.p.proj("approval", two["approval"]).data["subject"]["id"]
    assert list(world.p.proj("record:" + discovery.SUBJECT, asked).data["staging"]) == ["local"]
    world.answer(two["approval"], "rita")
    assert "no passing independent evaluation" in world.check()[1]               # the evaluations lapse as well
    world.evaluated()
    assert world.check()[0] == "PASS"
    world.p.clock.advance(days=8)
    assert world.check()[0] == "FAIL"
    (three,) = world.asked(person="rita")
    assert three["approval"] not in (one["approval"], two["approval"])


@pytest.mark.parametrize("quality", [None, "FAIL", "PENDING", "STALE", "WAIVED"])
def test_the_profiles_own_accessibility_check_has_to_pass_too(world, quality):
    world.approved()
    rid = world.release()
    world.judged(rid)
    world.quality(rid, quality or "NOT_RUN")
    world.answer(world.asked(person="rita")[0]["approval"], "rita")
    assert world.check()[0] == "FAIL" and f"accessibility check, is {quality or 'NOT_RUN'}" in world.check()[1]
    world.quality(rid, "PASS")
    assert world.check()[0] == "PASS"


# ------------------------------------------------------------------------------------------------ the usability and accessibility obligations
def test_every_check_of_the_approved_plan_is_a_verification_obligation_of_the_test_plan(world):
    assert world.plan_of_tests().plan and not any(o.gate_item == "PVP-1" for o in world.plan_of_tests().plan.obligations)      # no report yet
    world.approved()
    mine = {o.kind: o for o in world.plan_of_tests().plan.obligations if o.gate_item == "PVP-1"}
    assert set(mine) == {"USABILITY", "ACCESSIBILITY"} and {o.ref for o in mine.values()} == set(world.obligations().values())
    assert "finds and approves a claim" in mine["USABILITY"].exit_criteria[0] and STANDARD in mine["ACCESSIBILITY"].exit_criteria[0]
    from asmh.verify.test_plan import derive_test_plan, plan_current
    ob = {"id": "one", "kind": "USABILITY", "what": "easy", "journey_id": "J1"}
    plan = derive_test_plan("p", [], [], None, [ob])                             # another obligation makes the test plan out of date
    assert plan_current(plan, [], [], None, [ob]) and not plan_current(plan, [], [], None, [ob, {**ob, "id": "two"}])
    world.profiles = []                                                          # nothing else to plan from: these are enough for a plan
    assert {o.kind for o in world.plan_of_tests().plan.obligations} == set(mine)


@pytest.mark.parametrize("kind", ["USABILITY", "ACCESSIBILITY"])
def test_an_obligation_that_was_not_compiled_or_not_evaluated_blocks_whatever_the_quality_gate_says(world, kind):
    world.approved()
    first = world.release("1")
    world.quality(first)
    world.answer(world.asked(person="rita")[0]["approval"], "rita")
    world.evaluated()
    assert world.check()[0] == "FAIL" and "was not compiled into the verification" in world.check()[1]      # everybody said yes, nothing was planned
    one = world.obligations()[kind]
    world.verified(first, without=[one])
    assert f"obligation {one}" in world.check()[1] and "was not compiled" in world.check()[1]
    world.p.clock.advance(seconds=1)
    world.verified(first)
    assert world.check()[0] == "PASS"
    world.move(first, "L16")
    second = world.release("2")                                                  # other bytes of the same commit: nothing of the first build counts
    world.quality(second)
    world.answer(world.asked(person="rita", release=second)[0]["approval"], "rita")
    other = next(v for k, v in world.obligations().items() if k != kind)
    world.evaluated(only=other)
    assert world.check()[0] == "FAIL" and f"obligation {one}" in world.check()[1] and "no passing independent evaluation" in world.check()[1]
    world.evaluated(only=one, yes=False)
    (left,) = world.pv.ask(world.p.prj)
    assert left["obligation"] == one and "eva refused this increment" in left["why"] and world.check()[0] == "FAIL"


def test_an_obligation_is_evaluated_by_a_reviewer_who_does_not_accept_the_product(world):
    world.approved()
    rid = world.release()
    world.quality(rid)
    world.verified(rid)
    world.answer(world.asked(person="rita")[0]["approval"], "rita")
    use = world.obligations()["USABILITY"]
    world.evaluated(only=world.obligations()["ACCESSIBILITY"])
    (item,) = world.asked(obligation=use)
    shown = world.p.proj("record:" + discovery.EVALUATION, world.p.proj("approval", item["approval"]).data["subject"]["id"]).data
    assert shown["obligation"]["journey_id"] == "J1" and "without help" in shown["question"]
    with pytest.raises(PreconditionFailed):
        world.answer(item["approval"], "olivia")                                 # an owner is no reviewer
    world.answer(item["approval"], "rita")                                       # she accepts the product: her word is not independent
    assert world.check()[0] == "FAIL" and use in world.check()[1]
    world.evaluated(only=use)
    assert world.check()[0] == "PASS"
    world.pv.human_roles = lambda person: [] if person == "eva" else PEOPLE[person]
    assert world.check()[0] == "FAIL"                                            # and it lasts only as long as the person may


def test_nothing_to_accept_and_no_plan_in_force_are_refused(world):
    assert world.check() == ("FAIL", "the project has no discovery report")
    world.submit(world.report())
    assert "no person approved this discovery report" in world.check()[1]
    world.approved()
    assert "there is no increment to accept" in world.check()[1] and world.pv.ask(world.p.prj) == []
    world.release(until="STAGING_VERIFYING")
    assert world.check()[0] == "FAIL" and world.pv.ask(world.p.prj) == []


def test_a_report_changed_behind_the_approval_puts_no_plan_in_force(world):
    world.approved()
    world.judged(world.release())
    (item,) = world.pv.ask(world.p.prj)
    world.answer(item["approval"], "rita")
    p = world.p.proj("project", world.p.prj)
    changed = {**thaw(p.data["discovery_report"]), "problem_statement": "something else"}
    world.p.eng.record_data("project", world.p.prj, {"discovery_report": changed, "discovery_report_digest": record_digest(changed)},
                            expected_version=p.version, project_id=world.p.prj, actor=SVC, note="tampered")
    assert "no person approved" in world.check()[1]


# ------------------------------------------------------------------------------------------------ after the release
def test_each_declared_measure_has_a_reading_after_the_release_or_an_open_item(world):
    world.approved()
    pid, signed = world.p.prj, {"decided_by": "olivia", "authorization": "sha256:" + "a" * 64}
    rid = world.release()
    plan = record_digest(world.project()["discovery_report"])
    reading = lambda **over: {"plan": plan, "measure": "O1", "value": "0.5 days", "taken_at": world.p.clock.iso(), **over}  # noqa: E731
    world.deployed(rid, environment="STAGING")
    world.deployed(rid, percent=10)
    assert world.pv.outcome_items(pid) == []
    with pytest.raises(ValidationError, match="taken after the release"):
        world.pv.decide(pid, "reading", reading(), signed)
    early = world.p.clock.iso()
    world.p.clock.advance(days=1)
    world.deployed(rid)
    (item,) = world.pv.outcome_items(pid)
    assert (item["measure_id"], item["owner"], item["overdue"]) == ("O1", "finance manager", False)
    world.p.clock.advance(days=31)
    assert world.pv.outcome_items(pid)[0]["overdue"]
    late = (world.p.clock.dt().replace(year=2030)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for bad in ({"taken_at": early}, {"taken_at": late}, {"measure": "O2"}, {"plan": "sha256:" + "0" * 64}, {"value": " "}):
        with pytest.raises(ValidationError):
            world.pv.decide(pid, "reading", reading(**bad), signed)
    with pytest.raises(PolicyDenied):
        world.pv.decide(pid, "reading", reading(), {"decided_by": "olivia"})
    assert len(world.pv.outcome_items(pid)) == 1
    target = reading()
    assert world.pv.decide(pid, "reading", target, signed) == world.pv.decide(pid, "reading", target, signed)
    assert world.pv.outcome_items(pid) == [] and len(world.p.listing("record:outcome_reading")) == 1


# ------------------------------------------------------------------------------------------------ the report after later changes
SIGNED = {"decided_by": "olivia", "authorization": "sha256:" + "f" * 64}


def by_owner(world, *argv):
    """The owner's own command against the plane's API."""
    srv, url = serve_in_thread(world.p.cp.api(verify_token={"t": HumanToken("olivia", project_roles={world.p.prj: frozenset({"owner"})})}.get))
    try:
        out = io.StringIO()
        code = cli(["--url", url, "--token", "t", *argv], out=out)
        return code, json.loads(out.getvalue())
    finally:
        srv.shutdown()
        srv.server_close()


def in_operations(world):
    """STAND-IN for the way from REQUIREMENTS to OPERATIONS (test_p3_second_increment.py walks it): every guard of it says yes."""
    if world.p.proj("project", world.p.prj).state == "OPERATIONS":
        return
    world.p.eng.enabled_phase = 6                                                # RELEASE and OPERATIONS exist from phases 4 and 6
    k2 = world.p.eng.k2
    names = lambda what: {g.split("(")[0] for t in k2.transitions.values() if t.machine == "project" for g in getattr(t, what)}  # noqa: E731
    free = TransitionEngine(world.p.store, guards={g: YES for g in names("pre")}, enabled_phase=6, effects={
        e: lambda ctx: None for e in names("effects") if k2.effect_registry[e].get("timing") == "in_txn"})
    for tid in ("P04", "P07", "P10", "P12", "P13"):
        p = world.p.proj("project", world.p.prj)
        free.transition(Command("project", world.p.prj, tid, p.version, SVC, f"free:{tid}", world.p.prj))


def _later(world, what):
    """A second request through the plane's API and P15; or what Q04 leaves in the committed state (STAND-IN)."""
    pid = world.p.prj
    if what == "another request":
        in_operations(world)
        code, r = by_owner(world, "requests", "submit", pid, "--body", json.dumps({"text": "Claims also carry a cost centre."}))
        assert code == 0, r
        code, r = by_owner(world, "requests", "accept", pid, r["id"], "--body", "{}")
        assert (code, r.get("lifecycle_state")) == (0, "REQUIREMENTS"), r
        return
    state = {"a replaced requirement": "SUPERSEDED", "a withdrawn requirement": "WITHDRAWN"}[what]
    with world.p.store.transaction() as u:
        u.projections.put(projection("requirement", new_id("req"), state, 3, {
            "project_id": pid, "approver": {"id": "olivia", "kind": "human"}}), expected_version=0)


HOLDS = {**dict.fromkeys(("scope", "stakeholders", "assumptions", "validation_plan"), "valid"), "reason": "same people, same scope"}


@pytest.mark.parametrize("what", ["another request", "a replaced requirement", "a withdrawn requirement"])
def test_after_a_later_change_the_report_and_the_earlier_acceptance_do_not_go_on_by_themselves(world, what):
    """CR-0121 point 7: neither the first report nor a yes from before the change covers what came after it."""
    world.approved()
    rid = world.release()
    world.judged(rid)
    world.answer(world.pv.ask(world.p.prj)[0]["approval"], "rita")
    assert world.check()[0] == "PASS" and world.pv.report_question(world.p.prj) is None
    _later(world, what)
    assert world.check()[0] == "FAIL" and "has not said that it still holds" in world.check()[1]
    assert "approval" not in world.pv.ask(world.p.prj)[0]                        # nobody is asked on a report that may not hold
    q = world.pv.report_question(world.p.prj)
    assert q["accepts"] == [{"role": "finance manager", "person": "rita"}] and len(q["changes"]) == 1
    assert all(q[k] for k in ("scope", "stakeholders", "assumptions", "validation_plan", "request"))
    world.pv.decide(world.p.prj, "report_stands", {**q["target"], **HOLDS}, SIGNED)
    assert world.check()[0] == "FAIL" and "no recorded acceptance by rita" in world.check()[1]      # the same bytes, but asked anew
    world.answer(world.asked(person="rita")[0]["approval"], "rita")
    assert "no passing independent evaluation" in world.check()[1]                                  # the evaluations too
    world.evaluated()
    assert world.check()[0] == "PASS" and world.pv.report_question(world.p.prj) is None
    _later(world, "a replaced requirement")                                     # the yes was for the first change only
    assert world.check()[0] == "FAIL" and world.pv.report_question(world.p.prj)["target"]["since"] != q["target"]["since"]


@pytest.mark.parametrize("part", ["scope", "stakeholders", "assumptions", "validation_plan"])
def test_the_report_stands_only_when_each_part_of_it_is_still_valid(world, part):
    world.approved()
    world.judged(world.release())
    with pytest.raises(ValidationError, match="other changes"):                  # nothing changed: there is nothing to answer
        world.pv.decide(world.p.prj, "report_stands", {"plan": "p", "since": "s", **HOLDS}, SIGNED)
    _later(world, "another request")
    target = {**world.pv.report_question(world.p.prj)["target"], **HOLDS, part: "changed", "reason": "the warehouse is new"}
    for bad, why in ({"since": "sha256:" + "0" * 64}, "other changes"), ({part: "maybe"}, "valid or changed"), ({"reason": " "}, "each a text"):
        with pytest.raises(ValidationError, match=why):
            world.pv.decide(world.p.prj, "report_stands", {**target, **bad}, SIGNED)
    with pytest.raises(ValidationError, match="each a text"):
        world.pv.decide(world.p.prj, "report_stands", {k: v for k, v in target.items() if k != part}, SIGNED)
    with pytest.raises(PolicyDenied):
        world.pv.decide(world.p.prj, "report_stands", target, {"decided_by": "olivia"})
    world.pv.decide(world.p.prj, "report_stands", target, SIGNED)
    assert world.pv.decide(world.p.prj, "report_stands", target, SIGNED)[part] == "changed"         # the same file again
    assert f"its {part.replace('_', ' ')} no longer hold: the warehouse is new. It needs an updated report" in world.check()[1]
    with pytest.raises(ValidationError, match="answered this already"):
        world.pv.decide(world.p.prj, "report_stands", {**target, part: "valid"}, SIGNED)
    left = world.pv.report_question(world.p.prj)                                 # only the updated report is left to hand in
    assert "target" not in left and left["update"]["action"] == "VALIDATION / report_update"


def test_a_report_whose_person_may_not_decide_any_more_cannot_be_reaffirmed(world):
    world.approved()
    world.judged(world.release())
    _later(world, "another request")
    world.pv.human_roles = lambda person: [] if person == "rita" else PEOPLE[person]
    with pytest.raises(ValidationError, match="rita may no longer decide"):
        world.pv.decide(world.p.prj, "report_stands", {**world.pv.report_question(world.p.prj)["target"], **HOLDS}, SIGNED)


# ------------------------------------------------------------------------------------------------ an updated report (C07.3)
def update(world, **over):
    q = world.pv.report_question(world.p.prj)["update"]
    return {**q["target"], "report": json.dumps({**q["start_from"], **over})}


def test_an_updated_report_replaces_the_old_one_only_after_its_own_approval(world):
    world.approved()
    first = world.release()
    world.judged(first)
    world.answer(world.pv.ask(world.p.prj)[0]["approval"], "rita")
    _later(world, "another request")
    _later(world, "a replaced requirement")
    pid, old = world.p.prj, world.project()["discovery_report"]
    new_plan = {**PLAN, "usability": [{"criterion": "a manager sees the cost centre of a claim", "journey_ids": ["J1"]}],
                "outcome_measures": [{**PLAN["outcome_measures"][0], "id": "O2"}]}
    for bad, why in (({"version": 1}, "changed report is version 2"), ({"request_ref": old["request_ref"]}, "not the accepted request"),
                     ({"product_validation_plan": {**PLAN, "usability": []}}, "invalid"), ({"project_id": new_id("prj")}, "not the accepted request")):
        with pytest.raises(ValidationError, match=why):
            world.pv.decide(pid, "report_update", update(world, **bad), SIGNED)
    for bad in ({"since": "sha256:" + "0" * 64}, {"plan": "sha256:" + "0" * 64}):
        with pytest.raises(ValidationError, match="other changes"):
            world.pv.decide(pid, "report_update", {**update(world), **bad}, SIGNED)
    signed = update(world, product_validation_plan=new_plan)
    done = world.pv.decide(pid, "report_update", signed, SIGNED)
    assert world.pv.decide(pid, "report_update", signed, SIGNED)["approval"] == done["approval"]     # the same file again
    world.pv.round(pid)
    assert world.project()["discovery_report"] == old and world.check()[0] == "FAIL"                # a proposal changes nothing
    world.grant(done["approval"], *world.must_name(done["approval"]))
    world.pv.round(pid)
    now = world.project()
    assert (now["discovery_report"]["version"], now["discovery_report"]["request_ref"]) == (2, now["request_ref"])
    assert world.pv.report_question(pid) is None and "no recorded acceptance by rita" in world.check()[1]    # both changes are covered, the yes is not
    world.p.cp.restale_approvals(pid)                                             # the plane's sweep: the approval of the report in force stays
    assert world.p.proj("approval", done["approval"]).state == "GRANTED" and "no recorded acceptance by rita" in world.check()[1]
    assert world.obligations()["USABILITY"] not in {o.ref for o in world.plan_of_tests().plan.obligations if o.kind == "ACCESSIBILITY"}
    world.answer(world.asked(person="rita")[0]["approval"], "rita")
    world.evaluated()
    assert "was not compiled" in world.check()[1]                                 # the new check needs a verification that knows it
    world.p.clock.advance(seconds=1)
    world.verified(first)
    assert world.check()[0] == "PASS"
    _later(world, "a withdrawn requirement")
    assert world.check()[0] == "FAIL" and len(world.pv.report_question(pid)["changes"]) == 1


def test_a_refused_or_outdated_update_never_comes_into_force(world):
    world.approved()
    world.judged(world.release())
    _later(world, "another request")
    pid, old = world.p.prj, world.project()["discovery_report"]
    first = world.pv.decide(pid, "report_update", update(world), SIGNED)["approval"]
    world.answer(first, "olivia", yes=False)
    world.pv.round(pid)
    assert world.project()["discovery_report"] == old and world.pv.report_question(pid)
    second = world.pv.decide(pid, "report_update", update(world, problem_statement="Claims need a cost centre."), SIGNED)["approval"]
    world.grant(second, *world.must_name(second))
    _later(world, "a replaced requirement")                                       # after the yes and before the plane's turn
    world.pv.round(pid)
    assert world.project()["discovery_report"] == old and "older than 2 change(s)" in world.check()[1]


# ------------------------------------------------------------------------------------------------ outcomes go back to discovery
def test_readings_and_open_items_return_to_discovery_and_an_updated_report_settles_none(world):
    world.approved()
    pid = world.p.prj
    rid = world.release()
    world.judged(rid)
    world.pv.round(pid)
    assert "discovery_outcomes" not in world.project()                            # nothing was released
    world.deployed(rid)
    world.pv.round(pid)
    (item,) = world.project()["discovery_outcomes"]["open"]
    assert (item["measure_id"], item["overdue"], world.project()["discovery_outcomes"]["readings"]) == ("O1", False, [])
    version = world.p.proj("project", pid).version
    world.pv.round(pid)
    assert world.p.proj("project", pid).version == version                        # said once
    with world.p.store.read() as u:
        context = TaskContext(world.p.store, bundles=None, model_of=None, gateway_allows=None, proposal_kinds_of=None)
        seen = {i.ref: i.text for i in context._discovery(u, pid, world.project(), None)}
    assert "O1" in str(seen["discovery-outcomes"])                                # and an agent of the discovery or elicitation reads it
    _later(world, "another request")
    assert world.pv.report_question(pid)["outcomes"]["open"] == [item]
    plan = {**PLAN, "outcome_measures": [{**PLAN["outcome_measures"][0], "id": "O2"}]}
    world.p.clock.advance(days=1)
    done = world.pv.decide(pid, "report_update", update(world, product_validation_plan=plan), SIGNED)["approval"]
    world.grant(done, *world.must_name(done))
    world.pv.round(pid)
    world.p.clock.advance(days=31)
    world.pv.round(pid)
    (left,) = world.project()["discovery_outcomes"]["open"]
    assert (left["measure_id"], left["overdue"]) == ("O1", True)                   # O2 has no release yet; O1 is still owed
    world.pv.decide(pid, "reading", {"plan": item["plan"], "measure": "O1", "value": "0.5 days", "taken_at": world.p.clock.iso()}, SIGNED)
    world.deployed(rid)
    world.pv.round(pid)
    back = world.project()["discovery_outcomes"]
    assert [(r["measure"], r["value"]) for r in back["readings"]] == [("O1", "0.5 days")] and [i["measure_id"] for i in back["open"]] == ["O2"]


def test_a_person_who_lost_the_right_to_decide_has_no_valid_acceptance_any_more(world):
    world.approved()
    rid = world.release()
    world.judged(rid)
    world.answer(world.pv.ask(world.p.prj)[0]["approval"], "rita")
    assert world.check()[0] == "PASS"
    world.pv.human_roles = lambda person: [] if person == "rita" else PEOPLE[person]
    assert world.check()[0] == "FAIL" and "may no longer decide" in world.check()[1]
