"""S3.3.2 product validation plan (FR-RQ-14, AT-FR-RQ-14, mandatory control) on the composed plane: the plan declared in the discovery
report, acceptance through the real approval service, gate item PVP-1 through the real gate service, readings after release.

STAND-INS, none of which counts for acceptance: the two CR-0121 texts (not approved) are applied by the test exactly as the loader would;
the release machine is walked by an engine whose guards all say yes (its guards are phase 4 work); the wiring asked of the owner of
asmh/sched/composition.py (review hook, binds provider, gate check) is set here."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from asmh.core.api import (Command, PolicyDenied, PreconditionFailed, ReadView, TransitionEngine, ValidationError, new_id, projection, record_digest,
                           thaw)
from asmh.discovery import api as discovery
from asmh.gates import catalogue as C
from asmh.gates.api import ApplicabilityContext, GateInputs, core_catalogue
from asmh.policy.api import Directory
from asmh.schemas import overlays
from asmh.schemas.registry import SchemaSet, load_k5_files
from asmh.thread.api import CurrentVersions
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_gates_composed import GART, GCOMMIT, GSUITE, gate_evidence
from tests.dev.test_p3_discovery import Plane

TEXTS = Path(__file__).resolve().parents[2] / "candidates" / "phase3"
PEOPLE = {"olivia": ["owner"], "omar": ["owner"], "rita": ["reviewer"], "carl": []}
SVC, YES = IF.SVC, lambda ctx: (True, "")
STANDARD = "WCAG 2.2 AA"
PLAN = {"acceptance_roles": ["finance manager"], "accessibility": [{"standard": STANDARD, "journey_ids": ["J1"]}],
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
                                              profiles_of=lambda view, pid: self.profiles)
        self.p.req.discovery_review = self.pv.review
        cp.subject_binds[discovery.SUBJECT] = self.pv.binds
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

    def quality(self, rid, state="PASS"):
        p = self.p.proj("record:gate_status", rid)
        self.p.eng.put_record("gate_status", rid, {"subject_id": rid, "gates": {"QUALITY": {"state": state}}}, project_id=self.p.prj,
                              actor=SVC, idempotency_key=state, expected_version=0 if p is None else p.version)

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
def world(tmp_path, producer, verifier, approved_texts):  # noqa: F811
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
    world.quality(rid)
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
    world.quality(world.release())
    for n in range(2):
        (item,) = world.pv.ask(world.p.prj)
        with pytest.raises(PreconditionFailed):
            world.answer(item["approval"], "rita")
        world.answer(item["approval"], "olivia", yes=not n)                      # another owner: her yes and her no both count for nothing
        assert world.check()[0] == "FAIL"
    (item,) = world.pv.ask(world.p.prj)
    assert "approval" not in item and "only omar can accept" in item["why"]


def test_another_build_needs_another_acceptance_and_a_no_stands(world):
    world.approved()
    first = world.release("1")
    world.quality(first)
    (item,) = world.pv.ask(world.p.prj)
    world.answer(item["approval"], "rita", yes=False)
    (open_,) = world.pv.ask(world.p.prj)
    assert open_["why"].startswith("rita refused this increment") and world.check()[0] == "FAIL"
    world.move(first, "L16")
    second = world.release("2")
    world.quality(second)
    (item,) = world.pv.ask(world.p.prj)
    assert item["release"] == second
    world.answer(item["approval"], "rita")
    assert world.check()[0] == "PASS"
    third = world.release("3")
    world.quality(third)
    result, why = world.check()
    assert result == "FAIL" and third in why                                     # the gate that names its release reads only that one
    assert world.check(second)[0] == "PASS" and world.check(third)[0] == "FAIL" and world.check(new_id("rel"))[0] == "FAIL"


def test_a_lapsed_question_or_grant_is_asked_again(world):
    world.approved()
    rid = world.release()
    world.quality(rid)
    (one,) = world.pv.ask(world.p.prj)
    world.deployed(rid, environment="STAGING")                                   # shown when it is asked again
    world.p.clock.advance(days=8)
    (two,) = world.pv.ask(world.p.prj)
    assert two["approval"] != one["approval"]
    asked = world.p.proj("approval", two["approval"]).data["subject"]["id"]
    assert list(world.p.proj("record:" + discovery.SUBJECT, asked).data["staging"]) == ["local"]
    world.answer(two["approval"], "rita")
    assert world.check()[0] == "PASS"
    world.p.clock.advance(days=8)
    assert world.check()[0] == "FAIL"
    (three,) = world.pv.ask(world.p.prj)
    assert three["approval"] not in (one["approval"], two["approval"])


@pytest.mark.parametrize("quality", [None, "FAIL", "PENDING", "STALE", "WAIVED"])
def test_an_accessibility_obligation_that_did_not_pass_blocks(world, quality):
    world.approved()
    rid = world.release()
    if quality:
        world.quality(rid, quality)
    (item,) = world.pv.ask(world.p.prj)
    world.answer(item["approval"], "rita")
    result, why = world.check()
    assert result == "FAIL" and f"accessibility obligation {STANDARD}:J1 is {quality or 'NOT_RUN'}" in why
    world.quality(rid)
    assert world.check()[0] == "PASS"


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
    world.quality(world.release())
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


def _later(world, what):
    """What P15 and Q04 leave in the committed state."""
    pid, eng = world.p.prj, world.p.eng
    if what == "another request":
        eng.record_data("project", pid, {"request_ref": {"artifact_id": new_id("art"), "digest": "sha256:" + "9" * 64}},
                        expected_version=world.p.proj("project", pid).version, project_id=pid, actor=SVC, note="p15")
        return
    state = {"a replaced requirement": "SUPERSEDED", "a withdrawn requirement": "WITHDRAWN"}[what]
    with world.p.store.transaction() as u:
        u.projections.put(projection("requirement", new_id("req"), state, 3, {
            "project_id": pid, "approver": {"id": "olivia", "kind": "human"}}), expected_version=0)


@pytest.mark.parametrize("what", ["another request", "a replaced requirement", "a withdrawn requirement"])
def test_after_a_later_change_the_report_and_the_earlier_acceptance_do_not_go_on_by_themselves(world, what):
    """CR-0121 point 8: neither the first report nor a yes from before the change covers what came after it."""
    world.approved()
    rid = world.release()
    world.quality(rid)
    world.answer(world.pv.ask(world.p.prj)[0]["approval"], "rita")
    assert world.check()[0] == "PASS" and world.pv.report_question(world.p.prj) is None
    _later(world, what)
    assert world.check()[0] == "FAIL" and "has not said that it still holds" in world.check()[1]
    assert "approval" not in world.pv.ask(world.p.prj)[0]                        # nobody is asked on a report that may not hold
    q = world.pv.report_question(world.p.prj)
    assert q["accepts"] == [{"role": "finance manager", "person": "rita"}] and q["assumptions"] and q["scope"] and len(q["changes"]) == 1
    world.pv.decide(world.p.prj, "report_stands", {**q["target"], "answer": "yes", "reason": "same people, same scope"}, SIGNED)
    assert world.check()[0] == "FAIL" and "no recorded acceptance by rita" in world.check()[1]      # the same bytes, but asked anew
    (item,) = world.pv.ask(world.p.prj)
    world.answer(item["approval"], "rita")
    assert world.check()[0] == "PASS" and world.pv.report_question(world.p.prj) is None
    _later(world, "a replaced requirement")                                     # the yes was for the first change only
    assert world.check()[0] == "FAIL" and world.pv.report_question(world.p.prj)["target"]["since"] != q["target"]["since"]


def test_the_owners_no_stands_and_only_a_signed_answer_to_the_present_question_counts(world):
    world.approved()
    rid = world.release()
    world.quality(rid)
    with pytest.raises(ValidationError, match="other changes"):                  # nothing changed: there is nothing to answer
        world.pv.decide(world.p.prj, "report_stands", {"plan": "p", "since": "s", "answer": "yes", "reason": "r"}, SIGNED)
    _later(world, "another request")
    target = {**world.pv.report_question(world.p.prj)["target"], "answer": "no", "reason": "the warehouse is new"}
    for bad, why in ({"since": "sha256:" + "0" * 64}, "other changes"), ({"answer": "maybe"}, "yes or no"), ({"reason": " "}, "each a text"):
        with pytest.raises(ValidationError, match=why):
            world.pv.decide(world.p.prj, "report_stands", {**target, **bad}, SIGNED)
    with pytest.raises(PolicyDenied):
        world.pv.decide(world.p.prj, "report_stands", target, {"decided_by": "olivia"})
    world.pv.decide(world.p.prj, "report_stands", target, SIGNED)
    assert world.pv.decide(world.p.prj, "report_stands", target, SIGNED)["answer"] == "no"      # the same file again
    assert "olivia said that it no longer holds: the warehouse is new" in world.check()[1]
    with pytest.raises(ValidationError, match="answered this already"):
        world.pv.decide(world.p.prj, "report_stands", {**target, "answer": "yes"}, SIGNED)


def test_a_person_who_lost_the_right_to_decide_has_no_valid_acceptance_any_more(world):
    world.approved()
    rid = world.release()
    world.quality(rid)
    world.answer(world.pv.ask(world.p.prj)[0]["approval"], "rita")
    assert world.check()[0] == "PASS"
    world.pv.human_roles = lambda person: [] if person == "rita" else PEOPLE[person]
    assert world.check()[0] == "FAIL" and "may no longer decide" in world.check()[1]
