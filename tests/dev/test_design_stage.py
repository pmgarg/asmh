"""S1.16.1 part 2 (FR-SM-12; K2 P05, P07; SR-01, SR-04, SR-08, SR-15, SR-25): research and design-stage predicates of
asmh/sched/design_stage.py on the phase 1 fallbacks (EXPERT_REVIEW_ROUTE, MANUAL_DESIGN_RECORD), each evaluated on
the ReadView of a real store transaction. SR-01 coverage and the schema comparator are checked differentially
against the frozen reference kernel."""
from __future__ import annotations

import copy
import json
import random
import sys
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from asmh.arch.api import design_record_digest
from asmh.core.api import InMemoryStateStore, PolicyDenied, ValidationError, new_id, thaw
from asmh.core.statemachines import k2
from asmh.core.transitions import Command, GuardContext, ReadView, TransitionEngine
from asmh.policy.api import binds_digest
from asmh.sched import design_stage as DS
from asmh.arch import api as schema_compat
from asmh.verify.api import observation
from tests.dev.k5_fixtures import REQUEST_REF, k5_approval, k5_project, k5_requirement


@pytest.fixture(autouse=True)
def _no_request_in_these_fixtures(monkeypatch):
    """These unit fixtures build projects without an accepted request, so CR-0021's approved-set coverage (P03/P04,
    P07, the design committer) would fail closed on every one. They test the other rules with the coverage pass off;
    tests/dev/test_run41_approved_coverage.py and the scripted trials test the gates with it on."""
    import asmh.req.coverage as cov
    monkeypatch.setattr(cov, "REQUEST_COVERAGE", False)


ROOT = Path(__file__).resolve().parents[2]
EX = ROOT / "asmh/schemas/examples"
K2 = k2()
SVC = {"id": "asmh-control-plane", "kind": "service"}
EXPERT = {"id": "erin", "kind": "human"}
NOW = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)


def _ref():
    sys.path.insert(0, str(ROOT / "design/baseline/tools"))
    from asmh_ref import compat as RC, semantic as RS          # noqa: PLC0415
    return RS, RC


def example(kind, name, variant="valid-min"):
    return json.loads((EX / kind / name / f"{variant}.json").read_text())


@dataclass
class World:
    store: InMemoryStateStore = field(default_factory=InMemoryStateStore)
    prj: str = field(default_factory=lambda: new_id("prj"))
    risk: str = "LOW"

    def __post_init__(self):
        self.engine = TransitionEngine(self.store, guards={}, effects={})
        self.engine.confirmed_methods = CONFIRMED
        self.engine.create("project", self.prj, project_id=self.prj, actor=SVC, idempotency_key="c",
                           # a project past INTAKE was accepted on a recorded request (K5 AUTH-1 cites it)
                           data=k5_project(**{"project_id": self.prj, "owner": "olivia", "risk_class": self.risk,
                                              "request_ref": dict(REQUEST_REF)}))
        self.rid = new_id("req")
        self.crit = [f"{self.rid}.AC1", f"{self.rid}.AC2"]
        # CP23 (CP22-05) setup: an APPROVED requirement carries its criteria's given/when/then (as in production);
        # routing refuses a criterion with no approved text, so a World without them had no routable obligation
        self.engine.create("requirement", self.rid, project_id=self.prj, actor=SVC, idempotency_key="r",
                           # (checkpoint 23 Fverify-01 setup: and the K5-required kind and statement; routing
                           # refuses a requirement binding without them)
                           data=k5_requirement(**{"project_id": self.prj, "criteria": self.crit, "kind": "FUNCTIONAL",
                                 "statement": "A client can submit a form.",
                                 "acceptance_criteria": [{"id": c, "given": "the service is running",
                                                          "when": "a client sends POST /submit",
                                                          "then": "the response is HTTP 201"} for c in self.crit]}))
        self.patch("requirement", self.rid, state="APPROVED")

    def patch(self, machine, eid, state=None, **data):
        with self.store.transaction() as u:
            p = u.projections.get(machine, eid)
            u.projections.put(replace(p, state=state or p.state, data={**dict(p.data), **data}))

    def grant(self, kind, artifact_id, digest, *, expires=NOW + timedelta(days=1), state="GRANTED"):
        aid = new_id("apr")
        binds = {"artifact_digests": [digest]}
        self.engine.create("approval", aid, project_id=self.prj, actor=SVC, idempotency_key="a",
                           data=k5_approval(**{"project_id": self.prj, "kind": kind,
                                               "subject": {"type": "artifact", "id": artifact_id},
                                               "binds": binds, "binds_digest": binds_digest(binds),
                                               "expires_at": expires.isoformat().replace("+00:00", "Z")}))
        self.patch("approval", aid, state=state)
        return aid

    def sign_methods(self, state="GRANTED", signed=True):
        """A person's signed answer to how each criterion of the current design is verified (asmh.verify.methods), without an approval service:
        the packet is the runner's own, the key the synthetic reviewer's (`CONFIRMED` trusts it)."""
        from types import SimpleNamespace
        from asmh.evals.approval_review import RunnerApprovalReviewer
        from asmh.verify.api import methods_question
        from tests.dev.methods_signed import signed_answer
        q = methods_question(self.view(), self.prj)
        had = self.view().projection("record:verification_methods", q["subject"][1])
        self.engine.put_record("verification_methods", q["subject"][1], q["record"], project_id=self.prj, actor=SVC, idempotency_key=new_id("evt"),
                               expected_version=0 if had is None else had.version)
        aid = self.grant("REVIEW", q["subject"][1], q["digest"], state="REQUESTED")
        self.patch("approval", aid, subject=dict(zip(("type", "id"), q["subject"])), required_role="reviewer", required_acknowledgements=q["acknowledgements"])
        if signed:
            port = RunnerApprovalReviewer(SimpleNamespace(store=self.store, cp=None), None, "unused", _trust())
            shown = port._shown({**thaw(self.view().projection("approval", aid).data), "id": aid})
            self.engine.put_record("signed_verification_methods", aid, {"project_id": self.prj, "packet": shown, "signed": signed_answer(shown)},
                                   project_id=self.prj, actor=SVC, idempotency_key=new_id("evt"), expected_version=0)
        self.patch("approval", aid, state=state, approver={"id": "rita", "kind": "human"}, acknowledged_assumptions=q["acknowledgements"])
        return aid

    def view(self):
        cm = self.store.read()
        self._open = getattr(self, "_open", []) + [cm]
        return ReadView(cm.__enter__())

    def ctx(self, transition="P07"):
        view = self.view()
        ent = view.projection("project", self.prj)
        cmd = Command("project", self.prj, transition, ent.version, SVC, "k", self.prj)
        return GuardContext(view, cmd, "project", ent, K2.transition(transition), None)

    def compilation(self, **over):
        c = copy.deepcopy(example("artifacts", "design-compilation"))
        c["project_id"] = self.prj
        # routable (CR-0022 condition 12, D's capability register): an HTTP operation called by the test; the K5
        # example's EVENT trigger on a UI_VIEW has no verifier route and P07 escalates it as a capability gap
        c["interfaces"][0].update(id="IF-SUBMIT", realises=list(self.crit), signature={"operation": "POST /submit"})
        c["implementation_order"] = [{"interfaces": ["IF-SUBMIT"], "layer": "api", "step": 1}]
        ob = c["test_obligations"][0]
        ob.update(id="TO-1", interfaces=["IF-SUBMIT"], criteria=list(self.crit), tier=2)
        ob["contract"] = dict(ob["contract"], trigger={"kind": "CALL", "ref": "POST /submit"})
        with self.store.read() as u:          # compiled against the APPROVED requirement versions (P07 compares them)
            c["requirement_versions"] = [{"id": k, "version": v} for k, v in
                                         sorted(DS.approved_requirement_versions(ReadView(u), self.prj).items())]
        c.update(over)
        return c

    def design(self, content, rid=None, version=0):
        rid = rid or new_id("art")
        p = self.engine.put_record("design_compilation", rid, {"project_id": self.prj, "content": content},
                                   project_id=self.prj, actor=EXPERT, idempotency_key=new_id("evt"),
                                   expected_version=version)
        return rid, p


def _trust():
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    from tests.dev.methods_signed import rita_key
    return ReviewerTrust(ReviewerRegister([rita_key()[0]]))


CONFIRMED = observation.confirmed_by_signature(_trust, lambda: NOW)      # as the control plane composes it


def preds(**kw):
    # the phase 1 fallbacks (reviewed manual records); the phase 2 route is tests/dev/test_phase2_design.py's
    return DS.DesignStagePredicates(**{"clock": lambda: NOW, "confirmed_methods": CONFIRMED, "phase": 1, **kw})


# ------------------------------------------------------------------------------------------------ differential
def _mutations(base, rng):
    """Compilations around `base`: each draws a few structural edits the SR-01 rules look at."""
    out = []
    for _ in range(300):
        c = copy.deepcopy(base)
        for _ in range(rng.randint(0, 4)):
            op = rng.randrange(10)
            ifs, obls = c["interfaces"], c["test_obligations"]
            if op == 0 and obls:
                obls[0]["tier"] = rng.choice([1, 2])
            elif op == 1:
                ifs.append(dict(copy.deepcopy(ifs[0]), id=f"IF-X{rng.randrange(4)}", realises=rng.sample(
                    ["C1", "C2", "C3"], rng.randint(0, 2))))
            elif op == 2 and obls:
                obls.append(dict(copy.deepcopy(obls[0]), id=f"TO-{rng.randrange(5)}", level=rng.choice(
                    ["UNIT", "CONTRACT", "INTEGRATION", "END_TO_END"]),
                    interfaces=rng.sample([i["id"] for i in ifs], rng.randint(1, len(ifs)))))
            elif op == 3:
                c["call_edges"].append([rng.choice([i["id"] for i in ifs]), f"IF-X{rng.randrange(4)}"])
            elif op == 4:
                c["events"].append({"name": f"E{rng.randrange(3)}", "payload_schema": rng.choice([{}, None])})
            elif op == 5:
                ifs[rng.randrange(len(ifs))]["produces"] = [f"E{rng.randrange(3)}"]
            elif op == 6:
                c["data_flows"].append({"event": f"E{rng.randrange(3)}", "producer": ifs[0]["id"],
                                        "consumer": ifs[-1]["id"], "compatibility": "COMPATIBLE"})
            elif op == 7:
                c["implementation_order"].append({"interfaces": [ifs[-1]["id"]], "layer": "x", "step": 2})
            elif op == 8 and obls:
                obls[0]["contract"] = rng.choice([{}, obls[0]["contract"]])
            elif op == 9:
                c["realisation_modes"] = [{"criterion": "C1", "mode": rng.choice(["JOINT", "ALTERNATIVE"]),
                                           "selected": [ifs[0]["id"]]}]
        out.append(c)
    return out


def test_sr01_coverage_matches_the_reference_kernel():
    RS, _ = _ref()
    w = World()
    base = w.compilation()
    base["interfaces"][0]["realises"] = ["C1", "C2"]
    base["test_obligations"][0]["criteria"] = ["C1", "C2"]
    rng = random.Random(7)
    verdicts = set()
    for c in _mutations(base, rng):
        for crit in (["C1", "C2"], ["C1"], [], ["C1", "C2", "C3"]):
            for alt in (False, True):
                mine = DS.derive_coverage(copy.deepcopy(c), crit, alternatives_approved=alt)
                ref = RS.derive_coverage(copy.deepcopy(c), crit, alternatives_approved=alt)
                assert mine == ref
                # every consumer (C's in-run check, P07, rework findings) renders each non-verdict key as a finding
                assert (mine["verdict"] == "COMPLETE") == (not any(v for k, v in mine.items() if k != "verdict"))
                verdicts.add(mine["verdict"])
    assert verdicts == {"COMPLETE", "INCOMPLETE"}


def test_cr0018_a_criterion_realised_only_by_cli_commands_is_covered_by_a_tier_1_obligation():
    """CR-0018 (owner 2026-12-15 22:17 UTC): packaging, build and install criteria (realised only by CLI_COMMAND
    interfaces) are covered for SR-01 by a tier 1 obligation and verified by the product-validation journey; every
    other criterion still needs tier 2; a CLI-only criterion with no obligation at all stays uncovered."""
    w = World()
    c = w.compilation()
    api = c["interfaces"][0]
    api["realises"] = ["C1"]
    c["test_obligations"][0]["criteria"] = ["C1"]
    cli = dict(copy.deepcopy(api), id="IF-INSTALL", kind="CLI_COMMAND", realises=["C2"])
    c["interfaces"].append(cli)
    c["implementation_order"].append({"interfaces": ["IF-INSTALL"], "layer": "packaging", "step": 2})
    t1 = dict(copy.deepcopy(c["test_obligations"][0]), id="TO-INSTALL", tier=1, criteria=["C2"],
              interfaces=["IF-INSTALL"])
    c["test_obligations"].append(t1)
    cov = DS.derive_coverage(copy.deepcopy(c), ["C1", "C2"])
    assert cov["verdict"] == "COMPLETE", cov
    assert not any(v for k, v in cov.items() if k != "verdict"), cov       # run 28: nothing rendered as a finding
    assert DS.criteria_by_product_validation(c, ["C1", "C2"]) == ["C2"]
    # without any obligation for it, the CLI-only criterion is uncovered
    no_ob = copy.deepcopy(c)
    no_ob["test_obligations"] = [o for o in no_ob["test_obligations"] if o["id"] != "TO-INSTALL"]
    cov = DS.derive_coverage(no_ob, ["C1", "C2"])
    assert cov["verdict"] == "INCOMPLETE" and "C2" in cov["criteria_without_test_obligation"], cov
    # a criterion the service also realises (API_OPERATION) is not CLI-only: tier 1 is not enough
    mixed = copy.deepcopy(c)
    mixed["interfaces"][0]["realises"] = ["C1", "C2"]
    cov = DS.derive_coverage(mixed, ["C1", "C2"])
    assert cov["verdict"] == "INCOMPLETE" and "C2" in cov["criteria_without_test_obligation"], cov
    assert DS.criteria_by_product_validation(mixed, ["C1", "C2"]) == []
    # a tier 2 obligation for an API criterion is still required
    no_t2 = copy.deepcopy(c)
    no_t2["test_obligations"][0]["tier"] = 1
    assert "C1" in DS.derive_coverage(no_t2, ["C1", "C2"])["criteria_without_test_obligation"]


SCHEMAS = [{}, True, False, {"type": "string"}, {"type": ["string", "null"]}, {"type": "integer", "minimum": 0},
           {"type": "number"}, {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]},
           {"type": "object", "properties": {"a": {"type": "string"}}}, {"enum": [1, 2]}, {"const": 1},
           {"type": "array", "items": {"type": "integer"}, "maxItems": 3}, {"type": "string", "pattern": "^a"},
           {"type": "object", "additionalProperties": False}, {"allOf": [{"type": "string"}]}]


def test_schema_comparator_matches_the_reference_kernel():
    _, RC = _ref()
    seen = set()
    for a in SCHEMAS:
        for b in SCHEMAS:
            for d in ("INPUT", "OUTPUT"):
                mine, ref = schema_compat.schema_compare(a, b, d), RC.compare(a, b, d)
                assert mine == ref, (a, b, d)
                seen.add(mine[0])
    assert seen == {"COMPATIBLE", "BREAKING", "UNKNOWN"}


# ------------------------------------------------------------------------------------------------ P05
def plan(w):
    p = copy.deepcopy(example("artifacts", "research-plan"))
    p["project_id"] = w.prj
    return p


def test_research_is_resolved_only_by_an_expert_review_of_every_current_plan():
    w = World()
    g = preds().research_resolved
    assert g(w.ctx("P05")) == (False, "no research plan")
    p1 = DS.put_artifact(w.engine, DS.RESEARCH_PLAN, plan(w), project_id=w.prj, actor=EXPERT, idempotency_key="p1")
    p2 = DS.put_artifact(w.engine, DS.RESEARCH_PLAN, plan(w), project_id=w.prj, actor=EXPERT, idempotency_key="p2")
    w.grant("REVIEW", p1.entity_id, DS.content_digest(p1.data))
    ok, why = g(w.ctx("P05"))
    assert not ok and p2.entity_id in why                            # every plan, not any plan
    w.grant("REVIEW", p2.entity_id, "sha256:" + "0" * 64)            # bound to another digest
    w.grant("REVIEW", p2.entity_id, DS.content_digest(p2.data), expires=NOW - timedelta(seconds=1))
    w.grant("RISK_ACCEPTANCE", p2.entity_id, DS.content_digest(p2.data))        # another kind
    w.grant("REVIEW", p2.entity_id, DS.content_digest(p2.data), state="REQUESTED")
    assert not g(w.ctx("P05"))[0]
    w.grant("REVIEW", p2.entity_id, DS.content_digest(p2.data))
    assert g(w.ctx("P05")) == (True, "")
    edited = dict(plan(w), question="a different question")          # an edit after review needs a new review
    DS.put_artifact(w.engine, DS.RESEARCH_PLAN, edited, project_id=w.prj, actor=EXPERT, idempotency_key="p2b",
                    artifact_id=p2.entity_id, expected_version=p2.version)
    assert not g(w.ctx("P05"))[0]


def test_research_fails_closed_once_the_pipeline_phase_is_reached():
    w = World()
    p = DS.put_artifact(w.engine, DS.RESEARCH_PLAN, plan(w), project_id=w.prj, actor=EXPERT, idempotency_key="p")
    w.grant("REVIEW", p.entity_id, DS.content_digest(p.data))
    assert preds().research_resolved(w.ctx("P05"))[0]
    ok, why = preds(phase=5).research_resolved(w.ctx("P05"))
    assert not ok and "not composed" in why


def test_artifacts_are_validated_against_k5_and_bound_by_their_content_digest():
    w = World()
    bad = dict(plan(w), level=7)
    with pytest.raises(ValidationError):
        DS.put_artifact(w.engine, DS.RESEARCH_PLAN, bad, project_id=w.prj, actor=EXPERT, idempotency_key="b")
    with pytest.raises(ValidationError):
        DS.put_artifact(w.engine, DS.RESEARCH_PLAN, dict(plan(w), project_id=new_id("prj")), project_id=w.prj,
                        actor=EXPERT, idempotency_key="o")
    p = DS.put_artifact(w.engine, DS.RESEARCH_PLAN, plan(w), project_id=w.prj, actor=EXPERT, idempotency_key="p")
    assert DS.artifact_binds(w.view(), p.entity_id) == {"artifact_digests": [DS.content_digest(p.data)]}
    assert DS.artifact_binds(w.view(), new_id("art")) is None


# ------------------------------------------------------------------------------------------------ ADRs (SR-04, A13)
def adr(w, **over):
    a = copy.deepcopy(example("entities", "architecture-decision", "valid-full"))
    a.update(id=new_id("adr"), project_id=w.prj, status="PROPOSED", evidence_refs=[], unresolved_limitations=[])
    a.pop("risk_acceptance_approval", None)
    a["options"] = [dict(a["options"][0], name="sqlite", evidence_claims=["CLM-1"]),
                    dict(a["options"][1], name="postgres", evidence_claims=[])]
    a["choice"] = "sqlite"
    a.update(over)
    return a


def ledger(w, status="SUPPORTED"):
    led = copy.deepcopy(example("artifacts", "claim-ledger", "valid-full"))
    led["project_id"] = w.prj
    led["claims"] = [dict(led["claims"][0], id="CLM-1", status=status)]
    return led


def test_an_adr_is_accepted_only_by_the_controller_against_reviewed_supported_claims():
    w = World()
    g = preds().adrs_accepted
    assert g(w.ctx())[0]                                             # no ADR: nothing to accept
    with pytest.raises(PolicyDenied):
        DS.submit_adr(w.engine, adr(w, status="ACCEPTED"), project_id=w.prj, actor=EXPERT, idempotency_key="x")
    led = DS.put_artifact(w.engine, DS.CLAIM_LEDGER, ledger(w), project_id=w.prj, actor=EXPERT, idempotency_key="l")
    a = DS.submit_adr(w.engine, adr(w, evidence_refs=[{"id": led.entity_id, "version": led.version}]),
                      project_id=w.prj, actor=EXPERT, idempotency_key="a")
    assert not g(w.ctx())[0]                                         # PROPOSED blocks P05/P07
    with pytest.raises(PolicyDenied, match="not SUPPORTED"):         # the ledger's statuses are not reviewed yet
        DS.accept_adr(w.engine, a.entity_id, now=NOW, idempotency_key="acc")
    rev = w.grant("REVIEW", led.entity_id, DS.content_digest(led.data))
    DS.accept_adr(w.engine, a.entity_id, now=NOW, idempotency_key="acc2")
    assert g(w.ctx()) == (True, "ADRs not ACCEPTED: []")
    w.patch("approval", rev, state="REVOKED")                        # re-checked at evaluation (INV-16)
    assert not g(w.ctx())[0]
    w.grant("REVIEW", led.entity_id, DS.content_digest(led.data))
    assert g(w.ctx())[0]
    DS.submit_adr(w.engine, adr(w, id=a.entity_id, evidence_refs=a.data["evidence_refs"], context="changed"),
                  project_id=w.prj, actor=EXPERT, idempotency_key="a2", expected_version=a.version)
    assert not g(w.ctx())[0]                                         # an edit after acceptance


def test_a_contradicted_claim_is_not_read_as_another_research_tasks_supported_claim_of_the_same_id():
    """Claim ids are unique in one ledger only: the ledger the ADR names decides, and without one the worst status
    (SR-04 itself lets an ADR cite a CONTESTED claim)."""
    w = World()
    leds, other = {}, DS.put_artifact(w.engine, DS.RESEARCH_PLAN, plan(w), project_id=w.prj, actor=EXPERT, idempotency_key="p")
    for status in ("SUPPORTED", "CONTRADICTED"):
        leds[status] = DS.put_artifact(w.engine, DS.CLAIM_LEDGER, ledger(w, status), project_id=w.prj, actor=EXPERT, idempotency_key=status)
        w.grant("REVIEW", leds[status].entity_id, DS.content_digest(leds[status].data))
    refs = lambda *names: [{"id": leds[n].entity_id, "version": 1} for n in names] or [{"id": other.entity_id, "version": 1}]     # noqa: E731
    for i, (names, ok) in enumerate((((), False), (("CONTRADICTED",), False), (("SUPPORTED", "CONTRADICTED"), False), (("SUPPORTED",), True))):
        a = DS.submit_adr(w.engine, adr(w, evidence_refs=refs(*names)), project_id=w.prj, actor=EXPERT, idempotency_key=f"a{i}")
        if ok:
            DS.accept_adr(w.engine, a.entity_id, now=NOW, idempotency_key=f"acc{i}")
            continue
        with pytest.raises(PolicyDenied, match="not SUPPORTED"):
            DS.accept_adr(w.engine, a.entity_id, now=NOW, idempotency_key=f"acc{i}")


def test_unresolved_limitations_at_level_2_need_a_risk_acceptance_bound_to_the_adr():
    w = World()
    DS.put_artifact(w.engine, DS.RESEARCH_PLAN, plan(w), project_id=w.prj, actor=EXPERT, idempotency_key="p")
    led = DS.put_artifact(w.engine, DS.CLAIM_LEDGER, ledger(w), project_id=w.prj, actor=EXPERT, idempotency_key="l")
    w.grant("REVIEW", led.entity_id, DS.content_digest(led.data))
    a = DS.submit_adr(w.engine, adr(w, evidence_refs=[{"id": led.entity_id, "version": 1}],
                                    unresolved_limitations=["latency under load not measured"]),
                      project_id=w.prj, actor=EXPERT, idempotency_key="a")
    with pytest.raises(PolicyDenied, match="RISK_ACCEPTANCE"):
        DS.accept_adr(w.engine, a.entity_id, now=NOW, idempotency_key="acc")
    w.grant("RISK_ACCEPTANCE", a.entity_id, DS.content_digest(a.data))
    DS.accept_adr(w.engine, a.entity_id, now=NOW, idempotency_key="acc2")
    assert preds().adrs_accepted(w.ctx())[0]
    with pytest.raises(PolicyDenied, match="evidence_ref"):          # an evidence ref that is not stored
        b = DS.submit_adr(w.engine, adr(w, evidence_refs=[{"id": new_id("art"), "version": 1}]), project_id=w.prj,
                          actor=EXPERT, idempotency_key="b")
        DS.accept_adr(w.engine, b.entity_id, now=NOW, idempotency_key="accb")


# ------------------------------------------------------------------------------------------------ P07
def test_design_coverage_is_derived_from_the_current_manual_record_never_claimed():
    w = World()
    g = preds().design_coverage_complete
    assert g(w.ctx()) == (False, "no accepted design compilation")
    rid, _ = w.design({"interfaces": ["POST /x"]})                   # not a K5 design compilation
    ok, why = g(w.ctx())
    assert not ok and "not a K5 design-compilation" in why
    rid, p = w.design(w.compilation())
    assert g(w.ctx()) == (
        False, "no person has confirmed how the criteria in force are verified, for this design and these requirement versions")
    w.sign_methods()
    assert g(w.ctx()) == (True, "coverage INCOMPLETE: ")
    half = w.compilation()
    half["test_obligations"][0]["criteria"] = [w.crit[0]]
    w.design(half, rid=rid, version=p.version)                       # AC2 lost its tier-2 obligation
    ok, why = g(w.ctx())
    assert not ok and f"{w.crit[1]}: no obligation of the design verifies it" in why      # said before the coverage, which has it too
    assert DS.derive_coverage(half, w.crit)["criteria_without_test_obligation"] == [w.crit[1]]
    w.patch("requirement", w.rid, state="PROPOSED")
    assert g(w.ctx()) == (False, "no APPROVED requirement criteria")


def test_arch_checks_are_registered_for_the_current_design_record_only():
    w = World()
    g = preds().arch_checks_registered
    assert not g(w.ctx())[0]
    with pytest.raises(Exception):
        DS.register_arch_checks(w.engine, w.prj, idempotency_key="r0")
    rid, p = w.design(w.compilation())
    with pytest.raises(ValidationError):
        DS.register_arch_checks(w.engine, w.prj, checks=["anything-goes"], idempotency_key="bad")
    reg = DS.register_arch_checks(w.engine, w.prj, idempotency_key="r1")
    assert reg.data["design_digest"] == design_record_digest(p.data) and g(w.ctx())[0]
    w.design(w.compilation(domain_profile="web"), rid=rid, version=p.version)
    assert not g(w.ctx())[0]                                         # a new record needs them registered again
    DS.register_arch_checks(w.engine, w.prj, idempotency_key="r2")
    assert g(w.ctx())[0]


def test_protected_suite_needs_a_usable_test_for_every_tier_2_obligation():
    w = World()
    c = w.compilation()
    c["test_obligations"].append(dict(copy.deepcopy(c["test_obligations"][0]), id="TO-2"))
    c["test_obligations"].append(dict(copy.deepcopy(c["test_obligations"][0]), id="TO-U", tier=1))
    w.design(c)
    asked = []

    def readiness(ready):
        def f(pid, ids):
            asked.append((pid, list(ids)))
            return {i: ready.get(i, False) for i in ids}
        return f
    assert preds().protected_suite_ready(w.ctx()) == (False, "no protected test store composed for the project "
                                                             "(fail closed)")
    ok, why = preds(protected_readiness=readiness({"TO-1": True})).protected_suite_ready(w.ctx())
    assert not ok and "TO-2" in why and asked[-1] == (w.prj, ["TO-1", "TO-2"])     # tier 1 is not asked for
    assert preds(protected_readiness=readiness({"TO-1": True, "TO-2": True})).protected_suite_ready(w.ctx())[0]
    assert not preds(protected_readiness=lambda pid, ids: {}).protected_suite_ready(w.ctx())[0]


def test_an_interface_redefinition_needs_review_unless_identical():
    w = World()
    g = preds().interface_reviews_resolved
    w.design(w.compilation())
    contract = copy.deepcopy(example("artifacts", "interface-contract"))
    contract["project_id"] = w.prj
    same = w.compilation()["interfaces"][0]
    contract["interface"] = same
    DS.put_artifact(w.engine, DS.INTERFACE_CONTRACT, contract, project_id=w.prj, actor=EXPERT, idempotency_key="s")
    new = dict(copy.deepcopy(same), id="IF-NEW")
    DS.put_artifact(w.engine, DS.INTERFACE_CONTRACT, dict(contract, interface=new), project_id=w.prj, actor=EXPERT,
                    idempotency_key="n")
    assert g(w.ctx())[0]                                             # identical or new: nothing to decide
    changed = dict(copy.deepcopy(same), signature={"key0": "y"})
    c = DS.put_artifact(w.engine, DS.INTERFACE_CONTRACT, dict(contract, interface=changed), project_id=w.prj,
                        actor=EXPERT, idempotency_key="c")
    ok, why = g(w.ctx())
    assert not ok and c.entity_id in why
    w.grant("REVIEW", c.entity_id, DS.content_digest(c.data))
    assert g(w.ctx())[0]


def test_only_the_latest_contract_of_an_interface_is_in_force():
    w = World()
    g = preds().interface_reviews_resolved
    w.design(w.compilation())
    contract = copy.deepcopy(example("artifacts", "interface-contract"))
    contract["project_id"] = w.prj
    same = w.compilation()["interfaces"][0]
    changed = dict(copy.deepcopy(same), signature={"key0": "y"})
    c = DS.put_artifact(w.engine, DS.INTERFACE_CONTRACT, dict(contract, interface=changed), project_id=w.prj,
                        actor=EXPERT, idempotency_key="c")
    ok, why = g(w.ctx())
    assert not ok and c.entity_id in why
    assert DS.interface_contract_problems(w.view(), w.prj, dict(contract, interface=changed))
    assert not DS.interface_contract_problems(w.view(), w.prj, dict(contract, interface=same))
    DS.put_artifact(w.engine, DS.INTERFACE_CONTRACT, dict(contract, interface=same), project_id=w.prj, actor=EXPERT,
                    idempotency_key="s")                      # the corrected contract supersedes the changed one
    assert g(w.ctx())[0]
    DS.put_artifact(w.engine, DS.INTERFACE_CONTRACT, dict(contract, interface=changed), project_id=w.prj, actor=EXPERT,
                    idempotency_key="c2")                     # a later change is in force again and needs its review
    assert not g(w.ctx())[0]


def test_a_design_written_after_a_contract_replaces_it():
    """FR-02-6: the revised design is the only source of its interfaces; the contract sent with the design before it asks for no
    REVIEW (nobody was asked for one: the project stopped at P07 for good)."""
    w = World()
    g = preds().interface_reviews_resolved
    first = w.compilation()
    rid, rec = w.design(first)
    contract = dict(copy.deepcopy(example("artifacts", "interface-contract")), project_id=w.prj, interface=first["interfaces"][0])
    DS.put_artifact(w.engine, DS.INTERFACE_CONTRACT, contract, project_id=w.prj, actor=EXPERT, idempotency_key="a")
    revised = copy.deepcopy(first)
    revised["interfaces"][0]["signature"] = {"key0": "z"}
    w.design(revised, rid, rec.version)
    assert g(w.ctx())[0]
    c = DS.put_artifact(w.engine, DS.INTERFACE_CONTRACT, contract, project_id=w.prj, actor=EXPERT, idempotency_key="b")
    ok, why = g(w.ctx())                                      # the same words sent after the revision are a change of it
    assert not ok and c.entity_id in why


def comparison(w, alternatives, selected=None):
    cmp_ = copy.deepcopy(example("artifacts", "architecture-comparison"))
    cmp_.update(project_id=w.prj, alternatives=alternatives)
    cmp_["weights"] = {"MAINTAINABILITY": 1}
    if selected:
        cmp_["selected"] = selected
    return cmp_


DIMS = ("REQUIREMENT_SATISFACTION", "PERFORMANCE", "SECURITY", "MAINTAINABILITY", "DEPLOYMENT_COMPLEXITY",
        "RESOURCE_EFFICIENCY", "COST", "MIGRATION_COMPATIBILITY")              # SR-25 dimensions


def alternative(name, rid, digest, maint):
    return {"name": name, "compilation": {"artifact_id": rid, "digest": digest},
            "feasibility": [], "dimensions": [{"dimension": d, "value": maint if d == "MAINTAINABILITY" else 1.0,
                                               "evidence": ["x"], "method": "MEASURED"} for d in DIMS]}


def test_architecture_selection_is_rederived_for_medium_risk_and_reviewed():
    from asmh.policy.risk import ARCH_DIMENSIONS
    assert set(DIMS) == set(ARCH_DIMENSIONS)
    low = World()
    assert preds().architecture_selected(low.ctx()) == (True, "no project")
    w = World(risk="MEDIUM")
    g = preds().architecture_selected
    a, pa = w.design(w.compilation())
    assert not g(w.ctx())[0]                                         # no comparison
    b, pb = w.design(w.compilation(domain_profile="other"))          # b is now the current record
    da, db = design_record_digest(pa.data), design_record_digest(pb.data)
    c = DS.put_artifact(w.engine, DS.COMPARISON, comparison(w, [alternative("A", a, da, 0.9),
                                                                alternative("B", b, db, 0.5)]),
                        project_id=w.prj, actor=EXPERT, idempotency_key="c1")
    ok, why = g(w.ctx())
    assert not ok and "selected A" in why                            # the controller re-derives: A scores higher
    c2 = DS.put_artifact(w.engine, DS.COMPARISON, comparison(w, [alternative("A", a, da, 0.1),
                                                                 alternative("B", b, db, 0.5)]),
                         project_id=w.prj, actor=EXPERT, idempotency_key="c2")
    ok, why = g(w.ctx())
    assert not ok and "not REVIEWED" in why
    w.grant("REVIEW", c2.entity_id, DS.content_digest(c2.data))
    assert g(w.ctx()) == (True, "")
    assert c.entity_id != c2.entity_id
    w.patch("requirement", w.rid, criteria=w.crit + [f"{w.rid}.AC3"])        # a new criterion nobody realises
    ok, why = g(w.ctx())
    assert not ok and "NO_ELIGIBLE_ALTERNATIVE" in why


def test_a_contract_is_refused_before_a_compilation_and_for_an_interface_it_does_not_define():
    """Real-model run 49580153320: the DESIGN agent's contracts were accepted while no compilation existed."""
    w = World()
    contract = copy.deepcopy(example("artifacts", "interface-contract"))
    contract["project_id"] = w.prj
    iface = w.compilation()["interfaces"][0]
    errs = DS.interface_contract_problems(w.view(), w.prj, dict(contract, interface=iface))
    assert errs and "no design compilation" in errs[0]
    w.design(w.compilation())
    assert not DS.interface_contract_problems(w.view(), w.prj, dict(contract, interface=iface))
    other = dict(copy.deepcopy(iface), id="IF-NOT-IN-THE-COMPILATION")
    errs = DS.interface_contract_problems(w.view(), w.prj, dict(contract, interface=other))
    assert errs and "defines no interface with this id" in errs[0]


def test_p07_refuses_a_design_compiled_against_another_requirement_version():
    """Phase 2 w2 finding: coverage was re-derived from the current criteria, but the versions the design binds were
    never compared, so a design compiled from an older requirement version could pass P07."""
    w = World()
    g = preds().design_coverage_complete
    good = w.compilation()
    (ref,) = good["requirement_versions"]
    rid, p = w.design(dict(good, requirement_versions=[dict(ref, version=ref["version"] + 1)]))
    ok, why = g(w.ctx())
    assert not ok and "other requirement versions" in why and rid
    w.design(good, rid=rid, version=p.version)
    w.sign_methods()
    assert g(w.ctx())[0]



def test_cr0018_cli_only_criteria_are_those_every_realiser_of_which_is_a_cli_command():
    comp = {"interfaces": [{"id": "IF-API", "kind": "API_OPERATION", "realises": ["R.AC1", "R.AC2"]},
                           {"id": "IF-INSTALL", "kind": "CLI_COMMAND", "realises": ["R.AC2", "R.AC3"]},
                           {"id": "IF-BUILD", "kind": "CLI_COMMAND", "realises": ["R.AC3", "R.AC4"]}]}
    assert DS.cli_only_criteria(comp) == {"R.AC3", "R.AC4"}       # R.AC2 is also served over the API
    assert DS.cli_only_criteria({}) == set()
