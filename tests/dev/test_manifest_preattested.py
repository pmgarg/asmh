"""CR-0012 amendment 3: a slice's runtime manifest template pre-attested by a human QA, registered per trial project by the
evaluation operator (registrar only), bound to that project and its CURRENT requirements; negative cases of item 6."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, ValidationError, thaw
from asmh.verify.manifest import qa_preattestation
from asmh.verify.product_loop import ProductValidation
from asmh.verify.protected_store import EVAL_OPERATOR
from tests.dev import test_integration_flow as IF
from tests.dev import test_product_validation as TPV

QA = TPV.QA                                   # human with role qa
DEV = {"kind": "human", "id": "dev-1"}        # human without it
SLICE_CRIT = TPV.C1                           # the slice's reference criterion the template's journeys name
TEMPLATE = TPV.SIM_MANIFEST
PROTOCOL = "sha256:" + "a" * 64               # the owner-approved protocol v3 digest (A passes it in)
# the reference text as QA wrote it (extra spaces only differ from the trial's text: NFC + whitespace normalisation)
REF = {SLICE_CRIT: {"given": "a manager with a  pending expense of 120 EUR", "when": " the manager approves it",
                    "then": "the expense status is APPROVED and an audit entry is recorded"}}
roles = lambda i: TPV.ROLES.get(i, ())        # noqa: E731
clock = lambda: "2026-12-13T12:30:00Z"        # noqa: E731


class Trial:
    def __init__(self, evaluation=True):
        self.p = IF.Platform(InMemoryStateStore())
        self.rid, _t = IF.to_implementation(self.p)
        self.pv = ProductValidation(self.p.eng, clock, services_of=lambda pid: {}, human_roles=roles)
        self.allowed = {self.p.prj} if evaluation else set()

    def register(self, template=TEMPLATE, pre=None, *, approved=None, project=None, registrar=EVAL_OPERATOR, **kw):
        pre = pre if pre is not None else PRE
        return self.pv.register_preattested(project or self.p.prj, template, pre, registrar=registrar,
                                            approved_digests=APPROVED if approved is None else approved,
                                            protocol_digest=PROTOCOL, operator_allowed=lambda pid: pid in self.allowed,
                                            **kw)

    def edit_criteria(self, criteria):
        """The trial's requirement text, as C's requirement service would hold it (stays APPROVED)."""
        with self.p.eng.store.read() as u:
            rec = u.projections.get("requirement", self.rid)
        self.p.eng.record_data("requirement", self.rid, {"acceptance_criteria": criteria,
                                                          "criteria": [c["id"] for c in criteria]},
                               expected_version=rec.version, project_id=self.p.prj, actor=IF.SVC, note="edit")


PRE = qa_preattestation(TEMPLATE, QA, criteria=REF, human_roles=roles, clock=clock)
APPROVED = {PRE["template_digest"], *PRE["obligations"].values()}      # what protocol v3 lists under qa_preattested


def test_the_operator_registers_the_attested_template_for_this_project_and_its_current_requirements():
    t = Trial()
    reg = t.register()
    rec = reg.record
    assert rec["project_id"] == t.p.prj and rec["requirements_digest"] == t.pv.requirements(t.p.prj).digest
    assert rec["produced_by"]["principal"] == EVAL_OPERATOR and rec["mandatory_criteria"] == [f"{t.rid}.AC1"]
    assert t.pv.manifest_ready(t.p.prj) == (True, "")
    with t.p.eng.store.read() as u:
        (row,) = [thaw(p.data) for p in u.projections.list("record:runtime_manifest")]
        att = list(u.projections.list("record:obligation_attestation"))
    assert row["attestation"] == {"qa": QA, "attested_at": PRE["attested_at"], "preattestation": PRE["digest"],
                                  "template_digest": PRE["template_digest"]}
    assert row["registrar"] == EVAL_OPERATOR
    assert row["mappings"] == [{"requirement": {"id": t.rid, "version": 1}, "criterion": f"{t.rid}.AC1",
                                "reference_criterion": SLICE_CRIT, "obligations": [PRE["obligations"]["J-add"]],
                                "protocol_digest": PROTOCOL}]
    assert "given" not in str(row["attestation"]) + str(row["mappings"])   # only digests of the protected reference
    assert att == []                                               # no attestation was created by the operator


def test_only_a_human_qa_attests_never_the_operator():
    t = Trial()
    with pytest.raises(PolicyDenied):
        t.pv.registry(t.p.prj).attest_obligations(TEMPLATE["journeys"], EVAL_OPERATOR)
    for who in (EVAL_OPERATOR, DEV):
        with pytest.raises(PolicyDenied):
            qa_preattestation(TEMPLATE, who, criteria=REF, human_roles=roles, clock=clock)


def test_forged_attestations_are_refused():
    t = Trial()
    forged = qa_preattestation(TEMPLATE, QA, criteria=REF, human_roles=roles, clock=clock)
    forged["qa"] = DEV                                             # attester is not a qa human (digest recomputed)
    from asmh.verify.manifest import _preattestation_digest
    forged["digest"] = _preattestation_digest(forged)
    with pytest.raises(PolicyDenied, match="human with the QA role"):
        t.register(pre=forged)
    with pytest.raises(PolicyDenied, match="not in the owner-approved protocol"):
        t.register(approved={PRE["template_digest"]})              # obligations not in the protocol set
    altered = dict(PRE, attested_at="2026-12-14T00:00:00Z")
    with pytest.raises(PolicyDenied, match="altered"):
        t.register(pre=altered)


def test_a_modified_obligation_or_template_is_refused():
    t = Trial()
    m = copy.deepcopy(TEMPLATE)
    m["journeys"][0]["steps"][0]["body"]["amount"] = 13
    with pytest.raises(PolicyDenied, match="modified obligation"):
        t.register(template=m)
    m = copy.deepcopy(TEMPLATE)
    m["monitoring"] = {"probe": "/health"}
    with pytest.raises(PolicyDenied, match="template digest mismatch"):
        t.register(template=m)


def test_stale_requirements_other_projects_and_non_evaluation_projects_are_refused():
    t = Trial()
    with pytest.raises(PolicyDenied, match="stale"):
        t.register(requirements_digest="sha256:" + "0" * 64)
    other = Trial()                                                # another trial: the operator is allowed only in t
    with pytest.raises(PolicyDenied, match="evaluation operator"):
        other.pv.register_preattested(other.p.prj, TEMPLATE, PRE, registrar=EVAL_OPERATOR, approved_digests=APPROVED,
                                      protocol_digest=PROTOCOL, operator_allowed=lambda pid: pid == t.p.prj)
    reg = t.register()                                             # t's manifest is bound to t only
    assert reg.record["project_id"] == t.p.prj and other.pv.manifest_ready(other.p.prj)[0] is False
    with pytest.raises(PolicyDenied, match="evaluation operator"):
        Trial(evaluation=False).register()
    with pytest.raises(PolicyDenied, match="evaluation operator"):
        t.register(registrar=QA)                                   # registration path is the operator's only


def test_coverage_is_exact_in_both_directions_else_a_human_qa():
    t = Trial()
    crit = {"id": f"{t.rid}.AC1", "given": "a manager with a pending expense of 120 eur", "when": "the manager approves it",
            "then": "the expense status is APPROVED and an audit entry is recorded"}
    t.edit_criteria([crit])                                        # near miss: case of a unit is meaning, never folded
    with pytest.raises(PolicyDenied, match=r"trial mandatory criteria \['req_.*AC1'\] equal no"):
        t.register()
    t.edit_criteria([dict(crit, given="a manager with a pending expense of 120 EUR",
                          then="the expense status is not APPROVED and an audit entry is recorded")])
    with pytest.raises(PolicyDenied, match="human QA registration is needed"):
        t.register()                                               # a negation is meaning too
    ok = dict(crit, given="a manager with a pending expense of 120 EUR")
    two = [ok, dict(ok, id=f"{t.rid}.AC2", then="an e-mail is sent to the submitter")]
    t.edit_criteria(two)                                           # partial coverage: AC2 matches no reference
    with pytest.raises(PolicyDenied, match=r"\['req_.*AC2'\] equal no QA-attested"):
        t.register()
    assert t.pv.manifest_ready(t.p.prj)[0] is False
    t.edit_criteria([ok])
    assert t.register().version == 1


def test_a_reference_criterion_no_trial_criterion_matches_is_named():
    t = Trial()
    c2 = "req_01J00000000000000000000001.AC2"
    m = copy.deepcopy(TEMPLATE)
    m["journeys"][0]["criteria"] = [SLICE_CRIT, c2]
    ref = dict(REF, **{c2: {"given": "a submitted expense", "when": "it is exported", "then": "it is in the CSV"}})
    pre = qa_preattestation(m, QA, criteria=ref, human_roles=roles, clock=clock)
    approved = {pre["template_digest"], *pre["obligations"].values()}
    with pytest.raises(PolicyDenied, match=r"attested reference criteria \['req_.*AC2'\] are matched by no"):
        t.register(template=m, pre=pre, approved=approved)


def test_a_stale_attestation_is_refused_after_the_protocol_moves_on():
    t = Trial()
    m = copy.deepcopy(TEMPLATE)
    m["monitoring"] = {"probe": "/health"}                         # template changed: QA attests again, protocol v4
    pre2 = qa_preattestation(m, QA, criteria=REF, human_roles=roles, clock=clock)
    v4 = {pre2["template_digest"], *pre2["obligations"].values()}
    with pytest.raises(PolicyDenied, match="template digest is not in the owner-approved protocol"):
        t.register(approved=v4)                                    # the old attestation under the new protocol
    assert t.register(template=m, pre=pre2, approved=v4).version == 1


def test_reference_texts_are_part_of_the_attestation():
    t = Trial()
    swapped = copy.deepcopy(PRE)
    swapped["criteria"][SLICE_CRIT]["then"] = "the expense status is REJECTED"
    with pytest.raises(PolicyDenied, match="altered"):
        t.register(pre=swapped)                                    # an incorrect mapping cannot be smuggled in
    with pytest.raises(ValidationError):
        qa_preattestation(TEMPLATE, QA, criteria={}, human_roles=roles, clock=clock)


def test_a_requirements_change_makes_it_stale_and_re_registration_needs_coverage():
    t = Trial()
    t.register()
    rv = t.pv.requirements(t.p.prj)
    with t.p.eng.store.read() as u:
        rec = u.projections.get("requirement", t.rid)
    t.p.eng.record_data("requirement", t.rid, {"statement": "A manager can approve a pending expense once."}, expected_version=rec.version,
                        project_id=t.p.prj, actor=IF.SVC, note="edit")
    assert t.pv.requirements(t.p.prj).digest != rv.digest and t.pv.manifest_ready(t.p.prj)[0] is False
    reg = t.register()                                             # coverage holds again: v2 bound to the new digest
    assert reg.version == 2 and t.pv.manifest_ready(t.p.prj) == (True, "")
    with pytest.raises(ValidationError):
        t.pv.registry(t.p.prj).register(TEMPLATE, t.pv.requirements(t.p.prj), produced_by=EVAL_OPERATOR)
