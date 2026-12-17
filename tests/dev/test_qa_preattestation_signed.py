"""CR-0012 amendment 3 with the checkpoint 12 review (D1-D4): a slice's runtime manifest template that a human QA SIGNED
(asmh.verify.qa_signers: SSH-Ed25519 over the complete body: template and obligation digests, reference criterion
content, protocol digest, slice scope), registered per trial project by the evaluation operator (registrar only),
bound to that project's evaluation data and its CURRENT requirements. Keys here are synthetic test keys made in a temp
directory; the builder never holds a real QA key."""
from __future__ import annotations

import copy
import functools
import subprocess

import pytest

from asmh.core.api import InMemoryStateStore, PolicyDenied, ValidationError, record_digest, thaw
from asmh.verify.product_loop import ProductValidation
from asmh.verify.protected_store import EVAL_OPERATOR
from asmh.verify.qa_signers import (QaSignerRegister, attestation_body, register_entry, sign_attestation,
                                    template_digest, verify_attestation)
from tests.dev import test_integration_flow as IF
from tests.dev import test_product_validation as TPV

SLICE = "SLICE-1"
SLICE_CRIT = TPV.C1                           # the slice's reference criterion the template's journeys name
TEMPLATE = TPV.SIM_MANIFEST
PROTOCOL = "sha256:" + "a" * 64               # the owner-approved protocol v3 digest (A passes it in)
OTHER_PROTOCOL = "sha256:" + "b" * 64
# the reference text as QA wrote it (extra spaces only differ from the trial's text: NFC + whitespace normalisation)
REF = {SLICE_CRIT: {"given": "a manager with a  pending expense of 120 EUR", "when": " the manager approves it",
                    "then": "the expense status is APPROVED and an audit entry is recorded"}}
QA_ID = "qa-quinn"
clock = lambda: "2026-12-13T12:30:00Z"        # noqa: E731


def _key(d, name):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(d / name)], check=True)
    return d / name, (d / f"{name}.pub").read_text()


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    d = tmp_path_factory.mktemp("qa-keys")
    return {n: _key(d, n) for n in ("qa", "rogue", "revoked")}


def _kid(pub):
    return register_entry(pub, "x", use="QUALIFIED", registered_by="t")["key_id"]


@pytest.fixture(scope="module")
def register(keys):
    e = [register_entry(keys["qa"][1], QA_ID, use="QUALIFIED", registered_by="owner-prateek", now="2026-12-13T10:00:00Z"),
         dict(register_entry(keys["revoked"][1], "qa-rex", use="QUALIFIED", registered_by="owner-prateek",
                             now="2026-12-13T10:00:00Z"),
              status="REVOKED")]
    return QaSignerRegister(e)


def attest(keys, template=TEMPLATE, criteria=REF, *, who=QA_ID, key="qa", protocol=PROTOCOL, scope=SLICE,
           use="QUALIFIED"):
    body = attestation_body(template, qa_identity=who, key_id=_kid(keys[key][1]), criteria=criteria,
                            protocol_digest=protocol, scope=scope, attested_at=clock(), use=use)
    return sign_attestation(body, keys[key][0])


def approved_of(att):
    return {att["body"]["template_digest"], *att["body"]["obligations"].values()}


class Trial:
    def __init__(self, register, *, evaluation=True, slice_=SLICE, protocol=PROTOCOL):
        self.p = IF.Platform(InMemoryStateStore())
        ev = {"protocol_digest": protocol, "trial_id": "t1", "arm": "F", **({"slice": slice_} if slice_ else {})}
        with pytest.MonkeyPatch.context() as mp:
            if evaluation:
                mp.setattr(IF, "to_requirements", functools.partial(IF.to_requirements, evaluation=ev))
            self.rid, _t = IF.to_implementation(self.p)
        self.pv = ProductValidation(self.p.eng, clock, services_of=lambda pid: {}, qa_signers=lambda: register)
        self.allowed = {self.p.prj}

    def register(self, att, template=TEMPLATE, *, approved=None, project=None, registrar=EVAL_OPERATOR,
                 protocol=PROTOCOL, **kw):
        return self.pv.register_preattested(project or self.p.prj, template, att, registrar=registrar,
                                            approved_digests=approved_of(att) if approved is None else approved,
                                            protocol_digest=protocol, operator_allowed=lambda pid: pid in self.allowed,
                                            **kw)

    def edit(self, **data):
        with self.p.eng.store.read() as u:
            rec = u.projections.get("requirement", self.rid)
        self.p.eng.record_data("requirement", self.rid, data, expected_version=rec.version, project_id=self.p.prj,
                               actor=IF.SVC, note="edit")

    def edit_criteria(self, criteria):
        self.edit(acceptance_criteria=criteria, criteria=[c["id"] for c in criteria])


def test_the_operator_registers_the_signed_template_for_this_project_and_its_current_requirements(keys, register):
    t, att = Trial(register), attest(keys)
    rec = t.register(att).record
    assert rec["project_id"] == t.p.prj and rec["requirements_digest"] == t.pv.requirements(t.p.prj).digest
    assert rec["produced_by"]["principal"] == EVAL_OPERATOR and rec["mandatory_criteria"] == [f"{t.rid}.AC1"]
    assert t.pv.manifest_ready(t.p.prj) == (True, "")
    with t.p.eng.store.read() as u:
        (row,) = [thaw(p.data) for p in u.projections.list("record:runtime_manifest")]
        assert list(u.projections.list("record:obligation_attestation")) == []     # the operator attested nothing
    assert row["attestation"] == {"qa": {"kind": "human", "id": QA_ID}, "key_id": _kid(keys["qa"][1]),
                                  "attested_at": clock(), "body_digest": record_digest(att["body"]),
                                  "signature": att["signature"], "template_digest": template_digest(TEMPLATE),
                                  "protocol_digest": PROTOCOL, "scope": {"slice": SLICE, "projects": "EVALUATION"},
                                  "use": "QUALIFIED"}
    assert row["registrar"] == EVAL_OPERATOR
    assert row["mappings"] == [{"requirement": {"id": t.rid, "version": 1}, "criterion": f"{t.rid}.AC1",
                                "reference_criterion": SLICE_CRIT, "obligations": [att["body"]["obligations"]["J-add"]],
                                "protocol_digest": PROTOCOL}]
    assert "given" not in str(row["attestation"]) + str(row["mappings"])   # only digests of the protected reference
    assert verify_attestation(att, register) == []


def test_a_modified_body_with_recomputed_digests_is_refused(keys, register):
    """Review D2: changing any part and recomputing every internal digest does not help; only the QA key signs."""
    t, att = Trial(register), attest(keys)
    for change in (lambda b: b["criteria"][SLICE_CRIT].update(then="the expense status is REJECTED"),
                   lambda b: b.update(attested_at="2026-12-14T00:00:00Z"),
                   lambda b: b.update(protocol_digest=OTHER_PROTOCOL),
                   lambda b: b["scope"].update(slice="SLICE-2"),
                   lambda b: b["obligations"].update({"J-add": "sha256:" + "c" * 64})):
        forged = copy.deepcopy(att)
        change(forged["body"])
        forged["body_digest"] = record_digest(forged["body"])
        with pytest.raises(PolicyDenied, match="does not verify over this exact body"):
            t.register(forged, approved=approved_of(att) | approved_of(forged))
    m = copy.deepcopy(TEMPLATE)
    m["journeys"][0]["steps"][0]["body"]["amount"] = 13               # a new template under the old signature
    forged = copy.deepcopy(att)
    forged["body"]["template_digest"] = template_digest(m)
    forged["body_digest"] = record_digest(forged["body"])
    with pytest.raises(PolicyDenied, match="does not verify"):
        t.register(forged, template=m, approved=approved_of(forged))
    assert t.pv.manifest_ready(t.p.prj)[0] is False


def test_fabricated_unregistered_and_revoked_signers_are_refused(keys, register):
    t = Trial(register)
    with pytest.raises(PolicyDenied, match="not an ACTIVE QA key"):
        t.register(attest(keys, key="rogue"))                         # a key nobody registered, claiming any name
    rogue = attest(keys, key="rogue")
    rogue["body"]["qa"]["key_id"] = _kid(keys["qa"][1])               # claims the real QA's key id: signature fails
    rogue["body_digest"] = record_digest(rogue["body"])
    rogue = dict(rogue, **sign_attestation(rogue["body"], keys["rogue"][0]))
    with pytest.raises(PolicyDenied, match="does not verify"):
        t.register(rogue)
    with pytest.raises(PolicyDenied, match="not an ACTIVE QA key"):
        t.register(attest(keys, key="revoked", who="qa-rex"))         # REVOKED in the register
    with pytest.raises(PolicyDenied, match="not an ACTIVE QA key"):
        t.register(attest(keys, who="qa-someone-else"))               # right key, other identity
    unsigned = {"body": attest(keys)["body"]}
    with pytest.raises(PolicyDenied, match="does not verify"):
        t.register(unsigned)
    with pytest.raises(PolicyDenied, match="no QA signer register"):
        Trial(None).register(attest(keys))                            # nothing composed: fail closed


def test_only_a_human_qa_attests_never_the_operator(keys, register):
    t = Trial(register)
    with pytest.raises(PolicyDenied):
        t.pv.registry(t.p.prj).attest_obligations(TEMPLATE["journeys"], EVAL_OPERATOR)
    for who in ("asmh-eval-operator", "builder"):
        with pytest.raises(PolicyDenied, match="not a human in the QA role"):
            t.register(attest(keys, who=who))
        with pytest.raises(ValidationError, match="not a human QA identity"):
            QaSignerRegister([register_entry(keys["rogue"][1], who, use="QUALIFIED", registered_by="owner")])
    svc = attest(keys)
    svc["body"]["qa"]["kind"] = "service"
    with pytest.raises(PolicyDenied, match="not a human in the QA role"):
        t.register(dict(svc, body_digest=None))


def test_wrong_protocol_scope_or_project_is_refused(keys, register):
    t = Trial(register)
    with pytest.raises(PolicyDenied, match="another protocol"):
        t.register(attest(keys, protocol=OTHER_PROTOCOL), protocol=PROTOCOL)
    with pytest.raises(PolicyDenied, match="not an evaluation project of this protocol"):
        t.register(attest(keys, protocol=OTHER_PROTOCOL), protocol=OTHER_PROTOCOL)   # caller cannot rename it
    with pytest.raises(PolicyDenied, match="does not cover this project's slice"):
        t.register(attest(keys, scope="SLICE-2"))
    with pytest.raises(PolicyDenied, match="not an evaluation project"):
        Trial(register, slice_=None).register(attest(keys))           # project names no slice
    with pytest.raises(PolicyDenied, match="not an evaluation project"):
        Trial(register, evaluation=False).register(attest(keys))
    other = Trial(register)                                           # the operator is allowed only in t
    with pytest.raises(PolicyDenied, match="evaluation operator"):
        other.pv.register_preattested(other.p.prj, TEMPLATE, attest(keys), registrar=EVAL_OPERATOR,
                                      approved_digests=approved_of(attest(keys)), protocol_digest=PROTOCOL,
                                      operator_allowed=lambda pid: pid == t.p.prj)
    with pytest.raises(PolicyDenied, match="evaluation operator"):
        t.register(attest(keys), registrar={"kind": "human", "id": QA_ID})
    reg = t.register(attest(keys))
    assert reg.record["project_id"] == t.p.prj and other.pv.manifest_ready(other.p.prj)[0] is False


def test_template_and_obligations_must_be_the_attested_and_approved_ones(keys, register):
    t, att = Trial(register), attest(keys)
    m = copy.deepcopy(TEMPLATE)
    m["journeys"][0]["steps"][0]["body"]["amount"] = 13
    with pytest.raises(PolicyDenied, match="modified obligation"):
        t.register(att, template=m)
    m = copy.deepcopy(TEMPLATE)
    m["monitoring"] = {"probe": "/health"}
    with pytest.raises(PolicyDenied, match="template digest mismatch"):
        t.register(att, template=m)
    with pytest.raises(PolicyDenied, match="not in the owner-approved protocol"):
        t.register(att, approved={att["body"]["template_digest"]})
    with pytest.raises(PolicyDenied, match="not in the owner-approved protocol"):
        t.register(att, approved=set(att["body"]["obligations"].values()))


def test_stale_requirements_are_refused_and_a_change_needs_coverage_again(keys, register):
    t, att = Trial(register), attest(keys)
    with pytest.raises(PolicyDenied, match="stale"):
        t.register(att, requirements_digest="sha256:" + "0" * 64)
    t.register(att)
    rv = t.pv.requirements(t.p.prj)
    t.edit(statement="A manager can approve a pending expense once.")
    assert t.pv.requirements(t.p.prj).digest != rv.digest and t.pv.manifest_ready(t.p.prj)[0] is False
    assert t.register(att).version == 2 and t.pv.manifest_ready(t.p.prj) == (True, "")


def test_coverage_is_exact_in_both_directions_else_a_human_qa(keys, register):
    t, att = Trial(register), attest(keys)
    crit = {"id": f"{t.rid}.AC1", "given": "a manager with a pending expense of 120 eur", "when": "the manager approves it",
            "then": "the expense status is APPROVED and an audit entry is recorded"}
    t.edit_criteria([crit])                                           # near miss: case of a unit is meaning
    with pytest.raises(PolicyDenied, match=r"trial mandatory criteria \['req_.*AC1'\] equal no"):
        t.register(att)
    t.edit_criteria([dict(crit, given="a manager with a pending expense of 120 EUR",
                          then="the expense status is not APPROVED and an audit entry is recorded")])
    with pytest.raises(PolicyDenied, match="human QA registration is needed"):
        t.register(att)                                               # a negation is meaning too
    ok = dict(crit, given="a manager with a pending expense of 120 EUR")
    t.edit_criteria([ok, dict(ok, id=f"{t.rid}.AC2", then="an e-mail is sent to the submitter")])
    with pytest.raises(PolicyDenied, match=r"\['req_.*AC2'\] equal no QA-attested"):
        t.register(att)
    t.edit_criteria([ok])
    assert t.register(att).version == 1


def test_a_reference_criterion_no_trial_criterion_matches_is_named(keys, register):
    t = Trial(register)
    c2 = "req_01J00000000000000000000001.AC2"
    m = copy.deepcopy(TEMPLATE)
    m["journeys"][0]["criteria"] = [SLICE_CRIT, c2]
    ref = dict(REF, **{c2: {"given": "a submitted expense", "when": "it is exported", "then": "it is in the CSV"}})
    with pytest.raises(PolicyDenied, match=r"attested reference criteria \['req_.*AC2'\] are matched by no"):
        t.register(attest(keys, m, ref), template=m)


def test_the_body_must_carry_every_reference_criterion(keys):
    with pytest.raises(ValidationError, match="reference criterion content missing"):
        attest(keys, criteria={})
    with pytest.raises(ValidationError, match="protocol digest and the slice scope"):
        attest(keys, scope="")
