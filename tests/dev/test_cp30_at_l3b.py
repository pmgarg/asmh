"""Checkpoint 30 evidence lane L3b (E06): acceptance tests of mandatory rows that had no executable test mapped
(AT-FR-CX-01, AT-FR-GT-03, AT-FR-VR-10, AT-FR-DT-03), each driven on the production ControlPlane (the integration
Platform of tests/dev/test_integration_flow.py: A..D's real components on one composed plane) with marked positive and
negative assertions (`# AT-..: POSITIVE|NEGATIVE <scenario>`).

What each check trusts, and who can write it:
* AT-FR-CX-01: the bundle port is composed exactly as PiTrial.bind composes it (TaskContext over the plane's store,
  context_model_port for the routed model's profile, plane_protected_of over D's ProtectedTestStore); the protected
  inventory is written only by the verification controller (ProtectedTestStore.admit) and the deployment's QA and
  grader registers; the routed model's data-class permissions come from its pinned profile document.
* AT-FR-GT-03: the waiver rule branch reads the packaged K3 gate catalogue (asmh/core/contracts/gates.yaml, frozen
  contract) through B's ApprovalService on the plane's TransitionEngine; no caller value can make an item waivable.
* AT-FR-VR-10: the verifier service's evidence is signed by the signing service with the verification controller's
  key; the trust policy is governance/policies/asmh-trust-policy-v3.json (owner-controlled, protected path) and the
  key register is the signing service's public keys.
* AT-FR-DT-03: the plane's own artifact and evidence stores (ControlPlane.compose_data_protection), under the
  plane's service user; a writer with file access is caught by the digest re-check (artifacts) and the append-only
  triggers plus signature re-verification on read (evidence)."""
from __future__ import annotations

import base64
import json
import re
import sqlite3
from datetime import timedelta

import pytest

from asmh.adapters.api import proposal_kinds_for
from asmh.adapters.trial import context_model_port
from asmh.context.api import BundleStore, TaskContext, plane_protected_of
from asmh.core.api import (Conflict, InMemoryStateStore, NotFound, PolicyDenied, SqliteStateStore, ValidationError,
                           canonical_json, new_id, record_digest, thaw)
from asmh.policy.approvals import gate_items
from asmh.schemas import k5
from asmh.security.project_crypto import SealRefused
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, SignerKeyRegister, SigningService, sign_envelope
from asmh.thread.api import EvidenceProducer, EvidenceRejected, EvidenceVerifier
from asmh.verify.api import CONTROLLER
from asmh.verify.protected_store import ProtectedTestStore
from tests.dev import test_integration_flow as IF
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.test_at_project_memory_context import _Project
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_evidence import TRUST, record as evidence_record
from tests.dev.test_runflow import MODEL
from tests.dev.test_task_context import HIDDEN, with_request
from tests.dev.test_verify_composed import Composed
from tests.dev.test_verify_protected_store import obligation, ptest
from tests.dev.test_verify_service import needs_grader

RUN = "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"
FACT = "expenses above 1000 need a second approver"
GRADER_LINE = "hidden grader: expected total for tenant t-91 is 4711.25 after the rebate"
REFERENCE = "Reference criterion RC-9: an approval by a manager of another department is refused with 403."
SECRET = "deploy with AKIAIOSFODNN7EXAMPLE as the access key"


# ================================================================================================ AT-FR-CX-01
def _profile(*classes):
    return {**MODEL, "context_window": 200000, "data_class_permissions": list(classes)}


@pytest.fixture
def cx(base_registry, tmp_path):
    """A durable composed plane with one project at IMPLEMENTATION: its build run on its own K2 token, B's proposal
    pipeline (real PolicyEngine and memory committer) and D's ProtectedTestStore holding a protected test of the
    project's approved requirement."""
    store = SqliteStateStore(tmp_path / "state.db")
    p = IF.Platform(store, IF.Clock(), policy_engine=IF._policy_engine(base_registry, store))
    ids = p.cp.run_identity(IF.RUN_KEYS, "k1")
    b2 = p.cp.run_endpoints(policy=IF.AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids,
                            pipeline=p.cp.proposal_pipeline(decide=p.cp.policy_engine.decide))
    proj = _Project(p, ids, b2)
    rid = thaw(p.proj("task", proj.impl).data["requirement_refs"])[0]["id"]
    crit = thaw(p.proj("requirement", rid).data)["criteria"][0]
    body = HIDDEN.encode()
    ps = ProtectedTestStore(p.prj, lambda: "2026-12-13T10:00:00Z")
    ps.admit(CONTROLLER, ptest(criterion=crit, body=body, project_id=p.prj, requirement={"id": rid, "version": 1}),
             body, obligation=obligation(criteria=[crit]), approved_criteria=[crit], critical=False)
    p.cp.protected_store_of = lambda pid: ps if pid == p.prj else None
    yield p, proj
    store.close()


def _context(p, profile, gateway_allows=lambda dc: True):
    """The context port exactly as PiTrial.bind composes it (fixed model port, the routed model's profile document,
    the plane's protected inventory: D's protected bodies, QA reference criteria, hidden grader material)."""
    bundles = BundleStore()
    ctx = TaskContext(p.cp.store, bundles=bundles, model_of=context_model_port(lambda task: (MODEL, None), None, profile),
                      gateway_allows=gateway_allows, proposal_kinds_of=proposal_kinds_for,
                      protected_of=plane_protected_of(p.cp.store, p.cp.protected_store_of, CONTROLLER,
                                                      qa_reference_of=lambda pid: [REFERENCE],
                                                      grader_material_of=lambda pid: [GRADER_LINE]))
    return ctx, bundles


def _sealed(ctx, bundles, task):
    ref = ctx({"id": RUN}, task)
    return json.loads(bundles.resolve(ref["ref"]))


def _plant_request(p, text, key):
    rec = p.eng.put_record("project_request", new_id("art"), {"artifact_type": "PROJECT_REQUEST", "project_id": p.prj,
                                                              "status": "ACCEPTED", "text": text, "submitted_by": IF.SVC},
                           project_id=p.prj, actor=IF.SVC, idempotency_key=key)
    from asmh.req.api import request_ref_of
    proj = p.proj("project", p.prj)
    p.eng.record_data("project", p.prj, {"request_ref": request_ref_of(rec)}, expected_version=proj.version,
                      project_id=p.prj, actor=IF.SVC, note="test: accepted request")


def test_at_fr_cx_01_builder_bundles_never_carry_tier_2_3_test_material_secrets_or_disallowed_data_classes(cx):
    """Proves AT-FR-CX-01 on the composed plane: the bundle of a builder (IMPLEMENTATION, role builder) run, built by
    the context port PiTrial.bind composes, (a) is sealed and digest-addressed and carries the run's objective, its
    approved requirement and the project's accepted memory when the routed model permits that class; (b) never
    carries tier 2 material (D's protected test body) or tier 3 / hidden material (QA reference criterion, hidden
    grader data): a consumed record carrying one refuses the whole context; (c) never carries secrets: a request
    with credential material is left out (and recorded as excluded); (d) never carries a data class the routed
    model's profile does not permit, or that the gateway refuses: the PROJECT_MEMORY entry is left out."""
    p, proj = cx
    assert proj.propose(FACT).body["status"] == "ACCEPTED"
    task = proj.task()
    assert (task["kind"], task["role"]) == ("IMPLEMENTATION", "builder")
    with_request(p)
    allowed, bundles = _context(p, _profile("SPEC", "SOURCE_CODE", "PROJECT_MEMORY"))
    clean = _sealed(allowed, bundles, task)
    text = json.dumps(clean)
    rid = task["requirement_refs"][0]["id"]
    # (a) the clean builder bundle: objective, requirement, memory (the routed model permits it)
    assert clean["manifest"]["role"] == "builder" and "objective" in clean["contents"] and \
        any(k.startswith(f"requirement/{rid}") for k in clean["contents"]) and FACT in text  # AT-FR-CX-01: POSITIVE builder-bundle-carries-its-permitted-inputs
    # (b) tier 2 (protected test body) and tier 3 (reference criterion, hidden grader) material is never in it
    assert "mgr-hidden-7" not in text and "RC-9" not in text and "4711.25" not in text  # AT-FR-CX-01: POSITIVE builder-bundle-free-of-tier-2-3-material
    for n, planted in enumerate((HIDDEN.splitlines()[1], REFERENCE, GRADER_LINE)):
        _plant_request(p, "Build an expense approval API.\n" + planted, f"plant-{n}")
        with pytest.raises(PolicyDenied, match="protected test, reference-criterion or grader material"):  # AT-FR-CX-01: NEGATIVE tier-2-3-material-refuses-the-builder-bundle
            allowed({"id": RUN}, proj.task())
    # (c) secrets: the request carrying credential material is excluded, with its reason
    _plant_request(p, "Build an expense approval API. " + SECRET, "plant-secret")
    built = allowed.build({"id": RUN}, proj.task())
    sealed = json.loads(built.blob)
    assert "AKIAIOSFODNN7EXAMPLE" not in built.blob.decode() and \
        not any(k.startswith("request/") for k in sealed["contents"]) and \
        any(x.kind == "REQUIREMENT" and x.reason == "SECRET_MATERIAL" for x in built.excluded)  # AT-FR-CX-01: NEGATIVE secret-material-excluded-from-builder-bundle
    # (d) a data class the routed model does not permit (or the gateway refuses) never enters
    with_request(p)
    narrow, nb = _context(p, _profile("SPEC", "SOURCE_CODE"))
    built = narrow.build({"id": RUN}, proj.task())
    assert FACT not in built.blob.decode() and "PROJECT_MEMORY" not in built.manifest["data_classes"] and \
        any(x.reason == "DATA_CLASS_NOT_PERMITTED_FOR_MODEL:PROJECT_MEMORY" for x in built.excluded)  # AT-FR-CX-01: NEGATIVE class-not-permitted-for-routed-model-excluded
    refused, rb = _context(p, _profile("SPEC", "SOURCE_CODE", "PROJECT_MEMORY"),
                           gateway_allows=lambda dc: dc != "PROJECT_MEMORY")
    assert FACT not in json.dumps(_sealed(refused, rb, proj.task()))  # AT-FR-CX-01: NEGATIVE class-refused-by-gateway-excluded


# ================================================================================================ AT-FR-GT-03
WAIVER = {"authority": "waiver_authority", "reason": "re-baselined", "risk_accepted": "one release",
          "compensating_controls": ["daily alert"]}


def _waive(p, rel, gate, items):
    rid = p.approvals.request(project_id=p.prj, kind="WAIVER", scope={"action": "waive", "target": f"release/{rel}"},
                              binds={"evidence_ids": [new_id("evd")]}, subject=("release", rel), requested_by=IF.SVC,
                              waiver={**WAIVER, "gate": gate, "items": list(items)}, expires_in_s=3600)
    return rid, p.approvals.record(rid, "waiver")


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_at_fr_gt_03_a_waiver_of_each_non_waivable_item_is_rejected_on_the_composed_plane(kind, tmp_path):
    """Proves AT-FR-GT-03 on the composed plane (B's ApprovalService on A's TransitionEngine, memory and durable
    stores): a waiver request naming any item of a K3 section 6 non-waivable class (security release blockers
    SEC-1/2, supply chain and provenance SUP-1/2, protected acceptance tests of MANDATORY requirements FUN-1, required
    approvals REQ-1 and CMP-1, audit evidence CMP-1), and every other item the catalogue marks non-waivable, is DENIED
    by rule (W02 by the control plane, no human sees it); naming it together with a waivable item still denies the
    whole request; a denied waiver cannot be granted afterwards. A waiver of a waivable item is not rejected by the
    rule: it stays REQUESTED for a human decision (which phase 1 never grants without the owner's authorization)."""
    store = InMemoryStateStore() if kind == "memory" else SqliteStateStore(tmp_path / "s.db")
    p = IF.Platform(store)
    IF.to_requirements(p)
    rel = new_id("rel")
    catalogue = gate_items()
    non_waivable = sorted((g, i) for g, items in catalogue.items() for i, ok in items.items() if not ok)
    assert {i for _, i in non_waivable} >= {"SEC-1", "SEC-2", "SUP-1", "SUP-2", "FUN-1", "REQ-1", "CMP-1"}
    for gate, item in non_waivable:
        rid, rec = _waive(p, rel, gate, [item])
        assert rec["state"] == "DENIED", (gate, item, rec["state"])  # AT-FR-GT-03: NEGATIVE each-non-waivable-item-waiver-denied
        with p.store.read() as u:
            last = [e for e in u.events.since(0) if e.subject_id == rid][-1]
        assert (last.type, last.envelope["transition_id"], dict(last.envelope["actor"])["kind"],
                thaw(last.envelope["payload"])["command"]["payload"]) == \
            ("waiver.decided", "W02", "service", {"rule": "non_waivable"}), (gate, item)  # AT-FR-GT-03: NEGATIVE denied-by-rule-not-by-a-human
        with pytest.raises(Conflict):  # AT-FR-GT-03: NEGATIVE denied-waiver-cannot-be-granted
            p.approvals.grant(rid, IF.OWNER, rec["binds_digest"], machine="waiver")
        waivable = [i for i, ok in catalogue[gate].items() if ok]
        if waivable:
            _, mixed = _waive(p, rel, gate, [waivable[0], item])
            assert mixed["state"] == "DENIED", (gate, item)  # AT-FR-GT-03: NEGATIVE mixed-request-with-non-waivable-item-denied
    _, ok = _waive(p, rel, "ARCHITECTURE", ["ARC-3"])
    assert ok["state"] == "REQUESTED"  # AT-FR-GT-03: POSITIVE waivable-item-request-reaches-a-human
    store.close()


# ================================================================================================ AT-FR-VR-10
@pytest.fixture
def vc(producer, verifier, tmp_path):  # noqa: F811
    x = Composed(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


@needs_grader
def test_at_fr_vr_10_every_verification_emits_schema_valid_evidence_signed_through_the_signing_service(vc, signer):  # noqa: F811
    """Proves AT-FR-VR-10 on the composed plane: ControlPlane.verification() (D's VerificationController over the real
    VerifierService and isolated Docker executor, B's signing service and the project's evidence store) runs a
    verification; every evidence record it emitted validates against the frozen K3 VerificationEvidence schema and its
    DSSE signature verifies, under an independently built verifier over the trust policy and the signing service's
    key register, as the verification controller's. Refusals: the same envelope with its predicate edited after
    signing, the same statement signed with a key the trust policy does not list for evidence (the build service),
    and a schema-invalid record are each rejected and never stored."""
    run = vc.verify()
    assert run.outcome == "PASS"
    store = vc.evidence.store(vc.p.prj)
    obs = thaw(vc.p.proj("task", vc.task).data["obligation_set"])
    ids = [o["evidence_id"] for o in obs["observed"]]
    records = store.all_evidence()
    assert ids and {r["id"] for r in records} == set(ids)
    independent = EvidenceVerifier(TRUST, SignerKeyRegister.from_records(signer.public_keys()))
    for rec in records:
        assert k5().issues("entities/verification-evidence.schema.json", dict(thaw(rec))) == [], rec["id"]  # AT-FR-VR-10: POSITIVE emitted-evidence-validates-against-k3-schema
        v = independent.verify_evidence(store.envelope(rec["id"]))
        assert v.signer_identity == CONTROLLER["id"] and v.record == thaw(rec)  # AT-FR-VR-10: POSITIVE emitted-evidence-signature-verifies-under-trust-policy
    env = store.envelope(ids[0])
    statement = json.loads(base64.b64decode(env["payload"]))
    statement["predicate"]["result"]["details"] = "edited after signing"
    tampered = dict(env, payload=base64.b64encode(canonical_json(statement)).decode())
    with pytest.raises(EvidenceRejected):  # AT-FR-VR-10: NEGATIVE edited-evidence-signature-fails
        independent.verify_evidence(tampered)
    statement["id"] = statement["predicate"]["id"] = new_id("evd")
    foreign = sign_envelope(canonical_json(statement), IN_TOTO_PAYLOAD_TYPE, [signer._keys["asmh-build-service"]])
    with pytest.raises(EvidenceRejected):  # AT-FR-VR-10: NEGATIVE signer-outside-trust-policy-rejected-by-the-plane-store
        store.append_evidence(foreign)
    bad = dict(thaw(records[0]), id=new_id("evd"), level=9)
    with pytest.raises(ValidationError):  # AT-FR-VR-10: NEGATIVE schema-invalid-evidence-never-signed
        EvidenceProducer(signer).produce(bad)
    assert {r["id"] for r in store.all_evidence()} == set(ids)


# ================================================================================================ AT-FR-DT-03
@pytest.fixture
def dp(tmp_path, identity_keys):
    p = IF.Platform(SqliteStateStore(tmp_path / "state.db"), IF.Clock())
    pid = new_id("prj")
    signing = SigningService({k: v for k, v in identity_keys.items() if k != "run-identity"}, trust_policy=TRUST)
    d = p.cp.compose_data_protection(
        data_root=tmp_path / "data", signer=signing, operations_project=pid, backups_root=tmp_path / "backups",
        drills_root=tmp_path / "drills", kms_custody_root=tmp_path / "custodian" / "kms",
        kms_custodian_key=bytes(range(32)), evidence_root=tmp_path / "evidence", artifacts_root=tmp_path / "artifacts",
        temp_dir=tmp_path / "tmp", logs_dir=tmp_path / "logs", kms_backup_window_s=86400.0)
    yield p, pid, d, signing, tmp_path
    p.store.close()


def test_at_fr_dt_03_the_planes_artifact_and_evidence_stores_refuse_every_overwrite(dp):
    """Proves AT-FR-DT-03 on the stores the composed plane hands out (ControlPlane.compose_data_protection: the
    project's encrypted artifact store and evidence store under the plane's data-protection boundary): an artifact is
    stored under the SHA-256 digest of its content and a repeat of the same bytes is the same object; an overwrite of
    an artifact (the API, or an edit of its file on disk) is refused or never served; an evidence record is appended
    once: a different record under the same id is refused, and an UPDATE or DELETE of the store's rows is refused by
    the database itself, so the stored record is unchanged."""
    p, pid, d, signing, tmp = dp
    import hashlib
    arts = d.artifact_store(pid)
    content = b"def add(a, b):\n    return a + b\n"
    digest = arts.put(content, data_class="SOURCE_CODE")
    assert digest == "sha256:" + hashlib.sha256(content).hexdigest() and arts.get(digest) == content and \
        arts.put(content, data_class="SOURCE_CODE") == digest  # AT-FR-DT-03: POSITIVE artifact-content-addressed-write-once
    with pytest.raises(Conflict):  # AT-FR-DT-03: NEGATIVE artifact-overwrite-refused
        arts.overwrite(digest, b"def add(a, b):\n    return a - b\n")
    path = tmp / "artifacts" / pid / digest[7:9] / digest[7:]
    path.chmod(0o600)
    stored = path.read_bytes()
    # the stored bytes are ciphertext under a fresh nonce: the last byte is random, so a fixed replacement byte left
    # the file unchanged once in 256 runs (CI 51746430129); flipping a bit always changes it
    path.write_bytes(stored[:-1] + bytes([stored[-1] ^ 0x01]))
    assert path.read_bytes() != stored
    with pytest.raises((Conflict, SealRefused)):  # AT-FR-DT-03: NEGATIVE artifact-overwritten-on-disk-never-served
        arts.get(digest)
    verifier = EvidenceVerifier(TRUST, SignerKeyRegister.from_records(signing.public_keys()))
    ev = d.evidence_store(pid, verifier)
    prod = EvidenceProducer(signing)
    rec = evidence_record(project_id=pid)
    env = prod.produce(rec)
    eid = ev.append_evidence(env)
    assert ev.append_evidence(env) == eid                              # an identical repeat is a no-op
    other = evidence_record(project_id=pid, result={**rec["result"], "outcome": "FAIL", "details": "0/3"})
    with pytest.raises(Conflict):  # AT-FR-DT-03: NEGATIVE evidence-record-overwrite-refused
        ev.append_evidence(prod.produce(other))
    raw = sqlite3.connect(tmp / "evidence" / f"{pid}.sqlite", isolation_level=None)
    for sql in ("UPDATE evidence SET outcome = 'FAIL'", "DELETE FROM evidence"):
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):  # AT-FR-DT-03: NEGATIVE evidence-row-update-or-delete-refused
            raw.execute(sql)
    raw.close()
    assert ev.get(eid)["result"]["outcome"] == "PASS" and [r["id"] for r in ev.all_evidence()] == [eid]  # AT-FR-DT-03: POSITIVE evidence-record-unchanged-after-overwrite-attempts
    ev.close()


# ================================================================================================ AT-FR-RL-01
from tests.dev.policy_fixtures import AGENT  # noqa: E402
from tests.dev.test_dependency_proposal_composed import admissions, built, dep, propose  # noqa: E402,F401


def test_at_fr_rl_01_builder_dependency_proposals_are_admitted_or_denied_by_policy_on_the_composed_pipeline(built):
    """Proves AT-FR-RL-01 on the composed plane: a builder run's `dependency.add` proposals (its B2 proposals endpoint
    and run token, ControlPlane.proposal_pipeline with B's real PolicyEngine, the project's
    ControlPlane.dependency_controller deciding over registry facts it fetched itself from the approved test proxy).
    Denied, nothing admitted: a hallucinated (nonexistent) name and a typosquatted name (one edit from the popular
    `asmhdemo`, not published): DENY NONEXISTENT; an unapproved licence (AGPL under the COMMERCIAL_SAAS profile): DENY
    LICENCE_NOT_PERMITTED; a pinned version with a HIGH advisory: DENY VULNERABLE; an unpinned version (`2.*`):
    refused; a release published only as a source distribution (install-time code, no scoped approval): refused.
    A new legitimate package under the 30-day age threshold is ASK (a security approver's review is opened), not DENY.
    Transitive additions are checked: a direct dependency whose closure holds the vulnerable package is DENIED for
    that member, and one whose closure member is missing from the run's lock is refused. (The admitted clean closure
    on the same pipeline: tests/dev/test_dependency_proposal_composed.py, marked POSITIVE there.)"""
    p, impl, run, _, bearer, reg, ctl, b2 = built
    reg.add("asmhvuln", "1.0.0", vulns=[{"id": "PYSEC-9", "aliases": [], "severity": "HIGH", "fixed_in": ["1.0.1"]}])
    reg.add("asmhgpl", "1.0.0", licence="AGPL-3.0-only")
    reg.add("asmhsdist", "1.0.0")
    reg.projects["asmhsdist"]["1.0.0"]["file"]["packagetype"] = "sdist"       # no wheel: setup.py would run
    reg.add("asmhyoung", "0.1.0", uploaded=(p.clock.dt() - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    reg.add("asmhtop", "1.0.0", requires=["asmhvuln==1.0.0"])

    def refused(body):
        r = propose(p, b2, run, bearer, impl, body)
        return r.body["status"], str(r.body.get("errors"))

    # hallucinated and typosquatted names: the plane's controller denies them as nonexistent in the approved registry
    for name in ("asmh-made-up-helper", "asmhdemmo"):
        with pytest.raises(Exception, match=f"{name}:NONEXISTENT"):  # AT-FR-RL-01: NEGATIVE hallucinated-or-typosquatted-name-denied
            ctl.request([{"name": name, "version": "1.0.0"}], root=name, subject=AGENT)
        status, _ = refused({**dep(reg, "asmhdep", "2.0.0", direct=True), "name": name})
        assert status == "REJECTED"
    status, why = refused(dep(reg, "asmhgpl", "1.0.0", direct=True))
    assert status == "REJECTED" and "asmhgpl:LICENCE_NOT_PERMITTED" in why  # AT-FR-RL-01: NEGATIVE unapproved-licence-denied
    status, why = refused(dep(reg, "asmhvuln", "1.0.0", direct=True))
    assert status == "REJECTED" and "asmhvuln:VULNERABLE" in why  # AT-FR-RL-01: NEGATIVE vulnerable-version-denied
    status, why = refused({**dep(reg, "asmhdep", "2.0.0", direct=True), "version": "2.*"})
    assert status == "REJECTED" and "not one exact version" in why  # AT-FR-RL-01: NEGATIVE unpinned-version-denied
    status, why = refused(dep(reg, "asmhsdist", "1.0.0", direct=True))
    assert status == "REJECTED" and "install-time code" in why  # AT-FR-RL-01: NEGATIVE install-script-dependency-denied
    assert not admissions(p)
    # a young legitimate package: ASK (one security review opened), never DENY
    status, why = refused(dep(reg, "asmhyoung", "0.1.0", direct=True))
    (aid,) = re.findall(r"\(approval (apr_[0-9A-Z]+)\)", why)
    rec = p.cp.approvals.record(aid)
    assert status == "REJECTED" and "admission DENY" not in why and \
        (rec["kind"], rec["required_role"], rec["state"]) == ("ASK", "security_approver", "REQUESTED")  # AT-FR-RL-01: POSITIVE young-legitimate-package-is-ask-not-deny
    # transitive additions are checked: a closure member missing from the run's lock is refused; locked, the
    # vulnerable member denies the whole closure
    status, why = refused(dep(reg, "asmhtop", "1.0.0", direct=True))
    assert status == "REJECTED" and "'asmhvuln==1.0.0', which is not in the locked closure" in why  # AT-FR-RL-01: NEGATIVE unlocked-transitive-member-refused
    assert refused(dep(reg, "asmhvuln", "1.0.0", direct=False))[0] == "ACCEPTED"
    status, why = refused(dep(reg, "asmhtop", "1.0.0", direct=True))
    assert status == "REJECTED" and "asmhvuln:VULNERABLE" in why  # AT-FR-RL-01: NEGATIVE vulnerable-transitive-member-denied
    assert not admissions(p)
