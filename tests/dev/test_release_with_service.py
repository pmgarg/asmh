"""DEC28B-03 for phase 4, as one story: a product is built, verified and merged on the composed plane whose verification controller is a service of its own,
and its first release goes through every gate before staging on evidence that this service found and signed. There it waits, by name, until the service has a
way to staging. With that way (CR-0137: this second half counts for no acceptance before the owner's yes) the service sees the release on staging and
signs what it saw, makes the drills on a copy of its own, and the release goes to production. Every deployment goes through the deployer's program
(asmh/release/deploy_service.py), so the release path holds no container of its own.

Real: both services with their keys and ledgers (under this test's own user), the control plane, the build service, the scanners, the sandbox, the release
path. STAND-INS, each named and none counted for an acceptance: those of tests/dev/path_world.py (scripted agents and people, the data profile of the later
phases); a person's key signs what the service takes from a signature alone."""
from __future__ import annotations

import json
import os
import shlex
from datetime import datetime, timedelta, timezone
from functools import partial
from itertools import pairwise
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ReadView, new_id
from asmh.evals.reviewers import INDEPENDENT_VERIFIER
from asmh.ops.resilience import INTAKE, RECOVERY, RESTORE
from asmh.release.api import DATA_CHECKS, LEVEL5_CHECKS, DeployDesk, DeployDoor, StagingDesk, rehearsal_admitted
from asmh.release.statements import BUILD_IDENTITY, BuildRecords
from asmh.sched.release_path import GATE_WAIT, NO_STAGING_WAIT, compose
from asmh.sched.release_tree import manifest_of
from asmh.security import zones
from asmh.security.api import LiveKeyRegister, latest_statement, merge_chain
from asmh.security.signer_deploy import LocalZone
from asmh.verify import controller_reviews as reviews
from asmh.verify.qa_signers import REGISTER_FORMAT
from tests.dev import owner_signing, path_world
from tests.dev import release_world as W
from tests.dev import sign_in_words as SW
from tests.dev import signed_approvals as SA
from tests.dev import test_integration_flow as IF
from tests.dev import trust_v4
from tests.dev.k5_fixtures import synthetic_owner_key
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases
from tests.dev.owner_signing import owner_key
from tests.dev.methods_signed import OwnerSignsMethods
from tests.dev.path_world import PathWorld
from tests.dev.release_files import data_statement
from tests.dev.test_controller_service import PRJ
from tests.dev.test_ir_protected_composition import _a_person_signs, _both, _close, _owner_signs_tier_1, services  # noqa: F401 (fixture)
from tests.dev.test_p2_lane_b_composed import needs_grader

VERIFIER = owner_key("rita", INDEPENDENT_VERIFIER)               # who releases reviews nothing of it: the deployer refuses an approver whose signed review the service holds
BEFORE_STAGING = {"REQ-1", "REQ-2", "REQ-3", "FUN-1", "FUN-2", "FUN-3", "RGR-1", "ARC-1", "ARC-2", "ARC-3", "QLT-1", "QLT-2", "SEC-1", "SEC-2", "SUP-1", "SUP-2",
                  "APV-1", "APV-2"}


def _a_person_of_qa_signs(monkeypatch, plain=IF.dev_qa_register):
    """The synthetic QA person signs the manifest that the stand-in writes: the service runs a release under no manifest without a QA signature."""
    from asmh.verify.api import CONTROLLER, project_attestation_body, sign_attestation

    def signed(pv, pid):
        def register(manifest, req, **_kw):
            body = project_attestation_body(manifest, pv.qa_packet(pid), qa_identity=IF.QA_HUMAN["id"], key_id=IF.qa_register().entries[0]["key_id"],
                                            attested_at=pv.clock(), use="DEVELOPMENT")
            return pv.register_signed(pid, manifest, sign_attestation(body, IF._qa_key()[0]), registrar=CONTROLLER)
        return plain(SimpleNamespace(requirements=pv.requirements, manifest_ready=pv.manifest_ready, registry=lambda pid: SimpleNamespace(
            active=pv.registry(pid).active, attest_obligations=lambda *a: None, register=register)), pid)
    monkeypatch.setattr(IF, "dev_qa_register", signed)


class ServiceWorld(PathWorld):
    def __init__(self, at, running, **kw):
        super().__init__(at, on_github=False, **kw)
        self.pid, self.running = PRJ, running
        self.signer.close()
        self.signer = LocalZone(at / "build-signer", {BUILD_IDENTITY: [PRJ]})
        self.register = Path(self.signer.ready["key_register"])
        self.records = BuildRecords(W.TRUST, LiveKeyRegister(self.keys), require_project_keys=True)
        self.service_register, running.controller.key_register = Path(running.controller.key_register), self.register
        running.controller.qa_signers = at / "qa-signers.json"
        running.controller.qa_signers.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": IF.qa_register().entries}))
        self.zone, self.service_zone = _both(policy=self.policy_registry.active()[0].ref()["digest"])
        self.evidence = IF.Evidence(self.service_zone.producer, self.zone.verifier, at)

    def keys(self):
        """The plane reads both registers; a deployment has one signer and one register for the build service and the verification service."""
        doc = json.loads(self.service_register.read_text())
        return [*super().keys(), *(doc["keys"] if isinstance(doc, dict) else doc)]

    def product(self, monkeypatch):
        self.signed, self.answered = _owner_signs_tier_1(monkeypatch, IF, self.at / "owner-inbox"), []
        _a_person_of_qa_signs(monkeypatch)
        monkeypatch.setattr(owner_signing, "signed_source_review", partial(owner_signing.signed_source_review, key=VERIFIER))
        _a_person_signs(monkeypatch, IF, self.at / "approvals", self.answered)
        review = SA.owner_signs(monkeypatch, self.at / "requirement-review")
        for who in review.principals.values():                             # as the attended port names them: the same person signs how each criterion is verified
            who["roles"] = sorted({*who["roles"], "reviewer"})
        return super().product(verification_service=self.service_zone.service, requirement_review=review, human=lambda op: OwnerSignsMethods(op, self.at / "methods"))

    def releases(self):
        """As a deployment composes it whose root file names the deployer: the release path gets the way to it in the place of the target."""
        def composed(cp, pid, *, target, **parts):
            self.deployer = DeployDesk(target, self.running.path.parent / "dd.sock", plane_uid=os.geteuid(), records=self.records, clock=self.clock.ts,
                                       deployment=lambda: zones.deployment(self.running.path))        # the plane of this world is ahead of the wall clock
            return compose(cp, pid, target={"socket": str(self.deployer.path), "uid": os.geteuid()}, **parts)
        with pytest.MonkeyPatch.context() as m:
            m.setattr(path_world, "compose", composed)
            return super().releases()

    def people(self):
        """The owner signs each deployment with the command that questions.json shows (CR-0137); the other questions are answered as in every path test."""
        ops, done = self.p.cp.owner_operations, []
        for asked in self.path.permits.needs():
            words = shlex.split(asked["sign"])
            target, now = dict(w.split("=", 1) for flag, w in pairwise(words) if flag == "--target"), datetime.now(timezone.utc)
            inbox = ops.dir / PRJ
            inbox.mkdir(parents=True, exist_ok=True)
            (inbox / f"{asked['approval']}.json").write_text(json.dumps(SA.signed_operation({
                "capability": "RELEASE_APPROVAL", "operation": "approve", "projects": [PRJ], "decision_ref": "CR-0137", "nonce": new_id("evt"), "target": {**target, "reason": "I looked at it"},
                "granted_at": now.isoformat(), "expires_at": (now + timedelta(hours=20)).isoformat()})))      # the plane of this world is ahead of the wall clock
            (line,) = ops.step(PRJ)
            assert "applied" in line, line
            done.append(f"signed for {asked['environment']}")
        for a in self.p.conductor.open_approvals():              # that the release needs no sign-in counts with a person's signature alone (CR-0132)
            if (a.get("subject") or {}).get("type") == "sign_in_review":
                SW.person_answers(self.p.cp, self.at / "approvals", a, key=VERIFIER)
        self.yeses = [*getattr(self, "yeses", []), *done]
        return [*done, *super().people()]

    def close(self):
        if hasattr(self, "deployer"):
            self.deployer.close()
        super().close()
        if hasattr(self, "target"):
            self.target.remove()                         # Docker has networks for some thirty environments: what stays here is missing in later runs
        self.evidence.close()
        _close(self.zone, self.service_zone)


@pytest.fixture
def trust_4(monkeypatch):
    """STAND-IN: the proposed version 4 of the trust policy (CR-0131), before any service starts; the owner's source address is that of this product."""
    monkeypatch.setattr(W, "TRUST", trust_v4.in_force(monkeypatch))
    monkeypatch.setattr(W, "SOURCE_URI", "https://git.example.test/acme/asmh-product")


@pytest.fixture
def world(tmp_path, monkeypatch, trust_4, services, phase4_registry, phase6_data):  # noqa: F811
    doc = json.loads(services.path.read_text())
    w = ServiceWorld(tmp_path / "world", services, policy_registry=phase4_registry)
    for who in ("owners", "reviewers"):
        doc["controller"][who].append(w.owner)
    doc["controller"]["reviewers"].append(VERIFIER[0])
    services.path.write_text(json.dumps(doc))
    yield w
    w.close()


def _knows_who_admitted_the_data(services, statement, register):  # noqa: F811
    """In an installation the setup and the plane read one governance register. Here the plane's owner has a key of its own: the one that signed is put into root's file."""
    doc = json.loads(services.path.read_text())
    (signer,) = [e for e in register if e["key_id"] == statement["body"]["attested_by"]["key_id"]]
    for whose in ("owners", "reviewers"):
        if signer["key_id"] not in {e["key_id"] for e in doc["controller"][whose]}:
            doc["controller"][whose].append(dict(signer))
    services.path.write_text(json.dumps(doc))
    return rehearsal_admitted(statement, reviews.trust(services.controller), project_id=PRJ)


@needs_grader
def test_the_service_takes_the_data_statement_of_the_planes_owner(services, monkeypatch):  # noqa: F811
    """The statement and the register as the plane of the long test makes them (k5_fixtures.admit_synthetic), at the services of the long test."""
    use_phase1_data_profile_for_later_phases(monkeypatch)
    (entry, credential), other = synthetic_owner_key(IF.OWNER["id"]), synthetic_owner_key("olivia-owner")[0]          # that person has another key in root's file
    signed = data_statement(PRJ, key=(entry, credential, None))
    with pytest.raises(PolicyDenied, match="not registered"):
        rehearsal_admitted(signed, reviews.trust(services.controller), project_id=PRJ)
    assert "SYNTHETIC_FIXTURE" in _knows_who_admitted_the_data(services, signed, [other, entry])


@needs_grader
def test_the_owner_of_the_long_test_signs_everything_with_one_key(world, services):  # noqa: F811
    """Root's file already names the key that signs the owner's trust record. The data statement of the same person has to come from that key."""
    entry, credential = synthetic_owner_key(IF.OWNER["id"])
    before = services.path.read_text()
    assert "SYNTHETIC_FIXTURE" in _knows_who_admitted_the_data(services, data_statement(PRJ, key=(entry, credential, None)), [entry])
    assert json.loads(services.path.read_text()) == json.loads(before)


def _every_merge_is_signed(w, services, commit):  # noqa: F811
    """CR-0131: the chain that the release went out on is this service's own, from the owner's baseline to the released commit, one for each merge of the log."""
    with w.p.store.read() as u:
        merged = [p.data["new"] for p in u.projections.list("record:source_provenance")]
        trust = u.projections.get("record:project_trust", PRJ).data["record"]
        kept = [p.data["envelope"] for p in u.projections.list("record:source_statement")]
    chain = merge_chain(kept, w.records, project_id=PRJ, branch="main", repository=W.SOURCE_URI, commit=commit, baseline=trust["source_baseline"])
    assert sorted(r["verified"]["commit"] for r in chain) == sorted(merged) and [e["record"] for e in services.controller.entries(PRJ) if e["kind"] == "SOURCE"] == chain
    asked = "tst_" + "0" * 32
    newest = latest_statement(w.path.gates._ports(PRJ)["publisher"].latest_merge("main", chain[-1]["observed"]["repository"], asked), w.records, project_id=PRJ,
                              branch="main", repository=W.SOURCE_URI, operation=asked, now=datetime.now(timezone.utc))
    assert newest["commit"] == commit


@needs_grader
def test_a_release_goes_to_production_on_nothing_but_what_the_service_signed(world, services, monkeypatch):  # noqa: F811
    w, refused, asked = world, [], DeployDoor.apply

    def told(door, environment, revision):                       # the plane's own record of a failed intent names only the kind of error
        try:
            return asked(door, environment, revision)
        except Exception as e:
            refused.append(f"{type(e).__name__}: {e}")
            raise
    monkeypatch.setattr(DeployDoor, "apply", told)
    w.product(monkeypatch)
    assert w.record.outcome == "DONE", (w.record.pending_human, w.record.blockers, w.record.errors[-5:])
    w.releases()
    w.declared()

    def waits():
        return w.p.cp.waits.escalated(PRJ, NO_STAGING_WAIT)
    said = w.until(lambda: bool(waits()), turns=12)
    rel = w.newest()
    look = SimpleNamespace(state=rel.state, gates={g["gate"]: g["state"] for g in rel.data.get("gates") or ()}, open=w.path.gates.open_items(rel.entity_id), last=said[-1])
    assert waits() and rel.state == "PRE_STAGING_CHECKS", look
    assert "signature" not in w.path.pipeline.waiting(rel.entity_id) and not w.p.cp.waits.escalated(PRJ, GATE_WAIT), w.path.pipeline.waiting(rel.entity_id)

    def signed_items():
        """{gate item or check of staging: its records}; each is in the service's own ledger, so the plane signed none."""
        items, ledger = {}, {e["evidence"] for e in services.controller.entries(PRJ) if e["kind"] == "EVIDENCE"}
        for r in w.evidence.store(PRJ).all_evidence():
            if r["subject"]["source_commit"] == rel.data["source_commit"] and ("gate_item" in r["subject"] or r["scope"] == "STAGING_LEVEL5"):
                items.setdefault((r["subject"].get("gate_item") or {}).get("item") or r.get("obligation_id") or r["test_suite"]["suite_id"].removeprefix("asmh-staging/"), []).append(r)
        assert {r["id"] for rows in items.values() for r in rows} <= ledger
        return items
    items = signed_items()
    assert BEFORE_STAGING <= set(items) and {i: items[i][-1]["result"]["outcome"] for i in BEFORE_STAGING} == dict.fromkeys(BEFORE_STAGING, "PASS"), look

    desk = StagingDesk(w.target, services.path.parent / "d.sock", controller_uid=os.geteuid())       # what root's file and the deployer's helper add (CR-0137)
    try:
        doc = json.loads(services.path.read_text())
        doc["controller"]["staging"] = {PRJ: {"socket": str(desk.path), "uid": os.geteuid()}}
        services.path.write_text(json.dumps(doc))
        _knows_who_admitted_the_data(services, w.path._statement(), w.p.cp.reviewer_trust.register.entries)           # refused here and not minutes later

        def state():
            assert (now := w.newest()).entity_id == rel.entity_id
            return now.state
        with w.p.store.read() as u:
            due = {*LEVEL5_CHECKS, "OPS-1", "OPS-2", "APV-3", RESTORE, RECOVERY, INTAKE, "OPS-3"} | (set() if manifest_of(ReadView(u), rel.entity_id)["changes_data"] is False else {*DATA_CHECKS, "DAT-1"})
        said = w.until(lambda: state() in ("DEPLOYED", "ROLLED_BACK", "FAILED"), turns=30)
        items = signed_items()
        outcomes = {i: items[i][-1]["result"] for i in due if i in items}
        assert {i: r["outcome"] for i, r in outcomes.items()} == dict.fromkeys(due, "PASS"), (outcomes, state(), said[-1], refused)
        assert isinstance(w.path.target, DeployDoor) and state() == "DEPLOYED" and not waits(), said[-1]
        assert set(w.yeses) == {"signed for STAGING", "signed for PRODUCTION"}                                          # and the deployer read both signatures itself
        _every_merge_is_signed(w, services, rel.data["source_commit"])
        assert [(r.release_id, r.percent) for r in w.target.running("PRODUCTION")] == [(rel.entity_id, 100)]
        assert not list((w.target.root / "staging" / "backups").glob("of-production*"))                                 # the copy is gone after the checks
    finally:
        desk.close()
