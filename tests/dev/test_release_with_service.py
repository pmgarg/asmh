"""DEC28B-03 for phase 4, as one story: a product is built, verified and merged on the composed plane whose verification controller is a service of its own,
and its first release goes through every gate before staging on evidence that this service found and signed. There it waits, by name, until the service has a
way to staging. With that way (CR-0137, PROPOSED: this second half counts for no acceptance before the owner's yes) the service sees the release on staging and
signs what it saw; the release then waits for the drills, which the service does not make yet.

Real: both services with their keys and ledgers (under this test's own user), the control plane, the build service, the scanners, the sandbox, the release
path. STAND-INS, each named and none counted for an acceptance: those of tests/dev/path_world.py (scripted agents and people, the data profile of the later
phases); a person's key signs what the service takes from a signature alone."""
from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import ReadView
from asmh.release.api import DATA_CHECKS, LEVEL5_CHECKS, StagingDesk
from asmh.release.statements import BUILD_IDENTITY, BuildRecords
from asmh.sched.release_path import GATE_WAIT, NO_STAGING_WAIT
from asmh.sched.release_tree import manifest_of
from asmh.security.api import LiveKeyRegister
from asmh.security.signer_deploy import LocalZone
from asmh.verify.qa_signers import REGISTER_FORMAT
from tests.dev import release_world as W
from tests.dev import signed_approvals as SA
from tests.dev import test_integration_flow as IF
from tests.dev.path_world import PathWorld
from tests.dev.test_controller_service import PRJ
from tests.dev.test_ir_protected_composition import _a_person_signs, _both, _close, _owner_signs_tier_1, services  # noqa: F401 (fixture)
from tests.dev.test_p2_lane_b_composed import needs_grader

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
        _a_person_signs(monkeypatch, IF, self.at / "approvals", self.answered)
        return super().product(verification_service=self.service_zone.service, requirement_review=SA.owner_signs(monkeypatch, self.at / "requirement-review"))

    def close(self):
        super().close()
        self.evidence.close()
        _close(self.zone, self.service_zone)


@pytest.fixture
def world(tmp_path, services, phase4_registry, phase6_data, monkeypatch):  # noqa: F811
    doc = json.loads(services.path.read_text())
    w = ServiceWorld(tmp_path / "world", services, policy_registry=phase4_registry)
    for who in ("owners", "reviewers"):
        doc["controller"][who].append(w.owner)
    services.path.write_text(json.dumps(doc))
    yield w
    w.close()


@needs_grader
def test_a_release_passes_every_gate_on_what_the_service_signed_and_waits_for_the_drills(world, services, monkeypatch):  # noqa: F811
    w = world
    w.product(monkeypatch)
    assert w.record.outcome == "DONE", (w.record.blockers, w.record.errors[-5:])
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
                items.setdefault((r["subject"].get("gate_item") or {}).get("item") or r["test_suite"]["suite_id"].removeprefix("asmh-staging/"), []).append(r)
        assert {r["id"] for rows in items.values() for r in rows} <= ledger
        return items
    items = signed_items()
    assert BEFORE_STAGING <= set(items) and {i: items[i][-1]["result"]["outcome"] for i in BEFORE_STAGING} == dict.fromkeys(BEFORE_STAGING, "PASS"), look

    desk = StagingDesk(w.target, services.path.parent / "d.sock", controller_uid=os.geteuid())       # what root's file and the deployer's helper add (CR-0137)
    try:
        doc = json.loads(services.path.read_text())
        doc["controller"]["staging"] = {PRJ: {"socket": str(desk.path), "uid": os.geteuid()}}
        services.path.write_text(json.dumps(doc))

        def state():
            assert (now := w.newest()).entity_id == rel.entity_id
            return now.state
        with w.p.store.read() as u:
            due = {*LEVEL5_CHECKS, "OPS-1", "OPS-2", "APV-3"} | (set() if manifest_of(ReadView(u), rel.entity_id)["changes_data"] is False else {*DATA_CHECKS, "DAT-1"})
        w.until(lambda: state() == "STAGING_VERIFIED" and due <= set(signed_items()), turns=15)
        said, items = w.until(lambda: True), signed_items()                    # and one round more
        outcomes = {i: items[i][-1]["result"] for i in due if i in items}
        assert {i: r["outcome"] for i, r in outcomes.items()} == dict.fromkeys(due, "PASS"), (outcomes, state(), said[-1])
        assert state() == "STAGING_VERIFIED" and not waits() and "OPS-3" not in items, said[-1]
        assert [s["reason"] for s in said[-1] if isinstance(s, dict) and s.get("action") == "DRILLS"] == ["OPEN: the verification service makes no drills yet (FR-OP-06), "
                                                                                                          "and the control plane may not sign them in its place"], said[-1]
        assert not list((w.target.root / "staging" / "backups").glob("of-production*"))                                 # the copy is gone after the checks
        assert w.target.running("PRODUCTION") == ()
    finally:
        desk.close()
