"""The product of the path test (tests/dev/test_p36_path.py): one project that the scripted agents take from its request to a merged product on the
composed control plane, and then the real release path of that same project.

Real here: the control plane with its guards and machines, the signer zone and the build service (processes of their own), the pinned scanners, the
builds and the running environments (containers), the evidence store, the deployment verifier, the integration controller with its git host, the
approval service. STAND-INS, each named and none counted for an acceptance: the agents and the people are scripts (no model is called), the
data-admission profile of the later phases is phase 1's (the fixture `phase6_data`)."""
from __future__ import annotations

import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from asmh.core.api import AsmhError, InMemoryStateStore, new_id, record_digest, thaw
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust, ssh_register_entry, ssh_sign
from asmh.release import scanners
from asmh.release.build import BuildService
from asmh.release.build_service import BuildZone, workflow
from asmh.release.health import HealthRule
from asmh.release.statements import BUILD_IDENTITY, BuildRecords
from asmh.release.targets import ContainerTarget
from asmh.release.trust import signed_body
from asmh.sched.release_path import compose
from asmh.security.api import INTEGRATION_CONTROLLER, CallClient, LiveKeyRegister
from asmh.security.signer_deploy import LocalZone
from asmh.thread.api import ArtifactStore, EvidenceProducer, EvidenceStore
from tests.dev import release_world as W
from tests.dev import test_integration_flow as IF

VERIFIER = "asmh-verification-controller"
MERGER = {"id": INTEGRATION_CONTROLLER, "kind": "service"}
RULE = HealthRule(window_s=0.5, gap_s=60)
OWNER = IF.OWNER


class WallClock(IF.Clock):
    """The wall clock, plus what a test moves it forward by."""

    def __init__(self) -> None:
        self.ahead = timedelta()

    def dt(self) -> datetime:
        return datetime.now(timezone.utc) + self.ahead

    def ts(self) -> float:
        return self.dt().timestamp()

    def iso(self) -> str:
        return self.dt().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

    def advance(self, **kw: Any) -> None:
        self.ahead += timedelta(**kw)


def discovery(p: Any, _t: Any) -> list:
    """The scripted agent's discovery report with what phase 3 asks of one: scope, first version, feasibility."""
    r = IF._trial_discovery_report(p.prj)["report"]
    r |= {"scope": {"in": ["add two numbers over HTTP"], "out": ["user accounts"], "mvp": ["add two numbers over HTTP"]}, "assumptions": [],
          "open_questions": [], "feasibility": {"technical": "FEASIBLE", "research_needed": [], "notes": "one small service"}}
    return [("discovery_report.submit", "artifact", {"report": r})]


class PathWorld:
    def __init__(self, at: Path, *, policy_registry: Any):
        self.at, self.pid, self.clock, self.policy_registry = at, new_id("prj"), WallClock(), policy_registry
        self.signer = LocalZone(at / "signer", {BUILD_IDENTITY: [self.pid], VERIFIER: [self.pid]})
        self.build_zone: Any = None
        self.register = Path(self.signer.ready["key_register"])
        self.records = BuildRecords(W.TRUST, LiveKeyRegister(self.keys), require_project_keys=True)
        self.producer = EvidenceProducer(self.signer.client(VERIFIER))
        self.evidence = IF.ProjectEvidencePath(lambda pid: (self.producer, EvidenceStore(at / f"{pid}.sqlite", self.records, project_id=pid)))
        self.owner_key = at / "owner"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(self.owner_key)], check=True)
        self.owner = ssh_register_entry(self.owner_key.with_suffix(".pub").read_text().strip(), OWNER["id"], "OWNER_APPROVER", now="2026-12-01T00:00:00Z")
        self.p: Any = None
        self.record: Any = None
        self.path: Any = None

    def keys(self) -> list[dict]:
        doc = json.loads(self.register.read_text())
        return doc["keys"] if isinstance(doc, dict) else doc

    # ------------------------------------------------------------------------------------------------ until the merged product
    def product(self, **more: Any) -> Any:
        """The request, taken by the scripted agents to the merged and verified product."""
        more = {"script": {**IF.TRIAL_SCRIPT, "DISCOVERY": discovery}, "rounds": 400, "plane_kw": {"enabled_phase": 6}, **more}
        self.p, self.record, self.operator, self.agents = IF.trial(
            InMemoryStateStore(), evidence=self.evidence, work=self.at / "work", merges=True, policy_registry=self.policy_registry,
            project_id=self.pid, clock=self.clock, **more)
        return self.record

    # ------------------------------------------------------------------------------------------------ the release path
    def releases(self) -> Any:
        """The release path of the project, as a deployment composes it."""
        cp, repo = self.p.cp, self.p.product_repo
        about = {"address": self.signer.ready["address"], "server_name": self.signer.ready["server_name"],
                 "client_dir": self.signer.ready["clients"][BUILD_IDENTITY]}
        self.build_zone = BuildZone({"state": str(self.at / "build"), "builder_id": W.BUILDER_ID, "database": str(scanners.database_root()), "signer": about,
                                     "projects": {self.pid: {"repository": str(repo), "source": W.SOURCE_URI, "branch": "main"}}})
        self.artifacts = ArtifactStore(self.at / "artifacts")
        service = BuildService(CallClient(self.build_zone, timeout=900), store=self.artifacts, records=self.records, repository=repo)
        self.target = ContainerTarget(self.at / "target", self.pid, file=service.file)
        self.trusted()
        self.path = compose(cp, self.pid, build=service, records=self.records, envelope=self.artifacts.get, trust=W.TRUST,
                            owner=ReviewerTrust(ReviewerRegister([self.owner])), target=self.target, producer=self.producer, runtime=self.runtime, rule=RULE)
        return self.path

    def runtime(self, pid: str) -> tuple[int, Any]:
        pv = self.p.cp.products[pid]
        m = pv.registry(pid).active(pv.requirements(pid).digest)
        return m.version, thaw(m.manifest)

    def trusted(self) -> None:
        """The owner's signed statement of who builds the project's releases, from where and how."""
        trust = {"format": "asmh-project-trust/1", "project_id": self.pid, "version": 1, "trust_policy_digest": record_digest(W.TRUST),
                 "source_repository": W.SOURCE_URI, "release_branch": "main", "source_baseline": None,
                 "workflow": {"path": "asmh/release/workflows/product-build-v1.json", "digest": workflow()[1]},
                 "builders": [{"builder_id": W.BUILDER_ID, "signing_identity": BUILD_IDENTITY, "build_type": workflow()[0]["build_type"], "level": 2,
                               "qualification_digest": "sha256:" + "e" * 64}]}
        self.p.eng.put_record("project_trust", self.pid, {"record": trust, "signed_by": {"identity": OWNER["id"], "key_id": self.owner["key_id"]},
                                                          "signature": ssh_sign(self.owner_key, signed_body(trust))},
                              project_id=self.pid, actor=MERGER, idempotency_key="project-trust")

    def people(self) -> list[str]:
        """STAND-IN: the persons, by script. Each question is answered through the approval service by a principal of the directory."""
        done = []
        for a in self.p.conductor.open_approvals():
            kind, subject = a["kind"], a.get("subject") or {}
            if kind == "REVIEW" and subject.get("type") == "judged_review":
                IF.TrialSourceReviewer(self.p, self.operator).decide(a)
            elif kind in ("STAGING_DEPLOY", "RELEASE"):
                self.p.cp.approvals.grant(a["id"], dict(OWNER), a["binds_digest"])
            else:
                continue
            done.append(f"{kind} {subject.get('type')}")
        return done

    def turn(self) -> list[Any]:
        """One round of the plane after the merge: the release path, the outside work, the controller's verification, the people."""
        out: list[Any] = list(self.path.work())
        self.p.cp.dispatcher.drain()
        out += self.p.plane.workers()["system"](self.pid)
        self.p.cp.dispatcher.drain()
        return out + self.people()

    def until(self, reached: Any, *, turns: int = 40) -> list[Any]:
        said: list[Any] = []
        for _ in range(turns):
            said.append(self.turn())
            if reached():
                break
        return said

    def newest(self) -> Any:
        from asmh.core.api import ReadView
        with self.p.store.read() as u:
            return self.path.newest(ReadView(u))

    def close(self) -> None:
        for part in (self.build_zone, self.signer):
            try:
                if part is not None:
                    part.close()
            except AsmhError:
                pass
