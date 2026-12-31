"""A whole release run for the pipeline tests: real builds, signatures, evidence store, verifier, target, health readings, executor, reconciler,
and the release machine of the control plane (asmh.sched.release_machine) with its guards, intents and rollback target. STAND-INS, named here
because they count for no acceptance: the release decision about the merged tree (`tree_problems`), the seven gates about the source, OPS-3 and APV-3
(`_gates`: signed evidence, no gate rule; SUPPLY_CHAIN, DATA and OPERATIONS are evaluated by the real gate service on real evidence), the people who approve (`approve`), operations (`Operations`), the attack
on the running product unless a test asks for it (`attacked`), behind the deployer's service the verification service's answer which evidence stands (`_standing`; the person's
signature there is real), what the plane fetched for the project (`known`: the one package, and no copy of it) and the product validation session (`validated`)."""
from __future__ import annotations

import json
import os
import subprocess
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from asmh.core.api import InMemoryStateStore, TransitionEngine, k2, new_id, projection, record_digest
from asmh.core.intents import Reconciler, SideEffectExecutor, intent_guards
from asmh.core.outbox import OutboxDispatcher
from asmh.core.transitions import ReadView
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust, ssh_register_entry, ssh_sign
from asmh.gates.api import ApplicabilityContext, GateInputs, GateService, StoreEvidence, binds_digest, core_catalogue
from asmh.release import deploy_verifier as V
from asmh.release.build_service import workflow
from asmh.release.code_scan import Scan
from asmh.release.gate_evidence import ReleaseGateEvidence, ReleaseJudge, gate_suites
from asmh.release.guards import release_guards
from asmh.release.health import HealthRule, HealthWatch
from asmh.release.model import manifest_digest, manifest_record, tree_digest
from asmh.release.pipeline import ReleasePipeline
from asmh.release.staging import VERIFIER, StagingChecks, StagingController, level5_suites, staging_environment
from asmh.release.targets import ContainerTarget, release_adapters
from asmh.release.trust import signed_body
from asmh.release.api import DeployDoor
from asmh.release.deploy_service import DeployDesk
from asmh.sched.release_gates import ReleaseGates
from asmh.sched.release_machine import ReleaseMachine
from asmh.sched.release_path import ReleasePath
from asmh.sched.release_permits import ReleasePermits
from asmh.sched.release_tree import serving_release
from asmh.security.api import INTEGRATION_CONTROLLER, SourceProvenanceLog
from asmh.thread.api import CurrentVersions, EvidenceProducer, EvidenceStore, evidence_status
from tests.dev import deploy_orders
from tests.dev import release_world as W
from tests.dev.owner_signing import signed_operation

K2 = k2()
MERGER = {"id": INTEGRATION_CONTROLLER, "kind": "service"}
BUNDLE = {"version": "1", "digest": "sha256:" + "7" * 64}
GATE_SUITE, GATE_ENV = "sha256:" + "8" * 64, "sha256:" + "5" * 64
RULE = HealthRule(window_s=0.5, gap_s=60)
DEPENDENCIES = json.loads((Path(__file__).parents[2] / "governance/policies/asmh-dependency-admission-v4.json").read_text())
REQUIREMENT, RUN = "req_01J00000000000000000000001", "run_01J00000000000000000000001"


class Operations:
    """STAND-IN of asmh.ops: the open incidents a test names."""

    def __init__(self):
        self.incidents = []

    def open_incidents(self, view, project_id):
        return self.incidents

    def had_health_incident(self, view, release_id):
        return any(i.release_id == release_id for i in self.incidents)


def rid_in(validated, ctx):
    return ctx.entity.entity_id in validated, "no product validation session"


def stamp(at: datetime | None = None) -> str:
    return (at or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class Run:
    def __init__(self, at: Path, zones: W.Zones, *, attacked: bool = False, deployer: Path | None = None):
        """`deployer`: a short folder for the deployer's socket. Then the release machine deploys through the deployer's service (CR-0137), with the real order."""
        self.zones, self.product = zones, zones.product
        self.owner_key = at / "owner"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(self.owner_key)], check=True)
        entry = ssh_register_entry(self.owner_key.with_suffix(".pub").read_text().strip(), "owner-1", "OWNER_APPROVER", now="2026-12-01T00:00:00Z")
        self.owner_entry, self.key_id = entry, entry["key_id"]
        self.tree_problems: list[str] = []
        self.operations = Operations()
        self.validated: list[str] = []
        self.known = {"compared": 1, "works": record_digest({"greeting 1.0.0": "MIT"}), "found": []}
        self.now = lambda: datetime.now(timezone.utc)
        self.reviewed: list[str] = []                               # whose signed reviews the verification service holds
        self.signs, self.withheld = deployer is not None, set()     # `withheld`: the kinds of approval that are given in the control plane only, without a signature
        self.evidence = EvidenceStore(at / "evidence.sqlite", zones.records, project_id=W.PROJECT)
        self.producer = EvidenceProducer(zones.signer.client(VERIFIER))
        self.target = ContainerTarget(at / "target", W.PROJECT, file=zones.service.file)
        self.way: Any = self.target
        if deployer is not None:
            self.root_file = deploy_orders.owners()
            self.desk = DeployDesk(self.target, deployer / "s", plane_uid=os.geteuid(), records=zones.records, deployment=lambda: self.root_file)
            self.way = DeployDoor(W.PROJECT, {"socket": str(deployer / "s"), "uid": os.geteuid()}, file=zones.service.file,
                                  provenance=lambda digest: ReleasePath._provenance(self._plane(), digest), order=lambda e, r, operation: ReleasePath._order(self._plane(), e, r, operation))
        self.gate_evidence: dict[tuple[str, str], str] = {}
        owner = ReviewerTrust(ReviewerRegister([entry]))
        self.store = InMemoryStateStore()
        self.verifier = V.DeploymentVerifier(policy=W.TRUST, owner=owner, records=zones.records,
                                             envelope=lambda ref: json.loads(zones.store.get(ref)), gates=self._gates,
                                             evidence=lambda pid: self.evidence, current=self.current, clock=lambda: self.now())
        cp = SimpleNamespace(_gates={W.PROJECT: SimpleNamespace(
            catalogue=SimpleNamespace(gates={g: {"stage": "PRE_STAGING" if where == "STAGING" else where} for g, where in V.STAGE_OF_GATE.items()}),
            evaluate=self._gate)}, _approval_ok=self._approved, approval_guards=SimpleNamespace(grant_of=self._grant),
            policy_engine=SimpleNamespace(registry=SimpleNamespace(active=lambda: (SimpleNamespace(ref=lambda: BUNDLE), None))), operations=self.operations, _integration={},
            _project_decision_part=lambda view, project_id: None, directory=None)
        self.machine = ReleaseMachine(cp)
        cp.release_machine, cp.owner_operations = self.machine, SimpleNamespace(trust_of=lambda: ReviewerTrust(ReviewerRegister(self.root_file["controller"]["owners"])), now=self.now)
        self.permits = ReleasePermits(cp, W.PROJECT)
        self.machine.unsigned = self.permits.missing if self.signs else None
        self.machine.tree = SimpleNamespace(problems=lambda view, rid, stage, tree_only=False: list(self.tree_problems))
        mine = release_guards(verifier=self.verifier, evidence_of=lambda pid: self.evidence, current_of=self.current, rule=RULE, clock=lambda: self.now())
        said = {n: (lambda ctx: rid_in(self.validated, ctx)) for n in ("product_validation_pass", "product_evidence_current")}
        self.machine.path, self.machine.verifier = {**mine, **said}, self.verifier
        names = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
        intents = intent_guards(clock=lambda: 1e12, release_digest=self.machine.params_digest)
        self.engine = TransitionEngine(self.store, enabled_phase=6, effects={
            **{e: (lambda ctx: None) for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"}, **self.machine.effects()},
            guards={**{n: (lambda ctx: True) for n in names - set(self.machine.guards())}, **intents, **self.machine.guards(),
                    "intent_authorization_current": self.machine.claim, "approval_current": lambda ctx: self._approved(ctx, ctx.arg)})
        self.engine.state_recorders.update(self.machine.recorders())
        self.watch = HealthWatch(self.engine, self.way, rule=RULE)
        controller = StagingController(self.target, producer=self.producer, policy_bundle=BUNDLE, clock=stamp, admitted=lambda: "test data for this test",
                                       design=lambda: W.design("build.sh", "install.sh"))
        self.adapters = release_adapters(self.engine, self.way, self.verifier, self.watch)
        self.gates = GateService(self.engine, core_catalogue(), W.PROJECT, inputs=self._inputs, evidence=StoreEvidence(self.evidence, evidence_status),
                                 current_binds=lambda view, subject: None, clock=lambda: self.now())
        judge = ReleaseJudge(producer=self.producer, owner=owner, records=zones.records, policy=W.TRUST, dependency_policy=DEPENDENCIES,
                             profile="COMMERCIAL_SAAS", environment=lambda: GATE_ENV, policy_bundle=BUNDLE, clock=lambda: self.now(),
                             **({} if attacked else {"attack": lambda *a, **k: Scan(tools={"zap": "stand-in"})}))
        judged = ReleaseGateEvidence(self.engine, judge=judge, envelope=lambda ref: json.loads(zones.store.get(ref)), file=zones.service.file,
                                     evidence=lambda pid: self.evidence, admitted=lambda m: [w[0] for w in self.product.wheels.values()], copied=lambda tree: self.known,
                                     current=self.current,
                                     adversarial=lambda m: {"outcome": "PASS", "said": "stand-in: no verification runs here", "risky": [], "signed_in": [], "of": {}})
        self.pipeline = ReleasePipeline(
            self.engine, gate_evidence=judged, build=zones.service, runtime_manifest=lambda c: (1, W.MANIFEST), verifier=self.verifier, watch=self.watch,
            staging=StagingChecks(self.engine, controller=controller.run, file=zones.service.file, evidence=lambda pid: self.evidence, serving=self.serving),
            validate_staging=self.validated.append, evidence=lambda pid: self.evidence, current=self.current, copied=lambda tree: self.known,
            clock=lambda: self.now())
        self.outbox = OutboxDispatcher(self.store, clock=lambda: 1e12, enabled_phase=6)
        self.executor = SideEffectExecutor(self.engine, self.adapters)
        self.reconciler = Reconciler(self.engine, self.adapters, clock=lambda: 1e12)
        self.outbox.register("intent.execute", "C02.side_effect_executor", self.executor.handle)
        self.outbox.register("reconciler.enqueue", "C02.reconciler", self.reconciler.handle)
        self.last, self.commits = None, 0
        trust = {"format": "asmh-project-trust/1", "project_id": W.PROJECT, "version": 1, "trust_policy_digest": record_digest(W.TRUST),
                 "source_repository": W.SOURCE_URI, "release_branch": "main", "source_baseline": None,
                 "workflow": {"path": "asmh/release/workflows/product-build-v1.json", "digest": workflow()[1]},
                 "builders": [{"builder_id": W.BUILDER_ID, "signing_identity": "asmh-build-service", "build_type": workflow()[0]["build_type"], "level": 2,
                               "qualification_digest": "sha256:" + "e" * 64}]}
        self.engine.put_record("project_trust", W.PROJECT, {"record": trust, "signed_by": {"identity": "owner-1", "key_id": self.key_id},
                                                            "signature": ssh_sign(self.owner_key, signed_body(trust))},
                               project_id=W.PROJECT, actor=MERGER, idempotency_key="t")

    # ------------------------------------------------------------------------------------------------ what a test does
    def merged(self, version: str) -> str:
        """A commit on the release branch, with the record the integration controller writes of it; the release made of it."""
        commit = self.product.commit(version)
        tree = W.git(self.product.work, "rev-parse", f"{commit}^{{tree}}")
        SourceProvenanceLog(self.engine, controller_id=MERGER["id"]).record(
            project_id=W.PROJECT, repo="shop", branch="main", old=self.last, new=commit, tree=tree, parents=[self.last] if self.last else [],
            merge_request="mr", intent_id="int", gate_evidence=["evd"], actor=MERGER, at=stamp())
        self.last, self.commits = commit, self.commits + 1
        with self.store.transaction() as u:
            if u.projections.get("execution_run", RUN) is None:
                u.projections.put(projection("execution_run", RUN, "COMPLETED", 1, {"project_id": W.PROJECT, "task_id": "tsk_1"}), expected_version=0)
                u.projections.put(projection("record:merge_request", "mr", "ACTIVE", 1, {
                    "project_id": W.PROJECT, "intent": "int_1", "task": "tsk_1", "requested_commit": commit}), expected_version=0)
            if u.projections.get("requirement", REQUIREMENT) is None:
                u.projections.put(projection("requirement", REQUIREMENT, "APPROVED", 1, {"project_id": W.PROJECT, "version": 1}), expected_version=0)
        composition = replace(self.product.composition(commit, self.commits), requirement_versions=({"id": REQUIREMENT, "version": 1},))
        return self.pipeline.create(composition, name=f"shop {version}")

    def approve(self, kind: str, rid: str, **changes) -> None:
        """STAND-IN for the person and the approval service."""
        with self.store.transaction() as u:
            view = ReadView(u)
            m, current = manifest_record(view, rid), self.current(view, rid)
            ids = [e for g, x in self._gates(view, rid).items() if kind == "RELEASE" or V.STAGE_OF_GATE[g] == "STAGING" for e in x.evidence_ids]
            ids += list(V.level5_records(self.evidence, current, m)[1]) if kind == "RELEASE" else []
            a = {"kind": kind, "project_id": W.PROJECT, "subject": {"type": "release", "id": rid}, "approver": {"id": "olivia", "kind": "human"},
                 "expires_at": stamp(datetime.now(timezone.utc) + timedelta(days=1)),
                 "binds": {"requirement_versions": [{"id": REQUIREMENT, "version": 1}], "artifact_digests": [m["artifacts"][0]["digest"], manifest_digest(view, rid)], "evidence_ids": ids}}
            a.update(changes)
            a["binds_digest"] = binds_digest(a["binds"])
            given = projection("approval", new_id("apr"), "GRANTED", 1, a)
            u.projections.put(given, expected_version=0)
            if self.signs and kind not in self.withheld:
                self.person_signs(u, given)

    def person_signs(self, u: Any, given: Any, **over: str) -> None:
        """The owner signs what the control plane shows (ReleasePermits.target), and the operation is in the log as the inbox writes it."""
        target, now = {**self.permits.target(ReadView(u), given), "reason": "for a test", **over}, self.now()
        signed = signed_operation({"capability": "RELEASE_APPROVAL", "operation": "approve", "projects": [W.PROJECT], "decision_ref": "test", "nonce": new_id("evt"), "target": target,
                                   "granted_at": stamp(now - timedelta(minutes=1)), "expires_at": stamp(now + timedelta(hours=1))})
        u.projections.put(projection("record:owner_operation", new_id("evt"), "ACTIVE", 1, {
            "project_id": W.PROJECT, "capability": "RELEASE_APPROVAL", "operation": "approve", "target": target, "envelope": signed, "at": stamp(now)}), expected_version=0)

    def work(self) -> None:
        self.outbox.drain()

    def go(self, rid: str) -> str:
        """Steps and does the outside work until neither changes anything; the approvals are given as soon as they are asked for."""
        while True:
            before = self.state(rid)
            state = self.pipeline.run(rid)
            self.work()
            if state == "PRE_STAGING_CHECKS" and "approval" in (self.pipeline.waiting(rid) or ""):
                self.approve("STAGING_DEPLOY", rid)
            elif state == "READY_FOR_PRODUCTION_APPROVAL":
                self.approve("RELEASE", rid)
            elif state in ("CANARY", "PROMOTING") and "observation window" in (self.pipeline.waiting(rid) or ""):
                __import__("time").sleep(0.3)
            elif self.state(rid) == before == state:
                again = self.pipeline.step(rid)
                if again == state:
                    return state

    def state(self, rid: str) -> str:
        with self.store.read() as u:
            return u.projections.get("release", rid).state

    def intents(self, rid: str) -> list[tuple[str, str]]:
        with self.store.read() as u:
            mine = [p for p in u.projections.list("side_effect_intent") if p.data["params"]["release_id"] == rid]
            return [(p.data["kind"], p.state) for p in sorted(mine, key=lambda p: p.entity_id)]

    def serving(self, view, project_id):
        return serving_release(view, project_id)

    # ------------------------------------------------------------------------------------------------ stand-ins
    def _gate(self, rid, gate):
        with self.store.read() as u:
            return self._gates(ReadView(u), rid)[gate]

    def _grant(self, view, kind, subject):
        return next((p for p in view.projections("approval") if p.data["kind"] == kind and p.data["subject"]["id"] == subject[1] and p.state == "GRANTED"), None)

    def _approved(self, ctx, kind):
        return self._grant(ctx.view, kind, ("release", ctx.entity.entity_id)) is not None, f"no {kind} approval"

    def _inputs(self, rid):
        with self.store.read() as u:
            view = ReadView(u)
            m, state = manifest_record(view, rid), view.projection("release", rid).state
            return GateInputs(state, ApplicabilityContext("MEDIUM", {"CODE", "DATA"} if m["changes_data"] else {"CODE"}, deploy_targets={"production"}),
                              self.current(view, rid), required_artifacts=(tree_digest(m["source_tree"]),))

    def _gates(self, view, rid):
        m, out = manifest_record(view, rid), {}
        for g in V.STAGE_OF_GATE:
            if g in V.FILE_GATES:
                if g == "OPERATIONS" and (rid, g) not in self.gate_evidence:
                    self.gate_evidence[rid, g] = [self._stand_in(m, g, i) for i in ("OPS-3", "APV-3")]
                out[g] = self.gates.evaluate(rid, g)
                continue
            if (rid, g) not in self.gate_evidence:
                self.gate_evidence[rid, g] = [self._stand_in(m, g, i.id) for i in core_catalogue().items_of(g) if i.mandatory]
            out[g] = SimpleNamespace(gate=g, state="PASS", evidence_ids=tuple(self.gate_evidence[rid, g]), applicability=SimpleNamespace(applies=True))
        return out

    def _plane(self) -> Any:
        """What the release path of a control plane has at hand when it writes the order of a deployment."""
        ports = {"publisher": SimpleNamespace(bundle_in_force=lambda: BUNDLE)}
        return SimpleNamespace(cp=SimpleNamespace(store=self.store, verification_service=SimpleNamespace(release_standing=self._standing)), project_id=W.PROJECT, permits=self.permits,
                               gates=SimpleNamespace(_manifest=ReleaseGates._manifest, _ports=lambda _pid: ports), store=self.evidence, envelope=self.zones.store.get)

    def _standing(self, *, operation, environment, commit, tree, file, evidence, policy_bundle):
        """STAND-IN of the verification service (asmh/verify/controller_standing.py): the same rules over the records in the store, signed with its key."""
        found: dict[str, dict] = {}
        revoked, known = self.evidence.revoked_ids(), {}
        for r in sorted((r for r in self.evidence.all_evidence() if file in r["subject"]["artifact_digests"]), key=lambda r: (r["created_at"], r["id"])):
            name = (r["subject"].get("gate_item") or {}).get("item") or r["test_suite"]["suite_id"].removeprefix(V.LEVEL5_SUITE)
            known[r["id"]] = name
            if r["id"] not in revoked:
                found[name] = {"id": r["id"], "outcome": r["result"]["outcome"], "at": r["created_at"], "policy": r["policy_bundle"]["digest"]}
        became = {i: "REVOKED" if i in revoked else "UNKNOWN" if i not in known else "STANDS" if found[known[i]]["id"] == i else "REPLACED" for i in evidence}
        o = {"manifest": {"project_id": W.PROJECT, "source_commit": commit, "artifacts": [{"digest": file}]}, "evidence": []}
        return deploy_orders.answer(o, environment, operation, self.producer, newest=found, evidence_said=became, reviewers=self.reviewed, policy_bundle=dict(policy_bundle))

    def _stand_in(self, m, gate, item):
        return self.evidence.append_evidence(self.producer.produce({
            "id": new_id("evd"), "version": 1, "project_id": W.PROJECT, "data_class": "EVIDENCE_AUDIT", "created_at": stamp(),
            "created_by": {"id": VERIFIER, "kind": "service"}, "scope": "GATE_ITEM",
            "subject": {"source_commit": m["source_commit"], "artifact_digests": sorted({m["artifacts"][0]["digest"], tree_digest(m["source_tree"])}),
                        "gate_item": {"gate": gate, "item": item}},
            "test_suite": {"tier": 2, "suite_id": "gates", "digest": GATE_SUITE}, "environment_digest": GATE_ENV, "policy_bundle": BUNDLE,
            "verifier": {"kind": "service", "identity": VERIFIER, "version": "1"}, "execution_profile": "static", "level": 1,
            "result": {"outcome": "PASS", "details": "stand-in", "logs_digest": "sha256:" + "6" * 64, "gaps": []},
            "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}}))

    def current(self, view, rid):
        m, suites = manifest_record(view, rid), level5_suites()
        if not hasattr(self, "_environment"):
            self._environment = staging_environment(self.target)
        return CurrentVersions(requirements={REQUIREMENT: 1}, source_commit=m["source_commit"],
                               artifact_digests=frozenset({m["artifacts"][0]["digest"], m["source_digest"], tree_digest(m["source_tree"])}),
                               suites={"gates": GATE_SUITE, **gate_suites(), **suites}, environment_digest=GATE_ENV, policy_bundle_digest=BUNDLE["digest"],
                               suite_environments=dict.fromkeys(suites, self._environment))
