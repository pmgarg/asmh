"""A whole release run for the pipeline tests: real builds, signatures, evidence store, verifier, target, health readings, executor and
reconciler. STAND-INS, named here because they count for no acceptance: the release decision and the other guards of the release machine that
its owner writes (`allowed`), the evaluation of the ten gates (`_gates`: signed evidence, no gate rule), the people who approve
(`approve`), and the product validation session (`validated`)."""
from __future__ import annotations

import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from asmh.core.api import InMemoryStateStore, TransitionEngine, k2, new_id, projection, record_digest, thaw
from asmh.core.intents import IntentOwner, Reconciler, SideEffectExecutor, create_in, intent_guards

from asmh.core.outbox import OutboxDispatcher
from asmh.core.transitions import ReadView
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust, ssh_register_entry, ssh_sign
from asmh.gates.api import binds_digest
from asmh.release import deploy_verifier as V
from asmh.release.build_service import workflow
from asmh.release.guards import release_guards
from asmh.release.health import HealthRule, HealthWatch
from asmh.release.model import intent_params, manifest_digest, manifest_record, release_params_digest, tree_digest
from asmh.release.pipeline import ReleasePipeline
from asmh.release.staging import VERIFIER, StagingChecks, StagingController, level5_suites, staging_environment
from asmh.release.targets import ContainerTarget, release_adapters
from asmh.release.trust import signed_body
from asmh.security.api import INTEGRATION_CONTROLLER, SourceProvenanceLog
from asmh.thread.api import CurrentVersions, EvidenceProducer, EvidenceStore
from tests.dev import release_world as W

K2 = k2()
MERGER = {"id": INTEGRATION_CONTROLLER, "kind": "service"}
BUNDLE = {"version": "1", "digest": "sha256:" + "7" * 64}
GATE_SUITE, GATE_ENV = "sha256:" + "8" * 64, "sha256:" + "5" * 64
RULE = HealthRule(window_s=0.5, gap_s=60)
FENCE = {"L05": ("DEPLOY_STAGING", "staging"), "L10": ("DEPLOY_CANARY", "production"), "L11": ("DEPLOY_FULL", "production")}


def stamp(at: datetime | None = None) -> str:
    return (at or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class Run:
    def __init__(self, at: Path, zones: W.Zones):
        self.zones, self.product = zones, zones.product
        self.owner_key = at / "owner"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(self.owner_key)], check=True)
        entry = ssh_register_entry(self.owner_key.with_suffix(".pub").read_text().strip(), "owner-1", "OWNER_APPROVER", now="2026-12-01T00:00:00Z")
        self.key_id = entry["key_id"]
        self.allowed: dict[str, bool] = {"release_authorization_stale": False}
        self.validated: list[str] = []
        self.now = lambda: datetime.now(timezone.utc)
        self.evidence = EvidenceStore(at / "evidence.sqlite", zones.records, project_id=W.PROJECT)
        self.producer = EvidenceProducer(zones.signer.client(VERIFIER))
        self.target = ContainerTarget(at / "target", W.PROJECT, file=zones.service.file)
        self.gate_evidence: dict[tuple[str, str], str] = {}
        self.store = InMemoryStateStore()
        self.verifier = V.DeploymentVerifier(policy=W.TRUST, owner=ReviewerTrust(ReviewerRegister([entry])), records=zones.records,
                                             envelope=lambda ref: json.loads(zones.store.get(ref)), gates=self._gates,
                                             evidence=lambda pid: self.evidence, current=self.current, clock=lambda: self.now())
        names = {p.split("(")[0].strip() for t in K2.transitions.values() for p in t.pre}
        standing = {n: (lambda ctx, n=n: (self.allowed.get(n, True), f"the stand-in of {n} says no")) for n in names}
        intents = intent_guards(clock=lambda: 1e12, release_digest=self._fence)
        mine = release_guards(verifier=self.verifier, evidence_of=lambda pid: self.evidence, current_of=self.current, rule=RULE, clock=lambda: self.now())
        self.engine = TransitionEngine(self.store, enabled_phase=6, effects={
            **{e: (lambda ctx: None) for e, v in K2.effect_registry.items() if v.get("timing") == "in_txn"}, "intent.create": self._intent},
            guards={**standing, **intents, **mine, "intent_authorization_current": self._claim, "intent_confirmed": self._confirmed,
                    "approval_current": self._approved, "abandon_authorised_or_refused": self._refused})
        self.watch = HealthWatch(self.engine, self.target, rule=RULE)
        controller = StagingController(self.target, producer=self.producer, policy_bundle=BUNDLE, clock=stamp)
        self.adapters = release_adapters(self.engine, self.target, self.verifier, self.watch)
        self.pipeline = ReleasePipeline(
            self.engine, build=zones.service, runtime_manifest=lambda c: (1, W.MANIFEST), verifier=self.verifier, watch=self.watch,
            staging=StagingChecks(self.engine, controller=controller.run, file=zones.service.file, evidence=lambda pid: self.evidence, serving=self.serving),
            validate_staging=self.validated.append, evidence=lambda pid: self.evidence, current=self.current, clock=lambda: self.now())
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
        return self.pipeline.create(self.product.composition(commit, self.commits), name=f"shop {version}")

    def approve(self, kind: str, rid: str, **changes) -> None:
        """STAND-IN for the person and the approval service."""
        with self.store.transaction() as u:
            view = ReadView(u)
            m, current = manifest_record(view, rid), self.current(view, rid)
            ids = [e for (r, g), e in self.gate_evidence.items() if r == rid and (kind == "RELEASE" or V.STAGE_OF_GATE[g] == "STAGING")]
            ids += list(V.level5_records(self.evidence, current, m)[1]) if kind == "RELEASE" else []
            a = {"kind": kind, "project_id": W.PROJECT, "subject": {"type": "release", "id": rid}, "approver": {"id": "olivia", "kind": "human"},
                 "expires_at": stamp(datetime.now(timezone.utc) + timedelta(days=1)),
                 "binds": {"requirement_versions": [], "artifact_digests": [m["artifacts"][0]["digest"], manifest_digest(view, rid)], "evidence_ids": ids}}
            a.update(changes)
            a["binds_digest"] = binds_digest(a["binds"])
            u.projections.put(projection("approval", new_id("apr"), "GRANTED", 1, a), expected_version=0)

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
            return [(p.data["kind"], p.state) for p in sorted(mine, key=lambda p: p.data["params"]["authorisation"])]

    def serving(self, view, project_id):
        up = [p for p in view.projections("release") if p.state == "DEPLOYED"]
        return max(up, key=lambda p: manifest_record(view, p.entity_id)["sequence"]).entity_id if up else None

    # ------------------------------------------------------------------------------------------------ stand-ins
    def _claim(self, ctx):
        why = self.verifier.claim_refusal(ctx.view, thaw(ctx.entity.data))
        return why is None, why or ""

    def _confirmed(self, ctx):
        from asmh.release.guards import confirmed_intent
        return confirmed_intent(ctx.view, ctx.entity.entity_id, ctx.arg) is not None, f"no CONFIRMED {ctx.arg} intent"

    def _approved(self, ctx):
        found = [p for p in ctx.view.projections("approval") if p.data["kind"] == ctx.arg and p.data["subject"]["id"] == ctx.entity.entity_id and p.state == "GRANTED"]
        return bool(found), f"no {ctx.arg} approval"

    def _refused(self, ctx):
        said = ctx.entity.data.get("verify_refused") or {}
        return said.get("manifest_digest") == manifest_digest(ctx.view, ctx.entity.entity_id), "no refusal of this manifest"

    def _fence(self, view, rid):
        """The digest of the newest intent of the release: the release machine's own fence is its owner's."""
        assert release_params_digest(view, rid)
        mine = [p for p in view.projections("side_effect_intent") if p.data["params"]["release_id"] == rid]
        return max(mine, key=lambda p: p.data["params"]["authorisation"]).data["params_digest"]

    def _intent(self, ctx):
        if ctx.machine != "release":
            return IntentOwner().effect(ctx)
        kind, rid = ctx.arg, ctx.entity_id
        n = 1 + sum(p.data["params"]["release_id"] == rid for p in ctx.view.projections("side_effect_intent"))
        params = {**intent_params(manifest_record(ctx.view, rid)), "authorisation": n}
        side = "staging" if kind == "DEPLOY_STAGING" else "production"
        if kind == "ROLLBACK":
            side = "production" if any(p.data["kind"] == "DEPLOY_CANARY" and p.data["params"]["release_id"] == rid
                                       for p in ctx.view.projections("side_effect_intent")) else "staging"
            params["restores"] = self.serving(ctx.view, W.PROJECT) if side == "production" else None
        create_in(ctx, kind, f"{side}/{W.PROJECT}", params, origin=f"release:{rid}")

    def _gates(self, view, rid):
        m, out = manifest_record(view, rid), {}
        for g in V.STAGE_OF_GATE:
            if (rid, g) not in self.gate_evidence:
                digest = m["artifacts"][0]["digest"] if g in V.FILE_GATES else tree_digest(m["source_tree"])
                record = {"id": new_id("evd"), "version": 1, "project_id": W.PROJECT, "data_class": "EVIDENCE_AUDIT", "created_at": stamp(),
                          "created_by": {"id": VERIFIER, "kind": "service"}, "scope": "GATE_ITEM",
                          "subject": {"source_commit": m["source_commit"], "artifact_digests": [digest], "gate_item": {"gate": g, "item": "X-1"}},
                          "test_suite": {"tier": 2, "suite_id": "gates", "digest": GATE_SUITE}, "environment_digest": GATE_ENV, "policy_bundle": BUNDLE,
                          "verifier": {"kind": "service", "identity": VERIFIER, "version": "1"}, "execution_profile": "static", "level": 1,
                          "result": {"outcome": "PASS", "details": "stand-in", "logs_digest": "sha256:" + "6" * 64, "gaps": []},
                          "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}}
                self.gate_evidence[rid, g] = self.evidence.append_evidence(self.producer.produce(record))
            out[g] = SimpleNamespace(gate=g, state="PASS", evidence_ids=(self.gate_evidence[rid, g],), applicability=SimpleNamespace(applies=True))
        return out

    def current(self, view, rid):
        m, suites = manifest_record(view, rid), level5_suites()
        if not hasattr(self, "_environment"):
            self._environment = staging_environment(self.target)
        return CurrentVersions(requirements={}, source_commit=m["source_commit"],
                               artifact_digests=frozenset({m["artifacts"][0]["digest"], m["source_digest"], tree_digest(m["source_tree"])}),
                               suites={"gates": GATE_SUITE, **suites}, environment_digest=GATE_ENV, policy_bundle_digest=BUNDLE["digest"],
                               suite_environments=dict.fromkeys(suites, self._environment))
