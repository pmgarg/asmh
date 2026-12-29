"""One release that may be deployed to both stages, made of signed statements, a signed trust record and signed evidence, and the means to
change ONE thing of it and sign it again. The build is not run (test_build_service does); every signature, record and store is a real one."""
from __future__ import annotations

import copy
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from asmh.core.api import InMemoryStateStore, TransitionEngine, canonical_json, projection, record_digest, thaw
from asmh.core.transitions import ReadView
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust, ssh_register_entry, ssh_sign
from asmh.gates.api import binds_digest
from asmh.release import deploy_verifier as V
from asmh.release.model import MANIFEST, BuildResult, BuiltArtifact, Composition, manifest_of, tree_digest
from asmh.release.statements import BUILD_IDENTITY, INVOCATION, PROVENANCE, SBOM, VULNERABILITIES, BuildRecords, statement
from asmh.release.trust import signed_body
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, INTEGRATION_CONTROLLER, SignerKeyRegister, SourceProvenanceLog, source_statement, source_statements_required
from asmh.security.privacy import Kms
from asmh.security.project_signer import Principal, ProjectKeyring, ProjectKms, ProjectSigningService
from asmh.security.signer_deploy import TRUST_FILE
from asmh.thread.api import CurrentVersions, EvidenceProducer, EvidenceStore

POLICY = json.loads(TRUST_FILE.read_text())
P, OTHER = "prj_01J00000000000000000000001", "prj_01J00000000000000000000002"
RID, REQ = "rel_01J00000000000000000000001", "req_01J00000000000000000000001"
CONTROLLER_ID = "asmh-verification-controller"
NOW = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
REPO, BRANCH, BUILDER = "https://git.example.test/shop", "main", "https://asmh.local/builders/build-service@v1"
TYPE, FLOW = "https://asmh.local/build-types/product-release/v1", {"path": "asmh/release/workflows/product-build-v1.json", "digest": "sha256:" + "f" * 64}
BASE, C1, C2 = "0" * 39 + "1", "1" * 40, "2" * 40
HEAD = "3" * 40                                         # the candidate of each merge
T1, T2 = "a" * 40, "b" * 40
FILE, SRC = "sha256:" + "c" * 64, "sha256:" + "d" * 64
ENV, POL, SUITE = "sha256:" + "5" * 64, "sha256:" + "7" * 64, "sha256:" + "8" * 64
RUNTIME = "sha256:" + "9" * 64
MERGER = {"id": INTEGRATION_CONTROLLER, "kind": "service"}


def iso(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


class Signers:
    """Shared by a test module: making keys is slow."""

    def __init__(self, at: Path, policy: dict = POLICY):
        self.policy = policy
        self.ring = ProjectKeyring(at / "keys", ProjectKms(Kms(at / "kms.sqlite"), "signer"))
        for project in (P, OTHER):
            for who in (BUILD_IDENTITY, CONTROLLER_ID):
                self.ring.ensure(project, who)
        self.service = ProjectSigningService(self.ring, trust_policy=policy)
        self.owner_key = at / "owner"
        self.stranger_key = at / "stranger"
        for k in (self.owner_key, self.stranger_key):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(k)], check=True)
        entry = ssh_register_entry(self.owner_key.with_suffix(".pub").read_text().strip(), "owner-1", "OWNER_APPROVER", now="2026-12-01T00:00:00Z")
        self.key_id = entry["key_id"]
        self.owner = ReviewerTrust(ReviewerRegister([entry]))
        self.records = BuildRecords(policy, SignerKeyRegister.from_records(self.ring.records()), require_project_keys=True)
        self._cache: dict = {}

    def sign(self, payload: bytes, *, who: str = BUILD_IDENTITY, project: str = P) -> dict:
        key = (payload, who, project)
        if key not in self._cache:
            self._cache[key] = self.service.sign_for(Principal(who, frozenset({project})), payload, IN_TOTO_PAYLOAD_TYPE, project)
        return self._cache[key]

    def producer(self, project: str = P) -> EvidenceProducer:
        return EvidenceProducer(SimpleNamespace(sign=lambda identity, payload, kind: self.sign(payload, who=CONTROLLER_ID, project=project)))


def evidence(n: int, *, gate: str | None = None, level5: str | None = None, digests=(FILE,), **over) -> dict:
    r = {"id": f"evd_01J{n:023d}", "version": 1, "project_id": P, "data_class": "EVIDENCE_AUDIT", "created_at": "2026-12-28T10:00:00.000Z",
         "created_by": {"id": CONTROLLER_ID, "kind": "service"}, "scope": "STAGING_LEVEL5" if level5 else "GATE_ITEM",
         "subject": {"source_commit": C2, "artifact_digests": list(digests), **({"gate_item": {"gate": gate, "item": "X-1"}} if gate else {})},
         "test_suite": {"tier": 2, "suite_id": f"asmh-staging/{level5}" if level5 else "gates", "digest": SUITE}, "environment_digest": ENV,
         "policy_bundle": {"version": "1", "digest": POL}, "verifier": {"kind": "service", "identity": CONTROLLER_ID, "version": "1"},
         "execution_profile": "staging" if level5 else "static", "level": 5 if level5 else 1,
         "result": {"outcome": "PASS", "details": "ok", "logs_digest": "sha256:" + "6" * 64, "gaps": []},
         "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}}
    r.update(over)
    return r


MERGED = evidence(90, gate="FUNCTIONALITY")              # what the merges rested on
GONE_COMMIT = "9" * 40                                    # the prospective merge that was verified; no branch holds it
ON_MERGE = evidence(91, gate="FUNCTIONALITY")            # its evidence


class Case:
    def __init__(self, at: Path, signers: Signers):
        self.s, self.at, self.kept = signers, at, {}
        self.repositories: dict[str, str] = {}                                   # commit -> what its source provenance names
        self.now = NOW
        self.dependencies = {"greeting": "1.0.0"}
        self.trust = {"format": "asmh-project-trust/1", "project_id": P, "version": 1, "trust_policy_digest": record_digest(signers.policy),
                      "source_repository": REPO, "release_branch": BRANCH, "source_baseline": BASE, "workflow": dict(FLOW),
                      "builders": [{"builder_id": BUILDER, "signing_identity": BUILD_IDENTITY, "build_type": TYPE, "level": 2,
                                    "qualification_digest": "sha256:" + "e" * 64}]}
        self.trust_key = signers.owner_key
        self.prov = {"buildDefinition": {"buildType": TYPE, "externalParameters": {"workflow": {"repository": REPO, **FLOW}}, "resolvedDependencies": [
            {"uri": f"git+{REPO}@refs/heads/{BRANCH}", "digest": {"gitCommit": C2, "gitTree": T2, "asmhCandidate": SRC}},
            {"uri": "urn:asmh:runtime-manifest", "digest": {"sha256": RUNTIME[7:]}}, {"uri": "urn:asmh:build-image", "digest": {"sha256": "3" * 64}},
            {"uri": "pkg:pypi/greeting@1.0.0", "digest": {"sha256": "4" * 64}}]},
            "runDetails": {"builder": {"id": BUILDER}, "metadata": {"invocationId": "bld_1", "startedOn": iso(NOW), "finishedOn": iso(NOW)}}}
        self.sbom = {"bomFormat": "CycloneDX", "metadata": {"properties": [{"name": INVOCATION, "value": "bld_1"}]},
                     "components": [{"type": "library", "name": "greeting", "version": "1.0.0"}]}
        self.vuln = {"scanner": {"db": {"version": iso(NOW - timedelta(hours=5))}, "result": {"findings": []}},
                     "metadata": {"scanFinishedOn": iso(NOW - timedelta(hours=1))}}
        self.signed = {"prov": {}, "sbom": {}, "vuln": {}}                     # {kind: {subject, who, project, predicate_type}} of a change
        self.merges = [(BASE, C1, T1), (C1, C2, T2)]
        self.merger = MERGER
        self.source_change = lambda n, rec: rec                                 # of the n-th signed statement before it is signed; None: there is none
        self.source_signer: dict = {}
        self.intent_state = "CONFIRMED"
        source = [tree_digest(T2)]
        self.gate_evidence = {g: evidence(n, gate=g, digests=[FILE] if g in V.FILE_GATES else source) for n, g in enumerate(sorted(V.STAGE_OF_GATE), 1)}
        self.level5 = {c: evidence(50 + n, level5=c) for n, c in enumerate((*V.LEVEL5_CHECKS, *V.DATA_CHECKS))}
        self.gate_state = dict.fromkeys(V.STAGE_OF_GATE, "PASS")
        self.applies = dict.fromkeys(V.STAGE_OF_GATE, True)
        self.revoked: list[str] = []
        self.current = CurrentVersions(requirements={REQ: 2}, source_commit=C2, artifact_digests=frozenset({FILE, SRC, tree_digest(T2)}),
                                       suites={"gates": SUITE, **{f"asmh-staging/{c}": SUITE for c in self.level5}}, environment_digest=ENV,
                                       policy_bundle_digest=POL)
        self.evidence_signer = signers.producer()
        self.manifest_change = lambda m: None
        self.release_change = lambda r: None
        self.approval_change = lambda a: None
        self.approvals = True
        self.staging_allowed = None
        self.rescan: dict | None = None

    # ------------------------------------------------------------------------------------------------ made and asked
    def _keep(self, kind: str, predicate_type: str, predicate: dict) -> str:
        how = self.signed[kind]
        env = self.s.sign(statement("shop.tar", how.get("subject", FILE), how.get("type", predicate_type), predicate), who=how.get("who", BUILD_IDENTITY),
                          project=how.get("project", P))
        env = how.get("after", lambda e: e)(copy.deepcopy(env))
        ref = record_digest(env)
        self.kept[ref] = env
        return ref

    def make(self) -> "Case":
        refs = [self._keep("prov", PROVENANCE, self.prov), self._keep("sbom", SBOM, self.sbom), self._keep("vuln", VULNERABILITIES, self.vuln)]
        built = BuildResult("bld_1", C2, T2, SRC, (BuiltArtifact("shop.tar", FILE, refs[0], refs[0], refs[1], refs[2]),))
        self.manifest = manifest_of(RID, "shop 1", Composition(P, 1, BRANCH, C2, T2, ("int_1",), self.dependencies, ({"id": REQ, "version": 2},), True),
                                    built, {"version": 1, "digest": RUNTIME})
        release = {"project_id": P, "source_commit": C2, "artifacts": [{k: a[k] for k in ("name", "digest", "signature_ref", "provenance_ref", "sbom_ref")}
                                                                      for a in self.manifest["artifacts"]]}
        self.manifest_change(self.manifest)
        self.release_change(release)
        self.store = InMemoryStateStore()
        self.engine = TransitionEngine(self.store, guards={}, effects={})
        put = self.engine.put_record
        put(MANIFEST, RID, self.manifest, project_id=P, actor={"id": "asmh-release-controller", "kind": "service"}, idempotency_key="m")
        put("project_trust", P, {"record": self.trust, "signed_by": {"identity": "owner-1", "key_id": self.s.key_id},
                                 "signature": ssh_sign(self.trust_key, signed_body(self.trust))}, project_id=P, actor=MERGER, idempotency_key="t")
        log = SourceProvenanceLog(self.engine, controller_id=self.merger["id"])
        for old, new, tree in self.merges:
            log.record(project_id=P, repo=self.repositories.get(new, "shop"), branch=BRANCH, old=old, new=new, tree=tree, parents=[old, HEAD] if old else [],
                       merge_request="mr", intent_id="int", gate_evidence=[MERGED["id"]], actor=self.merger, at=iso(NOW), candidate=HEAD, policy_version="1", task="tsk_1",
                       integration={"digest": POL, "attempt_id": "art_1", "commit": GONE_COMMIT})
        if source_statements_required(self.s.policy):
            self._statements(put)
        if self.rescan is not None:
            put("release_vulnerability_report", RID, {"reports": {FILE: self._keep("vuln", VULNERABILITIES, self.rescan)}}, project_id=P,
                actor=MERGER, idempotency_key="r")
        self.evidence = EvidenceStore(self.at / f"{id(self)}.sqlite", self.s.records, project_id=P)
        for r in [MERGED, ON_MERGE, *self.gate_evidence.values(), *self.level5.values()]:
            self.evidence.append_evidence(self.evidence_signer.produce(r))
        for i in self.revoked:
            self.evidence.append_revocation(self.s.producer().revoke(i, "TAMPERING", {"id": CONTROLLER_ID, "kind": "service"}))
        with self.store.transaction() as u:
            u.projections.put(projection("side_effect_intent", "int", self.intent_state, 1, {"project_id": P, "kind": "MERGE"}), expected_version=0)
            u.projections.put(projection("release", RID, "STAGING_AUTHORIZED", 1, release), expected_version=0)
            for n, kind in enumerate(("STAGING_DEPLOY", "RELEASE") if self.approvals else ()):
                u.projections.put(projection("approval", f"apr_{n}", *self._approval(kind)), expected_version=0)
        self.verifier = V.DeploymentVerifier(policy=self.s.policy, owner=self.s.owner, records=self.s.records, envelope=lambda ref: self.kept[ref],
                                             gates=lambda view, rid: self._gates(), evidence=lambda pid: self.evidence,
                                             current=lambda view, rid: self.current, staging_allowed=self.staging_allowed, clock=lambda: self.now)
        return self

    def _statements(self, put) -> None:
        """What the verification controller signed about the merges of the log (how it comes to that: test_source_statements.py)."""
        with self.store.read() as u:
            entries = {p.data["new"]: (p.entity_id, thaw(p.data)) for p in u.projections.list("record:source_provenance")}
        before = None
        for n, (old, new, tree) in enumerate(self.merges):
            rid, d = entries[new]
            rec = self.source_change(n, {
                "format": "asmh-source-provenance/1", "kind": "MERGE", "project_id": P, "branch": BRANCH, "sequence": n + 1, "signed_at": iso(NOW),
                "verified": {"commit": new, "tree": tree, "parents": d["parents"], "old": old or "", "candidate": HEAD, "evidence": [{"id": MERGED["id"], "digest": record_digest(MERGED)}],
                             "integration": {"attempt": "art_1", "run": "run", "commit": GONE_COMMIT, "task": "tsk_1", "outcome": "PASS"},
                             "mandatory": [{"shows": "TO-1#AC1", "on": "MERGE", "id": ON_MERGE["id"], "digest": record_digest(ON_MERGE), "outcome": "PASS"}]},
                "observed": {"by": INTEGRATION_CONTROLLER, "repository": d["repo"], "moved": {"from": old or "", "to": new}, "merge_request": "mr",
                             "intent": {"id": "int", "state": "CONFIRMED"}, "at": d["at"], "log_record": {"id": rid, "digest": record_digest(d)}},
                "follows": before, "policy": {"bundle": {"version": "1", "digest": POL}, "trust_policy": d["trust_policy"]}})
            if rec is None:
                continue
            before = {"commit": new, "digest": record_digest(rec)}
            put("source_statement", f"art_01J{n:023d}", {"project_id": P, "commit": new, "envelope": self.s.sign(
                canonical_json(source_statement(rec)), **{"who": CONTROLLER_ID, **self.source_signer})}, project_id=P, actor=MERGER, idempotency_key=f"s{n}")

    def _approval(self, kind: str) -> tuple[str, int, dict]:
        ids = [r["id"] for g, r in self.gate_evidence.items() if kind == "RELEASE" or V.STAGE_OF_GATE[g] == "STAGING"]
        ids += [r["id"] for r in self.level5.values()] if kind == "RELEASE" else []
        a = {"state": "GRANTED", "kind": kind, "project_id": P, "subject": {"type": "release", "id": RID}, "approver": {"id": "olivia", "kind": "human"},
             "expires_at": iso(NOW + timedelta(days=1)), "binds": {"requirement_versions": [{"id": REQ, "version": 2}],
                                                                   "artifact_digests": [FILE, record_digest(dict(self.manifest, project_id=P))], "evidence_ids": ids}}
        self.approval_change(a)
        a.setdefault("binds_digest", binds_digest(a["binds"]))
        return a.pop("state"), 1, a

    def _gates(self) -> dict:
        return {g: SimpleNamespace(gate=g, state=s, evidence_ids=(self.gate_evidence[g]["id"],) if g in self.gate_evidence and s == "PASS" else (),
                                   applicability=SimpleNamespace(applies=self.applies[g])) for g, s in self.gate_state.items()}

    def ask(self, stage: str):
        with self.store.read() as u:
            return self.verifier.verify_for_deploy(ReadView(u), RID, stage)

    def claim(self, intent: dict):
        with self.store.read() as u:
            return self.verifier.claim_refusal(ReadView(u), intent)


__all__ = ["Case", "Signers", "canonical_json"]
