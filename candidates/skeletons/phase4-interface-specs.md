# Phase 4 interface specs (markdown only; asmh/release stays disabled, R31)

Companion to `phase4-build-plan.md`. These are the signatures the phase 4 build should implement, written as Python
stubs in markdown so no file under asmh/release exists before phase 4 is authorised. Conventions: LLD-0.2 ids and
digests (`sha256:<hex>`, RFC 8785 for records), LLD-0.3 errors (`ValidationError` 400, `PolicyDenied` 403,
`PreconditionFailed` 412, `Unavailable` 503 = fail closed). Every state change goes through the core TransitionEngine;
every external effect is a side-effect intent performed by `SideEffectExecutor` (C02.6). Import only
`asmh.core.api`, `asmh.schemas`, and other modules' `api.py` (LLD-0.1).

Records reuse frozen K5 shapes: `entities/release.schema.json` (state enum = K2 release states; artifacts[] with
digest, signature_ref, provenance_ref, sbom_ref), `entities/deployment.schema.json` (artifact_digests,
verification_decision_id, intent_id, observed_digests), `entities/verification-evidence.schema.json` (scope
STAGING_LEVEL5, level 5, profile staging), `artifacts/judge-calibration-report.schema.json`,
`artifacts/calibration-item-set.schema.json`, `artifacts/trace-link.schema.json`.

## 1. asmh/release/build.py (S4.1.1; FR-RL-02; NFR-SE-09 Build L2, L3 target)

```python
BUILD_IDENTITY = "asmh-build-service"            # K3 s12, zone Z5
PREDICATES = {"provenance": "https://slsa.dev/provenance/v1",
              "sbom": "https://cyclonedx.org/bom",
              "vuln": "https://cosign.sigstore.dev/attestation/vuln/v1"}

@dataclass(frozen=True)
class BuildRequest:
    project_id: str
    release_id: str                  # rel_<ULID>, state DRAFT
    source_commit: str               # head of the project's release branch; must be composed only of CONFIRMED,
                                     # non-MISMATCH MERGE intents (A-R2-2, A-R3-5; kernel integration_walk X1)
    workflow: WorkflowRef            # path + ref; must equal trust policy approved_workflow

@dataclass(frozen=True)
class BuiltArtifact:
    name: str
    digest: str                      # sha256 of the exact bytes
    signature_ref: str
    provenance_ref: str              # DSSE(in-toto Statement v1, SLSA provenance v1), subject[].digest == digest
    sbom_ref: str                    # CycloneDX, subject == digest
    vuln_ref: str

class BuildService:
    def build(self, req: BuildRequest) -> Sequence[BuiltArtifact]: ...
        # runs in the Z5 sandbox profile; refuses (PreconditionFailed) if source_commit is not the release-branch
        # head or contains unreconciled merges; refuses (Unavailable) if signer/SBOM/scanner tool is unavailable
    def done_event(self, release_id: str, artifacts: Sequence[BuiltArtifact]) -> Command: ...
        # K2 L01 build.done; the guard checks every artifact has provenance and SBOM with subject digest == digest
```

## 2. asmh/release/deploy_verifier.py (S4.1.2, S4.5.2; FR-RL-03, FR-RL-04; K3 s5, s6)

```python
class Stage(str, Enum): STAGING = "STAGING"; PRODUCTION = "PRODUCTION"

@dataclass(frozen=True)
class VerifyDecision:
    decision_id: str
    outcome: Literal["ACCEPT", "REFUSE"]
    first_failing_check: str | None  # logged on REFUSE (K3 s5), e.g. "provenance.builder_id"
    checked: Sequence[str]           # every check name evaluated, in K3 order
    release_digests: Sequence[str]

class DeploymentVerifier:
    def __init__(self, trust_policy: VerifiedTrustPolicy, signers: SignerKeyRegister, evidence: EvidenceVerifier,
                 gates: GateReader, approvals: ApprovalReader, policy_digest: Callable[[], str]): ...
    def verify_for_deploy(self, release: Mapping, target: str, stage: Stage) -> VerifyDecision: ...
        # exactly K3 s5; any failure or any exception -> REFUSE (fail closed); never raises past the executor
    @staticmethod
    def manifest_refusal(manifest: Mapping) -> str | None: ...
        # FR-RL-04: any artifact reference that is not a sha256 digest (tag, branch, "latest") -> reason
```

Check names (one per K3 line; the mutation matrix varies each one alone): `signature.signer`, `provenance.dsse`,
`provenance.subject_digest`, `provenance.builder_id`, `provenance.repository`, `provenance.source_commit`,
`provenance.workflow`, `provenance.slsa_level`, `evidence.signature`, `evidence.current`, `evidence.not_revoked`,
`evidence.artifact_digests`, `evidence.policy_bundle`, `evidence.test_suite`, `evidence.environment`,
`gate.state`, `approval.staging_deploy` (STAGING), `evidence.staging_level5` and `approval.release` (PRODUCTION),
`manifest.digest_only`, and for S4.5.2 `source.l3_controls` (protected-branch revision has Source L3 attestation).
Non-waivable (K3 s6): every check above; a waiver naming one is refused by the waiver service (D), not here.

Wiring: the executor calls `verify_for_deploy` immediately before `perform` of DEPLOY_STAGING, DEPLOY_CANARY and
DEPLOY_FULL; REFUSE fires K2 L16 `verify.refused` and the intent is not performed.

## 3. asmh/release/targets.py (S4.2.1; external-operations.yaml)

```python
class DeployTarget(TargetAdapter):            # asmh.core.api TargetAdapter: perform / observe
    # DEPLOY_STAGING, DEPLOY_CANARY, DEPLOY_FULL: NATIVE idempotency, key = intent id; observe -> CONFIRMED when
    # the revision with that key has the expected digest, ABSENT after settle_seconds, DIFFERENT otherwise.
    # ROLLBACK: restore the recorded previous revision (never a release known bad: R31 RV30-RB-a); unreachable ->
    # INDETERMINATE -> MISMATCH (I09) -> L15 with SEV1 incident.
    def health(self, revision: str, window_s: int) -> HealthReading: ...   # SLO signals for L11, L14, L12
```

First targets: a sandbox (container or microVM) on the KVM runner. A real environment needs owner authorisation.

## 4. asmh/release/pipeline.py (S4.2.1; FR-RL-06; K2 L01-L17)

```python
class ReleasePipeline:
    def create(self, project_id: str, name: str, source_commit: str) -> str: ...          # DRAFT
    def evaluate(self, release_id: str) -> None: ...      # L02: enqueue pre-staging verification, gate.evaluate
    def authorize_staging(self, release_id: str) -> None: ...   # L03 guard: PRE_STAGING gates, verifier, approval/ALLOW
    def deploy_staging(self, release_id: str) -> str: ...       # L05: intent.create(DEPLOY_STAGING) -> intent id
    def on_intent(self, intent_id: str, outcome: str) -> None: ...   # L06, L11, L13, L14, L15 from reconciled intents
    def staging_checks(self, release_id: str) -> None: ...      # L07: level 5 evidence incl. rollback rehearsal
    def ready_for_production(self, release_id: str) -> None: ...     # L08: all gates both stages; approval.request(RELEASE)
    def canary(self, release_id: str) -> str: ...               # L10 after verifier re-run for production
    def on_health(self, release_id: str, reading: HealthReading) -> None: ...   # L11 / L12 / L14 / L17
    def abandon(self, release_id: str, by: Principal) -> None: ...             # L16 human.abandon
```

The pipeline never calls a target directly; it only proposes K2 events and intents. A RELEASE approval is human and
bound to artifact digests and evidence ids (K3 s7); any bound change -> STALE -> L04.

## 5. asmh/release/data_checks.py (S4.2.2, S4.5.3; FR-RL-07, FR-OP-08; gate DATA DAT-1)

```python
@dataclass(frozen=True)
class MigrationRehearsal:   evidence_id: str; release_digests: Sequence[str]; copy_ref: str; result: str
@dataclass(frozen=True)
class BackupVerification:  evidence_id: str; backup_ref: str; restore_checked_at: str; result: str
@dataclass(frozen=True)
class Reconciliation:       evidence_id: str; row_counts: Mapping[str, tuple[int, int]];
                            checksums: Mapping[str, tuple[str, str]]; sampled_mismatches: int; result: str

def data_gate_refusal(release: Mapping, records: DataRecords, privacy: PrivacyObligations) -> str | None: ...
    # refuses unless all three records are signed CURRENT level 5 PASS evidence bound to the release digests, and
    # every personal-data field has classification, minimisation, retention and a passing deletion test
def lineage(thread: TraceReader, source: NodeRef) -> Sequence[NodeRef]: ...   # derived datasets via `derives` edges
```

## 6. asmh/release/licensing.py (S4.5.4; FR-AD-05; C04.8)

```python
def notice_for_release(release_id: str, admissions: Sequence[AdmissionRecord]) -> NoticeFile: ...
    # deterministic NOTICE from admitted dependencies' licences and notice obligations; digest bound to the release
def copyleft_obligations(admissions: Sequence[AdmissionRecord]) -> Sequence[Obligation]: ...   # status OPEN|MET
def verbatim_matches(tree: TreeRef, index: LicensedCodeIndex) -> Sequence[Match]: ...
    # fingerprint scan of generated code; an incompatible-licence match is a merge block (integration controller)
def licence_refusal(release: Mapping, notice: NoticeFile | None, obligations: Sequence[Obligation]) -> str | None: ...
```

## 7. Judge calibration (S4.3.1, S4.4.1, S4.5.1): existing asmh/verify/judges.py

No new interface. Phase 4 work: capability `calibrated_judge` becomes available (capability-availability.yaml phase 4,
through D), human-labelled `calibration-item-set` records are registered, `JudgeRegistry` calibrations are run and
signed by `asmh-verification-controller`, and the acceptance cases (AU7-H02*, CX-4, CX-9, RX3-04, wilson property
tests) are traced to existing tests or added where missing. Sizes: 73 negatives and 73 positives per family for 5%
bounds with zero observed errors (z^2/(n+z^2)).

## 8. Tests the phase 4 build must add (names indicative)

* `test_deploy_verifier_matrix.py`: one-field mutation per check name above -> REFUSE with that first failing check;
  all-match -> ACCEPT; verifier exception -> REFUSE; tag manifest -> refused.
* `test_build_service.py`: subject digest == bytes digest for every artifact; non-release-branch or unreconciled
  merge -> refused.
* `test_release_pipeline.py`: no production deploy without STAGING_LEVEL5 evidence and RELEASE approval; DEPLOYED only
  after CONFIRMED DEPLOY_FULL; each candidate has a rollback rehearsal record; R31 class tests (canary re-decision,
  rollback target exclusion, composition order).
* `test_data_gate.py`: each of the three records missing -> DATA FAIL; personal-data field without deletion test ->
  FAIL; lineage query.
* `test_licensing.py`: no NOTICE / stale NOTICE / OPEN copyleft -> refused; incompatible verbatim match blocks merge.
