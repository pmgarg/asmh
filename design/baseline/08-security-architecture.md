---
title: "ASMH v1.0 security architecture: threat model, practice mapping and v1 deployment specification"
doc_id: ASMH-SEC
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
status: Draft for review (draft.6; release gates not yet passed)
---

# ASMH v1.0 security architecture

This document closes audit finding F25 at the level a developer needs before phase 0 starts: a STRIDE threat model per trust boundary, a practice-level mapping to NIST SSDF (SP 800-218 version 1.1, final) and SLSA v1.2 (Build and Source tracks; draft.4 replaces the draft.3 mapping to SLSA v1.0), and the v1 single-node deployment specification. A clause-level compliance mapping (every SSDF task, every SLSA requirement, SOC 2 controls) is deferred to story S0.1.4 because it depends on the frameworks the adopting organisation selects. Zones, profiles and boundaries are normative in `05-contracts/trust-zones.yaml`.

## 1. Assets

| Asset | Where | Why it matters |
|---|---|---|
| Event log and state store | Z1 | Source of truth for every decision; tampering rewrites history |
| Evidence store and signatures | Z1 (envelopes), Z2 (keys) | Gates and deployments trust signed evidence |
| Protected tests, expected answers, scoring configuration | Z3 | Leakage lets an agent pass without meeting the requirement |
| Sealed evaluation sets | Z6 | Leakage invalidates harness comparisons |
| Secrets and credentials | Z2 vault | Access to repo host, registries, deployment targets |
| Source code and customer data | Z4 workspaces, Git, artifact store | Confidentiality and integrity of the product |
| Policy bundles and trust policy | Z1 (signed) | Define what agents may do and what may deploy |

## 2. STRIDE per boundary

| Boundary | Threat (STRIDE) | Example | Control | Requirement and LLD |
|---|---|---|---|---|
| B1 Z0 to Z1 (humans, integrations) | Spoofing | Stolen session grants a release | OIDC with MFA, short sessions; SoD on grants; expected_binds_digest | FR-POL-06, FR-POL-10; C04.5, C01.1 |
| B1 | Tampering | Approval granted on a changed artifact | Approvals bind digests; STALE on change; 409 on digest mismatch | FR-GT-05; C04.3 |
| B1 | Repudiation | Approver denies granting a waiver | Signed decision records by the lifecycle manager; hash-chained event log | NFR-AU-01; C02.1, C19.3 |
| B1 | Elevation | Contributor calls an approval endpoint | x-asmh-permission roles and role_from_record checked before handlers | FR-POL-10; C04.5 |
| B2 Z4 to Z1 (run endpoints) | Spoofing | Old worker replays a result after lease loss | Run token bound to run ID and fencing token; 409 on stale token | FR-SM-08, FR-RT-14; C03.3, C11.1 |
| B2 | Tampering | Agent writes state directly | Only five run endpoints; proposals validated per kind; control plane commits | FR-CP-01, FR-RT-14; C02.9 |
| B2 | Information disclosure | Agent reads protected tests through the API | Run tokens refused on every non-run endpoint | FR-POL-10; C04.5 |
| B2 | Denial of service | Agent floods events | Rate limits per run; budget ledger; loop detector suspends | FR-CP-07, FR-CX-03; C02.5, C12.3 |
| B2 | Elevation | Pre-spec task proposes a merge | proposal.commit decision with task kind; AUTH-1 | FR-TG-07; C03.1, K6 section 7 |
| B3 Z1 to Z2 (secrets, signing) | Spoofing | Builder asks the signer to sign evidence | Signer accepts only controller, build-service and lifecycle-manager identities over mTLS; no Z4 route | NFR-SE-08; C19.3 |
| B3 | Information disclosure | Secret copied into a prompt | Credential handles only; broker injects at the proxy; gateway redaction | NFR-SE-03, NFR-PR-05; C19.2 |
| B3 | Tampering | Key misuse | KMS-held keys, every signature logged with identity and payload digest | FR-RL-05; C19.3 |
| B4 Z3 to Z4 (controller to candidates) | Information disclosure | Candidate reads expected answers | Controller keeps expected answers; black-box by default; in-process gets one criterion, no network, no persistence | FR-VR-16; C13.1, C13.5 |
| B4 | Tampering | Candidate forges a passing result | Controller computes verdicts from structured output and its own expected answers; unparseable output is UNVERIFIABLE | FR-VR-16, FR-VR-17; C13.5 |
| B4 | Elevation | Candidate attacks the controller | Candidates cannot open connections to Z3; controller never executes candidate code | ISO-4; C13.1 |
| B5 Z3 to Z1 (evidence, feedback) | Information disclosure | Defect report leaks test inputs | Sanitizer is the only writer; literal and 8-gram filtering; report cap | FR-VR-03, FR-VR-04; C13.8 |
| B5 | Tampering | Evidence altered after signing | DSSE envelopes, append-only store, revocation as new records | FR-VR-10, FR-VR-11; K3 |
| B6 Z6 to Z1 (sealed evaluation) | Information disclosure | Optimiser learns from sealed results | Aggregate scores only; sealed sets used once | FR-EV-02, FR-EV-05; C17.3 |
| Z4 egress (all untrusted profiles) | Information disclosure | Builder exfiltrates code with curl | Default-deny egress proxy, allowlist per role; candidates have no egress | NFR-SE-01; C19.2 |
| Z4 egress | Information disclosure (SSRF) | Agent fetches cloud instance metadata through an allow-listed host, an IPv6-embedded IPv4 form or an alias | Parsed metadata-address floor applied after every allow-list (link-local and provider ranges, IPv4 in IPv6, aliases); production gateway re-checks resolved addresses and refuses redirects (risk R22) | NFR-SE-01 (A-R2-8); C19.2 |
| Z1 integration | Elevation (bypass of the merge controller) | A verified candidate that was never merged, or whose merge was refused, ships in a release | Release contents are the merged target-branch tree only; the merge authoriser and the executor apply the same evidence rule | FR-RL-02 (A-R2-2), FR-IN-01 (A-R2-3); C15, C13.25 |
| Z3 verification | Spoofing (authority from data) | The manifest labels the candidate's own checks QA_AUTHORED, or omits the state model for a stateful product | Coverage needs a QA attestation of each obligation's digest; durable state comes from the approved design | FR-VR-33 (A-R2-1); C13.24, C13.25 |
| Z1 integration | Tampering (supply chain) | A candidate imports a package that was never proposed or admitted | The merge controller derives imports from the candidate's files; unadmitted packages refuse the merge; reviews bind their scope | FR-RL-01 (A-R3-4); C13.26 |
| C17 optimiser | Tampering | A harness candidate declares fewer changed files than it changes, hiding a mandatory-middleware edit | Promotion uses the diff the evaluation service observed; declared and observed must match | FR-EV-08 (A-R3-7); C13.26 |
| Z4 egress | Tampering (supply chain) | Hallucinated or typosquatted package | Phase 1 dependency admission; registry proxy; integrity hashes | FR-RL-01; C19.5 |
| Content inputs (web, papers, issues) | Tampering (prompt injection) | Fetched page asks for a policy change | Content treated as data; any resulting action goes through PEP; deny floor | FR-RS-04, FR-POL-09; C04.1 |
| Optimiser | Elevation | Candidate weakens a mandatory control | Diff checker on mandatory keys; security regression suite; human promotion | FR-EV-08, FR-EV-14; C17.6 |

## 3. Practice-level mapping

| Framework practice | ASMH mechanism |
|---|---|
| SSDF PO.1 Define security requirements | SRS NFR-SE, NFR-PR; mandatory controls (A-GOV-1) |
| SSDF PO.3 Implement supporting toolchains | Pinned sandbox images, policy bundles, signed trust policy (C19, C04) |
| SSDF PO.5 Secure environments | Trust zones Z0 to Z6; microVM profiles; ISO-1 to ISO-4 |
| SSDF PS.1 Protect code from unauthorised access | Single writer per worktree; a builder can only request integration; the MERGE intent is created by the integration controller for the verified candidate and rechecked before the call (C03.10). Draft.3 claimed "merges only after verification" here, but its kernel let a RUNNING builder merge with no evidence (audit H08) |
| SSDF PS.2 Provide integrity verification | DSSE-signed evidence and provenance (K3) |
| SSDF PS.3 Archive and protect releases | Artifact store write-once by digest; SBOM per release (C15) |
| SSDF PW.4 Reuse secure software | Dependency admission (C19.5), SBOM and vulnerability scan (C15) |
| SSDF PW.7, PW.8 Review and test code | Independent verifier levels 1 to 5, protected acceptance tests (C13) |
| SSDF RV.1, RV.2 Identify and remediate vulnerabilities | Maintenance items from vulnerability feeds; REPAIR tasks through full gates (C16.4) |
| SSDF PW.1 Design software to meet security requirements | Product threat model and ASVS-derived requirements per product (C13.20) |
| SLSA v1.2 Build L2 hosted build, signed provenance | Build service in Z5 with pinned workflows; SLSA Provenance v1 signed by `asmh-build-service` |
| SLSA v1.2 Build L3 hardened, isolated builds | Target for phase 4: build service isolated from agents and from candidate verification builds (`candidate_build` is separate and never signs) |
| SLSA verification | Deployment verifier checks builder ID, repo, commit, workflow and digest before each DEPLOY intent (K3 section 5) |
| SLSA v1.2 Source L1 version controlled | Every project repository is in Git on the repository host (C01.2) |
| SLSA v1.2 Source L2 history and provenance | Protected branches with continuous, immutable, retained history; the source host issues source provenance for each new revision on protected branches; ASMH records the merge intent id as a commit trailer (C02.6, C03.10). Requires a source host that emits source provenance attestations; checked by the trust policy (K3) |
| SLSA v1.2 Source L3 continuous technical controls | Branch protection, required checks mapped to gates, MERGE only through the integration controller (C03.10), policy version bound into the merge authorisation; the host enforces the controls continuously for named references |
| SLSA v1.2 Source L4 two-party review | Target for risk class HIGH: two trusted humans review changes to protected branches; ASMH agents never count as reviewers. Not required for lower risk classes |
| Transitive dependencies and package execution | Dependency admission (C19.5) covers transitive dependencies from the lock file; install scripts run only in the sandbox build profile without credentials; integrity hashes verified before installation (P17) |

Versions tracked separately: SSDF 1.1 (SP 800-218, final, February 2022) is the baseline; SSDF 1.2 (SP 800-218 Rev. 1) was an initial public draft in December 2025 and is tracked, not applied. SP 800-218A (July 2024) adds generative-AI and foundation-model practices; it applies to ASMH's own AI supply chain (model inventory and requalification, C04.6) and to the AI/ML product profile. This is a practice-level mapping, not a compliance claim; clause-level work is story S0.1.4 and document 16.

### 3.1 Products ASMH builds

The threat model above is for ASMH itself (system A). Each product ASMH builds (system B) gets its own threat model, ASVS level and security obligations before implementation (C13.20). Document 16 keeps the two applicability matrices separate.

## 4. v1 deployment specification (single node)

| Item | Specification |
|---|---|
| Host | One Linux host with KVM, 16 vCPU, 64 GiB RAM, 1 TB NVMe (TBC in phase 0); full-VM fallback where KVM is unavailable (DD-04) |
| Processes and users | `asmh-cp` (API, core, OPA sidecar, outbox dispatcher, executor), `asmh-broker`, `asmh-signer`, `asmh-verification-controller`, `asmh-build-service` (phase 4), `asmh-eval` (separate VM where available); each a separate Unix user with its own systemd unit |
| Storage | SQLite (WAL) on an encrypted volume; Git bare repositories; content-addressed artifact store; evidence store append-only; protected stores on a separate encrypted volume readable only by `asmh-verification-controller`; sealed sets on a volume mounted only into the eval VM |
| Network | Host firewall default deny; microVMs on an isolated bridge whose only route is the egress proxy; candidate VMs on a separate bridge reachable only from the controller; mTLS between services |
| Keys | KMS (cloud KMS or an HSM-backed local KMS) with one key per project; signer is the only KMS client |
| Backups | Daily full backup plus continuous event-log shipping; monthly automated restore test (NFR-PR-07) |
| Observability | OpenTelemetry collector with redaction; traces and decision logs retained per data class |
| Upgrades | Blue-green restart of `asmh-cp` from the event log; adapters and policy bundles versioned and probed before activation |
