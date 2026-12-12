# ASMH security architecture, implementation record (S0.1.4, NFR-SE-07)

Status: **APPROVED by the owner (Prateek) on 2026-12-12 14:08 UTC, subject to the documentation updates recorded below
(applied in this revision)**, against main 0713dac. Story acceptance: "Document reviewed by Prateek; every clause row
has an owner and a requirement link". This record maps documentation and phase 0 builder evidence; it is **not** a
claim of operational compliance or certification with any framework or standard.

## What this adds to the frozen design
The frozen design's document 08 (`design/baseline/08-security-architecture.md`) already carries the asset list, the
STRIDE threat model per trust boundary B1-B6 plus egress and integration paths, the SSDF/SLSA practice-level mapping
and the v1 single-node deployment specification. This record does not repeat or change it. It adds:

1. **Clause-level map for the public frameworks**, `governance/security/compliance-map.yaml`:
   * all 42 active task ids of NIST SP 800-218 SSDF 1.1 (Table 1), each with owner, requirement ids, ASMH mechanism
     and an honest status (SPEC, PHASE0 with code pointer, or ADOPTER);
   * the OWASP Top 10 for Agentic Applications 2026 (ASI01-ASI10), each mapped the same way;
   * the seven trust zones Z0-Z6 with owner and requirements.
2. **Licensed standards** (ISO/IEC/IEEE 12207, 27001, 42001, ...) stay at scope level in
   `asmh/gates/contracts/standards-controls.json` (S0.5.1): clause numbers need the licensed texts (risk R08).

## Phase 0 status in one view
| Area | Built in phase 0 | Still design only |
|---|---|---|
| Toolchain integrity (PO.3, PW.6) | uv lock, SHA-pinned actions, digest-pinned runner image, hash-checked wheels | approved tool/MCP registry |
| Environment separation (PO.5.1, ASI05) | KVM evidence: agent trials in a per-trial Firecracker microVM on the owner's KVM runner (no network, or gateway-only egress; key held by the host gateway, leak scan per trial; S0.3.7, runs 48842217096 isolation probes and 48878798478 the CR-0006 baseline, 275 VMs). Grader isolation evidence: all agent-written and third-party code is graded or built only in the isolated grader container (`--network none`, no capabilities, read-only root, non-root uid, empty env, hidden tests read-only; review 05 IR18), with attack probes in CI and on the runner | cross-project isolation (R05); in-process result forgery by an imported candidate module is a residual grader-integrity risk |
| Source protection (PS.1.1) | branch protection on `main` with required checks verified from the host's API; reviewer register with role separation and owner-confirmed signed exit evidence bound to `git:<commit>:<tree>` (format `asmh-exit-evidence/2`: owner confirmation and its time are inside the signature, review 05 IR21) | integration controller |
| Reviewer credentials (PO.2.1, PW.2.1) | HMAC-SHA256 and SSH-Ed25519 credentials (`tools/reviewer_cli.py provision`, `ssh-keygen -Y` sign/verify, no private key in the repository). Registered by the owner: RELEVANCE_REVIEWER `chatgpt-relevance-reviewer` (HMAC, 2026-12-12 10:22 UTC) and INDEPENDENT_VERIFIER `owner-independent-verifier` (SSH-Ed25519, 2026-12-12 14:08 UTC), separate identities | signing of exit evidence happens on the owner's side only |
| Secure defaults and policies (PW.9, PW.4.1, ASI10) | mandatory controls const-true and tighten-only (CR-0003); non-boolean floors (CR-0004) checked against owner-approved policies: trust policy v3 and dependency admission policy v4 ACTIVE in `asmh/core/contracts/approved-policies.json` (v1/v3 SUPERSEDED, no downgrade). Approved for phase 0 development and configuration validation only | production enforcement needs a signed C14 owner approval over the active digest; policy engine (phase 1) |
| Authority invariants (ASI03, ASI09) | independent TLA+ models, TLC finds all injected faults (S0.5.3) | runtime enforcement (phase 1) |
| Evidence trust (PO.4.2) | sealed-store hash-chained access log; exit decisions UNVERIFIABLE without signed verifier evidence; SR-23 promotion refused without signed evaluation evidence (IR20) | signed evidence store (K3) |

## Open security risks carried (unchanged restrictions)
R05 (runtime fault injection; cross-project isolation untestable yet), the residual grader-integrity risk (a candidate module imported into pytest could falsify that process's own report), R08 (licensed clauses), R31 (rollback
restores a just-repaired release, reproduced by the Release model). Each stays OPEN with its existing restriction and
is carried to its designated stage. Detailed SLSA mapping (PS.2.1, PS.3.1, PS.3.2) and the clause-level mapping of the
licensed standards stay as obligations: SPEC rows here and scope-level rows in `standards-controls.json` until the
release stages and the licensed texts are available.

**IR18 model API-key rotation (separate owner-confirmed operational activity):** until commit 279e7af five greenfield
tasks' agent code was graded as a local process on the credential-bearing runner. The injection fixture's network
calls target `.invalid` domains, so leakage is unlikely, but the owner was asked to rotate the model API key and may
re-register the runner. This record does not claim the rotation; it is confirmed by the owner separately.

**IR18 owner confirmation, 2026-12-12 15:51 UTC:** the owner stated in the implementation thread that he has rotated
the model API key. This is recorded as the owner's statement. The builder never sees the key and cannot verify the
rotation.

**New on 2026-12-11: the repository is public** (the owner switched visibility so that CI minutes are not limited).
Two consequences: (1) the evaluation corpus, including SEALED-1 hidden tests and reference solutions, is now publicly
readable, so the sealed set can no longer be treated as uncontaminated for future models or for any agent with web
access (FR-EV-05 integrity; P11#04 was already PARTIAL because the bases are public repositories); a fresh sealed set
held outside the public repository is needed before any final (sealed) evaluation. Review 02 (IR09) applied this: SEALED-1 is
retired as CONTAMINATED in the set registry, its tasks are public development benchmarks (PUBLIC_DEV), the repository
corpus refuses SEALED tasks, and sealed material may only live in an access-controlled store outside the repository
(`asmh/evals/sealed.py`: HMAC-authenticated evaluation-service credentials, transactional single-use registry). No
runtime Z6 isolation is claimed until that store runs on separate infrastructure. (2) Pull requests from forks can
trigger workflows: the setting "Require approval for all outside collaborators" should be on, and no workflow may use
`pull_request_target` with repository secrets.

## Owner review, 2026-12-12 14:08 UTC
APPROVED subject to focused documentation updates, all applied in this revision: compliance mapping reflects the
completed KVM and grader-isolation evidence; CR-0004 floors and the approved trust v3 and dependency admission v4
policies are reflected; reviewer credential and Ed25519 status updated; IR18 key rotation kept as a separate
owner-confirmed operational activity; R05, R08, R31 and the residual grader-integrity risk retained with their
restrictions; detailed SLSA and licensed-standard mapping obligations retained; no operational compliance or
certification is claimed from documentation coverage. No architectural redesign. Corrections to rows still go into
`compliance-map.yaml`; the test keeps every row linked and refuses overstated statuses.
