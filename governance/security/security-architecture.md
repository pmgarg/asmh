# ASMH security architecture, implementation record (S0.1.4, NFR-SE-07)

Status: **draft for owner review** (Prateek). Story acceptance: "Document reviewed by Prateek; every clause row has an
owner and a requirement link". Not a compliance claim.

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
| Environment separation (PO.5.1, ASI05) | agent trials in a per-trial Firecracker microVM on the owner's KVM runner (no network, or gateway-only egress; key held by the host gateway, leak scan per trial; S0.3.7). All agent-written and third-party code is graded or built only in the isolated grader container (`--network none`, no capabilities, read-only root, non-root uid, empty env, hidden tests read-only; review 05 IR18), with attack probes in CI and on the runner | cross-project isolation (R05); in-process result forgery by an imported candidate module is a residual risk |
| Source protection (PS.1.1) | branch protection on `main` verified from the host's API; reviewer register with role separation and owner-confirmed signed exit evidence bound to `git:<commit>:<tree>` (review 05 IR21) | integration controller; reviewer keys not yet provisioned by the owner |
| Secure defaults (PW.9, ASI10) | mandatory controls const-true and tighten-only (CR-0003) | non-boolean floors (CR-0004), policy engine |
| Authority invariants (ASI03, ASI09) | independent TLA+ models, TLC finds all injected faults (S0.5.3) | runtime enforcement (phase 1) |
| Evidence trust (PO.4.2) | sealed-store hash-chained access log; exit decisions UNVERIFIABLE without signed verifier evidence; SR-23 promotion refused without signed evaluation evidence (IR20) | signed evidence store (K3) |

## Open security risks carried
R05 (runtime fault injection; cross-project isolation untestable yet), grader residual risk (a candidate module imported into pytest could falsify that process's own report), R08 (licensed clauses), R31 (rollback
restores a just-repaired release, reproduced by the Release model), reviewer keys (IR07/IR21: code done, owner provisioning open), CR-0004 floors.

**2026-12-12 (review 05 IR18):** until commit 279e7af five greenfield tasks' agent code was graded as a local process on the credential-bearing runner. The injection fixture's network calls target `.invalid` domains, so leakage is unlikely, but the owner was asked to rotate the model API key and may re-register the runner.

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

## Review requested
Please check that (a) the owners are the right roles, (b) the statuses are not overstated, and (c) no ADOPTER row
should be ASMH's responsibility. Corrections go into `compliance-map.yaml`; the test keeps every row linked.
