# ASMH implementation prompt kit — Draft.6

This is an implementation aid, not a new architecture or a certification. It uses the delivered Draft.6 package as baseline. All 897 entries in its release manifest were independently checked against their SHA-256 values when preparing this kit. The baseline inventory is extracted from the supplied RTM, acceptance catalogue, backlog, fidelity YAML and risk register; it does not assert those specifications are complete or correct. The kit does not include the original design ZIP or papers; use your existing copies.

## Setup
1. Create a new implementation repository. Extract `ASMH-v1.0-detailed-design-draft6.zip` under `design/baseline/`. Place the master, Developer Design Guide and papers under `design/research/` (PDFs may be outside Git if confidential/large). Protect the baseline directory and its tag from builder writes. Make a separate mutable approved-CR overlay.
2. Copy `AGENTS.md` into the implementation repository root (or reference it from the coding tool's persistent instructions, e.g. CLAUDE.md). Keep the remaining kit in an `implementation/` directory. Copy `implementation-ledger.template.json` to `implementation-ledger.json` in a reviewer-controlled location. The implementation lead maintains candidate mappings; the independent reviewer owns acceptance verdicts; owner approves decisions. Enforce this with real permissions.
3. Run `python implementation/check_inventory.py implementation/implementation-ledger.json`. It detects missing/extra identifiers, digest mismatches and a few empty evidence/approval references; it does NOT verify evidence authenticity, execute tests, validate semantic completeness or authorize progression. Keep it in CI alongside stronger checks. The initial template must show zero accepted/closed entries.
4. Start a new AI coding session with `prompts/01-bootstrap.md`; work through dependency-coherent batches using Prompt 2, independently verify each candidate using Prompt 3, accept each phase using Prompt 4, resume via Prompt 5, and use Prompt 6 for final acceptance. Never request all phases in one context. The prompts use placeholders for phase, story IDs and commit.

## Evidence record (recommended fields; reviewer-controlled, not a change to ASMH's own K3 contract)
For every evidence reference: requirement/story/obligation ID, baseline digest and approved CR versions, candidate commit/tree and artifact digest, environment/config/tool versions, command or observation procedure, expected result, observed result, exit code where applicable, raw log/artifact path and SHA-256, timestamp and reviewer identity. Separate simulator from actual-runtime evidence; a build, inspection or analysis may be the appropriate verification method for a non-runtime obligation. For acceptance, reference a protected reviewer verdict and owner decision where required. Keep historical evidence append-only and invalidate stale verdicts after changes. Requirements with multiple stories need all their applicable obligations, not just one code link.

## Known open design gaps
R31 remains open: incident-to-repair proposal authority, canary exposure after dependency denial, bad rollback target, scoped constraint on exact final tree, monotonic release ordering and language detector mismatch. Treat these as required implementation actions before their affected boundaries are enabled. Also reconcile R24–R30, real judge calibration, standards mapping and actual vertical-slice tests. The formal-model and validation reports are simulation results, not production evidence. Use the baseline's own phase exit checks and open-risk register; do not assume a risk is closed because an earlier review tested it.

## Phase plan
- Phase 0: 23 stories / 21 first-delivered requirements — frozen inventory, schema/contract checks, evaluation corpus, formal checks, CI, real benchmark environment.
- Phase 1: 105 / 152 — reliable control plane, real sandbox and one runtime, real verification and product execution, crash recovery and cumulative gate tests.
- Phase 2: 34 / 38 — real research, repository understanding, ARC/TraceDev, adaptive product exploration and research-to-code vertical slice.
- Phase 3: 6 / 6 — actual Git/CI/issue tracker integration, review, knowledge and stakeholder acceptance.
- Phase 4: 10 / 10 — exact artifact provenance, staging, release gates, safe canary and rollback; close applicable R31 risks before exposure.
- Phase 5: 21 / 18 — advanced research, reproducibility, N-version and isolated parallelism; controlled evaluations.
- Phase 6: 8 / 8 — operational repair, incident/maintenance lifecycle, health, retirement; real incident-to-repair path.
- Phase 7: 3 / 3 — enterprise scale conditional on owner-approved scope.
- Phase 8: 3 / 3 — offline improvement, protected mandatory floor, independent promotion evidence.

The original backlog is authoritative for exact acceptance, prerequisites and ordering. Counts show first-delivery requirements, not effort; prior-phase obligations must continue to pass.
