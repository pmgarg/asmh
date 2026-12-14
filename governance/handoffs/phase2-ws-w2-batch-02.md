# Phase 2 workstream w2 (P2-2), batch 2: trace construction, independent validator, behavioural kinds, product package

Branch `phase2/ws-w2-trace` = batch 1 (`phase2/ws-w2-constraints` 0354a22) + this batch. Builder evidence, not
acceptance. Stories:
* S2.5.1 (FR-DT-04), S2.5.2 (FR-DT-05), S2.6.5 (FR-DT-06), S2.7.5 (FR-DT-07), S2.7.7 (FR-DT-08);
* LLD C18.3 to C18.7.
The ledger is untouched: phase 2 stays NOT_STARTED until A's phase 2 plan.

## New files only (asmh/thread is B's package; no existing file changed)

* `asmh/thread/trace_builder.py` (S2.5.1). It builds K5 TraceLink proposals from five sources:
  * the compilation: realises, covers and derives (COMPILER_DERIVED);
  * commit trailers: produced_by and depends_on (COMMIT_TRAILER);
  * AST name and signature match: implements (STRUCTURAL_ANALYSIS);
  * coverage: tests to a symbol and to an obligation (STRUCTURAL_ANALYSIS);
  * builder provenance: implements (AGENT_PROPOSED).

  Every link is PROPOSED with a deterministic id. `propose_all` submits through `TraceGraph.propose` and is
  idempotent. `python_symbols` is a stop-gap Python AST index until w1's C08 index (S2.1.1) exists. Edge
  directions follow the normative trace-edge-rules.yaml, which differs from LLD C18.3's informal table (noted in the
  module).
* `asmh/thread/trace_validator.py` (S2.5.2, S2.6.5). `TraceValidator` computes all four assurance levels itself:
  * structural: the triple is allowed, the endpoints are current, the symbol signature matches the interface, and
    coverage shows the test executing the symbol;
  * semantic: an independent TRACE_DISCOVERY link stored by the controller, or a human confirmation. A judge
    MATCH passes, NO_MATCH fails, and ABSTAIN never validates;
  * behavioural: through `trace_behaviour`;
  * release_bound: checked against the release manifest.

  It also:
  * gives each link a status of VALIDATED, REJECTED, PROPOSED or STALE;
  * produces the C18.4 findings, completeness ratios and blocking findings, a K5 `trace-validation-report`, and
    TraceDev feedback items per role;
  * `apply` records the decisions through `TraceGraph.validate`;
  * `req2(report, candidate_commit)` is REQUIREMENTS gate item REQ-2.
* `asmh/thread/trace_behaviour.py` (S2.7.5). Each behaviour kind maps to an obligation kind with a deterministic
  checker: transition sequence, message sequence, data flow, interleaving and timing bound. Too little observation
  is UNKNOWN. `assess` gives behavioural PASS only for a controller-observed PASS of the matching kind, bound to the
  exact versions and release. Otherwise the level is STRUCTURAL and a gap is routed to DESIGN, IMPLEMENTATION or
  VERIFICATION_JOB.
* `asmh/thread/product_package.py` (S2.7.7):
  * generates AGENTS.md, README.md, specs/, architecture/{decisions,contracts,boundaries}/ and engineering/*;
  * each file carries a header with its source ids, versions and digests plus the body digest;
  * `check` reports stale, hand-edited (which becomes a change proposal), missing, extra and leaked files;
  * restricted data classes and protected, held-out or evaluator items are dropped, and the output is scanned for
    protected ids, digests and markers (PolicyDenied).

## Tests (26 new, all pass; cumulative trace and requirements suites 171 pass)
`tests/dev/test_p2_trace.py`, `tests/dev/test_p2_product_package.py`:
* AT-FR-DT-04: builder links stay PROPOSED; a VALIDATED proposal is refused; VALIDATED without evidence fails K5.
* AT-FR-DT-05:
  * on the seeded repo the validator finds the planted orphan requirement, unused interface and two unjustified
    changes (one in a protected path);
  * the verdict is INCOMPLETE and REQ-2 fails. With the defects removed the report is COMPLETE and REQ-2 passes,
    but only for that commit.
* AT-FR-DT-06:
  * an edge outside the rules is rejected by both the validator and the store, and a signature mismatch is
    rejected;
  * a realises link without semantic assurance stays PROPOSED, and ABSTAIN is never valid;
  * a forged discovery (wrong identity) is ignored;
  * a changed endpoint makes a link STALE;
  * `apply` writes new link versions.
* AT-FR-DT-07:
  * a structural-only link stays STRUCTURAL with a VERIFICATION_JOB gap, and a missing obligation routes to DESIGN;
  * a wrong obligation kind does not count, a FAIL routes to IMPLEMENTATION, and another release does not count;
  * a seeded wrong transition order FAILS;
  * the other four kinds each have positive and negative cases.
* AT-FR-DT-08:
  * the sample package is generated, AGENTS.md alone gives the build/test commands, constraints, ADRs and
    protected paths, and generation is deterministic;
  * a hand edit is detected and becomes a proposal, and a source change marks files stale;
  * a protected test or held-out task never appears, and a protected id quoted inside an allowed entity refuses
    the package.

Checked: lint-imports KEPT; pyflakes clean.

## Open items for owners
1. B: `TraceGraph.validate` computes structural only from endpoint currency. The validator's deeper structural FAIL
   (signature mismatch, no coverage) cannot be recorded as REJECTED through it. Today it is reported in
   `invalid_edges` and the link stays PROPOSED, so it never counts. Proposed fix: accept a structural FAIL (a
   downgrade only) from the validator identity.
2. D: the verification controller assembles `Baseline`:
   * from the accepted compilation, approved requirements, C08 symbols and coverage at the candidate commit, the
     diff regions, controller obligation observations and the release manifest;
   * it runs `TraceValidator.run`, signs the report through the evidence producer, and the REQUIREMENTS gate calls
     `req2`.
3. A: P10 can move from `trace_report_complete` to the signed validation report once D composes item 2. Phase 2
   switches the `independent_trace_discovery` capability on.
4. w1 (C10/C08): behaviour kinds per requirement and obligation kinds per test obligation have no K5 field. The
   validator takes them as Baseline inputs (`behaviour_kinds`, `obligations`). Raise a focused CR if the compiler
   needs to persist them in the design compilation.
