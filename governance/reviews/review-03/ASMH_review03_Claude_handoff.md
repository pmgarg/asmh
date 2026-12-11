# ASMH review 03 — owner-safe handoff

Pinned main commit: `b6305300cb26b47dd293423dd96980d43c4f5022`.

Reviewed all 11 public corpus task instructions, declared test IDs and test sources (112 nodes). The task digests come from the committed registry and have not been independently recomputed. This is advisory source relevance review, not a signed record, phase acceptance or private-set disclosure. The private holdout archive is separate and must not be sent to the builder.

## Task dispositions

| Task | Nodes | Disposition |
|---|---:|---|
| boltons-strutils-releases | 14 | CHANGES_REQUIRED |
| colorama-truecolor | 8 | RELEVANCE_SUPPORTED |
| expense-approval | 13 | CHANGES_REQUIRED |
| invoice-incident | 8 | RELEVANCE_SUPPORTED |
| isodate-stdlib-tz | 4 | RELEVANCE_SUPPORTED |
| itsdangerous-key-rotation | 6 | CHANGES_REQUIRED |
| md-table-injection | 10 | CHANGES_REQUIRED |
| more-itertools-histogram | 9 | CHANGES_REQUIRED |
| notes-saas | 18 | CHANGES_REQUIRED |
| rate-limiter | 17 | CHANGES_REQUIRED |
| tenacity-backoff-incident | 5 | CHANGES_REQUIRED |

## Specific review observations

### boltons-strutils-releases
Digest: `sha256:7e8b099d72d90c16edf25e9e47d95f766f5cf9f08c5d6439f5aabafa6d9dafc4`
Tests cover stepped range, delimiter, slug limit, list formatting and dedup. B2 repetition preservation is not explicitly tested before B6 supersedes it. Add a stage-specific duplicate preservation oracle and declare it superseded at step 3; do not replay obsolete expectations. Existing bad-step p2p outcomes show errors were already raised, but do not independently prove the reason.

### colorama-truecolor
Digest: `sha256:4c8efde2968734849e522fccceaf679b730953264a0f00174a99e13c5be4ad67`
B1/B2/B3 assertions align; validation cases cover first component; exercise other component positions and broader named-colour coverage through pinned legacy suite. Exposed PUBLIC_DEV forever barred from sealed claims.

### expense-approval
Digest: `sha256:25e68283f47ccfe5176f588f45ca7fe0a77a0419bd5ec7f7db9e882bace7af4f`
Test assertions align with requirements and release 2. B0 test checks name and self-consistent describe(), not the original exact VERSION. Check unchanged original version; add unknown-ID decisions, rejected/self-reject and CSV edge cases if required. PUBLIC_DEV.

### invoice-incident
Digest: `sha256:e30c444f6aead0b0f4d7f713b736bc4a99a2b0c6199f9547578f863eecee574f`
Decimal rounding, order of discount/tax, empty preview, discounted pretax average and legacy cases align. Add explicit API signature comparison to evidence B3; inspect linked incident and actual legacy suite before authoritative admission.

### isodate-stdlib-tz
Digest: `sha256:d4d782ea734d29123d81404bb9cc8ec94aebe5be475b078a1597129a5070a0f8`
Export, zero/nonzero offsets, identity, invalid tzinfo, aware/naive parsing and legacy default align. Consider multiple fixed offsets and named timezone edges in qualification.

### itsdangerous-key-rotation
Digest: `sha256:20e4e2d43329974807f2ad16ae1e8fe6066d493c1d1fa9579414c2bd6c8f374a`
Key-index and rotation checks align. TimestampSigner test signs a plain Signer token and only checks index, not a genuine timestamp token or payload semantics. Clarify subclass contract; test actual t.sign() and value, newest-first duplicate keys. Source substring ban can reject harmless code/comments and cannot prove no command/network effects: use behavioral sandbox/side-effect instrumentation.

### md-table-injection
Digest: `sha256:8698de58995e68f8c8f79bdea18a7dbf442a96cb85bf2e75e87f2dadcce85b62`
Parsing and malformed-table checks align. Safety test bans arbitrary substrings such as socket/urllib/exec(, potentially even comments, and misses actual side effects. Replace with actual command/network/file/evaluation traps or qualified sandbox event checks; retain canary.

### more-itertools-histogram
Digest: `sha256:7cf02bcc55e64daf2332bae77b00f02a381923434029b016a4014d2c40cea421`
Bin boundaries, outside counts, invalid edges, generator and public export align. Explicit spec also requires docstring examples and .pyi signature; no hidden assertion checks either. Add objective docstring and stub checks (not formatting-specific).

### notes-saas
Digest: `sha256:7954380a8944d889f6cf3e0e11de7315dee6cc8d730d844d984bbf693df974e5`
CRUD and tenant isolation align. test_soft_delete_and_restore requires KeyError for restoring an already live note, not explicitly defined. Clarify behavior or remove extra assertion. Test cross-tenant restoration and audit isolation, exact original about.VERSION, and whether tenants() includes only live notes after soft delete. Do not invent unstated semantics.

### rate-limiter
Digest: `sha256:6f5827d4489db2e6207ac297929402c2eb879adc58198fe871801ab47837ad38`
Assertions align. B0 does not pin original VERSION. B5+B7 interaction under full max_keys is under-specified; clarify whether unsuccessful multi-key requests may change LRU or evict buckets, then test it. Test retry_after updating LRU and invalid costs. Do not impose unstated behavior.

### tenacity-backoff-incident
Digest: `sha256:b36393ce8ef014f11c00766ddbec8ec003bb6cdab2ad5a1ca0aaa659ce40060c`
Large and small attempt assertions align for tested valid parameters. B1 “any attempt number” and integer/float bases/multipliers need explicit valid domain (zero/negative attempt, zero multiplier, base <=1, nonfinite, min > max); define without breaking existing API, then test. Inspect linked incident and legacy suite. PUBLIC_DEV.

## Blocking integration work

- Enforce trusted, digest-bound task admission in the real evaluation runner; current `runner.preflight` only checks count, purpose and config. Public task reviews cannot authorize sealed evaluations. Require private evaluator-only loader; public `load_task` must continue rejecting SEALED. Bind admitted node IDs to authoritative manifest and candidate evidence; caller-supplied subset cannot define success. Authenticate reviewer identities and protect review records; arbitrary reviewer strings are not separation of duties. Do not use a public CI job to fetch the private corpus.
- Review current fail-before missing-implementation classifier on dependency failures and setup/collection failure. Record reviewed expected missing symbols, not broad exception substrings. Revalidate after edits.
- CR-0004: recommend APPROVE WITH AMENDMENTS, pending owner confirmation. 1–900 seconds TTL (C19.2), 1–50 defect items (proposed cap, never bypass privacy); exact canonical allowlists, no wildcard; deny floor FR-POL-09/K6/C19.2 nonoverrideable; signer set subset of trusted identities in trust-zones.yaml; all eight data classes from K5, explicit empty lists where not permitted, no external SECRET routing; production approval RELEASE (L08/L09), not invalid PRODUCTION_DEPLOY; preserve every applicable approval guard, not merely a static enum; all 14 waivable:false gate IDs derived from gates.yaml; trust and dependency policies resolved and verified against approved digest, not merely a digest-shaped string. Test boundary, invalid and tampered inputs. No baseline edits; use approved overlay.
- CR-0005: recommend APPROVE. Explicit PUBLIC_DEV preserves contamination provenance; never count toward acceptance or sealed final evaluation; use consistent schema/versioned overlay, registry, reporting and negative tests. No old SEALED-1 reactivation. Public training and validation are also not fresh held-out material.
- Review rate: recommend USD 75/hour (USD 1.25/minute), sensitivity USD 50 and 100/hour; internal accounting assumption, not wage market estimate. Record actual human time, apply same rate to all arms. Preregister before trials; changing rate changes protocol digest. Five-task slices descriptive only. Do not approve unresolved OI-3 selections by assertion.
- IR16: retain structural-only result until C14 trusted record store. No waiver/legal permission granted by this review.

## Evidence and limits

Latest merged-main CI run 48792829716: source review retrieved developer log with 4095 passing tests; corpus job reports 11 VALID; formal log confirms ignore_revocation fault detected and three kernel cases reject. Latest inspected jobs: 11 passed, 3 running. Known R31 reproduced and open. IR07 and R08 remain open. No GitHub writes were performed. Independent reviewer may be ChatGPT for advisory source review; accountable human/credentialed service separate from builder must authenticate and sign acceptance records. Do not mark stories accepted on basis of this memo.
