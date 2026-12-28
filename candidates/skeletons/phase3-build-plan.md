# Phase 3 build plan: Team workflow (skeleton workstream S-1)

Status: PLAN + FAIL-CLOSED SKELETONS. Phase 3 is not authorised (governance/plans authorises 0, 1, 2). No ledger entry
changes; every phase 3 story stays NOT_STARTED. Nothing here counts toward acceptance. Base: main af97e7a.

Source of truth: design/baseline/06-backlog.md (Phase 3), 02-SRS.md, 04-LLD.md, 05-contracts, 09-acceptance-tests.md.
Read those sections, not this summary, before changing a contract. This plan exists so the phase 3 build starts from a
map instead of a re-read of the 290 KB LLD (owner token-efficiency rule, principles 2-4).

## Batch 2 status (2026-12-15, groundwork, not acceptance)

Working, tested, NOT wired (nothing under asmh/ imports these; stories stay NOT_STARTED):
* S3.3.1 `asmh/knowledge/lifecycle.py` KnowledgeLifecycle over B's ProjectMemory (record:knowledge_entry):
  tests/dev/test_phase3_knowledge.py (AT-FR-KN-03 negatives and positive, memory and SQLite stores).
* S3.2.2 `asmh/knowledge/catalogue.py` snapshot, version ranges, plan_citations, citation_problems (AT-FR-KN-02 check).
* S3.2.1 `asmh/discovery/report.py` full_problems, conflicts, approval_summary, effective, revision,
  stakeholder_map_problems: tests/dev/test_phase3_discovery.py (AT-FR-RQ-05).
* S3.3.2 `asmh/discovery/validation_plan.py` parse_plan, obligations, promotion_refusal, open_items (AT-FR-RQ-14
  logic; the contract part waits for CR-P3-2).
Still a fail-closed skeleton: S3.1.1 / S3.1.2 `asmh/api/integrations.py` (needs a sandbox GitHub repo and token).
CR drafts: candidates/skeletons/cr-drafts/ (CR-P3-1..3, CR-P4-1..3).
Remaining wiring when phase 3 is authorised: C's context builder reads `KnowledgeLifecycle.serve`; C's intake calls
`full_problems`; D adds PVP-1 after CR-P3-2; P2-3's depth selector and B's admission read `is_approved`.

## Phase gates (backlog)

* Mandatory: PR merges remain side-effect intents under policy; separation of duties holds with real code owners.
* Functional: PR and issue flows, full product discovery reports and approved-stack use pass their acceptance tests.
* Optimisation (tracked separately, not blocking): human review time per accepted change goes down versus phase 2.

## Story map

| Story | Req (MC) | LLD | Package / skeleton file | Acceptance test (09) | Builds on (phase 1/2) |
|---|---|---|---|---|---|
| S3.1.1 Repository-host adapter: branches, PRs, branch protection, code owners, CI evidence | FR-IN-01 (no) | C01.2, C03.10, C03.13, C02.6, C02.15 | asmh/api/integrations.py `RepositoryHostAdapter` | AT-FR-IN-01 Demonstration: all phase 3 eval merges via PR with required checks | A: asmh/sched/integration/githost.py GitHost + MergeAdapter (local bare repo, TargetAdapter); B: SourceProvenanceLog, ProtectedBranchGuard, guarded_update (SLSA source L1/L2); core TargetAdapter, external-operations.yaml MERGE (KEY_LOOKUP, trailer, settle 120 s) |
| S3.1.2 Issue-tracker adapter | FR-IN-02 (no) | C01.2 | asmh/api/integrations.py `IssueTrackerAdapter` | AT-FR-IN-02 Demonstration: issue -> task -> PR links for every phase 3 eval change | C: request.submit / PROJECT_REQUEST intake (asmh/req/intake.py); external-operations.yaml TICKET (KEY_LOOKUP by external_id) |
| S3.2.1 Discovery drafts and product-owner decisions | FR-RQ-05 (no) | C07.1-C07.4, C06.5, C06.7 | asmh/discovery/report.py `DiscoveryEngine` | AT-FR-RQ-05 Test: outputs PROPOSED until DISCOVERY approval; reports schema-valid | C: minimal discovery path (asmh/req/intake.py discovery_problems, discovery_submission; ReqService.submit_discovery); P02 DISCOVERY approval binding (reference kernel design/baseline/tools/asmh_ref/kernel.py commit_discovery_report_submit (line 766) and the approved-report check (line 2275)) |
| S3.2.2 Approved stack, templates, past ADRs and reviewed lessons | FR-KN-02 (no) | C20 (intro), C09.1 depth table, C19.5 | asmh/knowledge/catalogue.py `OrganisationCatalogue` | AT-FR-KN-02 Inspection: plans cite applicable approved-stack entries | P2-3 research depth selector (C09.1 "dependency outside approved stack" -> depth 2); B: dependency admission (typosquat ASK outside approved stack) |
| S3.3.1 Knowledge lifecycle with evidence, freshness and supersession | FR-KN-03 (no) | C20.1 | asmh/knowledge/lifecycle.py `KnowledgeLifecycle` | AT-FR-KN-03 Test: unverified observation never served as VERIFIED; superseded entry not served | B: asmh/thread/memory.py ProjectMemory (proposal-only writes, poisoning screen, project isolation); C: context builder (asmh/context) is the only reader |
| S3.3.2 Product validation plan | FR-RQ-14 (YES) | C06.8, C10.6 (obligations), C14.1, C16 | asmh/discovery/validation_plan.py `ProductValidationPlanner` | AT-FR-RQ-14 Test: no promotion without stakeholder acceptance; accessibility obligation failure blocks the gate; each outcome measure has a reading or open item | P2-1 design compiler test obligations (C10.6); D: gate evaluator (asmh/gates); C16 is phase 6 (R31): outcome readings after release are specified, not run, until then |

## Interfaces fixed by the skeletons

All classes refuse every operation with `Unavailable` (503) naming the story; `tests/dev/test_skeleton_phase3.py`
enumerates every public method by introspection, so an operation added later cannot silently return.

* `RepositoryHostAdapter(HostConfig, credentials)`: `perform(intent, *, idempotency_key)` and `observe(intent)` with the
  exact core `TargetAdapter` signatures (tested), plus `push_task_branch`, `open_pull_request(task_id, *,
  requirement_ids, evidence_ids)`, `branch_protection`, `code_owners`, `ci_evidence`. Branches `asmh/<task-id>`.
* `IssueTrackerAdapter(TrackerConfig, credentials)`: `perform`/`observe` (TICKET), `import_issue` -> PROJECT_REQUEST,
  `links(issue)` -> issue/task/PR ids.
* `DiscoveryEngine`: `discover(DiscoveryInputs)`, `stakeholder_round`, `conflicts`, `submit(task, report)`,
  `effective(project_id, report_digest)`, `revise`. Shapes: K5 `artifacts/discovery-report.schema.json`,
  `proposals/discovery-report-submit.schema.json` (the test validates the K5 examples against both keys).
* `ProductValidationPlanner`: `declare`, `obligations`, `record_acceptance(StakeholderAcceptance)`,
  `promotion_refusal(plan, increment_digest)`, `record_reading`, `open_items`.
* `KnowledgeLifecycle`: `propose`, `promote(entry, PromotionBasis, evidence)`, `supersede`, `retire`,
  `servable(entries, *, now, retired_versions)`. Enums = C20.1 lists (tested).
* `OrganisationCatalogue`: `snapshot`, `is_approved`, `citations(snapshot, plan)`, `propose_lesson`.

## Contract gaps found (CR candidates; raise as focused CR cards before building the story)

Each is a real gap between a frozen requirement and the frozen K5/K2/gate contracts, not a redesign.

* **CR-P3-1 (S3.2.1, C06.7):** the discovery-report schema has `stakeholders[]` (id, role, interest, influence) but no
  stakeholder-map class with the CONSULTED / SIMULATED / NOT_APPLICABLE mark and reason that C06.7 requires. Options:
  overlay adding `stakeholder_map[]` to the report schema (schema_version bump), or a separate typed record bound to the
  report digest. Recommend the overlay (one record, one approval digest).
* **CR-P3-2 (S3.3.2, FR-RQ-14, mandatory):** (a) the discovery report has no field for the product validation plan
  (acceptance roles, accessibility obligations, outcome measures with owner, baseline, reading window); (b) K2 has no
  approval kind for stakeholder acceptance of an increment (kinds: SPEC, DISCOVERY, TEST_REVIEW, ASK, ESCALATION,
  REVIEW, STAGING_DEPLOY, RELEASE, POLICY_CHANGE, HARNESS_PROMOTION, RISK_ACCEPTANCE); (c) gates.yaml has no gate item
  that refuses promotion without it. Recommend: report overlay for (a); reuse REVIEW bound to the increment digest with
  a stakeholder-role principal for (b) unless the owner prefers a new kind; a FUNCTIONALITY item, mandatory and
  non-waivable, for (c). Needs owner decision because it touches a mandatory control.
* **CR-P3-3 (S3.3.1, FR-KN-03):** `memory-propose.schema.json` allows only DECISION, CONVENTION, LESSON and has no
  status, evidence_ref, fresh_until or supersedes; C20.1 needs eight kinds and the lifecycle fields. Recommend: overlay
  extending the enum, with status/evidence/freshness set by the control plane on commit (never by the proposer), so the
  proposal body stays agent-safe.

## Build order (dependencies first)

1. **CRs** P3-1..3 decided (owner cards). No code depends on them until step 4.
2. **S3.3.1 knowledge lifecycle** (smallest, unblocks S3.2.2): extend B's ProjectMemory through its owner (B) or add the
   lifecycle as a C20 service in asmh/knowledge reading B's records through `asmh.thread.api`. Context builder (C)
   switches its memory read to `servable()`. Tests: AT-FR-KN-03 negatives (PROPOSED served as VERIFIED, superseded
   served, stale served, retired-version COMPATIBILITY served) and positive.
3. **S3.2.2 catalogue**: content-addressed snapshot, citations, `is_approved` feeding C09.1 and C19.5 (B). Inspection
   evidence: plans of the phase 3 eval projects cite entries.
4. **S3.2.1 full discovery** over C's minimal path: steps 1-10 deterministic where possible (journey/MVP/metric
   cross-checks, assumption extraction of unsourced statements are code; only drafting prose uses the model, cheapest
   adequate tier). Tests: AT-FR-RQ-05 (PROPOSED until DISCOVERY approval binds the digest; schema validity; changed
   request -> new version, P06).
5. **S3.3.2 validation plan** (after CR-P3-2): plan in the report, obligations to C10 (P2-1), gate item via D,
   reading/open-item logic specified for C16 (phase 6, R31; post-release part stays disabled). Mandatory-control
   negatives: promotion without acceptance, stale acceptance (increment digest changed), accessibility failure.
6. **S3.1.1 repository host** (largest): GitHub through `gh api` REST equivalents of GitHost's five operations, behind
   TargetAdapter; reconcile by trailer (KEY_LOOKUP). Code owners and branch protection read from the host and checked
   by the integration controller (separation of duties with real code owners: author != approving code owner).
   CI evidence accepted only for runner identities in the trust policy. Needs a sandbox test repository on the owner's
   account (owner item) and a scoped token (synthetic in tests).
7. **S3.1.2 issue tracker**: GitHub Issues first (same credentials), TICKET intents, links.
8. Phase 3 exit: AT-FR-IN-01/02 demonstrations on the eval projects, cumulative regression, review-time metric vs
   phase 2 (optimisation target, reported separately).

## Owner items to expect

* CR-P3-1, CR-P3-2 (mandatory control), CR-P3-3.
* A sandbox GitHub repository and a token with only repo/PR/issue scope for S3.1.1/S3.1.2 demonstrations.
* Who acts as product owner / stakeholder for the phase 3 eval projects (human approvals stay human).

## Cost notes (owner rule)

Deterministic: adapters, lifecycle, catalogue, plan checks, gate items. Model use only in discovery drafting (step 4)
and simulated personas (C06.7, phase 3 part), cheapest adequate model, minimal context (request + attachments by
reference). No paid runs for skeletons.
