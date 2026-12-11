# Candidate handoff - Phase 0 batch 2b (S0.2.1, S0.2.2 CANDIDATE_READY; nothing accepted)

* Baseline 1.0.0-draft.6 (unchanged). Approved CRs: CR-0002 (owner, 2026-12-11 05:12 UTC). Proposed: CR-0003, on
  which the mandatory-config tightening rules depend.
* Branch `phase0/batch-02b` (contains batches 1 and 2a). CI evidence: run 48719126296 on `d845d43`, 12/12 jobs
  green (3,814 dev tests, 0 skipped; ajv 1009 examples, 0 disagreements; validator 20/20 checks, 157/157 negative
  tests). Logs in `candidates/batch-02b/` with SHA256SUMS. Artifacts now upload (9).
* Stories: S0.2.1 (FR-AD-01, **mandatory control**), S0.2.2 (FR-EV-10). Research cards: none linked. Risks: none
  of the phase 0 risk list is closed by this batch.

## Requirement -> code -> test
| Item | Code | Evidence |
|---|---|---|
| S0.2.1 "Loader rejects a profile that removes a core gate" | `asmh/gates/profiles.py` (`read_bundle`, `check_definition`, `apply_profiles`), `asmh/gates/catalogue.py` (gates.yaml validated by the K5 gate-catalogue schema) | `tests/dev/test_profiles.py`: `removes_core_control: true` refused by schema; an addition reusing a core item id (SEC-1) refused; unknown gate refused; the same addition twice refused; postcondition that every core item survives unchanged; no profile = core catalogue |
| S0.2.1 "... or loosens a mandatory control" | `asmh/core/config.py` (`apply_overrides`, `loosening`), rules from `asmh/core/contracts/config.schema.json` (**PROPOSED CR-0003**) | `tests/dev/test_profiles.py` (bundle `config.yaml` turning off default-deny or adding an egress host refused; tightening TTL accepted, base not modified); `tests/dev/test_config_and_capabilities.py` (9 loosening cases refused, 6 tightening cases accepted) |
| S0.2.1 bundle integrity | closed file set, sha256 per file in `bundle.yaml`, no symlinks or directories | unlisted `hook.py`, a changed `profile.json`, and a sub-directory are refused |
| S0.2.1 Web/SaaS profile v0 | `asmh/gates/profiles/web-saas/` (LLD C10.9 kinds UI_VIEW, API_OPERATION, DATA_ENTITY, JOB; LLD 1644 obligations) | six mandatory items WEB-FUN-1, WEB-QLT-1, WEB-SEC-1, WEB-SEC-2, WEB-ARC-1, WEB-QLT-2 added; core items unchanged; `bundle.yaml` checked in sync |
| S0.2.2 "no mandatory control appears" + mc flag in config schema | `asmh/core/config.py` (`build_model` refuses overlap, mc flags must equal `mandatory_config_keys`), `asmh/evals/capabilities.py` (`tune` only a capability's own keys; mandatory key -> PolicyDenied) | `tests/dev/test_config_and_capabilities.py` |
| S0.2.2 "Registry lists every A-GOV-2 capability" | baseline `optimisable-capabilities.yaml` + approved overlay `design/overlays/CR-0002.optimisable-capabilities.yaml` (profile_extras, retries_and_repair, middleware_optional, scheduling), merged additively by `apply_registry_overlays` | `missing_fr_ev_10()` is empty; overlay that redefines a capability, reuses a key or adds a mandatory key is refused; runtime copy identical to the approved overlay |

## Builder interpretations (for the reviewer; none changes the baseline)
1. Bundle format `asmh-profile-bundle/1` (manifest + profile.json + optional config.yaml) is not specified in the
   baseline; it is the smallest format that lets the loader prove what it loaded.
2. The Web/SaaS profile's `project_id` is the reserved catalogue id `prj_00000000000000000000000000` because the K5
   schema requires one and a DOMAIN profile belongs to no project.
3. Layer order `[[DATA_ENTITY], [API_OPERATION, JOB], [UI_VIEW]]`: C10.9 says DATA, API, UI and does not place JOB.
4. Profile gate additions carry no text, weight or waivability in K5; the loader records mandatory additions as
   non-waivable and optional ones with weight 1. Item text is the item id until check libraries exist.
5. Extra checks name the obligations; the executable check libraries (browser E2E, WCAG 2.2 AA, ASVS, load) are
   later stories. A domain-mandatory check whose environment is unavailable must fail its gate (LLD 1644).
6. Autonomy rows in a profile (base-bundle loosening check, E1.4) are not part of this batch.

## Limitations
* Everything about mandatory-config tightening is conditional on CR-0003; optimisable keys are untyped until their
  owning stories.
* Gate evaluation with profile items (C14 pure function) is a later story; this batch only builds the effective
  catalogue.
* SI-01: deterministic code only; no LLM involved.
