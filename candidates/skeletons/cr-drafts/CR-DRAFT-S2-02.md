# CR draft S2-02 - structured engineer feedback (FR-EV-18) has no K5 schema or API operation (DRAFT, for owner decision)

* Drafted 2026-12-15 by skeleton workstream S-2 while preparing phase 6 (open items OI-6.1 and, for this record,
  OI-6.2 of candidates/skeletons/phase6/build-plan.md). Status: **DRAFT**. Not filed under
  governance/change-requests (protected): workstream A or the owner numbers and files it. Phase 6 is not authorised.

## Finding

* FR-EV-18: "Engineers shall be able to record structured feedback on runs and releases, routed to the matching
  improvement backlog." Draft.6 amendment A-P06-4: "A feedback record carries polarity, the cited words, a reason
  category (execution, misunderstanding, omission, communication, other) and a fairness flag set by the reviewing
  role."
* LLD C17.9 lists the six tags and the six backlogs; S6.2.1 acceptance: "Each tag reaches its backlog."
* K5 has no feedback schema and openapi.yaml (K4) has no operation through which an engineer can record it.

## Proposed change (recommended)

1. Typed record [CR-DRAFT-S2-02.engineer-feedback.schema.json](CR-DRAFT-S2-02.engineer-feedback.schema.json)
   (Artifact `TYPED_RECORD`): subject (RUN or RELEASE id), tag (the six C17.9 tags), polarity, cited_words,
   reason_category (the five A-P06-4 categories); control-plane-derived `backlog` (fixed tag-to-backlog mapping of
   C17.9, never chosen by the author) and `fairness_flag` + `reviewed_by` (set only by the reviewing role).
2. K4 operation `POST /v1/projects/{projectId}/feedback` with request body
   [CR-DRAFT-S2-02.feedback-create.schema.json](CR-DRAFT-S2-02.feedback-create.schema.json), callable by human
   principals with a project role only (API authorization C04.5); and
   `POST /v1/projects/{projectId}/feedback/{id}:review` for the reviewing role to set the fairness flag.
3. Feedback improves the harness offline (C17.9): it is an input to the phase 8 optimiser's diagnosis and the
   relevant backlogs, never a gate input and never model training.

Tag to backlog (C17.9 order): MISUNDERSTOOD_REQUIREMENT -> ELICITATION; OVER_COMPLICATED_DESIGN ->
ARCHITECTURE_SELECTION; INCONVENIENT_RESULT -> USABILITY_VERIFICATION; UNNECESSARY_QUESTIONS -> CONSULTATION_POLICY;
TOO_SLOW -> ROUTING_AND_PLANNING; HUMAN_REPAIR_NEEDED -> VERIFICATION_GAPS.

## Alternative

Feedback as free-text events on the run with no schema. Rejected as recommended: S6.2.1 must prove each tag reaches
its backlog, which needs a typed tag and a derived routing.

## Not changed

K2, gates, SR rules, existing API operations. No new component or agent (C17 owns it).

## Validation done for the draft

Both schemas pass Draft 2020-12 `check_schema` and resolve against the K5 registry. When approved: overlay, K4 path
in an openapi overlay, policy rule for the human-only route, examples for the validator.
