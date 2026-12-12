# Phase 0 final re-review: IR21 correction (builder handoff, NOT acceptance)

Re-review of main `60b36c80c5efc080a693227bc1e74006d81220e6` (tree `bfa4eb07...`): IR18, IR19, IR20 satisfactory;
IR21 substantially implemented with one focused correction. Phase 0 stays NOT accepted until a signed exit decision
establishes CRITERIA_MET and the owner approves it. No architecture change, no new component, SEALED-2 not used.

## Finding
`owner_confirmation` and its `confirmed_at` were outside the signed evidence body, yet `confirmed_at` set
`verified_at` and so decided freshness. Anyone holding a signed record could refresh stale evidence or alter the
confirmation without breaking the signature.

## Correction (`asmh/evals/reviewers.py`)
* `EVIDENCE_FORMAT` is now `asmh-exit-evidence/2`. The owner still confirms the body digest (`SIGN <16 hex>`);
  the verifier key now signs the body AND the whole confirmation: `confirmed`, `phrase`, `record_body_digest`,
  `confirmed_at` (the verification time). `_evidence_signed_payload` = record without `signature`.
* `confirmed_at` must be strict UTC `YYYY-MM-DDTHH:MM:SSZ` at signing; `sign_evidence` refuses an already confirmed
  or signed record.
* `SignedEvidenceResolver` trusts a record only if: format /2, ACTIVE INDEPENDENT_VERIFIER key, confirmation present
  and `confirmed`, its `record_body_digest` and `phrase` name this exact body, `confirmed_at` parses and is not more
  than 5 min in the future (clock injectable via `now=`), and the signature verifies over body + confirmation.
  An untrusted record reports `verified_at` = epoch, so it can never look fresh. `phase_exit_decision` keeps the
  14-day freshness rule on the now-signed time.
* The relevance-review records (`sign_record`) already bound the confirmation: the attestation's `record_digest`
  covers the record including `owner_confirmation`; no change needed there.

## Regression tests (`tests/dev/test_exit_evidence.py`, synthetic keys only)
* tampering: `confirmed_at` moved forward, `confirmed` false, phrase, body digest, extra field, confirmation removed;
* a confirmation (with or without its signature) moved onto another record;
* stale authentic evidence gives CRITERIA_NOT_MET ("stale"); refreshing it gives "provenance not verified";
* future and malformed verification times; resolver clock boundary;
* a validly signed confirmation that names another body; re-signing; old /1 records untrusted.
Mutation check: signing only the body (2 tests fail), dropping the future check (1 fails), dropping the body-digest
or phrase check (1 fails each). 11/11 pass; reviewer/evidence/admission/z6 suites 240 pass.

## Still owner-side (not builder work)
Provision the INDEPENDENT_VERIFIER credential on the owner's evaluation account, register its public entry, run
exact merged-candidate CI, sign evidence there, owner reviews (S0.1.4, OI-3/OI-4), model API-key rotation (IR18).
