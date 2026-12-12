# Phase 0 formal closure

* **Accepted by the owner (Prateek) on 2026-12-12 17:26 UTC**, in the implementation thread: "I formally accept
  Phase 0 at commit 9d81885123b800d93592b9c1dd63251f06d7e61e."
* Candidate: `git:9d81885123b800d93592b9c1dd63251f06d7e61e:c75e10d8d67da186f3559c368640a20803fab371`. CI at that exact
  commit was 14/14 green; `obs.json` holds 19 observations, including 5 runner runs.
* Independent review: ChatGPT, as the independent technical reviewer, gave each obligation its verdict. The owner
  then prepared and signed one record per obligation on his evaluation account with the INDEPENDENT_VERIFIER key
  `owner-independent-verifier` (SSH-Ed25519, registered in `governance/reviewers/register.json`). The builder never
  held that key.
* Exit decision: **CRITERIA_MET**. The owner ran `phase0_evidence.py decide`. The builder re-verified the result
  against the public register, without the private key (`decision.json`). All 20 records verify, are bound to the
  candidate and say PASS. Negative controls give CRITERIA_NOT_MET for a tampered record and for another candidate,
  and UNVERIFIABLE for a missing record. `tests/dev/test_phase0_closure.py` repeats this in CI.
* Sections:
  * Mandatory acceptance: PASS, 6 of 6.
  * Functional acceptance: PASS, 14 of 14.
  * Optimisation target: UNVERIFIABLE as a compliant measurement. The CR-0006 results are descriptive only and are
    remeasured at S1.15.2.
* All 23 phase 0 stories are ACCEPTED in `governance/implementation-ledger.json`.

## Carried forward (unchanged restrictions)
* Risks: R05, R08 and R31, plus the residual grader-integrity risk. All stay OPEN.
* S1.15.2 remeasurement, which also covers the 5 FR-EV-04 metrics deferred by CR-0006 Clarification 1.
* CR-0006 results stay descriptive and are never pooled across environment digests.
* SEALED-2 stays unconsumed.
* Restrictions that still hold:
  * no waivers or legal exceptions before trusted C14 records;
  * production enforcement needs a signed C14 owner approval of the active policy digest;
  * release, deploy and operations stay fail-closed until their phases;
  * no vertical slice runs before runtime qualification.
* IR18: the owner's key-rotation statement is recorded in `governance/security/security-architecture.md`.
