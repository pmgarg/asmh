# CR draft Fverify-07: verification environment currency is self-referential (checkpoint 22 full review, area verify)

Status: DRAFT (fix worker cp22-f-verify). Behaviour left as it is (no change); this is a P3 that needs an owner/design decision.

## Problem
K3 binds verification evidence to its environment (`environment_digest`). The composed readers
(`asmh/sched/integration/plane.py` -> `verification_versions`, `system_evidence`, `product_qualification`) pass no
`environment_digest_of`, so "current environment" is the digest the job or system record itself recorded. A change of
the verifier image or executor never makes evidence STALE.

## Why it is not fixed in code here
Composing `environment_digest_of = record_digest(executor.identity())` is a one-line change, but its consequences are a
design question the frozen documents do not answer:
1. Nothing re-verifies a SUCCEEDED task whose evidence goes STALE for an environment change: the merge check then
   waits for ever on NO_EVIDENCE (WAIT), and P12 refuses until a new system request. A verifier image rebuild between
   T12 and the merge would silently stall every open merge of the project.
2. `DockerExecutor.identity()` runs `docker image inspect` (60 s timeout) and raises `ExecutorUnavailable` (not an
   AsmhError) when Docker is down; it would run inside guard evaluation on every currency read. Fail closed there makes a
   Docker hiccup look like stale evidence everywhere (T12 refusals then route to REVERIFY/T10).

## Options
A. Compose the executor identity, cached per plane (identity at composition time), and add a re-verification trigger:
   a SUCCEEDED, unmerged task whose evidence is STALE only for the environment gets a new verification request
   (bounded), like run 29's REVERIFY. Needs a design addition (who orders the re-verification; K2 has no transition
   that re-verifies a SUCCEEDED task without T20).
B. Compose the executor identity for P12 and product qualification only (system level and EXIT), where a new system
   request already re-verifies, and leave task-level evidence bound to its recorded environment until phase 4.
C. Keep the recorded environment (status quo) and document that phase 1 evidence is bound to the environment it ran in,
   with the executor identity recorded per attempt (it already is) for audit.

## Recommendation
B for phase 1 (closes the release-scope gap where re-verification already exists, no stall), A before phase 4, with the
identity read cached and its failure mapped to an AsmhError (Unavailable) so guards fail closed without crashing.
