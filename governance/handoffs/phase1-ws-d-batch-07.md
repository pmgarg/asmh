# Phase 1, workstream D, batch 7: product runtime, manifest and lifecycle on a real sample product (S1.18.1, S1.18.2)

Status: IMPLEMENTED (CANDIDATE_READY once CI of the exact commit is recorded). Builder handoff; no self-acceptance.
Branch `phase1/ws-d-batch-07`, stacked on `phase1/ws-d-batch-06`. Per the 2026-12-12 process change no PR is opened for
this batch; workstream A folds it into the combined checkpoint PR.

## Stories

| Story | Requirements | Acceptance | Implementation | Tests (evidence) |
|---|---|---|---|---|
| S1.18.1 Application runtime manifest; product build, install, launch, readiness, health and dependency checks in an isolated environment | FR-VR-32, FR-VR-36 | "On a real sample web product: seeded defects 'cannot start', 'mock hides an integration failure' and 'packaged release differs' are caught while unit tests pass; APV-01, APV-07, APV-08 and APV-16 to APV-18 hold on the runtime build." AT-FR-VR-32, AT-FR-VR-36. | `asmh/verify/manifest.py`, `asmh/verify/product_runtime.py`, `asmh/verify/oracles.py`, `asmh/verify/product_store.py` | `tests/dev/test_product_runtime.py`: unit tests pass on the correct product and all three seeded variants (real runner); APV-01 START FAIL with the crash log, START_FAILURE; APV-07 dependency up but the product reports DOWN, DEPENDENCY_UNREACHABLE; APV-08 development build PASS, packaged release FAIL (500 on the home page), PACKAGING_DIFFERENCE; APV-14 correct product PASS at RELEASE_CANDIDATE incl. write-restart-read; APV-16 no or stale manifest refused; APV-17 uncovered mandatory criterion refused; APV-18 each missing section refused; K-07 unattested or CANDIDATE_SUITE obligations never cover; K-08 replacement only with coverage kept and a QA or owner decision; oracle, durable-state and lifecycle rules equal the reference kernel on random inputs |
| S1.18.2 Separate product runtime (own sandbox and network, no coding-agent access, no route to signing) | FR-VR-39 | "A coding agent's attempt to read a product session, a protected journey or the product evidence store is refused and logged; the product sandbox cannot reach the signing service." | `asmh/verify/product_store.py`, `asmh/verify/product_runtime.py` | same file: agent and non-QA human reads of sessions, protected journeys and evidence refused and in the hash-chained access log (tamper detected); a stand-in signing service reachable from an ordinary container (positive control) is unreachable from the product sandbox, as is the host gateway; observed separation (internal per-session network, only product/adapter/declared dependencies on it, user 10001, all capabilities dropped, no Docker socket, only read-only mounts) checked on every session |

## What the code does

* `RuntimeManifestRegistry.register` applies every rule of the reference kernel's `register_runtime_manifest`
  (sections, profile, committed install script, DENY_EXCEPT_DECLARED, check specs, QA-attested coverage of every
  mandatory criterion, prohibitions as critical code-review items, STATE_MODEL for a stateful approved design,
  write-restart-observe for a product that stores data, known criteria, unique ids, K08 versioned replacement,
  nothing declared is dropped) and writes a K5 `application-runtime-manifest` record. QA attestation is by trusted
  role records only. With an engine, versions and attestations are `put_record` records and survive a restart.
  `active()` returns a version only while its requirements digest is current (P12 `runtime_manifest_current`).
* `ProductSandbox` is the `act(action)` adapter over a real product: BUILD runs the manifest's build command on the
  frozen snapshot in the runner with no network and digests the artifact; INSTALL runs the committed install script
  in a fresh product container; START/READY/HEALTH/DEPENDENCIES probe through a separate adapter container on a
  per-session `--internal` Docker network. Dependency services come from the controller's environment
  (`ServiceSpec`), never from the manifest. A dependency PASSES only when the product reports it UP and the controller
  reaches it; one the environment does not provide is UNKNOWN (session UNVERIFIABLE).
* `run_runtime_session` runs the lifecycle and every manifest check (oracles ported from the reference), and at
  RELEASE_CANDIDATE/STAGING also the development build, comparing the two (PACKAGING_DIFFERENCE).
* Sample product: `tests/dev/product_sample` (stdlib HTTP API + SQLite, ledger dependency provided by the
  environment), three seeded variants applied by the test.

## Not in this batch (next: D5b)

* Journeys with the expected-state model, the exploratory job, defect tickets with regression checks, the K5
  `product-validation-session` record and the APV gate items (S1.18.3, S1.18.4). Until then `runtime_verdict` covers
  lifecycle and checks only; the full session verdict adds journey and exploration reasons and never removes one.
* MERGE_CANDIDATE comparison (candidate alone vs merge tree) is implemented in `compare_sessions` but not yet wired
  to S1.17.12's merge tree; that wiring comes with S1.18.4.
* The packaged artifact digest is not reproducible yet (gzip timestamps in the sample build); binding uses the digest
  of the artifact actually validated.

## Checks run

* `tests/dev/test_product_runtime.py`: 48 passed (Docker tests included), no leftover containers or networks.
* pyflakes clean, import contract kept, gate-state writer check PASS, plan check PASS.
