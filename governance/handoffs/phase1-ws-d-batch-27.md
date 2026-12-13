# Phase 1, workstream D, batch 27: browser adapter and screenshot evidence (S1.18.3)

Status: S1.18.3 IMPLEMENTED (was IN_PROGRESS since batch 8). Builder handoff; no self-acceptance.
Branch `phase1/ws-d-batch-27`, based on main af397b7 (checkpoint 10). No PR (branch-only process).

## Story

| Story | Requirements | Acceptance | Implementation | Tests (evidence) |
|---|---|---|---|---|
| S1.18.3 Requirement-derived user journeys through UI and API adapters with bound runtime evidence | FR-VR-33, FR-VR-35 | "... evidence bundle (screenshots, trajectory, logs, API responses, DB diff) bound to artifact, environment, configuration, manifest and requirement versions." | `asmh/verify/images/browser/` (Dockerfile, requirements.txt, build.sh), `asmh/verify/product_runtime.py` (browser container, `_shoot`, separation), `asmh/verify/product_validation.py` (`browser_image`, `screenshot_problems`) | `tests/dev/test_product_browser.py` (7), plus the batch 8 real-product tests in `tests/dev/test_product_validation.py` (A-owned, unchanged), which now run with the browser |

## What changed

* Browser adapter image `asmh-browser-adapter:dev`: base `mcr.microsoft.com/playwright/python` v1.59.0 pinned by digest
  (Chromium 147, build 1217), Playwright driver wheels hash-pinned, built with `--network none` by `build.sh`.
* `ProductSandbox(browser_image=...)` starts a browser container on the session's internal network with the product's hardening
  (no capabilities, unprivileged user, no mounts; 1 GiB memory, 256 MiB shm). Every `page` observation also loads the page in
  Chromium and records a full-page PNG (sha256 checked against the bytes), the browser's requests, console errors and the live
  DOM (forms, displayed record ids). This is evidence only: the observation the oracles judge is unchanged, so the verdict logic
  and the differential tests against the reference kernel are unaffected.
* `separation()` reports the browser container; `sandbox_isolated` fails a browser that joined another network, keeps
  capabilities, runs privileged or as another user, or has mounts.
* `ProductValidationService.browser_image` defaults to `BROWSER_IMAGE`. A session that observed pages without a screenshot for
  each (no browser adapter, browser error, digest mismatch) is UNVERIFIABLE, never PASS. A missing image is
  `ExecutorUnavailable`.
* The screenshots sit in the evidence bundle whose digest the K5 session record binds (`evidence_digest`, with artifact,
  environment, configuration, manifest, requirements digest and session).

## For workstream A

* CI (needed before composing this batch): please add `bash asmh/verify/images/browser/build.sh` before the python tests (next
  to the runner and Pi images). The real-product sessions in your shared `tests/dev/test_product_validation.py` now run with the
  browser by default and need the image; D's new `tests/dev/test_product_browser.py` builds it on demand (`ensure_browser_image`,
  a failed build fails the test). The image is about 3.4 GB (Playwright base).
* Composition: `ProductValidationService(...)` with the default `browser_image` (`asmh.verify.api.BROWSER_IMAGE`).

## Checks run

* `tests/dev/test_product_browser.py` 7 passed; `test_product_validation.py`, `test_product_runtime.py`, `test_product_journeys.py`
  89 passed (real Docker sessions with the browser); `test_registers.py` + `test_structural_conformance.py` 167 passed;
  pyflakes, lint-imports, `check_gate_state_writers.py` PASS.
