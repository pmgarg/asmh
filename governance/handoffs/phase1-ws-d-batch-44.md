# Phase 1 workstream D, batch 44: admitted product dependencies at the merge boundary and in the verifier (CP16-04, with B 092244e)

Branch `phase1/ws-d-batch-44` on `phase1/ws-d-cp24b` (cfabbe5). Frozen ref `phase1/ws-d-cp24c`. Builder evidence, not
acceptance. B's dependency controller is on `phase1/ws-b-policy` 092244e (CI 49330097329), not yet on main.

## Merge boundary, aligned with B's API

| Field | Content |
|---|---|
| Change | B's `DependencyController.merge_check(tree: Path, *, subject)` reads a DIRECTORY. The integration controller now exports the exact merge tree (`GitHost.export_tree`, githost.py:143: git archive of the tree, extracted with the tar `data` filter into a new empty dir) and passes that directory (`IntegrationController._dependency_problems`, controller.py:253); the export is removed afterwards. Any exception from export or check (AsmhError, OSError) is a refusing problem. |
| K6 subject | `worker.MERGE_SUBJECT` = {principal asmh-integration-controller, kind service, role integration_controller} + task_id (same shape as B's policy fixture CONTROLLER); `merge_checks(dependency_subject=)` overrides it. |
| Fallback | `DEPENDENCY_MANIFESTS` + `_MANIFEST_RE` (controller.py:30-52) now cover all of B's FOREIGN_MANIFESTS (requirements/constraints *.txt|*.in, .csproj, lock files of other ecosystems), so the uncomposed fallback refuses at least what B's check refuses. |
| Tests | tests/dev/test_merge_dependency_admission.py (12): the stand-in check reads the exported directory and sees exactly `tree_paths(tree)`; export into a non-empty dir refused; a raising check refuses the merge. |

## Build environment (verifier)

| Field | Content |
|---|---|
| Root cause | The verifier had no path for product dependencies: a candidate needing a third-party package either failed or relied on whatever the runner image held, unmediated by admission. |
| Implementation | `asmh/verify/product_deps.py`: `declared_admissions` (asmh-deps/1), `install_declared` (l.82) calls B's `install(admission_id, target, subject=INSTALL_SUBJECT+task_id, purpose="product")` once per admission into `<run>/deps/<n>` OUTSIDE the frozen candidate; `InstalledDependencies.place` copies them into each fresh step workspace under `.asmh-deps/<n>` (same modes as the workspace) and they join the test pythonpath. `asmh/verify/service.py`: `VerifierService(dependencies=installer)`; verify l.650-666 installs before the clean rebuild; refusal -> CheckResult(1, "build", FAIL, INSTALL_FAILED) and nothing else can pass; every step workspace comes from `_ws` (l.702); per-verification state lives on a copy of the service (`replace(self, _deps=...)`), never on the shared service. |
| Fail closed | declaration without installer; refused install (B's InstallRefused is a PolicyDenied); malformed or symlinked asmh.deps.json; a candidate shipping `.asmh-deps/`. |
| Tests | tests/dev/test_verify_product_deps.py (8, real Docker verifier + protected store, stand-in installer): admitted module used by levels 1 and 2, installer called once with purpose product and the verification controller subject, target outside the candidate; the 4 fail-closed cases; no declaration -> installer never called; two concurrent verifications on one service keep their installs apart. |
| Limitations | Black-box service steps and the build command get the installs in the workspace but not on PYTHONPATH (the service command must add `.asmh-deps/<n>` itself); product validation sessions (asmh/verify/product_runtime.py) do not install dependencies yet. The microVM executor receives them through the job drive copy (same `_ws`), not yet exercised on KVM. |

## Story status

S1.9.1 and S1.17.1 IMPLEMENTED until CI of the exact commit; both carry an A+B integration_pending item (compose B's controller per project).
