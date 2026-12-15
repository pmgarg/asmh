# Phase 1 workstream D, batch 43: dependency admission of the exact merge tree (CP16-04) and project-scoped signer keys on typed records (CP16-05)

Branch `phase1/ws-d-batch-43` on `phase1/ws-d-cp24` (91b1685, main af97e7a). Frozen ref `phase1/ws-d-cp24b`. Builder
evidence, not acceptance. Both items were asked by workstream B (owner of the dependency controller and the signer).

## CP16-04, merge boundary (D side)

| Field | Content |
|---|---|
| Finding ID | CP16-04 (dependency sources), merge boundary part. B owns the dependency controller and admissions. |
| Root cause | The integration controller only checked imports against admissions (`undeclared_dependencies`, C19.5/P17) on the candidate's changed paths. Nothing checked that the dependencies DECLARED in the exact merge tree (asmh.deps.json, package manifests) are covered by current product-scope admissions, and nothing re-checked it at I01. |
| Normative reference | FR-RL-01..05, C19.5, NFR-SE-09; B's asmh-deps/1 format; review CP16-04. |
| Implementation | `asmh/sched/integration/githost.py:138` `GitHost.tree_paths(tree)` (ls-tree of the exact tree). `asmh/sched/integration/controller.py`: `DEPS_FILE`, `DEPENDENCY_MANIFESTS` (now includes asmh.deps.json; moved here from worker.py, re-exported there), `MergeChecks.dependencies(task, tree) -> problems`, `merge_decision` l.278-283: composed -> problems refuse ("C19.5/FR-RL-01: dependencies of the merge tree are not admitted"); not composed -> every dependency declaration in the merge tree is refused (fail closed; a tree that declares nothing has nothing to admit). The same decision runs at I01 (`recheck`), so an admission revoked after authorisation aborts the MERGE intent. `asmh/sched/integration/worker.py:76,204` `merge_checks(dependency_check_of=pid -> merge_check)`: calls `merge_check(tree, subject={"kind": "task", "id", "project_id"})`; a project without a controller -> fail-closed problem. |
| Production call path | ControlPlane -> merge_checks(..., dependency_check_of=lambda pid: cp.dependency_controller(pid).merge_check) -> IntegrationController.authorise / I01 recheck -> MergeAdapter. A composes this once B's controller is on main (ledger integration_pending). |
| Positive tests | tests/dev/test_merge_dependency_admission.py: admitted asmh.deps.json merges; the controller always sees the exact merge tree and the task subject; a tree without declarations merges without a controller. |
| Negative tests | unadmitted -> authorise refused; admission revoked between authorisation and execution -> intent ABORTED, main unmoved; no controller + asmh.deps.json or web/package.json -> refused; merge_checks with no controller for the project -> fail closed. |
| Detects the original defect | On 91b1685 the new test file does not import (no DEPS_FILE, no tree_paths, no dependencies check). Here 10/10 pass. |
| Execution evidence | Local: new tests 10/10; every integration/merge/intake/baseline test in tests/dev 404 passed (Docker grader). CI: pending on the pushed commit. |
| Limitations | Build-environment installation (`install(admission_id, target, subject=, purpose="product")`) is not wired yet: it waits for B's API on main. The product build sandbox has no registry route; verifier microVMs have no network. |

## CP16-05, typed records (D side)

| Field | Content |
|---|---|
| Root cause | `verify_typed_record` checked the signer identity for the predicate but not that a project-scoped key signs only its own project's records. |
| Implementation | `asmh/verify/typed_records.py:65` `record_project` (K5 project_id, else bindings.project_id; both present must agree), `_check_project` l.75 (uses B's `keys.project(keyid)` when the register has it; scoped key + other or no project -> EvidenceRejected), called l.107 after the signature check. `asmh/verify/qualification.py` `sign_result` binds the report's project_id. |
| Tests | tests/dev/test_typed_record_project.py (4): scoped key accepted for its project only, unscoped keys unaffected, record/binding disagreement refused, a project-less record never passes a scoped key. The scope is added to B's real register (synthetic keys) by a wrapper until B's `SignerKeyRegister.project` is on main. |
| Limitations | Until B's register exposes `project`, no key is scoped and the check does nothing (B's change activates it). |

## Story status

S1.17.1 back to IMPLEMENTED until CI of the exact commit. S1.9.9 stays IN_PROGRESS (owner's Z6 run under MICROVM).
