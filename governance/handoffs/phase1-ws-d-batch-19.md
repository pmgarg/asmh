# Phase 1, workstream D, batch 19: product test interface route, composed gate evidence, CI records

Status: builder handoff (no self-acceptance). Branch `phase1/ws-d-batch-19`, on main 25d8301 (checkpoint 6, PR 41,
contains batches 17 and 18). No PR.

## Product test interface route (S1.18.2; for B's S1.4.4 test_interface_only cells)

trust-zones.yaml gives `candidate_blackbox` and `semantic_judge` the network class `test_interface_only`: the candidate
is "reachable only by the verification controller through the declared test interface" and the judge "receives ...
the candidate's test interface". No service in trust-zones accepts `run-workload` for it, so the boundary is the
network class plus a controller-owned allowlist (no contract change, no CR).

| Change | Tests (`tests/dev/test_test_interface.py`) |
|---|---|
| `declared_routes(manifest)`: closed operation list from the REGISTERED manifest (`interfaces.api[].http` + readiness probes); bad templates refused | `test_routes_come_from_the_registered_manifest_only` |
| `TestInterfaceGateway`: serves only declared METHOD + path; undeclared paths/methods, `..`, encoded traversal, absolute-form, CONNECT, NUL refused 403/400 without contacting the candidate | `test_undeclared_requests_never_reach_the_candidate` (14 cases), `test_connect_is_refused` |
| Never forwards Authorization, Cookie, Host, X-Forwarded-*, Proxy-*; never returns Set-Cookie/Location/Server; redirects refused; request/answer 1 MiB caps; chunked refused; candidate down = 502 | `test_caller_credentials_and_host_never_reach_the_candidate`, `test_size_caps_and_chunked_refused`, `test_redirects_set_cookie_and_oversized_answers_are_not_passed_on`, `test_candidate_down_is_502_not_success` |
| Audit per request (principal, route, decision, status, answer digest); `authorize` hook only narrows (a failing hook refuses) | `test_declared_operations_are_forwarded_and_marked`, `test_authorize_hook_only_narrows` |
| `interface_cells` / `classify` / `cell_problems`: JSON cells a stdlib guest probe can run; answers carry `X-ASMH-Test-Interface: <session>` so a direct path to the candidate never counts; a cell not run is never a pass | `test_classify_needs_this_sessions_marker`, `test_probe_cells_pass_against_the_gateway_and_fail_without_it` |
| Real sample product (tests/dev/product_sample) behind the gateway: declared reads served, its own `/sitemap`, `/`, `/dependencies` refused | `test_real_sample_product_behind_the_gateway` |

Integration item for B (ledger S1.18.2): `tools/role_sandbox.py` boots `candidate_blackbox` / `semantic_judge` with the
gateway on the helper's allowed port and runs the cells from inside the VM. S1.18.2 stays IMPLEMENTED until this
commit's CI is recorded.

## Composed gates (S1.11.2 / S1.11.3)

`tests/dev/test_verify_lifecycle.py::test_s1_11_gates_on_the_composed_control_plane_revocation_stale_and_expiry_job`
(memory + SQLite): A's `ControlPlane.gates()` over B's project-scoped signed store; no required artifacts = PENDING;
PASS recorded by C14.evaluator; one gate service per project; a revocation in B's store reaches the gate through the
composed `on_revocation` (STALE, G07, `evidence.revoked`), the next use recomputes FAIL; `maintenance()` registers and
runs `waiver_expiry` (idempotent, waivers off in phase 1). The scheduler-side inputs provider is still open (item stays
"wired").

## Ledger

* Candidate commit + CI recorded (main 25d8301, push run 49065115349, all jobs green) for stories whose code is
  complete there: S1.9.3, S1.9.4, S1.9.8, S1.11.2, S1.11.3, S1.16.4, S1.17.1, S1.17.4, S1.17.6, S1.17.12-14, S1.18.1,
  S1.18.4 -> CANDIDATE_READY (COMPONENT scope).
* Integration items exercised: S1.9.3 (cp.defects + composed T13 guard), S1.16.4 (resolved_observations in the composed
  T12 refusal), S1.17.1 (composed MergeAdapter + D's real merge through B's provenance + guard).
* Full shared suite on this head: 7,038 passed, 0 failures, 0 skipped (Docker runs included).
* Unchanged: S1.9.1, S1.9.5, S1.9.6, S1.9.9, S1.18.3 IN_PROGRESS; S1.9.7 IMPLEMENTED (Firecracker executor owed).
