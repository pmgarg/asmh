# Phase 1 workstream C, batch 30: rework context for a DENIED DISCOVERY approval (CR-0016 amendment 1)

On batch 29 (`cdd6832`, frozen `phase1/ws-c-cp15e`). Answers A's ask for CR-0016 amendment 1 (PROPOSED; A implements
the recommended option at `phase1/ws-a-cp18c` 0e0db74). Inert if the owner rejects it. No story changes state.

## Change (asmh/context/task_context.py)

* `REWORK_RECORDS["DISCOVERY"] = ("project", "discovery-report", "discovery_report.submit")`; `REWORK_APPROVAL`
  maps DESIGN/RESEARCH to REVIEW and DISCOVERY to DISCOVERY.
* For a DISCOVERY task whose reason is `{type REVIEW_DENIED, id <DISCOVERY approval>, record <project id>, digest}`,
  the reason is verified: the approval exists, is a DENIED DISCOVERY approval of this project whose subject is the
  project and whose binds name that digest; the item says whether the project's current `discovery_report_digest` is
  still that digest. A reason that does not verify is not shown.
* The pinned `rework/<approval>` item states the denial, that the approval records no reasons (findings are empty),
  and points to the approval checks in "What to deliver" (batch 29) and to the denied report. DISCOVERY does not
  CONSUME its own report, so a rework DISCOVERY context also carries the `discovery-report` item.
* DESIGN/RESEARCH behaviour unchanged (findings shown when present).

## Tests

`tests/dev/test_task_context.py::test_a_rework_discovery_context_states_the_verified_denial_and_the_approval_checks`
(real submit_discovery, B's deny, three mismatching reasons show nothing). With A's realmodel helpers locally:
task_context 39 passed.
