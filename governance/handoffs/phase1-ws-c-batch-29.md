# Phase 1 workstream C, batch 29: the DISCOVERY instruction states what the discovery approval checks

On batch 28 (`b41565b`, frozen `phase1/ws-c-cp15d`). Finding from A's real-model run 6 (CI 49402337268): the third
discovery_report.submit was ACCEPTED (K5-valid) but had no journeys or no requirement seeds, and the evaluation
approver's rule (asmh/evals/operator.py, discovery_report_has_journeys_and_seeds) DENIED it; the agent never saw that
rule. The first rejection was a top-level `risks` field, which the instruction itself invited ("... open questions
and risks"). No story changes state; the committer is unchanged (K5 allows empty seeds, a human approver may approve).

## Change (asmh/context/task_context.py DELIVERABLES["DISCOVERY"])

* Names the report's real sections (problem, stakeholders, users, journeys, scope, success metrics, feasibility with
  risks in its notes, assumptions, open questions) and says to use only the fields `proposal_schema` shows.
* States the approval's checks: at least one journey whose `persona` is one of `users[].persona` (also the intake
  rule in asmh.req), and at least one `requirement_seeds` entry whose `journey_ids` / `metric_ids` name the report's
  own journeys and success metrics; otherwise the report is denied.

## Tests

`tests/dev/test_task_context.py::test_the_discovery_instruction_states_what_the_discovery_approval_checks`. With A's
a3e995b helpers locally: task_context 37, pi_proposals_composed + pi_greenfield 10 passed.
