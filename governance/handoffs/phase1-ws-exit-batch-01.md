# EXIT batch 01: trial conductor, CR-0012 evaluation operator, protocol v3 (S1.15.1, preparing S1.15.2 / S1.17.9)

Authored on the integration branch (EXIT files live there; frozen ref phase1/ws-exit-cp12).

* `asmh/evals/conductor.py` Conductor: drives one project on the composed ControlPlane. Each round every actor
  gets a turn in a fixed order (dispatcher, trigger router, design-stage controller, scheduler, run launcher, other
  workers, human port, maintenance jobs); the conductor fires nothing itself. Stops at VERIFIED_INCREMENT or a
  terminal state, waits while runs are live, and on a stall records the failed guards of each router transition
  from the project's state, the open approvals and the unfinished tasks. TrialRecord is a fact sheet, not a verdict.
* `asmh/evals/operator.py` + `contracts/eval-operator-rule.yaml` (CR-0012): EvaluationOperator (the HumanPort of
  evaluation trials; deterministic checks per kind; GRANT/DENY/LEFT_OPEN logged with the rule digest), RuleCheck (the
  port B's ApprovalGuards take as operator_rule_current: evaluation data present, protocol digest owner-approved,
  protocol carries the current rule digest), audit_sample (10 percent, at least 3, seeded), operator_report
  (decisions by kind, audit cost at the protocol rate, material unresolved disagreements block qualification).
* Protocol version 3 = v2 + `human_steps` (operator rule digest, R3 excluded, audit and reporting) + OI-5. The v2
  approval no longer authorises any run; v3 needs the owner's digest approval (CR-0012 C2).
* ControlPlane(operator_rule_current=...) composes B's port; production compositions leave it None (refused).

Tests (tests/dev/test_integration_flow.py): the conductor reaches REQUIREMENTS on the composed plane with scripted
agents and the operator (DISCOVERY granted by rule, P02 by the router, requirement drafted by proposal) and records
the stall reason; C6 negatives: production/R3 project, unapproved or stale digest, unauthorized kinds/roles,
requester/author, never human (each forced grant refused by B's operator guards or the CR-0012 K5 overlay); denial
with failed checks; report/audit. Engine side (A, ws-a-core 708526d): evaluation data unforgeable.

Open: automated requirement review + spec submission (C), verification of planning-kind tasks (D), owner decision
on operator spec submission (card), owner key ceremony, v3 digest approval.
