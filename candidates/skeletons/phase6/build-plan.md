# Phase 6 build plan and interface specs: operations (skeleton workstream S-2)

Status: PLAN AND SPECS ONLY (markdown). Written 2026-12-14 on branch `skeleton/phase6-ops-specs` from `main` af97e7a.
No code: `asmh/ops/` stays disabled until phase 6 (risk R31; `disabled_until_phase` in governance/plans and
`asmh/core/enablement.py`: `project_operations` and `operations_lease` refuse below runtime phase 6). Phase 6 is NOT
authorised; no ledger change; every phase 6 story stays NOT_STARTED. Architecture frozen (C16 is the operations
loop; no new component).

Sources: `design/baseline/06-backlog.md` (Phase 6, E6.1, E6.2), 02-SRS.md FR-OP-01 to FR-OP-07 (incl. draft.6
amendments A-R5-2 to A-R8-3 on FR-OP-01), FR-EV-18 (A-P06-4), 09-acceptance-tests.md, 04-LLD.md C16.1 to C16.7,
C17.9, C19.2, C19.4, K2 project machine P13 to P18, K5 `entities/incident`, `artifacts/maintenance-item`.

## Phase gate (backlog)

* Mandatory: no production change bypasses policy, verification and approval.
* Functional: incident deduplication and prioritised repair, maintenance items from SBOM matching, and a retirement
  drill pass their functional acceptance tests.
* Optimisation (separate): incidents fixed within policy without unsafe production changes.

## Hard prerequisites (phase 6 cannot start before these)

| Needed | Phase | Why |
|---|---|---|
| C15 release pipeline (build, deployment verifier, deployer), release entity and intents DEPLOY_*/ROLLBACK enabled | 4 | Every repair goes through "the same verification and release path"; FR-OP-01 amendments resolve incidents only by a newer release that passed staging |
| C14 production readiness gate, release decision re-run per tick (A-R8-2) | 4 | FR-OP-06/07 block promotion |
| C01 monitoring integration (alerts), vulnerability feeds (OSV, GHSA, NVD), SBOM per release | 3 / 4 | Alert intake and SBOM matching |
| C19.2 broker revocation, C19.4 data lifecycle with legal holds and proof-of-deletion | 1 (C19) + 6 | Retirement P18 guard |
| R31 treatment evidence and owner decision; `RUNTIME_PHASE` raised to 6 by a reviewed change | 6 | `asmh/core/enablement.py` refuses OPERATIONS leases and project state OPERATIONS until then |

## Story map

| Story | LLD | Req | Records | Planned file (asmh/ops/ unless noted) | Acceptance (backlog + AT) |
|---|---|---|---|---|---|
| S6.1.1 (M) Incident ingest and bounded repair tasks | C16.1, C16.3 | FR-OP-01 (MC) | entities/incident, entities/task (REPAIR) | `incidents.py`, `repair.py` | Drills produce gated repair releases. AT-FR-OP-01: production deploy outside the release pipeline DENIED; incident drill gives a repair task and a release passing every gate |
| S6.1.2 (M) Maintenance, dependency EOL, decommissioning | C16.4, C16.5, C19.4 | FR-OP-02 | artifacts/maintenance-item | `maintenance.py`, `retirement.py` | Decommissioning drill with deletion proofs (Demonstration) |
| S6.1.3 (M) Deduplication, prioritisation, root-cause evidence, expedited SEV1 | C16.1, C16.2, C16.3 | FR-OP-03 | entities/incident, diagnosis | `incidents.py`, `rootcause.py`, `repair.py` | Drill passes with all mandatory gate items. AT-FR-OP-03 (Demonstration): dedup, priority order, attached evidence, expedited SEV1 release that still passes every mandatory gate item |
| S6.1.4 (M) Vulnerability and EOL items from SBOM matching; health and certificate checks | C16.4 | FR-OP-04 | artifacts/maintenance-item | `maintenance.py` | Seeded CVE gives a maintenance item and repair release (within the policy window) |
| S6.1.5 (M) Retirement to RETIRED with proof-of-deletion | C16.5, K2 P16 to P18 | FR-OP-05 | proof-of-deletion records (C19.4), approval ESCALATION | `retirement.py` | Drill reaches RETIRED with no remaining credentials |
| S6.2.1 (S) Structured engineer feedback | C17.9 | FR-EV-18 | feedback record (polarity, cited words, reason category, fairness flag; A-P06-4) | `asmh/evals/feedback.py` | Each tag reaches its backlog |
| S6.2.2 (L) SLOs, error budgets, dependency-failure tests, restore and DR drills | C16.6 | FR-OP-06 (MC) | K3 evidence (drill results) | `resilience.py` | Promotion refused with exhausted budget or without a passing restore drill within the interval; fault-injection results attached to the release |
| S6.2.3 (M) Vulnerability disclosure, deadlines, customer notice, verified fixes | C16.7 | FR-OP-07 (MC) | maintenance-item (VULNERABILITY_ALERT), notice records, K3 rescan evidence | `vulnerability.py` | Overdue critical vulnerability blocks promotion of affected releases; closure without rescan evidence refused; each affected release has a notice record |

## Interface specs (to implement in phase 6; nothing below exists as code)

Conventions: LLD-0.3 typed errors (ValidationError, PolicyDenied, NotFound, Conflict, PreconditionFailed,
Unavailable = fail closed); every state change through `TransitionEngine` proposals, never direct writes; every
production effect is a side-effect intent (C02.6) authorised at execution and reconciled; incident and maintenance
work runs as OPERATIONS (read-only on production) or REPAIR tasks. Cross-module calls only through `<module>/api.py`.

### `asmh/ops/incidents.py` (C16.1; S6.1.1, S6.1.3)

```python
def fingerprint(alert: Alert) -> str
    # sha256(service || signal || normalised labels), volatile labels (pod name ...) removed
def ingest_alert(alert: Alert, *, now: datetime) -> IncidentRef
    # attach to an OPEN or MITIGATED incident with the same fingerprint within 24 h (TBC), else incident.create
    # in transaction; occurrences incremented on attach
def severity(alert_rule_severity: str, *, blast_radius: int, threshold: int) -> str
    # SEV1..SEV4 from the rule, raised one level when blast radius (C18 affected components, users or tenants)
    # exceeds the profile threshold
def priority_queue(incidents: Sequence[Incident]) -> list[str]
    # order: severity, then blast radius, then age
Alert = {source, service, signal, labels, value, ts}
```
Incident states (K5): OPEN, MITIGATED, RESOLVED, CLOSED. Resolution rules from FR-OP-01 amendments: RESOLVED only by
what serves production, i.e. a release created after the incident, containing a change merged after it, that passed
full staging verification incl. product validation; an escalated production incident suspends production releases.

### `asmh/ops/rootcause.py` (C16.2; S6.1.3)

```python
def collect_evidence(incident_id: str) -> RootCauseEvidence
    # OPERATIONS task, read scopes only through the broker: current deployment and release (C18 deployed_as),
    # change set since last healthy deployment, correlated logs and traces, ranked suspect commits from trace links
    # of changed symbols on the failing path; output = diagnosis with C13.10 labels + proposed repair scope
```

### `asmh/ops/repair.py` (C16.3; S6.1.1, S6.1.3)

```python
def open_repair(incident_id: str, *, scope: Sequence[str], budget_cap: Budget) -> TaskRef
    # REPAIR task on the affected components, normal verification and release path
def expedite_sev1(incident_id: str) -> None
    # scheduling and approval routing only: queue jump, on-call approver, shorter waits; every mandatory gate and
    # approval still applies; immediate mitigation = intent.create(ROLLBACK) whose target passes the release decision
    # at rollback time, else escalate
```
`asmh.deploy` policy denies any production change outside the release pipeline (AT-FR-OP-01 policy test).

### `asmh/ops/maintenance.py` (C16.4; S6.1.2, S6.1.4)

```python
def match_sboms(feeds: Feeds, releases: Sequence[ReleaseSbom], *, now: datetime) -> list[MaintenanceItem]
    # daily and on every new release; VULNERABILITY_ALERT due CRITICAL 7 d, HIGH 30 d, MEDIUM 90 d;
    # DEPENDENCY_UPDATE / DEPENDENCY_EOL 30 d before EOL; HEALTH_CHECK 7 d; CERTIFICATE_EXPIRY 30 d before expiry
def plan_item(item: MaintenanceItem) -> TaskRef     # OPEN -> SCHEDULED; OPERATIONS (analysis) or REPAIR (change)
def accept_risk(item_id: str, *, waiver_id: str) -> None   # ACCEPTED_RISK only with an owner waiver with expiry
```
maintenance-item states (K5): OPEN, SCHEDULED, IN_PROGRESS, DONE, ACCEPTED_RISK.

### `asmh/ops/retirement.py` (C16.5, K2 P16 to P18; S6.1.2, S6.1.5)

```python
def start_retirement(project_id: str, *, approval_id: str) -> list[TaskRef]
    # P16 (OPERATIONS -> RETIRING, ESCALATION approval listing legal holds) or P17 (owner abandon); creates the
    # checklist of OPERATIONS tasks
def retirement_checklist(project_id: str) -> Checklist
    # export archive or record owner decline; revoke identities, tokens, credentials (C19.2); decommission
    # infrastructure through intents; delete data per class with legal-hold checks and proof-of-deletion (C19.4);
    # close open maintenance items
def complete_retirement(project_id: str) -> None
    # P18 guard: every step has its record; refuses otherwise (PreconditionFailed)
```

### `asmh/ops/resilience.py` (C16.6; S6.2.2, MC)

```python
def declare_slos(service: str, slos: Sequence[Slo], *, error_budget: ErrorBudget) -> None   # before first prod release
def promotion_refusal(release_id: str, *, now: datetime) -> str | None
    # refuse while the error budget is exhausted unless a RISK_ACCEPTANCE approval binds the release; refuse
    # without a passing restore/DR drill (measured RTO and RPO, controller-observed) within the declared interval
def dependency_failure_obligations(service: str) -> list[ObligationRef]   # one per declared critical dependency
```

### `asmh/ops/vulnerability.py` (C16.7; S6.2.3, MC)

```python
def intake(report: DisclosureReport) -> MaintenanceItem       # published intake + scanner matches (C16.4)
def overdue_blocks(release_id: str, *, now: datetime) -> list[str]   # overdue critical item blocks promotion
def record_notice(item_id: str, release_id: str, *, audience: str) -> NoticeRef
def close_item(item_id: str, *, fixed_release: str, evidence: Sequence[EvidenceRef]) -> None
    # only with controller-observed regression-test AND rescan evidence on the fixed release
```

### `asmh/evals/feedback.py` (C17.9; S6.2.1)

```python
def record_feedback(subject: RunOrReleaseRef, *, tag: str, polarity: str, cited_words: str,
                    reason_category: str) -> FeedbackRef
    # tags: misunderstood requirement, over-complicated design, inconvenient result, unnecessary questions,
    # too slow, human repair needed; reason category: execution | misunderstanding | omission | communication | other;
    # fairness flag set by the reviewing role (A-P06-4)
def route(feedback: Feedback) -> str
    # elicitation | architecture selection | usability verification | consultation policy | routing and planning |
    # verification gaps; offline improvement only, no model training
```

## Build order (when phase 6 is authorised, after phase 4 is accepted)

1. Reviewed change: R31 treatment evidence, owner decision, `RUNTIME_PHASE` raised (A owns `asmh/core/`).
2. S6.1.1 + S6.1.3 incidents, root cause, repair, SEV1 path (policy test first: deploy outside pipeline DENIED).
3. S6.2.2 resilience and S6.2.3 vulnerability promotion refusals (both MC; plug into C14 release decision).
4. S6.1.4 SBOM matching, then S6.1.2 maintenance and S6.1.5 retirement drill (credentials revoked, proofs).
5. S6.2.1 feedback (independent of the rest; can be built early once phase 6 opens).
6. Drills as Demonstrations (AT-FR-OP-02/03/04/05) recorded as evidence; exit report; owner decision.

## Open items

* **OI-6.1:** FR-EV-18 feedback has no K5 schema in the baseline; S6.2.1 needs a schema through a CR overlay before
  code (same route as CR-0002/CR-0003).
* **OI-6.2:** No K4 API operations exist for incidents, maintenance items or retirement steps in `openapi.yaml`;
  they enter through proposals, events and monitoring integration. Confirm with the owner whether human-facing
  endpoints are needed (would be a CR, not a redesign).
* **OI-6.3:** Drills need a real staging/production-like target; per the phase 1 scope cut release, deploy and ops
  stay SIMULATED until the owner provides one.
