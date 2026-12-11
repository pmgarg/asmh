---
title: "ASMH v1.0 Software Requirements Specification (SRS)"
doc_id: ASMH-SRS
version: 1.0.0-draft.2
baseline: ASMH v1.0 master document (frozen 7 December 2026)
status: Draft for review (round 2)
---

# ASMH v1.0 Software Requirements Specification

## 1. Introduction

### 1.1 Purpose

This SRS states the functional and non-functional requirements of the Adaptive SDLC Meta-Harness (ASMH) as fixed by the ASMH v1.0 reference architecture. It is written for the people who build, test and review the harness. Its structure follows ISO/IEC/IEEE 29148.

### 1.2 Scope

ASMH turns a product request, or a change to an existing product, into verified, released software. A deterministic, policy-governed control plane runs lean coding-agent runtimes as replaceable workers; an independent assurance plane decides whether work is done; a versioned digital thread links every requirement to its deployed artifact; people approve the spec, risky decisions and releases.

Out of scope (A-RM-10): always-on deep research, paper-to-code as a default stage, parallel writers on a shared tree, a self-modifying harness in production, autonomous production changes without policy and approval, and training a model.

### 1.3 Definitions

| Term | Meaning |
|---|---|
| Control plane | The deterministic components C02 to C05 that own state, scheduling, policy and budgets |
| Proposal | A schema-valid request from an agent to change state; only the control plane commits it |
| Mandatory governance control (MC) | A control listed in A-GOV-1; never disabled, weakened, skipped or traded |
| Optimisable capability | A capability listed in A-GOV-2; may be tuned or removed by evidence |
| Tier 1, 2, 3 | Development tests; protected acceptance tests; sealed held-out evaluation sets |
| DefectReport | A sanitized tier 2 failure report for the builder (no test contents or expected answers) |
| Lease, fencing token | Time-limited right to execute a task; a monotonically increasing number that invalidates older holders |
| Evidence | A signed VerificationEvidence record per contract K3 |
| Gate | One of the ten Definition of Done checks, with one of seven states |
| Task kind | DISCOVERY, ELICITATION, RESEARCH, PLANNING (pre-specification kinds, allowed against an accepted project request) or DESIGN, IMPLEMENTATION, REPAIR, OPERATIONS (specification-bound kinds) |
| Verification controller | The trusted Z3 service that holds protected tests and expected answers, drives candidate execution in untrusted profiles and signs evidence; it never executes candidate code |
| Typed record | An engineering record with a K5 schema (for example a research plan or trace link), stored as an Artifact of kind TYPED_RECORD |

### 1.4 References

ASMH v1.0 master document; `01-baseline-anchors.md`; `03-HLD.md`; `04-LLD.md`; contracts K1 to K6 in `05-contracts/`; ISO/IEC/IEEE 29148; ISO/IEC 25010:2023; NIST SP 800-218 (SSDF 1.1) and SP 800-218A; SLSA v1.2; OWASP ASVS; ISO/IEC/IEEE 12207:2026, 42010:2022, 29119, 16085:2021, 15289:2019; ISO/IEC 42001:2023, 23894:2023, 42005:2025; NIST AI RMF (document 16); OWASP Top 10 for Agentic Applications (2026); OPA documentation; RFC 8785.

### 1.5 Requirement conventions

* **ID.** `FR-<area>-nn` functional, `NFR-<area>-nn` non-functional. IDs are never reused.
* **Priority.** Must (needed for the phase in which it is delivered), Should (expected; may slip one phase with a recorded decision), Could (only if evidence shows value).
* **MC.** "Yes" marks a requirement that implements a mandatory governance control. An MC requirement may never be dropped for failing an optimisation target (A-GOV-5); it is accepted or rejected only on its own security and correctness tests.
* **Phase.** The roadmap phase (0 to 8) in which the requirement is first delivered.
* **Verification method.** T test, I inspection, A analysis, D demonstration.
* **Trace.** The v1.0 anchors that the requirement implements. Every anchor is covered by at least one requirement (checked automatically; see `07-RTM.md`).
* **Research basis.** Where a requirement detail comes from a paper, it is cited as Pnn with the paper's section.
* **TBC.** A default value that phase 0 calibration may change; changes are recorded in the change log.

## 2. Overall description

### 2.1 Product perspective

ASMH sits between people (owners, product owners, reviewers, approvers), the organisation's engineering systems (repository host, issue tracker, CI, deployment target) and model providers. See HLD section 3.

### 2.2 User roles

| Role | Responsibilities | Authority |
|---|---|---|
| Human owner | Submits requests, approves specs and priorities, resolves escalations | Approve spec, reopen FAILED_TERMINAL tasks |
| Product owner | Decides discovery outputs (users, journeys, MVP scope, success metrics) | Approve discovery |
| Reviewer | Reviews changes, protected acceptance tests for critical requirements | Approve review |
| Release approver | Approves releases bound to exact digests | Approve release, grant permitted waivers |
| Security approver | Approves security-relevant waivers and policy bundle changes | Approve policy changes |
| Evaluation owner | Owns eval corpus and sealed sets | Release sealed sets for one final comparison |
| Agent roles | Planner, builder, verifier (semantic judge, level 4), research | Propose only |

Separation of duties (FR-POL-06): author, reviewer and release approver of a change are distinct principals; agents hold no approval authority.

### 2.3 Operating environment (v1)

A Linux host with KVM for microVMs, one repository host, one model provider through the model gateway (plus a private model route where policy requires), one deployment target and one or two project profiles (FR-AD-03).

### 2.4 Constraints

The design constraints are the v1.0 decisions (anchors A-DEC-01 to A-DEC-14) and principles (A-PRN-1 to A-PRN-8). Technology choices are design decisions in the HLD, section 9.

### 2.5 Assumptions and dependencies

1. The organisation can provide the human roles in 2.2 for approvals within the configured expiry windows.
2. The chosen worker runtime can run headless inside a microVM and accept start and cancel commands.
3. The model provider's terms allow the data classes the project needs, or a private model is available.

## 3. Requirements

Each table lists the requirement, its acceptance criterion and its trace. Requirements are grouped by area.

{{REQUIREMENT_TABLES}}

## 4. Data requirements

The v1.0 entities, the event envelope, proposal bodies (one schema per proposal kind), runtime messages, policy messages, API request bodies and the typed engineering records are defined as JSON Schemas in `05-contracts/schemas/` (contract K5). Typed records do not add database entities; they are Artifacts of kind TYPED_RECORD. Data classes and lifecycle rules are in NFR-PR-01 to NFR-PR-07 and HLD section 6.3.

## 5. Acceptance-test catalogue

Every requirement has one acceptance test `AT-<requirement ID>` whose pass condition is the requirement's acceptance criterion and whose method is its verification method. The catalogue with phase and story is generated as `09-acceptance-tests.md`; the RTM links each requirement to its test.

## 6. Requirement statistics

{{REQ_STATS}}
