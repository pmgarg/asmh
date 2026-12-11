---
title: "ASMH v1.0 standards applicability: platform (A) and products (B)"
doc_id: ASMH-STD
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
status: Draft for review (draft.6; release gates not yet passed)
---

# Standards applicability: platform and products

Answers audit items H17 to H23 and, in draft.5, final-audit item J09. This is a **scope-level applicability record, not a compliance or certification claim**. We have not read the licensed normative texts of the ISO/IEC/IEEE standards, so rows name process areas or practices, not clause numbers. A clause-level assessment needs the texts and is story S0.5.1. Editions were checked on 08 Dec 2026 and again on 09 Dec 2026 against the publishers' pages (ISO/IEC/IEEE 12207:2026 replaces the 2017 edition; ISO/IEC 27031:2025 replaces the 2011 edition; ISO/IEC 25019:2023 is the quality-in-use model that was split out of the 25010 series; NIST SSDF 1.1 is final and SSDF 1.2 is an initial public draft of December 2025; SP 800-218A is final, July 2024; SLSA v1.2 has Build and Source tracks).

Two systems are assessed separately:

* **System A, ASMH itself:** an AI engineering platform that makes engineering proposals and starts external operations.
* **System B, each product ASMH builds:** applicability depends on the product's domain, sector and deployment and is confirmed per project at discovery (C07) by the product owner.

Applicability: **M** mandatory for every adopter, **C** conditional (the condition is named), **N** not applicable (reason given). Status: **SPEC** specified only, **CT** contract-tested in the reference kernel, **PLAN** planned. Nothing is IMPLEMENTED or RUNTIME_VERIFIED.

Exception policy (J09). Every row carries an **exception class**, and the gate treats the classes differently:

* **NON-WAIVABLE:** the row maps to a mandatory control (SRS mandatory-control requirements). An unmet control blocks the gate. No WAIVER, RISK_ACCEPTANCE or REVIEW approval can unblock it; the only route is to meet the control. This includes authority and fencing, protected evaluation, release provenance and verification, and no-self-approval.
* **WAIVABLE (scoped, expiring):** a WAIVER (C04.3) names the owner, reason, compensating control, the exact scope (project, requirement and release digest) and an expiry. It is bound to the release digest, lapses at expiry or on any change to the scope digest, and cannot be granted by the requester. A waiver for risk class HIGH needs a second approver.
* **LEGAL (authority-permitted only):** a legal or regulatory exception is recorded only where the named authority permits one, with the authority, the legal basis reference and the expiry; ASMH never decides that such an exception is allowed. Without that record the row is NON-WAIVABLE.

Rationale for each row is the process-area column (why the standard applies to this system); clause references are deliberately absent because the licensed texts were not read (S0.5.1).

## 1. Matrix A: ASMH platform

| Standard and edition | Process area or practice | App. | Owner | Enforcement point | Evidence | Acceptance test | Status | Exception class |
|---|---|---|---|---|---|---|---|---|
| ISO/IEC/IEEE 12207:2026 | Technical processes (requirements, architecture, implementation, integration, verification, transition, validation, operation, maintenance, disposal) | M | Platform owner | K2 state machines, gates (C14), phases | Event log, gate evidence, release records | Full lifecycle simulation (CHK-17); vertical slices (S1.17.9) | CT (simulation), PLAN (runtime) | NON-WAIVABLE |
| ISO/IEC/IEEE 12207:2026 | Technical management (planning, assessment and control, decision, risk, configuration, information, measurement, quality assurance) | M | Platform owner | C03 planner, C04.7 risk and configuration baselines, C17 metrics | Plans, risk register, baselines, metrics | S1.17.5 | SPEC | WAIVABLE (scoped, expiring) |
| ISO/IEC/IEEE 12207:2026 | Agreement processes (acquisition, supply) | C: when ASMH is bought or supplied under contract | Adopting organisation | Outside ASMH; supplier qualification records (C04.7) for what ASMH consumes | Contracts, qualification records | Adopter's procurement audit | N for ASMH design; C for adopter | WAIVABLE (scoped, expiring) |
| ISO/IEC/IEEE 12207:2026 | Organisational project-enabling (lifecycle model management, infrastructure, portfolio, human resources, quality management, knowledge management) | C: adopter's organisation | Adopting organisation | Project ownership and quotas (C04), knowledge lifecycle (C20.1) | Org policies, C20 entries | S3.3.1 | SPEC | WAIVABLE (scoped, expiring) |
| ISO/IEC/IEEE 15289:2019 | Lifecycle information items (plans, specifications, descriptions, reports, records) | M | Platform owner | Generated documents 01 to 16 from source data; artifact schemas (K5) | Versioned documents and records | CHK-09 traceability | CT (structure only) | WAIVABLE (scoped, expiring) |
| ISO/IEC 42001:2023 | AI management system: AI policy, roles, risk, impact assessment, lifecycle, supplier relationships, monitoring | M | AI governance owner | C04.6 profile records; router refuses uninventoried models | Records listed in C04.6 | S1.17.3 | SPEC | WAIVABLE (scoped, expiring) |
| ISO/IEC 23894:2023 | AI-specific risk management | M | AI governance owner | AI risk register (C04.6) inside the project risk register (C04.7) | Register entries with treatment and acceptance | S1.17.3, S1.17.5 | SPEC | NON-WAIVABLE |
| ISO/IEC 42005:2025 | AI system impact assessment | M | AI governance owner | Project admission needs a current impact assessment for ASMH's use | Assessment record | S1.17.3 | SPEC | NON-WAIVABLE |
| NIST AI RMF 1.0 and Generative AI Profile (NIST AI 600-1) | Govern, Map, Measure, Manage | M | AI governance owner | C04.6 (govern, map), C17 evaluation and monitoring (measure), C16 AI incidents (manage) | Profile records, eval reports, incidents | S1.17.3; C17 eval runner | SPEC | WAIVABLE (scoped, expiring) |
| NIST SP 800-218 SSDF 1.1 | PO, PS, PW, RV practice groups for ASMH's own code | M | Platform owner | Document 08 section 3 | Signed provenance, SBOM, reviews, vulnerability handling | S0.1.4, S4.5.2 | SPEC, partly CT (merge, leases) | NON-WAIVABLE |
| NIST SP 800-218A | Generative AI and foundation-model practices for ASMH's AI supply chain (model inventory, requalification, data handling) | M | Platform owner | C04.6 model inventory and requalification | Inventory, requalification runs | S1.17.3 | SPEC | NON-WAIVABLE |
| SLSA v1.2 Build track | L2 now, L3 target | M | Platform owner | Build service Z5; deployment verifier (K3 section 5) | Provenance, verification log | S4.5.2 | SPEC | NON-WAIVABLE |
| SLSA v1.2 Source track | L1 and L2 (version control, history and provenance) from phase 1 when merges begin, L3 continuous controls from phase 4; L4 two-party review for risk class HIGH | M (L4: C, risk HIGH) | Platform owner | Source host protection; MERGE only through the integration controller (C03.10) | Source provenance, merge intents with trailers | AU7-H08 cases (merge path); S4.5.2 | CT (merge path), SPEC (host) | NON-WAIVABLE |
| ISO/IEC 27001:2022 | ISMS, Annex A technical controls relevant to ASMH (access control, logging, cryptography, supplier security, secure development) | C: when the adopter runs an ISMS | Adopter's CISO | C19 security foundation, C04 policy, K3 signing | Security logs, access reviews | Adopter's ISMS audit | SPEC (technical controls only) | LEGAL where an authority applies, else WAIVABLE |
| ISO/IEC 27701:2025 | Privacy information management for personal data ASMH processes (stakeholder data, telemetry) | C: personal data processed | Adopter's privacy officer | C19.4 data lifecycle manager, data classes | Data inventory, retention records | S1.x data-lifecycle stories | SPEC | LEGAL where an authority applies, else WAIVABLE |
| OWASP Agent Control Standard | Agent identity, authorisation, tool control, monitoring, containment | M | Platform owner | K1 lease and fencing, C04 policy, C19 broker and sandbox, mandatory middleware (C11.7) | Control-to-enforcement-to-test map (section 3) | AU7-H09 and RV7-H09 cases, middleware tests, CHK-17 | CT (selected controls) | NON-WAIVABLE |

## 2. Matrix B: products ASMH builds (default Web/SaaS profile)

| Standard and edition | Process area or practice | App. | Owner | Enforcement point | Evidence | Acceptance test | Status | Exception class |
|---|---|---|---|---|---|---|---|---|
| ISO/IEC/IEEE 29148:2018 | Stakeholder needs, requirement characteristics and set quality, information items | M | Product owner | C06 specification workflow; REQUIREMENT_REVIEW job (C06.7) | Requirement versions, review scores, stakeholder map | S1.17.7 | SPEC (review job), CT (requirement versioning) | NON-WAIVABLE |
| ISO/IEC/IEEE 42010:2022 | Stakeholders and concerns, viewpoints, views, correspondence rules, rationale | M | Architect | C10 compilation and ADRs; architecture description generated with concern-to-view map | ADRs, compilation, coverage report | S2.7.1 | SPEC (viewpoints), CT (coverage relations, H04) | NON-WAIVABLE |
| ISO/IEC/IEEE 29119 series | Test processes, risk-based test management, techniques, documentation | M | QA lead | C13.19 risk-based plan; protected suites (C13.3) | Test plan, obligations, results | S1.17.6 | SPEC | NON-WAIVABLE |
| ISO/IEC 25010:2023 | Product quality characteristics with measurable acceptance and trade-offs | M | Product owner and architect | NFR requirements name a characteristic and a metric obligation (C13.19) | Metric evidence | S1.17.6 | SPEC | WAIVABLE (scoped, expiring) |
| ISO/IEC/IEEE 16085:2021 | Risk identification, ownership, treatment, monitoring, residual acceptance | M | Product owner | Project risk register (C04.7); RISK_ACCEPTANCE approvals | Register, approvals | S1.17.5 | SPEC | NON-WAIVABLE |
| NIST SSDF 1.1 PW.1 | Secure design from a product threat model | M | Security owner | C13.20 product threat model before SPEC approval | Threat model, derived obligations | S1.17.4 | SPEC | NON-WAIVABLE |
| OWASP ASVS (current 5.0.x) | Versioned security requirements at the chosen level (L1, L2 or L3) | C: web applications and APIs | Security owner | Requirements derived at discovery; obligations at the SEC gate | ASVS level record, test evidence | S1.17.4 | SPEC | WAIVABLE (scoped, expiring) |
| WCAG 2.2 | Accessibility | C: user-facing web UI | Product owner | Web/SaaS profile obligations (C13.19); validation plan (C06.8) | Accessibility test evidence | S1.17.6, S3.3.2 | SPEC | WAIVABLE (scoped, expiring) |
| ISO/IEC 29147:2018 and ISO/IEC 30111:2019 | Vulnerability disclosure intake and handling: deadlines, customer notice, verified fixes | M | Product security owner | C16.7 vulnerability items; promotion blocked by overdue critical items | Disclosure record, notices, regression and rescan evidence | S6.2.3 | SPEC | NON-WAIVABLE |
| SRE practice (SLOs and error budgets) and ISO/IEC 27031:2025 | Operational resilience: SLOs, error budgets, dependency failure, backup restore and disaster recovery | M (production services) | Service owner | C16.6 promotion guard (error budget, drill interval) | SLO records, fault-injection results, restore and DR drill evidence | S6.2.2 | SPEC | WAIVABLE (scoped, expiring) |
| ISO/IEC 25019:2023 (quality in use) and ISO 9241-210 | Stakeholder acceptance, usability and business outcomes | M | Product owner | C06.8 validation plan; stakeholder acceptance approval per increment | Acceptance approvals, usability results, outcome readings | S3.3.2 | SPEC | WAIVABLE (scoped, expiring) |
| SLSA v1.2 | Build and Source tracks for the product's own release | M | Release manager | C15 release pipeline, K3 deployment verifier | Provenance, SBOM | S4.5.2 | SPEC | NON-WAIVABLE |
| ISO/IEC 27001 and 27701 | Product security and privacy controls | C: product handles personal or regulated data | Product security and privacy owners | Product threat model, data classification | Control evidence | per project | SPEC | LEGAL where an authority applies, else WAIVABLE |
| Sector standards (for example IEC 62304, ISO 26262, DO-178C, IEC 62443, 3GPP conformance) | Sector lifecycle, safety or conformance | C: regulated or domain products | Product owner with a qualified assessor | Regulated profile (C13.19): independent verification and authorised release | Sector evidence | Profile acceptance | N until a regulated profile exists | LEGAL (authority-permitted only) |
| ISO/IEC 42001, 23894, 42005 | AI management, risk and impact for AI/ML products | C: the product is an AI system | Product AI governance owner | AI/ML profile (later phase) | Dataset lineage, model evaluation, impact assessment | Profile acceptance | PLAN | LEGAL where an authority applies, else WAIVABLE |

## 3. Selected control-to-enforcement-to-test map (OWASP Agent Control Standard alignment)

| Control | Enforcement | Executable test |
|---|---|---|
| Agent identity and authority come from the lease, not the agent | `submit` derives role from the task; fencing token on proposals, completion and gateway fetches; lease expiry checked before any effect and again before commit; renewal capped at the policy lease length (C03.11) | AU7-H09n to n4, RV7-H09-a to e, RV8-H09-a to g, RX3-10 |
| No agent authorises its own merge or release | Integration controller (C03.10); RELEASE approvals by humans with sessions | AU7-H08n to n3, RX4 and RX5 authority cases |
| Mandatory middleware outside the worker | `run_hook` in the control plane; SR-22 | middleware_hooks excursion, SR-22 rule tests |
| Tool calls observed and constrained | `mw.policy` hook calls and gateway fetches are logged as `tool.call` events; the platform constraint set (no tool call to a production-environment host, plus registered project constraints) is evaluated by the T12 verification guard and by merge authorisation; a MANDATORY FAIL blocks both until a REVIEW is granted. Tool use outside the gateway and hooks is not observed | AU7-H11k, RV7-H11-b/c, RV8-H11-a/b, RV8-H08-a |
| Self-reported evidence does not count towards controller decisions | Controller-observed evidence and derived statuses (SR-00). Agents can still submit reports and metrics, and some inputs remain agent-declared (for example spike input and environment digests, and which subtasks a claim answers); those are listed as residuals in document 15 | CE-1 to CE-9, reviewer cases, RV10-H01-c |

## 4. What this document does not do

It does not certify conformity, does not assess licensed clauses, and does not decide applicability for a specific adopter or product: the adopter confirms system A rows once, and the product owner confirms system B rows per project at discovery. Any row marked SPEC has no executable evidence yet.
