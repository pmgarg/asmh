---
title: "ASMH v1.0 requirements traceability matrix"
doc_id: ASMH-RTM
version: 1.0.0-draft.6
date: 2026-12-10
owner: Platform owner (Prateek)
status: Draft for review (draft.6; release gates not yet passed)
---

# ASMH v1.0 requirements traceability matrix

The matrix links each SRS requirement back to the v1.0 anchors it implements and forward to design, contracts, backlog stories and its acceptance test. The LLD column names the exact LLD section where a section heading cites the requirement, otherwise the component's LLD chapter. The `code` and `evidence` columns stay empty until implementation. The machine-readable copy is `07-rtm.csv`; `validate_contracts.py` CHK-06, CHK-07 and CHK-09 check every link.

## 1. Automated coverage checks

* v1.0 anchors covered by at least one requirement: **133 of 133**
* Requirements with an HLD component and LLD chapter: **259 of 259**
* Requirements with at least one backlog story: **259 of 259**
* Requirements whose phase equals their earliest story's phase: **259 of 259**
* Requirements with an acceptance test (id, pass condition, method): **259 of 259**

## 2. Forward trace (requirement to design, contract, story, test)

| Req | MC | Ph | v1.0 anchors | HLD | LLD | Contracts | Stories | Test | Finding |
|---|---|---|---|---|---|---|---|---|---|
| FR-CP-01 | Yes | 1 | A-PRN-1 A-DM-01 A-ARC-9 A-DEC-01 | C02 C18 | C02.9 | K1 K5 | S1.1.2 | AT-FR-CP-01 | - |
| FR-CP-02 | Yes | 1 | A-SM-03 A-CMP-02 A-LLD-03 | C02 | C02.2 | K2 K5 | S1.1.1 S1.1.2 | AT-FR-CP-02 | - |
| FR-CP-03 | Yes | 1 | A-CMP-02 A-SEC-07 | C02 C19 | LLD-C02 LLD-C19 | - | S1.1.4 | AT-FR-CP-03 | - |
| FR-CP-04 | No | 1 | A-CMP-02 A-ARC-4 A-DEC-05 | C02 | C02.4 | K5 | S1.3.1 | AT-FR-CP-04 | - |
| FR-CP-05 | No | 1 | A-SM-10 A-CMP-02 | C02 C03 | C02.7 | K2 | S1.3.2 | AT-FR-CP-05 | - |
| FR-CP-06 | Yes | 1 | A-SM-11 A-LLD-03 | C02 | C02.6 | K2 K5 | S1.3.3 | AT-FR-CP-06 | - |
| FR-CP-07 | Yes | 1 | A-SEC-09 A-CMP-02 | C02 C19 | C02.5 | K5 | S1.3.4 | AT-FR-CP-07 | - |
| FR-CP-08 | Yes | 1 | A-GOV-3 A-SM-02 | C02 C03 | C02.5 | K2 | S1.3.4 | AT-FR-CP-08 | - |
| FR-CP-09 | No | 1 | A-SM-09 A-CMP-02 | C02 | LLD-C02 | K2 K4 | S1.1.1 | AT-FR-CP-09 | - |
| FR-CP-10 | No | 1 | A-DM-04 | C02 C18 | LLD-C02 LLD-C18 | - | S1.1.3 | AT-FR-CP-10 | - |
| FR-CP-11 | Yes | 1 | A-SM-11 A-LLD-03 A-SM-09 | C02 C03 C11 | C02.6 C03.2 | K2 | S1.1.5 | AT-FR-CP-11 | F04 |
| FR-CP-12 | No | 1 | A-SM-01 A-CMP-02 A-CMP-03 | C02 C03 | C02.10 | K2 K5 | S1.2.8 | AT-FR-CP-12 | F13 |
| FR-CP-13 | Yes | 0 | A-PRN-1 A-DM-01 A-CMP-14 | C02 | C02.12 | K5 K2 | S0.4.1 | AT-FR-CP-13 | G05 |
| FR-CP-14 | Yes | 1 | A-SM-11 A-SM-09 A-SM-10 | C02 | C02.15 | K2 K5 | S1.16.2 | AT-FR-CP-14 | G20 |
| FR-CP-15 | Yes | 1 | A-LLD-01 A-SM-05 | C02 C03 | LLD-C02 LLD-C03 | K1 K2 | S1.17.2 | AT-FR-CP-15 | H09 |
| FR-SM-01 | Yes | 1 | A-SM-01 A-SM-02 A-SM-03 | C02 C03 | LLD-C02 LLD-C03 | K2 | S1.1.2 S1.2.1 | AT-FR-SM-01 | - |
| FR-SM-02 | Yes | 1 | A-SM-01 A-VER-11 | C02 C14 C04 | LLD-C02 LLD-C14 LLD-C04 | K2 | S1.2.1 | AT-FR-SM-02 | - |
| FR-SM-03 | Yes | 1 | A-SM-01 A-PRN-1 | C02 C04 | LLD-C02 LLD-C04 | K1 K4 | S1.1.2 | AT-FR-SM-03 | - |
| FR-SM-04 | No | 1 | A-SM-04 A-ADP-4 | C03 C13 | LLD-C03 LLD-C13 | K2 | S1.2.1 S1.9.5 | AT-FR-SM-04 | - |
| FR-SM-05 | No | 1 | A-SM-05 A-LLD-02 A-ARC-5 | C03 C11 | LLD-C03 LLD-C11 | K1 K2 | S1.2.6 | AT-FR-SM-05 | - |
| FR-SM-06 | No | 1 | A-SM-06 | C03 C04 | LLD-C03 LLD-C04 | K2 | S1.2.1 | AT-FR-SM-06 | - |
| FR-SM-07 | Yes | 1 | A-SM-07 A-DM-03 A-VER-15 A-CMP-03 | C03 C18 C14 | C03.4 | K2 | S1.2.5 | AT-FR-SM-07 | - |
| FR-SM-08 | Yes | 1 | A-SM-08 A-LLD-01 | C03 C19 | C03.3 | K1 K2 | S1.2.2 | AT-FR-SM-08 | - |
| FR-SM-09 | No | 1 | A-SM-09 A-ARC-3 | C02 C11 | LLD-C02 LLD-C11 | K1 K4 | S1.1.1 | AT-FR-SM-09 | - |
| FR-SM-10 | Yes | 1 | A-SM-01 A-SM-03 A-SM-10 | C02 C03 | C02.2 C02.11 | K2 | S1.2.9 | AT-FR-SM-10 | F11 |
| FR-SM-11 | No | 1 | A-SM-10 A-ARC-4 A-SM-08 | C02 C11 | C02.7 | K1 K2 | S1.3.5 | AT-FR-SM-11 | F11 |
| FR-SM-12 | Yes | 1 | A-SM-03 A-VER-15 A-SEC-11 A-SM-08 | C02 C04 C14 | C02.13 | K2 K6 | S1.16.1 | AT-FR-SM-12 | G06 |
| FR-SM-13 | No | 0 | A-SM-03 A-RM-0 | C02 | C02.14 | K2 K5 | S0.4.2 S1.16.5 | AT-FR-SM-13 | G22 |
| FR-SM-14 | No | 1 | A-RM-1 A-ADP-2 A-PRN-7 | C03 | LLD-C03 | K2 K5 | S1.16.8 S5.3.6 | AT-FR-SM-14 | G21 |
| FR-SM-15 | Yes | 1 | A-PRN-1 A-SEC-05 | C02 C03 | C02.23 | K1 K2 | S1.17.11 | AT-FR-SM-15 | H02 H05 H06 H07 H08 H09 H10 H11 |
| FR-SM-16 | Yes | 1 | A-PRN-1 A-GOV-1 | C02 C04 | C02.24 | K1 K2 | S1.17.14 | AT-FR-SM-16 | J07 |
| FR-TG-01 | No | 1 | A-CMP-03 A-CMP-00 A-CMP-18 | C03 C18 | C03.1 | K5 | S1.2.4 | AT-FR-TG-01 | F01 |
| FR-TG-02 | Yes | 1 | A-CMP-03 A-ARC-2 A-SM-11 | C03 | C03.2 | K2 | S1.2.3 | AT-FR-TG-02 | - |
| FR-TG-03 | No | 1 | A-PRN-3 A-DEC-03 | C03 C11 | LLD-C03 LLD-C11 | K2 | S1.2.3 | AT-FR-TG-03 | - |
| FR-TG-04 | No | 5 | A-PRN-3 A-DEC-03 A-CMP-11 A-RM-5 | C03 C11 | LLD-C03 LLD-C11 | - | S5.1.1 | AT-FR-TG-04 | - |
| FR-TG-05 | No | 1 | A-VER-01 A-DEC-05 | C03 | LLD-C03 | K2 | S1.2.3 | AT-FR-TG-05 | - |
| FR-TG-06 | No | 1 | A-CMP-03 A-CMP-00 | C03 | LLD-C03 | K5 | S1.2.4 | AT-FR-TG-06 | - |
| FR-TG-07 | Yes | 1 | A-DEC-06 A-PRN-7 A-CMP-03 A-CMP-06 | C03 C04 C06 | C03.1 | K2 K5 | S1.2.7 | AT-FR-TG-07 | F01 |
| FR-TG-08 | No | 1 | A-CMP-03 A-ADP-4 | C03 | C03.6 | K5 | S1.2.10 | AT-FR-TG-08 | F13 |
| FR-TG-09 | No | 5 | A-RM-5 A-CMP-11 | C03 C11 | C03.7 | - | S5.1.4 | AT-FR-TG-09 | F19 |
| FR-TG-10 | No | 1 | A-CMP-03 A-PRN-7 | C03 | LLD-C03 | K5 | S1.16.6 | AT-FR-TG-10 | G07 |
| FR-TG-11 | No | 5 | A-PRN-3 A-PRN-4 A-VER-03 | C03 C13 | LLD-C03 LLD-C13 | K5 | S5.3.1 | AT-FR-TG-11 | G08 |
| FR-TG-12 | Yes | 1 | A-PRN-1 A-SEC-05 | C03 C02 | LLD-C03 LLD-C02 | K2 K3 | S1.17.1 | AT-FR-TG-12 | H08 |
| FR-TG-13 | Yes | 5 | A-VER-01 | C03 | LLD-C03 | K2 | S5.4.1 | AT-FR-TG-13 | H01 |
| FR-TG-14 | No | 5 | A-CMP-03 | C03 | LLD-C03 | K2 | S5.4.3 | AT-FR-TG-14 | H13 |
| FR-TG-15 | Yes | 1 | A-PRN-1 A-SEC-05 | C03 C14 | C03.13 | K2 K3 | S1.17.12 | AT-FR-TG-15 | J03 |
| FR-POL-01 | Yes | 1 | A-SEC-11 A-CMP-04 A-PRN-5 A-SEC-02 | C04 | C04.1 | K6 | S1.4.1 | AT-FR-POL-01 | - |
| FR-POL-02 | Yes | 1 | A-SEC-11 A-CMP-04 | C04 | LLD-C04 | K6 | S1.4.1 | AT-FR-POL-02 | F05 |
| FR-POL-03 | Yes | 1 | A-LLD-04 A-SEC-11 | C04 | C04.1 | K6 | S1.4.1 | AT-FR-POL-03 | - |
| FR-POL-04 | Yes | 1 | A-SEC-01 A-VER-08 A-SEC-11 | C04 C19 | LLD-C04 LLD-C19 | K3 K6 | S1.4.2 | AT-FR-POL-04 | - |
| FR-POL-05 | Yes | 1 | A-CMP-04 A-PRN-7 A-DEC-06 | C04 | C04.3 | K2 K6 | S1.4.3 | AT-FR-POL-05 | - |
| FR-POL-06 | Yes | 1 | A-LLD-10 A-SEC-13 A-SEC-01 | C04 | C04.3 | K3 K6 | S1.4.3 | AT-FR-POL-06 | - |
| FR-POL-07 | Yes | 1 | A-SEC-01 | C04 C19 | LLD-C04 LLD-C19 | K6 | S1.4.4 | AT-FR-POL-07 | - |
| FR-POL-08 | Yes | 1 | A-SEC-11 A-CMP-04 | C04 | C04.1 | K6 | S1.4.3 | AT-FR-POL-08 | - |
| FR-POL-09 | Yes | 1 | A-GOV-1 A-SEC-11 A-SEC-03 | C04 | C04.1 | K6 | S1.4.2 | AT-FR-POL-09 | - |
| FR-POL-10 | Yes | 1 | A-SEC-03 A-SEC-11 A-VER-15 | C01 C04 | C04.5 | K4 | S1.4.5 | AT-FR-POL-10 | F05 |
| FR-POL-11 | No | 1 | A-ADP-1 A-GOV-1 | C04 | C04.4 | K6 | S1.4.6 | AT-FR-POL-11 | F25 |
| FR-POL-12 | Yes | 1 | A-GOV-1 | C04 C17 C19 | LLD-C04 LLD-C17 LLD-C19 | K6 | S1.17.3 | AT-FR-POL-12 | H17 |
| FR-POL-13 | No | 1 | A-GOV-3 | C04 C10 | LLD-C04 LLD-C10 | K6 | S1.17.5 | AT-FR-POL-13 | H21 |
| FR-RT-01 | No | 1 | A-DEC-02 A-ARC-1 A-CMP-11 A-PRN-2 | C11 | C11.1 | K1 | S1.6.1 | AT-FR-RT-01 | - |
| FR-RT-02 | Yes | 1 | A-ARC-1 A-ARC-2 | C11 C04 | LLD-C11 LLD-C04 | K1 | S1.6.3 | AT-FR-RT-02 | - |
| FR-RT-03 | Yes | 1 | A-LLD-05 A-ARC-1 | C11 | C11.4 | K1 | S1.6.3 | AT-FR-RT-03 | - |
| FR-RT-04 | No | 1 | A-ARC-3 | C11 | LLD-C11 | K1 K5 | S1.6.1 | AT-FR-RT-04 | - |
| FR-RT-05 | No | 1 | A-ARC-4 | C11 C02 | LLD-C11 LLD-C02 | K1 | S1.6.1 | AT-FR-RT-05 | F11 |
| FR-RT-06 | No | 1 | A-ARC-5 A-LLD-02 | C11 C19 | LLD-C11 LLD-C19 | K1 | S1.6.1 | AT-FR-RT-06 | - |
| FR-RT-07 | No | 1 | A-ARC-6 | C11 | LLD-C11 | K1 K5 | S1.6.1 | AT-FR-RT-07 | - |
| FR-RT-08 | No | 1 | A-ARC-8 | C11 C02 | LLD-C11 LLD-C02 | K1 K5 | S1.6.1 | AT-FR-RT-08 | - |
| FR-RT-09 | No | 1 | A-ARC-7 A-CMP-17 | C11 C17 | LLD-C11 LLD-C17 | K1 | S1.6.1 S1.14.2 | AT-FR-RT-09 | - |
| FR-RT-10 | Yes | 1 | A-LLD-06 A-SEC-03 | C19 C11 | LLD-C19 LLD-C11 | K1 | S1.5.1 S1.5.2 | AT-FR-RT-10 | - |
| FR-RT-11 | No | 1 | A-CMP-12 A-PRN-2 | C11 C12 | LLD-C11 LLD-C12 | K1 | S1.6.2 | AT-FR-RT-11 | - |
| FR-RT-12 | No | 1 | A-PRN-2 A-DEC-02 | C11 C19 | C11.6 | K1 | S1.6.2 | AT-FR-RT-12 | - |
| FR-RT-13 | Yes | 1 | A-PRN-2 A-SEC-01 A-ARC-1 | C11 C19 | LLD-C11 LLD-C19 | K1 | S1.6.3 | AT-FR-RT-13 | - |
| FR-RT-14 | No | 1 | A-ARC-3 A-ARC-6 A-SM-09 | C11 | C02.9 C11.1 | K1 K4 K5 | S1.6.6 | AT-FR-RT-14 | F05 |
| FR-RT-15 | No | 1 | A-LLD-05 A-ARC-2 | C11 | C11.3 | K1 | S1.6.7 | AT-FR-RT-15 | F23 |
| FR-RT-16 | Yes | 1 | A-ARC-1 A-ARC-2 A-GOV-4 | C11 | LLD-C11 | K1 K5 | S1.16.7 | AT-FR-RT-16 | G09 |
| FR-MR-01 | No | 1 | A-CMP-05 A-SEC-14 | C05 | C05.1 | K5 | S1.5.4 S1.6.5 | AT-FR-MR-01 | - |
| FR-MR-02 | No | 5 | A-CMP-05 A-ADP-4 A-RM-5 | C05 C19 | LLD-C05 LLD-C19 | - | S5.1.2 | AT-FR-MR-02 | - |
| FR-MR-03 | No | 1 | A-SEC-14 A-PRN-8 | C05 C17 | C05.1 | - | S1.6.5 | AT-FR-MR-03 | - |
| FR-MR-04 | No | 1 | A-CMP-05 A-ARC-5 | C05 C11 | C05.2 | K1 K5 | S1.6.8 | AT-FR-MR-04 | F23 |
| FR-MR-05 | No | 7 | A-CMP-05 | C05 | LLD-C05 | K1 | S7.2.1 | AT-FR-MR-05 | H24 |
| FR-RQ-01 | No | 1 | A-CMP-06 | C06 | C06.1 | K5 | S1.7.1 | AT-FR-RQ-01 | - |
| FR-RQ-02 | No | 1 | A-CMP-06 A-DEC-08 A-RM-2 | C06 | LLD-C06 | K5 | S1.7.1 | AT-FR-RQ-02 | - |
| FR-RQ-03 | Yes | 1 | A-DEC-06 A-PRN-7 A-RM-1 | C06 C03 C04 | C03.1 | K2 K3 | S1.2.3 S1.7.2 | AT-FR-RQ-03 | F01 |
| FR-RQ-04 | No | 2 | A-DEC-08 A-CMP-06 A-RM-2 | C06 C13 | C06.3 | K5 | S2.2.1 | AT-FR-RQ-04 | - |
| FR-RQ-05 | No | 3 | A-CMP-07 | C07 | LLD-C07 | K5 | S3.2.1 | AT-FR-RQ-05 | F16 |
| FR-RQ-06 | No | 1 | A-PRN-7 A-CMP-06 A-DEC-06 | C06 C04 | C06.4 | K5 | S1.7.3 | AT-FR-RQ-06 | - |
| FR-RQ-07 | No | 1 | A-CMP-06 | C06 | C06.1 | - | S1.7.1 | AT-FR-RQ-07 | - |
| FR-RQ-08 | No | 1 | A-CMP-06 A-DEC-06 | C06 | C06.1 C06.5 | K5 | S1.7.4 | AT-FR-RQ-08 | F14 |
| FR-RQ-09 | No | 2 | A-CMP-06 A-RM-2 | C06 C13 | C06.3 | K5 | S2.2.5 | AT-FR-RQ-09 | F14 |
| FR-RQ-10 | No | 1 | A-CMP-07 A-DEC-06 | C07 C06 | LLD-C07 LLD-C06 | K5 | S1.7.5 | AT-FR-RQ-10 | F16 |
| FR-RQ-11 | Yes | 1 | A-PRN-1 A-CMP-06 A-VER-15 | C06 C10 | LLD-C06 LLD-C10 | K2 K5 | S1.16.9 | AT-FR-RQ-11 | G01 |
| FR-RQ-12 | Yes | 2 | A-VER-03 | C06 C13 | LLD-C06 LLD-C13 | K2 K3 | S2.7.2 | AT-FR-RQ-12 | H11 |
| FR-RQ-13 | No | 1 | A-CMP-06 | C06 C07 | LLD-C06 LLD-C07 | K5 | S1.17.7 | AT-FR-RQ-13 | H12 |
| FR-RQ-14 | Yes | 3 | A-CMP-07 | C07 C14 C16 | C06.8 | K3 | S3.3.2 | AT-FR-RQ-14 | H12 H22 |
| FR-RU-01 | No | 2 | A-CMP-08 A-DEC-07 A-RM-2 | C08 | LLD-C08 | - | S2.1.1 | AT-FR-RU-01 | - |
| FR-RU-02 | No | 2 | A-CMP-08 A-DEC-07 A-LLD-08 | C08 C13 | C08.3 | - | S2.1.2 | AT-FR-RU-02 | F17 |
| FR-RS-01 | No | 2 | A-ADP-2 A-DEC-09 A-CMP-09 A-ADP-1 | C09 | C09.1 | - | S2.3.1 | AT-FR-RS-01 | - |
| FR-RS-02 | No | 2 | A-ADP-2 A-RM-2 | C09 | LLD-C09 | K5 | S2.3.1 | AT-FR-RS-02 | - |
| FR-RS-03 | No | 5 | A-ADP-2 A-CMP-09 A-RM-5 | C09 C10 | LLD-C09 LLD-C10 | K5 | S5.1.3 | AT-FR-RS-03 | F06 F09 |
| FR-RS-04 | Yes | 2 | A-SEC-02 A-SEC-01 | C09 C19 | LLD-C09 LLD-C19 | K6 | S2.3.1 | AT-FR-RS-04 | - |
| FR-RS-05 | No | 5 | A-ADP-2 A-CMP-09 A-RM-5 | C09 | C09.5 | K5 | S5.2.1 S5.2.2 | AT-FR-RS-05 | F06 |
| FR-RS-06 | No | 2 | A-CMP-09 A-PRN-4 | C09 C13 | C09.9 | K5 | S2.3.2 | AT-FR-RS-06 | F06 |
| FR-RS-07 | No | 5 | A-ADP-2 A-CMP-09 A-RM-5 | C09 C11 C13 | C09.10 | K5 | S5.2.3 | AT-FR-RS-07 | F09 |
| FR-RS-08 | Yes | 2 | A-CMP-09 A-SEC-03 A-ADP-2 | C09 C11 C19 | LLD-C09 LLD-C11 LLD-C19 | K1 K5 | S2.6.1 | AT-FR-RS-08 | G03 |
| FR-RS-09 | No | 5 | A-CMP-09 A-ADP-2 | C09 | LLD-C09 | K5 | S5.3.2 | AT-FR-RS-09 | G14 |
| FR-RS-10 | No | 5 | A-CMP-09 | C09 | LLD-C09 | K5 | S5.3.3 | AT-FR-RS-10 | G15 |
| FR-RS-11 | No | 2 | A-CMP-09 A-SM-05 | C09 | LLD-C09 | K2 | S2.6.2 | AT-FR-RS-11 | G16 |
| FR-RS-12 | No | 5 | A-CMP-09 A-VER-01 | C09 C13 | LLD-C09 LLD-C13 | K5 | S5.3.4 | AT-FR-RS-12 | G17 |
| FR-RS-13 | Yes | 2 | A-VER-02 | C09 | LLD-C09 | K3 | S2.7.3 | AT-FR-RS-13 | H03 |
| FR-RS-14 | Yes | 2 | A-VER-02 | C09 | LLD-C09 | K3 | S2.7.3 | AT-FR-RS-14 | H06 |
| FR-RS-15 | Yes | 2 | A-VER-02 | C09 | LLD-C09 | K2 | S2.7.3 | AT-FR-RS-15 | H07 |
| FR-RS-16 | No | 5 | A-CMP-09 | C09 | LLD-C09 | K3 | S5.4.4 | AT-FR-RS-16 | H16 |
| FR-RS-17 | Yes | 2 | A-DEC-09 A-PRN-4 | C09 | C09.17 | K2 | S2.7.10 | AT-FR-RS-17 | J05 |
| FR-AC-01 | No | 2 | A-CMP-10 | C10 C13 | LLD-C10 LLD-C13 | K5 | S2.2.2 | AT-FR-AC-01 | - |
| FR-AC-02 | No | 2 | A-CMP-10 A-VER-07 | C10 C14 | LLD-C10 LLD-C14 | - | S2.2.2 | AT-FR-AC-02 | - |
| FR-AC-03 | No | 2 | A-VER-06 | C10 C13 | LLD-C10 LLD-C13 | K5 | S2.2.3 | AT-FR-AC-03 | - |
| FR-AC-04 | No | 2 | A-CMP-10 A-CMP-18 | C10 C18 | LLD-C10 LLD-C18 | K5 | S2.2.4 | AT-FR-AC-04 | F07 |
| FR-AC-05 | No | 2 | A-CMP-10 A-CMP-18 A-RM-2 | C10 | C10.10 | K5 | S2.4.1 S2.4.2 | AT-FR-AC-05 | F07 |
| FR-AC-06 | No | 2 | A-CMP-10 A-PRN-4 | C10 C13 | LLD-C10 LLD-C13 | K2 K5 | S2.4.3 | AT-FR-AC-06 | F07 |
| FR-AC-07 | No | 2 | A-ADP-3 A-PRN-6 | C10 C03 C14 | LLD-C10 LLD-C03 LLD-C14 | K5 | S2.4.4 | AT-FR-AC-07 | F07 |
| FR-AC-08 | No | 2 | A-CMP-10 A-PRN-1 | C10 | LLD-C10 | K5 | S2.6.3 | AT-FR-AC-08 | G11 |
| FR-AC-09 | No | 2 | A-CMP-10 A-VER-06 | C10 C13 | LLD-C10 LLD-C13 | K5 | S2.6.4 | AT-FR-AC-09 | G12 |
| FR-AC-10 | Yes | 2 | A-ARC-2 | C10 | LLD-C10 | K5 | S2.7.1 | AT-FR-AC-10 | H04 |
| FR-AC-11 | No | 2 | A-ARC-3 | C10 | LLD-C10 | K5 | S2.7.1 | AT-FR-AC-11 | H10 |
| FR-AC-12 | Yes | 2 | A-VER-05 A-CMP-10 | C10 | C10.17 | K2 | S2.7.8 | AT-FR-AC-12 | J01 |
| FR-AC-13 | Yes | 2 | A-CMP-10 A-PRN-1 | C10 | C10.18 | K2 | S2.7.9 | AT-FR-AC-13 | J02 |
| FR-AC-14 | Yes | 2 | A-VER-05 A-CMP-10 | C10 | C10.19 | K2 | S2.7.8 | AT-FR-AC-14 | J06 |
| FR-CX-01 | Yes | 1 | A-CMP-12 A-ARC-3 A-SEC-15 | C12 | LLD-C12 | K1 K5 | S1.8.1 | AT-FR-CX-01 | - |
| FR-CX-02 | No | 1 | A-CMP-12 | C12 | LLD-C12 | - | S1.8.2 | AT-FR-CX-02 | - |
| FR-CX-03 | No | 1 | A-ADP-4 A-CMP-12 | C12 C02 | C12.3 | K2 | S1.8.3 | AT-FR-CX-03 | - |
| FR-CX-04 | No | 5 | A-GOV-2 A-CMP-12 | C12 | C12.4 | K5 | S5.1.5 | AT-FR-CX-04 | F18 |
| FR-CX-05 | No | 1 | A-CMP-12 | C12 | LLD-C12 | K1 | S1.17.8 | AT-FR-CX-05 | H24 |
| FR-VR-01 | Yes | 1 | A-PRN-4 A-DEC-04 A-CMP-13 | C13 | LLD-C13 | K3 | S1.9.1 | AT-FR-VR-01 | F03 |
| FR-VR-02 | Yes | 1 | A-VER-02 A-VER-01 A-SEC-07 | C13 C17 C19 | LLD-C13 LLD-C17 LLD-C19 | K3 | S1.9.2 | AT-FR-VR-02 | - |
| FR-VR-03 | Yes | 1 | A-VER-02 A-VER-03 | C13 | C13.8 | K3 K5 | S1.9.3 | AT-FR-VR-03 | - |
| FR-VR-04 | Yes | 1 | A-VER-04 A-VER-02 | C13 C02 | C13.8 | K3 | S1.9.2 S1.9.3 | AT-FR-VR-04 | - |
| FR-VR-05 | Yes | 1 | A-VER-05 A-CMP-13 | C13 | C13.3 | K3 | S1.9.1 S1.9.6 | AT-FR-VR-05 | - |
| FR-VR-06 | Yes | 1 | A-VER-05 A-DEC-04 | C13 C04 | C13.3 | K3 | S1.9.2 | AT-FR-VR-06 | - |
| FR-VR-07 | Yes | 1 | A-LLD-08 A-VER-01 A-DEC-05 | C13 C08 | LLD-C13 LLD-C08 | K3 | S1.9.1 | AT-FR-VR-07 | - |
| FR-VR-08 | No | 1 | A-ADP-4 A-CMP-13 | C13 | LLD-C13 | K5 | S1.9.5 | AT-FR-VR-08 | F22 |
| FR-VR-09 | No | 1 | A-DEC-05 A-ADP-4 | C13 C02 | LLD-C13 LLD-C02 | K2 | S1.3.1 | AT-FR-VR-09 | - |
| FR-VR-10 | Yes | 1 | A-VER-08 A-PRN-5 A-LLD-07 | C13 C19 C18 | LLD-C13 LLD-C19 LLD-C18 | K3 K5 | S1.10.1 | AT-FR-VR-10 | - |
| FR-VR-11 | Yes | 1 | A-LLD-07 A-VER-08 | C13 C18 C19 | LLD-C13 LLD-C18 LLD-C19 | K3 | S1.10.1 S1.10.2 | AT-FR-VR-11 | - |
| FR-VR-12 | Yes | 1 | A-SEC-07 A-VER-01 | C13 C19 | LLD-C13 LLD-C19 | K3 | S1.9.2 | AT-FR-VR-12 | - |
| FR-VR-13 | Yes | 1 | A-VER-01 A-SEC-07 A-DEC-04 | C13 | C13.6 | K3 | S1.9.4 | AT-FR-VR-13 | - |
| FR-VR-14 | Yes | 1 | A-PRN-4 A-DEC-04 A-CMP-13 | C13 | LLD-C13 | K3 | S1.9.1 | AT-FR-VR-14 | - |
| FR-VR-15 | Yes | 1 | A-VER-01 A-SEC-07 | C13 C19 | LLD-C13 LLD-C19 | K3 | S1.9.1 | AT-FR-VR-15 | - |
| FR-VR-16 | Yes | 1 | A-VER-01 A-VER-02 A-VER-10 A-SEC-08 | C13 C19 | C13.1 C13.5 | K3 | S1.9.7 | AT-FR-VR-16 | F03 |
| FR-VR-17 | Yes | 1 | A-VER-05 A-VER-07 A-PRN-4 | C13 C14 | C13.7 C14.1 | K3 K5 | S1.9.8 | AT-FR-VR-17 | F10 |
| FR-VR-18 | No | 4 | A-VER-05 A-EVL-3 | C13 C17 | C13.9 | K5 | S4.3.1 | AT-FR-VR-18 | F10 |
| FR-VR-19 | No | 1 | A-PRN-4 A-VER-05 A-EVL-3 | C13 C17 | C13.13 | K5 | S1.9.9 | AT-FR-VR-19 | F10 |
| FR-VR-20 | No | 5 | A-ADP-2 A-VER-05 | C13 C17 | C13.11 | K3 K5 | S5.2.4 | AT-FR-VR-20 | F09 |
| FR-VR-21 | No | 1 | A-ADP-4 A-CMP-13 | C13 C03 | C03.5 C13.10 | K5 | S1.9.10 | AT-FR-VR-21 | F22 |
| FR-VR-22 | Yes | 1 | A-PRN-4 A-VER-01 A-SEC-01 A-SEC-07 | C13 | LLD-C13 | K1 K2 K5 | S1.16.3 | AT-FR-VR-22 | G02 |
| FR-VR-23 | Yes | 1 | A-VER-05 A-VER-08 A-CMP-14 | C13 | LLD-C13 | K2 K3 | S1.16.4 | AT-FR-VR-23 | G04 |
| FR-VR-24 | No | 5 | A-VER-05 A-PRN-4 | C13 | LLD-C13 | K3 K5 | S5.3.5 | AT-FR-VR-24 | G18 |
| FR-VR-25 | No | 4 | A-VER-05 A-SEC-14 | C13 C17 | LLD-C13 LLD-C17 | K5 | S4.4.1 | AT-FR-VR-25 | G19 |
| FR-VR-26 | Yes | 4 | A-VER-05 | C13 | LLD-C13 | K3 | S4.5.1 | AT-FR-VR-26 | H02 |
| FR-VR-27 | Yes | 5 | A-VER-10 | C13 | LLD-C13 | K5 | S5.4.2 | AT-FR-VR-27 | H05 |
| FR-VR-28 | Yes | 1 | A-SEC-01 | C13 C06 | LLD-C13 LLD-C06 | K3 | S1.17.4 | AT-FR-VR-28 | H20 |
| FR-VR-29 | No | 1 | A-VER-04 | C13 C10 | LLD-C13 LLD-C10 | K3 | S1.17.6 S2.7.4 | AT-FR-VR-29 | H22 |
| FR-VR-30 | No | 0 | A-CMP-17 | C02 C17 | C17.11 | K3 | S0.5.3 | AT-FR-VR-30 | H24 |
| FR-VR-31 | Yes | 1 | A-VER-05 A-EVL-3 A-PRN-4 | C13 | C13.22 | K2 | S1.17.13 | AT-FR-VR-31 | J04 |
| FR-VR-32 | Yes | 1 | A-VER-05 A-VER-08 | C13 | C13.23 | K3 | S1.18.1 | AT-FR-VR-32 | APV |
| FR-VR-33 | Yes | 1 | A-VER-01 A-VER-05 | C13 | LLD-C13 | K3 | S1.18.3 | AT-FR-VR-33 | APV |
| FR-VR-34 | Yes | 2 | A-VER-05 A-VER-02 | C13 | LLD-C13 | K2 K3 | S2.8.1 | AT-FR-VR-34 | APV |
| FR-VR-35 | Yes | 1 | A-VER-08 A-VER-15 | C13 C18 | LLD-C13 LLD-C18 | K3 | S1.18.3 | AT-FR-VR-35 | APV |
| FR-VR-36 | Yes | 1 | A-VER-05 A-VER-15 | C13 | LLD-C13 | K2 K3 | S1.18.1 | AT-FR-VR-36 | APV |
| FR-VR-37 | Yes | 1 | A-VER-07 A-VER-13 A-PRN-1 | C13 C14 C03 | LLD-C13 LLD-C14 LLD-C03 | K2 K3 | S1.18.4 S2.8.2 | AT-FR-VR-37 | APV |
| FR-VR-38 | Yes | 2 | A-VER-01 A-PRN-4 | C13 C03 | LLD-C13 LLD-C03 | K2 | S2.8.3 | AT-FR-VR-38 | APV |
| FR-VR-39 | Yes | 1 | A-VER-02 A-VER-10 | C13 C19 | C13.23 | K3 | S1.18.2 | AT-FR-VR-39 | APV |
| FR-GT-01 | Yes | 1 | A-VER-07 A-VER-11 A-CMP-14 | C14 | C14.1 | K2 K3 | S1.11.1 | AT-FR-GT-01 | - |
| FR-GT-02 | Yes | 1 | A-VER-12 | C14 | C14.1 | K2 | S1.11.1 | AT-FR-GT-02 | - |
| FR-GT-03 | Yes | 1 | A-VER-13 A-GOV-1 | C14 C04 | LLD-C14 LLD-C04 | K3 | S1.11.2 | AT-FR-GT-03 | - |
| FR-GT-04 | Yes | 1 | A-VER-14 | C04 C14 | C04.3 | K2 K3 | S1.4.3 S1.11.2 | AT-FR-GT-04 | - |
| FR-GT-05 | Yes | 1 | A-VER-15 A-DM-02 | C04 C18 | LLD-C04 LLD-C18 | K3 | S1.11.3 | AT-FR-GT-05 | - |
| FR-GT-06 | Yes | 1 | A-VER-15 A-CMP-14 | C14 C15 | C14.3 | K2 K3 | S1.11.3 | AT-FR-GT-06 | F02 |
| FR-RL-01 | Yes | 1 | A-SEC-12 A-DEC-12 | C04 C19 C15 | C19.5 | K6 | S1.13.5 | AT-FR-RL-01 | F12 |
| FR-RL-02 | Yes | 4 | A-SEC-12 A-CMP-15 A-RM-4 | C15 | LLD-C15 | K3 | S4.1.1 | AT-FR-RL-02 | - |
| FR-RL-03 | Yes | 4 | A-VER-09 A-DEC-12 A-RM-4 | C15 C19 | LLD-C15 LLD-C19 | K3 | S4.1.2 | AT-FR-RL-03 | - |
| FR-RL-04 | Yes | 4 | A-SEC-12 A-CMP-15 | C15 | LLD-C15 | K3 | S4.1.2 | AT-FR-RL-04 | - |
| FR-RL-05 | Yes | 1 | A-VER-10 | C19 | LLD-C19 | K3 | S1.5.6 | AT-FR-RL-05 | - |
| FR-RL-06 | No | 4 | A-CMP-15 A-RM-4 A-VER-05 | C15 | LLD-C15 | - | S4.2.1 | AT-FR-RL-06 | F02 |
| FR-RL-07 | No | 4 | A-CMP-15 A-VER-07 | C15 C14 | LLD-C15 LLD-C14 | K3 | S4.2.2 | AT-FR-RL-07 | - |
| FR-OP-01 | Yes | 6 | A-CMP-16 A-RM-6 A-RM-10 | C16 | C16.1 | K5 | S6.1.1 | AT-FR-OP-01 | - |
| FR-OP-02 | No | 6 | A-RM-6 A-SEC-15 | C16 C19 | LLD-C16 LLD-C19 | - | S6.1.2 | AT-FR-OP-02 | - |
| FR-OP-03 | No | 6 | A-CMP-16 A-RM-6 | C16 | C16.1 | K5 | S6.1.3 | AT-FR-OP-03 | F24 |
| FR-OP-04 | No | 6 | A-RM-6 A-SEC-12 | C16 C15 | C16.4 | K5 | S6.1.4 | AT-FR-OP-04 | F24 |
| FR-OP-05 | No | 6 | A-RM-6 A-SEC-15 | C16 C19 | C16.5 | K2 K3 | S6.1.5 | AT-FR-OP-05 | F24 |
| FR-OP-06 | Yes | 6 | A-CMP-16 | C16 C14 | C16.6 | K3 | S6.2.2 | AT-FR-OP-06 | H21 H22 |
| FR-OP-07 | Yes | 6 | A-CMP-16 | C16 C14 C15 | C16.7 | K3 | S6.2.3 | AT-FR-OP-07 | H20 H21 |
| FR-OP-08 | Yes | 4 | A-CMP-16 | C14 C18 C16 | C16.8 | K3 | S4.5.3 | AT-FR-OP-08 | H21 H22 |
| FR-DT-01 | Yes | 1 | A-DM-01 A-DM-02 A-CMP-18 | C18 | LLD-C18 | K5 | S1.12.1 | AT-FR-DT-01 | - |
| FR-DT-02 | Yes | 1 | A-CMP-18 A-DEC-14 A-SEC-13 A-RM-2 | C18 | LLD-C18 | K5 | S1.12.1 | AT-FR-DT-02 | - |
| FR-DT-03 | Yes | 1 | A-CMP-18 A-VER-08 | C18 | LLD-C18 | K5 | S1.12.2 | AT-FR-DT-03 | - |
| FR-DT-04 | No | 2 | A-CMP-18 A-RM-2 | C18 C13 | C18.2 | K5 | S2.5.1 | AT-FR-DT-04 | F08 |
| FR-DT-05 | No | 2 | A-CMP-18 A-VER-07 | C18 C13 C14 | C18.4 | K5 | S2.5.2 | AT-FR-DT-05 | F08 |
| FR-DT-06 | No | 2 | A-CMP-18 A-DM-03 | C18 | LLD-C18 | K5 | S2.6.5 | AT-FR-DT-06 | G13 |
| FR-DT-07 | Yes | 2 | A-CMP-18 | C18 C10 | C18.6 | K3 | S2.7.5 | AT-FR-DT-07 | H04 H10 |
| FR-DT-08 | No | 2 | A-DEC-07 A-PRN-5 | C18 | C18.7 | K2 | S2.7.7 | AT-FR-DT-08 | J10 |
| FR-IN-01 | No | 3 | A-CMP-01 A-DEC-07 A-RM-3 | C01 | LLD-C01 | - | S3.1.1 | AT-FR-IN-01 | - |
| FR-IN-02 | No | 3 | A-CMP-01 A-RM-3 | C01 | LLD-C01 | - | S3.1.2 | AT-FR-IN-02 | - |
| FR-IN-03 | No | 1 | A-CMP-01 A-PRN-7 | C01 | LLD-C01 | K4 | S1.14.1 | AT-FR-IN-03 | - |
| FR-KN-01 | Yes | 1 | A-SEC-05 A-SEC-15 A-RM-1 | C20 C04 | LLD-C20 LLD-C04 | K5 K6 | S1.12.3 | AT-FR-KN-01 | - |
| FR-KN-02 | No | 3 | A-CMP-20 A-RM-3 | C20 | LLD-C20 | - | S3.2.2 | AT-FR-KN-02 | - |
| FR-KN-03 | No | 3 | A-CMP-20 | C20 | LLD-C20 | K5 | S3.3.1 | AT-FR-KN-03 | H14 |
| FR-AD-01 | Yes | 0 | A-ADP-3 A-DEC-10 A-GOV-1 | C14 C03 | LLD-C14 LLD-C03 | K5 | S0.2.1 | AT-FR-AD-01 | - |
| FR-AD-02 | No | 1 | A-ADP-1 A-PRN-6 | C03 C14 | LLD-C03 LLD-C14 | - | S1.11.1 | AT-FR-AD-02 | - |
| FR-AD-03 | No | 1 | A-RM-9 | C11 C01 C15 | LLD-C11 LLD-C01 LLD-C15 | - | S1.6.2 | AT-FR-AD-03 | - |
| FR-AD-04 | No | 0 | A-GOV-2 | C04 | LLD-C04 | K6 | S0.5.1 | AT-FR-AD-04 | H18 H23 |
| FR-AD-05 | Yes | 4 | A-SEC-10 | C15 C14 C19 | C04.8 | K3 | S4.5.4 | AT-FR-AD-05 | H21 H23 |
| FR-AD-06 | No | 0 | A-GOV-1 A-GOV-5 | C04 C14 | LLD-C04 LLD-C14 | K2 | S0.5.4 | AT-FR-AD-06 | J09 |
| FR-EV-01 | Yes | 0 | A-EVL-1 A-GOV-5 A-PRN-8 | C17 | C17.3 | - | S0.3.4 S0.3.5 S0.3.7 S1.15.1 S1.15.2 | AT-FR-EV-01 | - |
| FR-EV-02 | Yes | 0 | A-EVL-1 A-VER-03 | C17 | LLD-C17 | K3 | S0.3.3 S0.3.5 | AT-FR-EV-02 | - |
| FR-EV-03 | No | 0 | A-EVL-2 A-SEC-14 | C17 | C17.3 | - | S0.3.4 | AT-FR-EV-03 | - |
| FR-EV-04 | No | 0 | A-EVL-3 A-DEC-14 | C17 | LLD-C17 | - | S0.3.5 S0.3.6 | AT-FR-EV-04 | - |
| FR-EV-05 | Yes | 0 | A-VER-03 A-RM-0 A-RM-8 | C17 | LLD-C17 | K3 | S0.3.3 | AT-FR-EV-05 | - |
| FR-EV-06 | No | 0 | A-RM-0 A-EVL-4 | C17 | LLD-C17 | - | S0.3.1 | AT-FR-EV-06 | - |
| FR-EV-07 | Yes | 0 | A-GOV-5 A-PRN-8 A-RM-1 | C17 | LLD-C17 | - | S0.3.6 S1.15.1 | AT-FR-EV-07 | F15 |
| FR-EV-08 | Yes | 8 | A-GOV-4 A-DEC-13 A-RM-8 A-SEC-10 | C17 | LLD-C17 | - | S8.1.1 | AT-FR-EV-08 | - |
| FR-EV-09 | No | 0 | A-RM-0 A-EVL-4 | C17 | C17.1 | - | S0.3.2 | AT-FR-EV-09 | F20 |
| FR-EV-10 | No | 0 | A-GOV-2 A-GOV-4 | C17 C02 | LLD-C17 LLD-C02 | - | S0.2.2 | AT-FR-EV-10 | - |
| FR-EV-11 | No | 1 | A-EVL-3 A-CMP-17 | C17 C19 C02 | C17.4 | K5 | S1.14.4 | AT-FR-EV-11 | F23 |
| FR-EV-12 | No | 0 | A-EVL-3 A-EVL-4 A-RM-0 | C17 | C17.1 | K5 | S0.3.8 | AT-FR-EV-12 | F20 |
| FR-EV-13 | No | 0 | A-EVL-1 A-EVL-2 A-RM-8 | C17 | C17.3 | - | S0.3.9 | AT-FR-EV-13 | F20 F21 |
| FR-EV-14 | Yes | 8 | A-RM-8 A-GOV-2 A-GOV-5 | C17 | C17.6 | K5 | S8.1.2 | AT-FR-EV-14 | F21 |
| FR-EV-15 | No | 0 | A-PRN-8 A-EVL-1 A-EVL-2 | C17 | LLD-C17 | K5 | S0.4.3 | AT-FR-EV-15 | G10 |
| FR-EV-16 | No | 8 | A-EVL-3 | C17 | LLD-C17 | K3 | S8.2.1 | AT-FR-EV-16 | H15 |
| FR-EV-17 | No | 0 | A-EVL-1 A-EVL-2 | C17 | LLD-C17 | K3 | S0.5.2 S1.17.9 S2.7.4 S5.4.5 S5.4.6 | AT-FR-EV-17 | H24 |
| FR-EV-18 | No | 6 | A-EVL-4 | C17 | LLD-C17 | K3 | S6.2.1 | AT-FR-EV-18 | H24 |
| FR-EV-19 | No | 2 | A-EVL-1 A-DEC-09 | C09 C17 | C17.13 | K2 | S2.7.6 | AT-FR-EV-19 | J11 |
| FR-EV-20 | No | 5 | A-EVL-1 A-EVL-2 | C17 | C17.14 | K2 | S5.4.6 | AT-FR-EV-20 | J12 |
| FR-EV-21 | No | 2 | A-EVL-1 A-VER-05 | C13 C17 | C13.23 | K3 | S2.8.4 | AT-FR-EV-21 | APV |
| NFR-SE-01 | Yes | 1 | A-SEC-03 A-DEC-11 A-CMP-19 A-RM-1 A-RM-11 | C19 | LLD-C19 | K1 | S1.5.1 S1.5.2 | AT-NFR-SE-01 | - |
| NFR-SE-02 | Yes | 1 | A-RM-1 A-RM-11 A-CMP-19 A-GOV-1 | C19 C18 | LLD-C19 LLD-C18 | - | S1.5.3 | AT-NFR-SE-02 | - |
| NFR-SE-03 | Yes | 1 | A-SEC-04 A-CMP-19 A-SEC-01 | C19 | LLD-C19 | K1 | S1.5.2 S1.5.3 | AT-NFR-SE-03 | - |
| NFR-SE-04 | Yes | 1 | A-SEC-06 A-CMP-19 | C19 C04 | LLD-C19 LLD-C04 | K6 | S1.5.5 | AT-NFR-SE-04 | - |
| NFR-SE-05 | Yes | 1 | A-SEC-08 A-SEC-15 A-RM-1 A-RM-11 A-SEC-13 | C19 C05 | LLD-C19 LLD-C05 | K6 | S1.5.4 | AT-NFR-SE-05 | - |
| NFR-SE-06 | Yes | 1 | A-SEC-10 | C17 C19 | LLD-C17 LLD-C19 | - | S1.14.3 | AT-NFR-SE-06 | - |
| NFR-SE-07 | No | 0 | A-SEC-16 A-SEC-13 | C19 | LLD-C19 | - | S0.1.4 | AT-NFR-SE-07 | F25 |
| NFR-SE-08 | Yes | 1 | A-VER-10 A-SEC-08 | C19 | C13.1 C19.3 | K3 | S1.5.7 | AT-NFR-SE-08 | F03 |
| NFR-SE-09 | Yes | 1 | A-SEC-10 | C15 C19 | LLD-C15 LLD-C19 | K3 | S1.17.10 S4.5.2 | AT-NFR-SE-09 | H19 |
| NFR-PR-01 | Yes | 1 | A-SEC-15 A-SEC-08 | C19 C18 | LLD-C19 LLD-C18 | K5 | S1.13.1 | AT-NFR-PR-01 | - |
| NFR-PR-02 | Yes | 1 | A-SEC-15 | C19 | LLD-C19 | K5 | S1.13.1 | AT-NFR-PR-02 | - |
| NFR-PR-03 | Yes | 1 | A-LLD-09 A-SEC-15 | C19 C18 | LLD-C19 LLD-C18 | - | S1.13.2 | AT-NFR-PR-03 | - |
| NFR-PR-04 | Yes | 1 | A-SEC-15 | C19 | LLD-C19 | - | S1.13.1 | AT-NFR-PR-04 | - |
| NFR-PR-05 | Yes | 1 | A-SEC-15 A-SEC-13 | C17 C19 | LLD-C17 LLD-C19 | - | S1.13.3 | AT-NFR-PR-05 | - |
| NFR-PR-06 | Yes | 1 | A-SEC-13 A-SEC-08 | C19 | LLD-C19 | K6 | S1.5.4 | AT-NFR-PR-06 | - |
| NFR-PR-07 | Yes | 1 | A-SEC-15 | C02 C18 | LLD-C02 LLD-C18 | - | S1.13.4 | AT-NFR-PR-07 | - |
| NFR-RE-01 | No | 1 | A-SM-10 | C02 | LLD-C02 | - | S1.3.2 | AT-NFR-RE-01 | - |
| NFR-RE-02 | No | 1 | A-SM-08 | C03 | LLD-C03 | K1 | S1.2.2 | AT-NFR-RE-02 | - |
| NFR-PF-01 | No | 1 | A-LLD-04 A-CMP-04 | C04 | LLD-C04 | K6 | S1.4.1 | AT-NFR-PF-01 | - |
| NFR-PF-02 | No | 1 | A-PRN-2 A-DEC-02 | C02 C17 | LLD-C02 LLD-C17 | - | S1.14.2 | AT-NFR-PF-02 | - |
| NFR-AU-01 | Yes | 1 | A-GOV-1 A-SEC-13 A-VER-04 | C02 C18 | LLD-C02 LLD-C18 | K5 | S1.1.1 | AT-NFR-AU-01 | - |
| NFR-OB-01 | No | 1 | A-ARC-7 A-CMP-17 | C17 | LLD-C17 | K1 | S1.14.2 | AT-NFR-OB-01 | - |
| NFR-PT-01 | No | 1 | A-DEC-02 A-RM-9 A-CMP-11 | C11 C01 C15 | LLD-C11 LLD-C01 LLD-C15 | K1 | S1.6.4 | AT-NFR-PT-01 | - |
| NFR-MT-01 | No | 0 | A-DM-01 A-SEC-11 | C02 C04 | LLD-C02 LLD-C04 | K5 | S0.1.1 S0.1.2 S0.1.3 S0.1.5 | AT-NFR-MT-01 | - |
| NFR-MT-02 | No | 7 | A-RM-7 | C02 C19 | LLD-C02 LLD-C19 | - | S7.1.1 | AT-NFR-MT-02 | - |
| NFR-MT-03 | No | 7 | A-RM-7 | C04 C17 C01 | C04.9 | K3 | S7.2.2 | AT-NFR-MT-03 | H21 |

## 3. Backward trace (v1.0 anchor to requirements)

| Anchor | Statement | Requirements |
|---|---|---|
| A-DEC-01 | Overall shape: deterministic control plane over reused coding agents, not a team of role-playing agents. | FR-CP-01 |
| A-DEC-02 | Worker harness is lean (Pi, Codex, Claude Code or OpenHands) through adapters. | FR-RT-01, FR-RT-12, NFR-PF-02, NFR-PT-01 |
| A-DEC-03 | One writer by default; isolated parallel workers only for independent modules. | FR-TG-03, FR-TG-04 |
| A-DEC-04 | An independent verifier with protected tests, itself checked, decides done. | FR-VR-01, FR-VR-06, FR-VR-13, FR-VR-14 |
| A-DEC-05 | Every feature re-runs affected tests; failures block dependent work; last-good checkpoint. | FR-CP-04, FR-TG-05, FR-VR-07, FR-VR-09 |
| A-DEC-06 | Humans approve spec and priorities, risky decisions and releases. | FR-TG-07, FR-POL-05, FR-RQ-03, FR-RQ-06, FR-RQ-08, FR-RQ-10 |
| A-DEC-07 | Existing code is first-class: repository understanding, impact analysis, PR workflow. | FR-RU-01, FR-RU-02, FR-DT-08, FR-IN-01 |
| A-DEC-08 | Explicit priorities and machine-checked constraints. | FR-RQ-02, FR-RQ-04 |
| A-DEC-09 | Research always available at depth 0 to 3 chosen by risk; output is an ADR. | FR-RS-01, FR-RS-17, FR-EV-19 |
| A-DEC-10 | Generic core; optional plug-in profiles per product type. | FR-AD-01 |
| A-DEC-11 | Security: policy-as-code before actions, microVM sandbox, brokered secrets, validated memory. | NFR-SE-01 |
| A-DEC-12 | Supply chain: approved registry, pinned hashes, SBOM, signed provenance, deploy by digest. | FR-RL-01, FR-RL-03 |
| A-DEC-13 | Self-improvement offline only, promoted on held-out wins against best-of-N. | FR-EV-08 |
| A-DEC-14 | Success metric: cost per verified project plus DORA metrics and human review time. | FR-DT-02, FR-EV-04 |
| A-PRN-1 | Code owns the state; models make proposals. The control plane validates and commits them. | FR-CP-01, FR-CP-13, FR-SM-03, FR-SM-15, FR-SM-16, FR-TG-12, FR-TG-15, FR-RQ-11, FR-AC-08, FR-AC-13, FR-VR-37 |
| A-PRN-2 | Lean workers, rich project layer: project capabilities are skills, services or deterministic functions, not always-on agents. | FR-RT-01, FR-RT-11, FR-RT-12, FR-RT-13, NFR-PF-02 |
| A-PRN-3 | One writer by default; parallel writers only with isolated workspaces, stable interfaces and own tests. | FR-TG-03, FR-TG-04, FR-TG-11 |
| A-PRN-4 | Nobody grades their own work. | FR-TG-11, FR-RS-06, FR-RS-17, FR-AC-06, FR-VR-01, FR-VR-14, FR-VR-17, FR-VR-19, FR-VR-22, FR-VR-24, FR-VR-31, FR-VR-38 |
| A-PRN-5 | Policy before action, evidence after; every result leaves versioned evidence. | FR-POL-01, FR-VR-10, FR-DT-08 |
| A-PRN-6 | Research depth, verification depth and human gates scale with novelty, risk and project type. | FR-AC-07, FR-AD-02 |
| A-PRN-7 | Humans where mistakes are expensive: spec, priorities, risky architecture, release, anything irreversible. | FR-SM-14, FR-TG-07, FR-TG-10, FR-POL-05, FR-RQ-03, FR-RQ-06, FR-IN-03 |
| A-PRN-8 | Every optimisable component earns its place against a plain agent and best-of-N at equal budget, re-checked when models change. | FR-MR-03, FR-EV-01, FR-EV-07, FR-EV-15 |
| A-GOV-1 | Eight mandatory controls are always on and never disabled, weakened, skipped or traded for benchmark score: isolation, scoped identities and… | FR-SM-16, FR-POL-09, FR-POL-11, FR-POL-12, FR-GT-03, FR-AD-01, FR-AD-06, NFR-SE-02, NFR-AU-01 |
| A-GOV-2 | Optimisable capabilities (model, runtime, routing, context strategy, research depth, parallelism, prompts/tools/skills, extra profile checks… | FR-CX-04, FR-AD-04, FR-EV-10, FR-EV-14 |
| A-GOV-3 | Budget exhaustion checkpoints, suspends and escalates; never completes by skipping a control or gate. | FR-CP-08, FR-POL-13 |
| A-GOV-4 | Harness optimisation may change only optimisable capabilities; a candidate touching a mandatory control is rejected automatically. | FR-RT-16, FR-EV-08, FR-EV-10 |
| A-GOV-5 | Mandatory controls are never optional: they must pass their security and correctness tests. Only optimisable capabilities may be removed for… | FR-AD-06, FR-EV-01, FR-EV-07, FR-EV-14 |
| A-CMP-00 | Planes are responsibilities, not agents or microservices; v1 runs with one model, three roles (planner, builder, verifier) and deterministic… | FR-TG-01, FR-TG-06 |
| A-CMP-01 | Integrations: issue tracker, Git and pull requests, branch protection, code owners, existing CI. | FR-IN-01, FR-IN-02, FR-IN-03 |
| A-CMP-02 | Durable workflow engine: checkpoints, restarts, idempotent steps, budgets, cancellation; append-only event log separate from harness and san… | FR-CP-02, FR-CP-03, FR-CP-04, FR-CP-05, FR-CP-07, FR-CP-09, FR-CP-12 |
| A-CMP-03 | Task graph and scheduler: dependencies, blocked work, replanning when a decision is invalidated. | FR-CP-12, FR-SM-07, FR-TG-01, FR-TG-02, FR-TG-06, FR-TG-07, FR-TG-08, FR-TG-10, FR-TG-14 |
| A-CMP-04 | Policy engine: policy-as-code on tool calls, network, dependencies, merges, deploys, spend; allow, deny or ask a human. | FR-POL-01, FR-POL-02, FR-POL-05, FR-POL-08, NFR-PF-01 |
| A-CMP-05 | Model router: picks model by task, escalates on repeated failure, pins model versions. | FR-MR-01, FR-MR-02, FR-MR-04, FR-MR-05 |
| A-CMP-06 | Requirements: clarifying questions, user stories, testable acceptance criteria, priorities and constraints, human sign-off. | FR-TG-07, FR-RQ-01, FR-RQ-02, FR-RQ-04, FR-RQ-06, FR-RQ-07, FR-RQ-08, FR-RQ-09, FR-RQ-11, FR-RQ-13 |
| A-CMP-07 | Product discovery: drafts users, journeys, MVP scope and success metrics for a human product owner to decide. | FR-RQ-05, FR-RQ-10, FR-RQ-14 |
| A-CMP-08 | Repository understanding: code search, symbol graph, build and test discovery, change-impact analysis. | FR-RU-01, FR-RU-02 |
| A-CMP-09 | Risk-based research: depth 0-3 by novelty and risk; output ADR backed by evidence and spikes. | FR-RS-01, FR-RS-03, FR-RS-05, FR-RS-06, FR-RS-07, FR-RS-08, FR-RS-09, FR-RS-10, FR-RS-11, FR-RS-12, FR-RS-16 |
| A-CMP-10 | Architecture and contracts: HLD, LLD, API contracts, ADRs turned into executable checks. | FR-AC-01, FR-AC-02, FR-AC-04, FR-AC-05, FR-AC-06, FR-AC-08, FR-AC-09, FR-AC-12, FR-AC-13, FR-AC-14 |
| A-CMP-11 | Coding workers through adapters; one writer by default; isolated parallel workers when justified. | FR-TG-04, FR-TG-09, FR-RT-01, NFR-PT-01 |
| A-CMP-12 | Context manager: continue, compact or reset by model and task; large outputs offloaded to files. | FR-RT-11, FR-CX-01, FR-CX-02, FR-CX-03, FR-CX-04, FR-CX-05 |
| A-CMP-13 | Independent verifier: five verification levels, protected tests, regression gate, failure classification. | FR-VR-01, FR-VR-05, FR-VR-08, FR-VR-14, FR-VR-21 |
| A-CMP-14 | Release gate: ten-gate Definition of Done computed from evidence, never asserted by an agent. | FR-CP-13, FR-VR-23, FR-GT-01, FR-GT-06 |
| A-CMP-15 | Release pipeline: signed artifacts, SBOM, provenance, deploy by digest, canary, rollback, safe data migrations. | FR-RL-02, FR-RL-04, FR-RL-06, FR-RL-07 |
| A-CMP-16 | Operations loop: monitoring and incidents become bounded repair tasks under policy. | FR-OP-01, FR-OP-03, FR-OP-06, FR-OP-07, FR-OP-08 |
| A-CMP-17 | Evals and telemetry: traces, cost per verified project, baselines, offline tuning on held-out projects. | FR-RT-09, FR-VR-30, FR-EV-11, NFR-OB-01 |
| A-CMP-18 | Digital thread: versioned links from business need to deployment, for impact analysis and audit. | FR-TG-01, FR-AC-04, FR-AC-05, FR-DT-01, FR-DT-02, FR-DT-03, FR-DT-04, FR-DT-05, FR-DT-06, FR-DT-07 |
| A-CMP-19 | Security foundation: sandbox, scoped short-lived identity, secret broker, approved tool registry, model gateway, tenant isolation. | NFR-SE-01, NFR-SE-02, NFR-SE-03, NFR-SE-04 |
| A-CMP-20 | Organisational knowledge: approved stack, templates, standards, past ADRs, validated lessons, ideally from an existing catalog. | FR-KN-02, FR-KN-03 |
| A-ARC-1 | Capability negotiation: adapter declares tools, sandbox type, network controls, policy hooks, resume support, telemetry format, model option… | FR-RT-01, FR-RT-02, FR-RT-03, FR-RT-13, FR-RT-16 |
| A-ARC-2 | Runtime rejection: a runtime that cannot enforce every required policy is rejected for that task; never run with weaker controls. | FR-TG-02, FR-RT-02, FR-RT-15, FR-RT-16, FR-AC-10 |
| A-ARC-3 | Start takes task ID, idempotency key, execution lease, context bundle, scoped credentials handle, tool allowlist, policy version and budget. | FR-SM-09, FR-RT-04, FR-RT-14, FR-AC-11, FR-CX-01 |
| A-ARC-4 | Resume continues from last checkpoint and event-log position, or reports resume impossible. | FR-CP-04, FR-SM-11, FR-RT-05 |
| A-ARC-5 | Cancel stops the run, releases the lease, terminates sandbox processes and reports partial results within a timeout. | FR-SM-05, FR-RT-06, FR-MR-04 |
| A-ARC-6 | Result collection returns status, changed files or commit, artifacts with digests, local tests run, structured proposals and final message. | FR-RT-07, FR-RT-14 |
| A-ARC-7 | Telemetry streams OpenTelemetry events: model calls, tool calls, policy decisions, tokens, cost, timing, errors. | FR-RT-09, NFR-OB-01 |
| A-ARC-8 | All outputs validated against JSON schemas; malformed output is rejected, never silently repaired. | FR-RT-08 |
| A-ARC-9 | The adapter never holds authoritative state and never commits directly; it returns proposals. | FR-CP-01 |
| A-DM-01 | Versioned entities are the authoritative project state; agents propose, the control plane commits. | FR-CP-01, FR-CP-13, FR-DT-01, NFR-MT-01 |
| A-DM-02 | Entities: OrganizationPolicy, Project, Requirement, Constraint, ResearchEvidence, ArchitectureDecision, Component, Task, ExecutionRun, Artif… | FR-GT-05, FR-DT-01 |
| A-DM-03 | A gate result is invalidated automatically when its requirement, code, policy or test suite changes. | FR-SM-07, FR-DT-06 |
| A-DM-04 | Start with SQLite, Git and an append-only event log; move to PostgreSQL and Temporal for many projects. | FR-CP-10 |
| A-SM-01 | Every Task and ExecutionRun follows a formal state machine held by the control plane; agents cannot change states. | FR-CP-12, FR-SM-01, FR-SM-02, FR-SM-03, FR-SM-10 |
| A-SM-02 | Twelve task states: PENDING, BLOCKED, READY, LEASED, RUNNING, SUSPENDED, VERIFYING, SUCCEEDED, FAILED_RETRYABLE, FAILED_TERMINAL, CANCELLED,… | FR-CP-08, FR-SM-01 |
| A-SM-03 | Only defined transitions are allowed; each is written to the append-only event log before it takes effect. | FR-CP-02, FR-SM-01, FR-SM-10, FR-SM-12, FR-SM-13 |
| A-SM-04 | Retries only from FAILED_RETRYABLE with backoff and per-task limit; failure class decides retry, repair, replan or escalate. | FR-SM-04 |
| A-SM-05 | Cancellation moves a task to CANCELLED through runtime cancel; dependants become BLOCKED. | FR-CP-15, FR-SM-05, FR-RS-11 |
| A-SM-06 | FAILED_TERMINAL after retry limits, policy denial or unrecoverable error; escalates to a human and blocks dependants. | FR-SM-06 |
| A-SM-07 | Invalidation: change to a requirement, decision, code, policy or test suite invalidates dependent tasks and evidence, which are replanned. | FR-SM-07 |
| A-SM-08 | Execution leases are time-limited; an expired lease returns the task to READY and its results are rejected. | FR-SM-08, FR-SM-11, FR-SM-12, NFR-RE-02 |
| A-SM-09 | Every start carries an idempotency key; duplicate starts or results are detected and ignored; every step is safe to repeat. | FR-CP-09, FR-CP-11, FR-CP-14, FR-SM-09, FR-RT-14 |
| A-SM-10 | Crash recovery rebuilds state from event log and checkpoints; running tasks resume or restart cleanly. | FR-CP-05, FR-CP-14, FR-SM-10, FR-SM-11, NFR-RE-01 |
| A-SM-11 | External side effects are recorded as intents before and confirmed after; mismatches are reconciled against real external state before work … | FR-CP-06, FR-CP-11, FR-CP-14, FR-TG-02 |
| A-ADP-1 | Same core loop for every project; extra checks chosen by deterministic rules from profile, risk class and budget, with an LLM only for judgm… | FR-POL-11, FR-RS-01, FR-AD-02 |
| A-ADP-2 | Research levels 0-3 with defined triggers and outputs; level 1 in phase 2, levels 2-3 in phase 5; level 3 needs expert review. | FR-SM-14, FR-RS-01, FR-RS-02, FR-RS-03, FR-RS-05, FR-RS-07, FR-RS-08, FR-RS-09, FR-VR-20 |
| A-ADP-3 | Project profiles are optional plug-in bundles of extra checks added on top of the core gates; the core contains nothing domain-specific. | FR-AC-07, FR-AD-01 |
| A-ADP-4 | Recovery by failure type: syntax to local repair, misunderstood requirement to spec, incompatible library to technology decision, architectu… | FR-SM-04, FR-TG-08, FR-MR-02, FR-CX-03, FR-VR-08, FR-VR-09, FR-VR-21 |
| A-VER-01 | Builder sees development tests; protected acceptance suite, unreadable and unchangeable by the builder, decides completion; affected tests r… | FR-TG-05, FR-TG-13, FR-RS-12, FR-VR-02, FR-VR-07, FR-VR-12, FR-VR-13, FR-VR-15, FR-VR-16, FR-VR-22, FR-VR-33, FR-VR-38 |
| A-VER-02 | Three separately stored tiers: development, protected acceptance, sealed held-out. Sanitized defect reports from tier 2 may reach the builde… | FR-RS-13, FR-RS-14, FR-RS-15, FR-VR-02, FR-VR-03, FR-VR-04, FR-VR-16, FR-VR-34, FR-VR-39 |
| A-VER-03 | No evaluation leakage: best-of-N selection uses only harness-visible feedback; optimisation uses training and validation sets for iteration … | FR-TG-11, FR-RQ-12, FR-VR-03, FR-EV-02, FR-EV-05 |
| A-VER-04 | Access to tiers 2 and 3 is logged and audited. | FR-VR-04, FR-VR-29, NFR-AU-01 |
| A-VER-05 | Five verification levels: deterministic, contract, adversarial (incl. mutation testing), semantic (incl. human review of acceptance tests fo… | FR-AC-12, FR-AC-14, FR-VR-05, FR-VR-06, FR-VR-17, FR-VR-18, FR-VR-19, FR-VR-20, FR-VR-23, FR-VR-24, FR-VR-25, FR-VR-26, FR-VR-31, FR-VR-32, FR-VR-33, FR-VR-34, FR-VR-36, FR-RL-06, FR-EV-21 |
| A-VER-06 | Non-functional targets set before coding per ISO/IEC 25010, each with a check. | FR-AC-03, FR-AC-09 |
| A-VER-07 | Ten Definition of Done gates: requirements, architecture, functionality, regression, quality, security, supply chain, data, compliance, oper… | FR-AC-02, FR-VR-17, FR-VR-37, FR-GT-01, FR-RL-07, FR-DT-05 |
| A-VER-08 | Verification evidence contract fields: requirement ID/version, source commit, artifact digest, test suite digest, environment digest, policy… | FR-POL-04, FR-VR-10, FR-VR-11, FR-VR-23, FR-VR-32, FR-VR-35, FR-DT-03 |
| A-VER-09 | Before deployment, verify artifact signature, SLSA provenance and signed evidence, and explicitly that the authorized builder identity, expe… | FR-RL-03 |
| A-VER-10 | Signing keys live in a separate signing service unreachable from untrusted code, builders and sandboxes. | FR-VR-16, FR-VR-27, FR-VR-39, FR-RL-05, NFR-SE-08 |
| A-VER-11 | Seven gate states: PASS, FAIL, PENDING, BLOCKED, STALE, NOT_APPLICABLE, WAIVED. | FR-SM-02, FR-GT-01 |
| A-VER-12 | Gate applicability is decided by declared rules from profile, risk class and change type, never by an agent. | FR-GT-02 |
| A-VER-13 | Non-waivable: security release blockers, supply-chain and provenance checks, protected acceptance tests for mandatory requirements, required… | FR-VR-37, FR-GT-03 |
| A-VER-14 | Waivers record approver, authority, reason, accepted risk, compensating controls, expiry; expired waiver turns the gate to FAIL. | FR-GT-04 |
| A-VER-15 | Approvals are bound to exact requirement, artifact and evidence versions and go STALE on change; release only when every applicable gate is … | FR-SM-07, FR-SM-12, FR-POL-10, FR-RQ-11, FR-VR-35, FR-VR-36, FR-GT-05, FR-GT-06 |
| A-SEC-01 | Role permission matrix (research, builder, verifier, human owner) enforced by control plane and sandbox, not prompts. | FR-POL-04, FR-POL-06, FR-POL-07, FR-RT-13, FR-RS-04, FR-VR-22, FR-VR-28, NFR-SE-03 |
| A-SEC-02 | Prompt injection: fetched content treated as data; policy checks on every tool call. | FR-POL-01, FR-RS-04 |
| A-SEC-03 | Escape: microVM or VM for untrusted work, egress allowlist, no writes outside workspace. | FR-POL-09, FR-POL-10, FR-RT-10, FR-RS-08, NFR-SE-01 |
| A-SEC-04 | Credential theft: short-lived scoped identities; secrets via broker kept out of the sandbox. | NFR-SE-03 |
| A-SEC-05 | Memory or skill poisoning: agents propose memory, skill and lesson updates; control plane validates and commits. | FR-SM-15, FR-TG-12, FR-TG-15, FR-KN-01 |
| A-SEC-06 | Malicious tools: approved, versioned tool and MCP registry. | NFR-SE-04 |
| A-SEC-07 | Verifier tampering: graders and logs read-only, outside the sandbox. | FR-CP-03, FR-VR-02, FR-VR-12, FR-VR-13, FR-VR-15, FR-VR-22 |
| A-SEC-08 | Confidential code: data classification and a model gateway; private or on-premises models where required. | FR-VR-16, NFR-SE-05, NFR-SE-08, NFR-PR-01, NFR-PR-06 |
| A-SEC-09 | Runaway spend: hard budgets per run and per project. | FR-CP-07 |
| A-SEC-10 | Bad harness updates: signed releases promoted only after held-out evals. | FR-AD-05, FR-EV-08, NFR-SE-06, NFR-SE-09 |
| A-SEC-11 | Control plane is the policy enforcement point and a policy engine the decision point (OPA, Rego, decision logs); OWASP Agent Control Standar… | FR-SM-12, FR-POL-01, FR-POL-02, FR-POL-03, FR-POL-04, FR-POL-08, FR-POL-09, FR-POL-10, NFR-MT-01 |
| A-SEC-12 | Every new dependency: approved registry or proxy, licence and vulnerability check, pinned version with hash, isolated CI build, SBOM, signed… | FR-RL-01, FR-RL-02, FR-RL-04, FR-OP-04 |
| A-SEC-13 | Segregation of duties, named approver per change, requirement-to-digest thread; production and personal data kept out of prompts; data resid… | FR-POL-06, FR-DT-02, NFR-SE-05, NFR-SE-07, NFR-PR-05, NFR-PR-06, NFR-AU-01 |
| A-SEC-14 | Model versions pinned and recorded per run; upgrades are controlled changes re-tested on evals; pinning is not determinism, so evals use rep… | FR-MR-01, FR-MR-03, FR-VR-25, FR-EV-03 |
| A-SEC-15 | Information lifecycle per data class: classification, retention, deletion with proof, encryption, telemetry redaction, memory access, backup… | FR-CX-01, FR-OP-02, FR-OP-05, FR-KN-01, NFR-SE-05, NFR-PR-01, NFR-PR-02, NFR-PR-03, NFR-PR-04, NFR-PR-05, NFR-PR-07 |
| A-SEC-16 | Standards matrix is reference-level; clause-level compliance mapping is done in detailed design for the specific product, organisation and e… | NFR-SE-07 |
| A-EVL-1 | Comparison ladder of ten configurations at same model and total budget, best-of-N using only harness-visible feedback. | FR-EV-01, FR-EV-02, FR-EV-13, FR-EV-15, FR-EV-17, FR-EV-19, FR-EV-20, FR-EV-21 |
| A-EVL-2 | Repeat runs to measure variance. | FR-EV-03, FR-EV-13, FR-EV-15, FR-EV-17, FR-EV-20 |
| A-EVL-3 | Four metric levels: agent, product, delivery (five DORA metrics, review time, interventions), business (cost per verified project, escaped d… | FR-VR-18, FR-VR-19, FR-VR-31, FR-EV-04, FR-EV-11, FR-EV-12, FR-EV-16 |
| A-EVL-4 | Eval projects mix public benchmarks with own lifecycle scenarios including greenfield SaaS, large brownfield change, legacy migration, multi… | FR-EV-06, FR-EV-09, FR-EV-12, FR-EV-18 |
| A-RM-0 | Phase 0: schemas, trust boundaries, profiles, 10-20 eval projects (half brownfield), sealed held-out set, baselines 1-3; exit: baselines mea… | FR-SM-13, FR-EV-05, FR-EV-06, FR-EV-09, FR-EV-12 |
| A-RM-1 | Phase 1: durable loop, state machine, runtime contract, spec sign-off, single writer, independent verifier, three tiers, regression gate, ch… | FR-SM-14, FR-RQ-03, FR-KN-01, FR-EV-07, NFR-SE-01, NFR-SE-02, NFR-SE-05 |
| A-RM-2 | Phase 2: repository understanding, change impact, level 1 research, architecture rules, contract tests, priorities, traceability; exit: fewe… | FR-RQ-02, FR-RQ-04, FR-RQ-09, FR-RU-01, FR-RS-02, FR-AC-05, FR-DT-02, FR-DT-04 |
| A-RM-3 | Phase 3: pull requests, issue tracker, code owners, CI, organisational knowledge and templates; exit: human review time per accepted change … | FR-IN-01, FR-IN-02, FR-KN-02 |
| A-RM-4 | Phase 4: supply-chain policy, SBOM, signed provenance and evidence, all release gates and states, staging, canary, rollback, data-migration … | FR-RL-02, FR-RL-03, FR-RL-06 |
| A-RM-5 | Phase 5: research levels 2-3 with ADRs, failure-classified recovery, model routing, isolated parallel workers; exit: higher success or lower… | FR-TG-04, FR-TG-09, FR-MR-02, FR-RS-03, FR-RS-05, FR-RS-07 |
| A-RM-6 | Phase 6: monitoring, incident-to-repair under policy, maintenance, dependency end-of-life, decommissioning; exit: incidents fixed within pol… | FR-OP-01, FR-OP-02, FR-OP-03, FR-OP-04, FR-OP-05 |
| A-RM-7 | Phase 7 (only if offered to many teams): multi-project scheduling, advanced multi-tenancy, quotas, HA, large-scale private model hosting; ex… | NFR-MT-02, NFR-MT-03 |
| A-RM-8 | Phase 8: offline tuning of optimisable capabilities on training projects, promotion only on sealed held-out wins; exit: beats matched-budget… | FR-EV-05, FR-EV-08, FR-EV-13, FR-EV-14 |
| A-RM-9 | Keep v1 narrow: one runtime, one model provider, one repository host, one deployment target, one or two profiles. | FR-AD-03, NFR-PT-01 |
| A-RM-10 | Out of scope: always-on deep research, paper-to-code by default, parallel writers on a shared tree, self-modifying harness in production, au… | FR-OP-01 |
| A-RM-11 | Basic isolation and private execution where policy requires are phase 1 requirements, not enterprise-scale features; only advanced multi-ten… | NFR-SE-01, NFR-SE-02, NFR-SE-05 |
| A-LLD-01 | Execution leases use fencing tokens so expired workers cannot perform external actions. | FR-CP-15, FR-SM-08 |
| A-LLD-02 | Cancellation confirms termination or revokes execution authority before work is reallocated. | FR-SM-05, FR-RT-06 |
| A-LLD-03 | Event log: atomic state transitions, event persistence and side-effect reconciliation. | FR-CP-02, FR-CP-06, FR-CP-11 |
| A-LLD-04 | Policy engine fails closed when authorization cannot be established. | FR-POL-03, NFR-PF-01 |
| A-LLD-05 | Runtime capabilities are independently tested, not trusted from declarations alone. | FR-RT-03, FR-RT-15 |
| A-LLD-06 | Agent isolation prevents bypassing policy enforcement through shell commands or subprocesses. | FR-RT-10 |
| A-LLD-07 | Verification evidence defines canonical serialization, signatures and revocation. | FR-VR-10, FR-VR-11 |
| A-LLD-08 | Affected tests run during development; the full applicable suite runs before release. | FR-RU-02, FR-VR-07 |
| A-LLD-09 | Deletion requirements are reconciled with audit retention and legal holds. | NFR-PR-03 |
| A-LLD-10 | Separation of duties between authors, reviewers and release approvers is enforced. | FR-POL-06 |

## 4. Detailed-design deliverables of v1.0 and where they are

| v1.0 deliverable | This package |
|---|---|
| Software Requirements Specification | `02-SRS.md` |
| High-Level Design | `03-HLD.md` |
| Low-Level Design | `04-LLD.md` |
| API and artifact schemas | `05-contracts/K4`, `K5`, `schemas/`, `openapi.yaml` |
| Agent contracts | `05-contracts/K1` (runtime), HLD 4.2 (roles), LLD C11 (adapters and tool allowlists), `proposal-kinds.yaml`, `K6` (decision policies) |
| Security architecture | `08-security-architecture.md`, trust zones (HLD 5, `trust-zones.yaml`), LLD C19, K3, K6 |
| Verification architecture | `05-contracts/K3`, `K2` gate and release machines, `gates.yaml`, LLD C13 and C14 |
| Evaluation specifications | LLD C17, SRS FR-EV, `eval-manifest` schema; corpus is stories S0.3.x |
| Implementation backlog | `06-backlog.md` |
| Acceptance tests | `09-acceptance-tests.md` |
| Deployment design | HLD 8 and `08-security-architecture.md` |
| Requirements traceability matrix | This document and `07-rtm.csv` |
| Research coverage | `10-research-coverage.md` |
| Audit closure and validation | `11-finding-closure.md`, `12-validation-report.md`, `14-g-closure.md`, `15-h-closure.md`, `17-j-closure.md` |
| Open-risk register | `18-open-risk-register.md` |
| Research fidelity matrix (draft.6) | `20-fidelity-matrix.md` |
| Verification and evaluation specification | `21-verification-evaluation-spec.md` |
| Review corrections K01-K12 closure | `22-k-closure.md` |
| Architecture regression report (draft.4, draft.5, draft.6) | `23-regression-report.md` |
| Vertical-slice validation plans | `24-vertical-slices.md` |
| Formal models (J08) | `tools/formal/` and `13-simulation-report.md` |
| Standards applicability (platform and products) | `16-standards-applicability.md` |
| Executable contract simulation | `13-simulation-report.md` (CONTRACT_TESTED, not runtime) |
