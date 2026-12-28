"""Independent claim check, source quality and final synthesis audit (S5.3.3; LLD C09.5, C09.14 G15, C09.15 H03/H06,
C09.17; FR-RS-10; SR-12, SR-13).

PHASE 5 SKELETON: every operation refuses (asmh/research/_skeleton.py) while runtime phase < 5;
then the gated operations run the ported rules (RULES). Build plan: candidates/skeletons/phase5/build-plan.md.

check_claim: passage quote must appear at its locator in the stored source snapshot; numeric recompute where possible;
entailment by the calibrated judge (phase 4; HUMAN_REVIEW until then). Eligible quality is an allow-list (PRIMARY_*,
SECONDARY; UNVERIFIED never counts); independence = number of identity groups (catalog organisation, fetched host,
publisher, origin experiment). DECISIVE needs two independent eligible origins or one fresh primary source.
audit_report: binds report_digest and the claim-ledger content digest; every material RECOMMENDATION is SUPPORTED and
matched to a DECISIVE claim; HYPOTHESIS/UNCERTAINTY labelled. Port asmh_ref semantic.derive_claim, sr12_claims,
derive_report_audit, sr13_report; cases AU7-H03*, AU7-H06*, RX2-A3, RX4-15 (b15_source_identity).
"""
from __future__ import annotations

from typing import Any, Mapping

from asmh.research._skeleton import gate
from asmh.research.deep import rules

PHASE = 5
STORIES = ("S5.3.3",)
RECORDS = ("artifacts/claim-ledger.schema.json", "artifacts/research-report.schema.json")
OPERATIONS = ("check_claim", "audit_report")
RULES = "asmh.research.deep.rules"


def check_claim(claim: Mapping[str, Any], *, sources: Mapping[str, Mapping[str, Any]]) -> Mapping[str, Any]:
    """Derive {status, independent_origins} from the CLAIM_CHECK passage verdicts on the claim and the controller's
    source records (rules.derive_claim). Gated: refuses below runtime phase 5."""
    gate(__name__, "check_claim", "S5.3.3", PHASE)
    return rules.derive_claim(claim, sources)


def audit_report(report: Mapping[str, Any], *, ledger: Mapping[str, Any], current_report_digest: str) -> Mapping[str, Any]:
    """Final synthesis audit (SR-13, H06): the extraction must be bound to `current_report_digest`, the digest the
    controller computed of the current report version (never the job's word). Gated: refuses below runtime phase 5."""
    gate(__name__, "audit_report", "S5.3.3", PHASE)
    return rules.derive_report_audit({**report, "report_version_digest": current_report_digest}, ledger)
