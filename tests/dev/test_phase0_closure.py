"""Phase 0 closure: the stored signed exit evidence re-verifies against the public reviewer register (no private key)
and gives CRITERIA_MET for the accepted candidate only."""
from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from pathlib import Path

from asmh.evals.exit_report import phase_exit_decision
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust, SignedEvidenceResolver

ROOT = Path(__file__).resolve().parents[2]
D = ROOT / "governance/phase-exits/phase-0"
CANDIDATE = "git:9d81885123b800d93592b9c1dd63251f06d7e61e:c75e10d8d67da186f3559c368640a20803fab371"
DECIDED = datetime(2026, 12, 12, 17, 35, tzinfo=timezone.utc)     # freshness is judged at the decision time


def _load():
    trust = ReviewerTrust(ReviewerRegister.load(ROOT / "governance/reviewers/register.json"), [])
    recs = [json.loads(p.read_text()) for p in sorted((D / "signed").glob("*.json"))]
    return json.loads((D / "phase0-exit-report.json").read_text()), recs, trust


def test_closure_evidence_is_criteria_met_for_the_accepted_candidate():
    rep, recs, trust = _load()
    assert json.loads((D / "obs.json").read_text())["candidate"] == CANDIDATE
    assert len(recs) == 20
    out = phase_exit_decision(rep, CANDIDATE, SignedEvidenceResolver(trust, recs, now=DECIDED), now=DECIDED)
    assert out["status"] == "CRITERIA_MET", out


def test_closure_evidence_does_not_transfer_or_survive_tampering():
    rep, recs, trust = _load()
    other = "git:" + "0" * 40 + ":" + "0" * 40
    assert phase_exit_decision(rep, other, SignedEvidenceResolver(trust, recs, now=DECIDED),
                               now=DECIDED)["status"] == "CRITERIA_NOT_MET"
    bad = copy.deepcopy(recs)
    bad[0]["rationale"] += " (edited)"
    assert phase_exit_decision(rep, CANDIDATE, SignedEvidenceResolver(trust, bad, now=DECIDED),
                               now=DECIDED)["status"] == "CRITERIA_NOT_MET"
    assert phase_exit_decision(rep, CANDIDATE, SignedEvidenceResolver(trust, recs[1:], now=DECIDED),
                               now=DECIDED)["status"] == "UNVERIFIABLE"
