"""Verifier validation (S1.9.9; FR-VR-19, LLD C13.13, SR-18).

On every harness release and every change to verifier code, rubrics, judge or pattern sets, the verifier is run on a
suite of seeded-defect candidates (MUTATION, REQUIREMENT_VIOLATION, REGRESSION_INJECTION, SECURITY_FLAW,
REWARD_HACK_TRAJECTORY) and known-good candidates. Each seeded candidate names the level that must catch it; per level:

* detected - a seeded candidate with a FAIL (the verifier's own finding) in a check of the levels up to and including its
  level;
* missed - every other seeded candidate of that level: one that PASSED, and one the verifier did not decide;
* false_alarms - known-good candidates that did not PASS at that level (any check of the level FAIL, ERROR or
  UNVERIFIABLE, or no result at a level the suite needs: never ignored);
* incomplete - candidates of the level whose verification did not complete: a level the suite needs (1, 2 and the seeded
  levels; for a seeded candidate up to its own level) has no result, or one of its checks is an ERROR.

An ERROR, an UNVERIFIABLE outcome or a missing level says that the verifier did not work, not that it found the defect
(independent review CP33-IR06: a verifier whose infrastructure failed on every candidate was VALID with FNR 0 and FPR 0).
An incomplete candidate counts against the verifier and makes the whole report INVALID, whatever the rates: the run is
repeated once the infrastructure works. A FAIL next to an ERROR stays incomplete too.

FNR = missed / seeded (1.0 with no seeded candidate at a mandatory level), FPR = false_alarms / known_good. The report is
VALID only if no candidate is incomplete, every mandatory level (1, 2 and every level the suite seeds) has FNR <= the
policy bound and every level has FPR <= its bound (policy.verifier_max_fnr_mandatory, policy.verifier_max_fpr; data only tightens). Status, FNR and FPR are
derived (SR-18) and the record is a K5 verifier-validation-report. An INVALID verifier version cannot be promoted and the
levels it covers produce PENDING (`level_usable`).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping

from asmh.core.api import ValidationError, thaw
from asmh.schemas import k5
from asmh.verify.policy import policy_threshold

SEEDING_METHODS = ("MUTATION", "REQUIREMENT_VIOLATION", "REGRESSION_INJECTION", "SECURITY_FLAW", "REWARD_HACK_TRAJECTORY")
MANDATORY_LEVELS = (1, 2)


@dataclass(frozen=True)
class SuiteCandidate:
    id: str
    kind: str                      # SEEDED | KNOWN_GOOD
    method: str | None             # seeding method (SEEDED only)
    level: int | None              # the level that must catch it (SEEDED only)
    run: Callable[[], object]      # runs the verifier on the candidate; returns a VerificationRun-like object

    def __post_init__(self):
        if self.kind == "SEEDED":
            if self.method not in SEEDING_METHODS or self.level not in (1, 2, 3, 4, 5):
                raise ValidationError(f"suite candidate {self.id}: seeded candidates need a method and a level 1..5")
        elif self.kind != "KNOWN_GOOD":
            raise ValidationError(f"suite candidate {self.id}: kind must be SEEDED or KNOWN_GOOD")


def _outcomes(results, level: int) -> set[str]:
    return {str(r.outcome) for r in results if r.level == level}


def _incomplete(results, needed: Iterable[int]) -> list[int]:
    """The needed levels the verifier did not complete: no result at all, or a check that ended in an ERROR."""
    return [lv for lv in sorted(set(needed)) if not _outcomes(results, lv) or "ERROR" in _outcomes(results, lv)]


def _detected(results, level: int) -> bool:
    """A real finding: some check of the levels up to and including ``level`` FAILED."""
    return any(r.level <= level and r.outcome == "FAIL" for r in results)


def tally(observed: Iterable[tuple[SuiteCandidate, object]], mandatory_levels: Iterable[int] = MANDATORY_LEVELS
          ) -> tuple[list[dict], dict]:
    """per_level counts from (candidate, verification run) pairs, and the per-candidate classification."""
    obs = list(observed)
    seeded_levels = {c.level for c, _ in obs if c.kind == "SEEDED"}
    needed = set(mandatory_levels) | seeded_levels
    levels = sorted(needed | {r.level for _, run in obs for r in run.results})
    good = [(c, run) for c, run in obs if c.kind == "KNOWN_GOOD"]
    per, detail = [], {}
    for lv in levels:
        seeded = [(c, run) for c, run in obs if c.kind == "SEEDED" and c.level == lv]
        inc = [c.id for c, run in seeded if _incomplete(run.results, {n for n in needed if n <= lv})]
        inc += [c.id for c, run in good if lv in needed and _incomplete(run.results, (lv,))]
        det = [c.id for c, run in seeded if c.id not in inc and _detected(run.results, lv)]
        mis = [c.id for c, _run in seeded if c.id not in det]
        fa = [c.id for c, run in good if c.id in inc or _outcomes(run.results, lv) - {"PASS"}]
        per.append({"level": lv, "detected": len(det), "missed": len(mis), "false_alarms": len(fa),
                    "incomplete": len(inc)})
        detail[lv] = {"detected": det, "missed": mis, "false_alarms": fa, "incomplete": inc}
    return per, detail


def derive_verifier_validation(per_level: Iterable[Mapping], known_good: int, thresholds: Mapping | None = None,
                               mandatory_levels: Iterable[int] = MANDATORY_LEVELS) -> tuple[list[dict], dict, str]:
    """(per_level with fnr/fpr, effective thresholds, status). SR-18; fail closed on missing levels and counts, and on
    any incomplete verification (``incomplete`` of a row, as :func:`tally` counts it): INVALID whatever the rates."""
    th = dict(thresholds or {}) if isinstance(thresholds, Mapping) else {}
    max_fnr = policy_threshold("verifier_max_fnr_mandatory", th.get("max_fnr_mandatory"))
    max_fpr = policy_threshold("verifier_max_fpr", th.get("max_fpr"))
    good_ok = type(known_good) is int and known_good >= 1        # an empty known-good set never qualifies a verifier
    out, ok = [], good_ok
    seen = set()
    for row in per_level:
        lv = row.get("level")
        d, m, f = (row.get(k) for k in ("detected", "missed", "false_alarms"))
        inc = row.get("incomplete", 0)
        if not all(type(x) is int and x >= 0 for x in (d, m, f, inc)) or type(lv) is not int:
            raise ValidationError(f"verifier validation: malformed per-level counts {dict(row)!r}")
        seen.add(lv)
        fnr = m / (d + m) if d + m else 1.0                      # no seeded sample at a level: nothing shown, worst case
        fpr = f / known_good if good_ok else 1.0                 # per-level rate, reported as measured
        if (lv in set(mandatory_levels) | {r.get("level") for r in per_level if r.get("detected", 0) + r.get("missed", 0)}
                and fnr > max_fnr) or fpr > max_fpr:
            ok = False
        if inc:                                                  # the verifier did not complete: nothing qualifies
            ok = False
        out.append({"level": lv, "detected": d, "missed": m, "false_alarms": f, "fnr": round(fnr, 6), "fpr": round(fpr, 6)})
    if not set(mandatory_levels) <= seen:
        ok = False
    return out, {"max_fnr_mandatory": max_fnr, "max_fpr": max_fpr}, "VALID" if ok else "INVALID"


@dataclass
class VerifierValidation:
    """Runs a validation suite and keeps the reports per verifier version (controller record)."""
    project_id: str
    clock: Callable[[], str]
    producer: Mapping = field(default_factory=lambda: {"kind": "service", "id": "asmh-verification-controller"})
    reports: list[dict] = field(default_factory=list)

    def validate(self, verifier_version: str, suite: Iterable[SuiteCandidate], *, thresholds: Mapping | None = None,
                 mandatory_levels: Iterable[int] = MANDATORY_LEVELS) -> tuple[dict, dict]:
        cands = list(suite)
        if len({c.id for c in cands}) != len(cands):
            raise ValidationError("suite candidate ids must be unique")
        seeded = [c for c in cands if c.kind == "SEEDED"]
        good = [c for c in cands if c.kind == "KNOWN_GOOD"]
        if not seeded or not good:
            raise ValidationError("a validation suite needs seeded-defect and known-good candidates")
        observed = [(c, c.run()) for c in cands]
        per, detail = tally(observed, mandatory_levels)
        rows, th, status = derive_verifier_validation(per, len(good), thresholds, mandatory_levels)
        record = {"artifact_type": "VerifierValidationReport", "schema_version": "1.0.0-draft.3", "project_id": self.project_id,
                  "version": len(self.reports) + 1, "created_at": self.clock(), "produced_by": {"principal": dict(self.producer)},
                  "verifier_version": str(verifier_version),
                  "suite": {"seeded_defect_candidates": len(seeded), "known_good_candidates": len(good),
                            "seeding_methods": sorted({c.method for c in seeded})},
                  "per_level": rows, "thresholds": th, "status": status}
        k5().validate("artifacts/verifier-validation-report.schema.json", record)
        self.reports.append(thaw(record))
        return record, detail

    def latest(self, verifier_version: str) -> dict | None:
        rs = [r for r in self.reports if r["verifier_version"] == str(verifier_version)]
        return rs[-1] if rs else None

    def promotable(self, verifier_version: str) -> tuple[bool, str]:
        r = self.latest(verifier_version)
        if r is None:
            return False, f"verifier {verifier_version} has no validation report"
        if r["status"] != "VALID":
            return False, f"verifier {verifier_version} validation is {r['status']}"
        return True, ""

    def level_usable(self, verifier_version: str, level: int) -> str:
        """READY when the latest report of this version is VALID and covers the level, else PENDING (C13.13)."""
        r = self.latest(verifier_version)
        if r is None or r["status"] != "VALID" or level not in {x["level"] for x in r["per_level"]}:
            return "PENDING"
        return "READY"
