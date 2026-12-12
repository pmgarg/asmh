"""Versioned verification policy thresholds (SR-02, SR-18, C13.4). One place for every POLICY threshold site of the
verification and gate code (asmh.verify.registers.THRESHOLD_SITES); data may only tighten a value (policy_threshold).

Values: calibration thresholds as the reference kernel (semantic.POLICY); verifier validation FNR for mandatory levels
0.05 and FPR 0.10 as LLD C13.13 (the reference kernel's POLICY has 0.10 for FNR: the stricter normative LLD value is
used, see the batch 10 handoff); minimum mutation score 0.70 as LLD C13.4 (marked TBC in the LLD).
"""
from __future__ import annotations

import math

POLICY_VERSION = "asmh-verify-policy-1"
POLICY = {
    "calibration_min_kappa": 0.6,
    "calibration_max_fpr": 0.05,
    "calibration_max_fnr": 0.05,
    "calibration_max_abstain_rate": 0.2,
    "verifier_max_fnr_mandatory": 0.05,
    "verifier_max_fpr": 0.10,
    "verifier_min_mutation_score": 0.70,
}
# key: (low, high, excluded value) of a data value that may tighten the policy; outside it a value cannot be met
DOMAINS = {
    "calibration_min_kappa": (-1.0, 1.0, None),
    "calibration_max_fpr": (0.0, 1.0, 0.0),
    "calibration_max_fnr": (0.0, 1.0, 0.0),
    "calibration_max_abstain_rate": (0.0, 1.0, None),
    "verifier_max_fnr_mandatory": (0.0, 1.0, None),
    "verifier_max_fpr": (0.0, 1.0, None),
    "verifier_min_mutation_score": (0.0, 1.0, None),
}


def finite(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def in_domain(name: str, v) -> bool:
    lo, hi, ex = DOMAINS[name]
    return finite(v) and lo <= v <= hi and v != ex


def policy_threshold(name: str, data_value=None, tighter: str = "lower") -> float:
    """The policy value, tightened by `data_value` only when it is a finite number in the stricter direction."""
    p = POLICY[name]
    if not finite(data_value):
        return p
    return min(p, data_value) if tighter == "lower" else max(p, data_value)
