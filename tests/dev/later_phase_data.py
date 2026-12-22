"""Contract tests that run the state machines of a LATER runtime phase (enabled_phase > 1).

The owner-approved governance phase profile (CR-0029) names a data profile for runtime phase 1 only, so production
refuses every data class at a later phase (checkpoint 28 CP27-01: a phase without a profile admits nothing, fail
closed; proven by tests/dev/test_cp28_profile_fail_closed.py). The tests that use this helper check machine pairs,
kind tables and scheduling of later-phase machines, not data admission. They run those machines under the VERIFIED
phase 1 profile (same admitted classes, refused classes and code floor, read from the pinned governance file).

Only the "names no profile for runtime phase N" problem of a phase N > 1 is replaced. Every other profile problem
(absent, empty, altered, older copy, malformed file) still fails closed, and phase 1 is untouched.
"""
from __future__ import annotations

import dataclasses

from asmh.core import data_admission

_real_profile = data_admission.data_profile


def _later_phase_profile(phase):
    prof = _real_profile(phase)
    if isinstance(phase, int) and not isinstance(phase, bool) and phase > 1 and prof.problem \
            and "names no profile for runtime phase" in prof.problem:
        base = _real_profile(1)
        if base.problem is None:
            return dataclasses.replace(base, phase=phase)
    return prof


def use_phase1_data_profile_for_later_phases(monkeypatch) -> None:
    monkeypatch.setattr(data_admission, "data_profile", _later_phase_profile)
