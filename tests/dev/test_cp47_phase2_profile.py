"""CR-0047: phase 2 runs with exactly the phase 1 data limits; phase 3 has no profile (nothing is admitted)."""
import dataclasses

import pytest

from asmh.core.api import RUNTIME_PHASE, class_refusal, phase_profile_problem, provenance_refusal
from asmh.core.data_admission import data_profile


def test_phase_2_admits_exactly_what_phase_1_admits():
    assert RUNTIME_PHASE == 2 and phase_profile_problem() is None
    one, two = data_profile(1), data_profile(2)
    assert two.problem is None and dataclasses.replace(two, phase=1) == one


@pytest.mark.parametrize("phase", [1, 2])
def test_customer_data_and_unlisted_provenance_are_refused(phase):
    assert class_refusal(["CUSTOMER_DATA"], phase) and class_refusal(["SOURCE_CODE"], phase) is None
    assert provenance_refusal("PRODUCTION", phase) and provenance_refusal("PUBLIC", phase) is None


def test_a_phase_without_a_profile_admits_nothing():
    assert "no profile" in data_profile(3).problem and class_refusal(["SOURCE_CODE"], 3)
