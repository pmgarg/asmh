"""CR-0135 (proposed), NFR-PR-01 and NFR-PR-06 in the phases 3 and 6: the refusals that hold on every route in phase 2 (gateway, stores, runtime, dependencies)
hold there too. The very tests of phase 1's checkpoint 27 run again with the proposed file, its digest and the later phase; nothing in them is changed."""
from __future__ import annotations

from pathlib import Path

import pytest

import tests.dev.test_cp27_phase1_data_admission as earlier
from asmh.core import api, data_admission as D
from tests.dev.test_cp27_phase1_data_admission import (  # noqa: F401  (collected here a second time)
    test_a_provenance_outside_the_phase_profile_is_never_admitted, test_admitted_synthetic_or_public_data_runs_on_every_plane,
    test_arm_session_gateway_refuses_customer_data, test_customer_data_classification_is_refused_at_the_write,
    test_customer_data_is_refused_in_phase1_on_every_route_whatever_the_protection, test_dependency_controller_refuses_an_unadmitted_project,
    test_direct_routed_gateway_refuses_customer_data_on_its_private_route, test_runtime_start_of_an_unadmitted_run_never_reaches_the_adapter,
    test_unclassified_provenance_is_refused_on_every_route_whatever_the_protection)
from tests.dev.test_p36_phase_profile import APPROVED, PROPOSED


@pytest.fixture(autouse=True, params=[3, 6])
def later_phase(request, monkeypatch):
    monkeypatch.setattr(D, "PHASE_PROFILE_PATH", Path(PROPOSED))
    monkeypatch.setattr(D, "PHASE_PROFILE_DIGEST", "sha256:" + APPROVED)
    for module in (api, earlier):
        monkeypatch.setattr(module, "RUNTIME_PHASE", request.param)
