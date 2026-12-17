"""A's capability inventory (CR-0022 owner direction, A's answer 2026-12-17): TEMPORAL and PERFORMANCE oracles depend on
latencies the phase 1 product sandbox does not calibrate, so runtime-manifest registration refuses them with a reason
the author can act on (as G4 refuses timing obligations), instead of judging noise."""
from __future__ import annotations

import pytest

from asmh.core.api import ValidationError
from asmh.verify.api import UNCALIBRATED_ORACLES, UNRESOLVED
from tests.dev import test_installer_state as IS
from tests.dev.test_run33_manifest_currency import C1, QA, checks_only, view


def _with(oracle, *, in_profile=True, as_check=True):
    m = checks_only()
    if in_profile:
        m["profile"] = dict(m["profile"], oracles=["EXPECTED_OUTPUT", oracle])
    if as_check:
        m["checks"].append({"id": "dev-fast", "criteria": [C1], "channel": "API", "mandatory": False,
                            "actions": [{"op": "api", "method": "GET", "path": "/add?a=2&b=3"}],
                            "oracle": {"type": oracle, "field": "latency_ms", "max": 200}})
    return m


@pytest.mark.parametrize("oracle", sorted(UNCALIBRATED_ORACLES))
@pytest.mark.parametrize("in_profile,as_check", [(True, True), (True, False), (False, True)])
def test_an_uncalibrated_oracle_is_refused_with_its_reason(oracle, in_profile, as_check):
    m = _with(oracle, in_profile=in_profile, as_check=as_check)
    probs = IS.registry().problems(m, view())[0]
    hit = [p for p in probs if f"the {oracle} oracle is refused in phase 1" in p]
    assert hit and "not calibrated" in hit[0], probs
    r = IS.registry()
    r.attest_obligations(m["checks"] + m["journeys"], QA)
    with pytest.raises(ValidationError):
        r.register(m, view(), produced_by=IS.AGENT)


def test_a_manifest_without_them_still_registers():
    m = checks_only()
    assert not [p for p in IS.registry().problems(m, view())[0] if "refused in phase 1" in p]


def test_unresolved_is_exported_for_a_capability_gap_reader():
    from asmh.verify.capabilities import UNRESOLVED as U
    assert UNRESOLVED == U
