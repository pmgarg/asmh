"""The runner's secret inventory (CP18-03 secret_isolation) names the whole ~/.config/asmh directory and the
model key, run-archive seal and trial-state key inside it; an agent session exposing any of them loses the control."""
from __future__ import annotations

from asmh.security.api import SECRET_LOCATIONS, exposure_problems, secret_locations


def test_the_inventory_covers_the_runner_keys_and_their_directory():
    locs = secret_locations("/home/runner")
    assert "/home/runner/.config/asmh" in locs
    for f in ("anthropic-api-key", "run-archive-seal.key", "trial-state-key"):
        assert f"/home/runner/.config/asmh/{f}" in locs
    assert len(locs) == len(SECRET_LOCATIONS)
    for exposed in (["/home/runner/.config/asmh/trial-state-key"], ["/home/runner/.config"], ["/"]):
        assert any(exposure_problems(exposed, root) for root in locs), exposed
    assert not any(exposure_problems(["/srv/runs/r1/ws"], root) for root in locs)
