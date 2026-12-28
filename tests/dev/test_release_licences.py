"""AT-FR-AD-05, the release half on whole releases (S4.5.4, CR-0136): a real build whose licences are not in order gets a signed SUP-2 FAIL, in the
control plane and in the verification controller's service, and nothing of it is deployed anywhere. It comes on top of the check at the merge
(test_merge_licences.py), which these releases have passed: no file of the source is a copy.

Real: build service, signatures, scanners, gate service, pipeline, the service's own code. Stand-ins: those of release_run.py. Trusts: the package's own
word about its licence and the approved policy. The honest release: test_gate_evidence.py and test_controller_release_gates.py."""
from __future__ import annotations

import io
import zipfile
from types import SimpleNamespace

import pytest

from asmh.release import licensing
from tests.dev import release_world as W
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases
from tests.dev.release_run import Run
from tests.dev.test_controller_release_gates import outcomes, zone  # noqa: F401 - a fixture
from tests.dev.test_controller_service import PRJ
from tests.dev.test_gate_evidence import judged

CASES = {"copyleft": "unresolved copyleft obligations: greeting 1.0.0 (LGPL-3.0-only, LIBRARY)",
         "old notice": "the NOTICE file is not the one of the packages in this release"}


def relicensed(wheel: bytes, licence: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(wheel)) as old, zipfile.ZipFile(out, "w") as new:
        for i in old.infolist():
            new.writestr(i, old.read(i).replace(b"License: MIT", f"License: {licence}".encode()))
    return out.getvalue()


@pytest.fixture(scope="module", params=CASES)
def built(request, tmp_path_factory):
    """`copyleft`: the registry said MIT when the package was admitted, the package says LGPL. `old notice`: for the packages
    in the file the judges expect another NOTICE than it holds, as when one of an earlier version was left in it."""
    at, patch = tmp_path_factory.mktemp("rl"), pytest.MonkeyPatch()
    use_phase1_data_profile_for_later_phases(patch)
    patch.setattr(W, "PROJECT", PRJ)
    if request.param == "copyleft":
        wheel = W.wheel
        patch.setattr(W, "wheel", lambda *what: relicensed(wheel(*what), "LGPL-3.0-only"))
    else:
        notice = licensing.notice                       # the build service is a process of its own; here is only the judges' side
        patch.setattr(licensing, "notice", lambda folder: notice(folder).replace(b"greeting 1.0.0", b"greeting 1.0.1"))
    world = W.Zones(at, W.Product(at))
    (at / "run").mkdir()
    run, seen = Run(at / "run", world), {}
    judge = run.pipeline.gate_evidence.judge
    real = judge.supply_chain
    patch.setattr(judge, "supply_chain", lambda **handed: seen.setdefault("handed", handed) and real(**handed))
    rid = run.merged("1")
    state = run.go(rid)
    yield SimpleNamespace(case=request.param, world=world, run=run, rid=rid, handed=seen["handed"], judge=judge, state=state)
    patch.undo()
    run.target.remove()
    world.close()


@W.needs_build
def test_a_release_whose_licences_are_not_in_order_goes_nowhere(built):
    """AT-FR-AD-05, NEGATIVE: the gate says why; the owner is asked for nothing, and neither staging nor production ever sees the file."""
    got = judged(built)
    assert got["SUP-1"][0] == "PASS" and got["SUP-2"][0] == "FAIL" and CASES[built.case] in got["SUP-2"][1], got
    assert built.state == "PRE_STAGING_CHECKS", built.state
    assert built.run.intents(built.rid) == [] and not built.run.target.running("STAGING") and not built.run.target.running("PRODUCTION")


@W.needs_build
def test_the_verification_service_signs_the_same_refusal(built, zone):  # noqa: F811
    """AT-FR-AD-05, NEGATIVE: by its own approved policy, whatever the control plane says."""
    got = zone.items(built.handed)
    assert outcomes(got) == {"SUP-1": "PASS", "SUP-2": "FAIL"} and CASES[built.case] in got["SUP-2"]["result"]["details"]
