"""Checkpoint 31 (phase 1 exit gate E05, tests/dev/e05_sdlc.py): the owner's second request on a delivered project.

Found on the real Pi E05 run: once the owner's change superseded an APPROVED requirement (an approved new version, Q04,
then P06), the first build of the change could never start. Its workspace is a warm start from the project's latest
verified baseline (ControlPlane.start_increment), whose signed evidence binds the requirement version the baseline was
verified against; the superseded version is no longer in force, so every such record read STALE ("requirement_version")
and the start was refused for ever (the change's increment is the only way the new version is ever verified: a
deadlock, observed as sandbox.create / runtime.start parked on "baseline evidence does not verify").

Fixed as checkpoint 28 fixed the subject (CR-0030, asmh.context.warmstart.baseline_currency): the baseline's evidence
is judged against the baseline's OWN verification currency for a requirement version that an APPROVED successor has
SUPERSEDED (the requirement's K2 state, read from committed state); every other currency rule is unchanged: a
requirement that moved on under the same id, a WITHDRAWN requirement, revoked, foreign or non-PASS evidence are still
refused (test_integration_flow test_new_increment_starts_from_the_project_verified_baseline_*)."""
from __future__ import annotations

import pytest

from asmh.context.api import VerifiedBaseline
from asmh.core.api import Command, PreconditionFailed, thaw
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import (ART, CONTROLLER_OBSERVED, OWNER, Platform, _baseline_repo,  # noqa: F401
                                             approved_new_version, evidence, store, to_implementation)


def _delivered(store, evidence, tmp_path):  # noqa: F811
    p = Platform(store, evidence=evidence)
    _, impl = to_implementation(p)
    rid = thaw(p.proj("task", impl).data["requirement_refs"])[0]["id"]
    commit = _baseline_repo(tmp_path / "repo")
    evidence.current[p.prj] = {"requirements": {rid: 1}, "commit": commit}
    eid = evidence.append(p.prj, rid, commit, "PASS", CONTROLLER_OBSERVED)
    base = VerifiedBaseline(project_id=p.prj, commit=commit, config_digest="sha256:" + "1" * 64,
                            build_artifacts={f"candidate:{commit}": ART}, evidence=(eid,),
                            capability_register_digest="sha256:" + "4" * 64)
    return p, rid, commit, base


def test_the_change_of_a_delivered_requirement_starts_from_the_baseline_verified_against_its_predecessor(
        store, evidence, tmp_path):  # noqa: F811
    p, rid, commit, base = _delivered(store, evidence, tmp_path)
    new = approved_new_version(p, rid)
    p.fire("requirement", rid, "Q04", OWNER)                     # the owner's change: the old version SUPERSEDED
    assert p.state("requirement", rid) == "SUPERSEDED"
    evidence.current[p.prj] = {"requirements": {new: 1}, "commit": commit}    # in force now: the successor only
    s = p.cp.start_increment(p.prj, base, repo=tmp_path / "repo", workspace=tmp_path / "ws1")
    assert s.workspace_commit == commit and s.evidence == base.evidence  # AT-FR-CX-05: POSITIVE change-of-a-delivered-requirement-starts-from-its-verified-baseline


@pytest.mark.parametrize("change", ["withdrawn", "moved-on-under-the-same-id"])
def test_baseline_evidence_of_a_withdrawn_or_moved_on_requirement_is_still_refused(store, evidence, tmp_path,  # noqa: F811
                                                                                     change):
    p, rid, commit, base = _delivered(store, evidence, tmp_path)
    if change == "withdrawn":
        p.eng.transition(Command("requirement", rid, "Q05", p.proj("requirement", rid).version, OWNER, "q05", p.prj,
                                 guard_inputs={"session": True}))    # the owner withdraws: no approved successor
        assert p.state("requirement", rid) == "WITHDRAWN"
        evidence.current[p.prj] = {"requirements": {}, "commit": commit}
    else:
        evidence.current[p.prj] = {"requirements": {rid: 2}, "commit": commit}
    with pytest.raises(PreconditionFailed, match="does not verify"):  # AT-FR-CX-05: NEGATIVE stale-baseline-evidence-without-an-approved-successor-refused
        p.cp.start_increment(p.prj, base, repo=tmp_path / "repo", workspace=tmp_path / "ws1")
    assert not (tmp_path / "ws1").exists()
