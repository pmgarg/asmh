"""R31 P13-c on the composed plane: the constraints of a task that was merged before are evaluated on the tree of the commit that ships it, and such an
evaluation never answers for a merge. Real: the plane, its workers, the grader, the constraint control and the evidence store. STAND-IN, which counts for no
acceptance: the later commit is made here and not by a second task. The service's side is tests/dev/test_controller_constraints.py."""
from __future__ import annotations

import subprocess

import pytest

from asmh.core.api import ValidationError
from asmh.sched.phase2_constraints import Change
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (fixtures)
from tests.dev.test_p2_lane_b_composed import NO_PICKLE, OWNER, flow, needs_grader  # noqa: F401 (fixture)


@needs_grader
def test_an_evaluation_of_what_ships_answers_for_the_release_alone(flow):  # noqa: F811
    f = flow(constraints=[NO_PICKLE])
    f.maintain()
    for a in f.reviews("constraint"):
        f.p.grant(a.entity_id, OWNER)
    f.maintain()
    assert f.verify()[0]["action"] == "T12"
    f.worker("integration")
    control, gates, mr = f.p.cp.phase2.constraints, f.p.cp.phase2.gates, f.request()
    ctl = f.p.cp._integration[f.p.prj]
    own, repo = mr.integration.record["tree"], ctl.host.repo

    def git(*a, **kw):
        return subprocess.run(["git", "-c", "user.name=b", "-c", "user.email=b@x", "-C", str(repo), *a], capture_output=True, check=True, **kw).stdout.decode().strip()
    blob = git("hash-object", "-w", "--stdin", input=b"import pickle\n")
    tree = git("mktree", input=(git("ls-tree", own) + f"\n100644 blob {blob}\tlater.py\n").encode())
    shipped = git("commit-tree", tree, "-p", mr.requested_commit, "-m", "a later change")

    def check(**kw):
        return control.check(f.p.prj, mr, ctl.host, f.p.cp.phase2.files(ctl.host, tree), publish=gates.publish, tree=tree, **kw)
    with pytest.raises(ValidationError, match="the tree of the later commit that ships it"):
        check()                                                                # another tree, and nobody says of which commit
    with pytest.raises(ValidationError, match="and only that one"):
        control.check(f.p.prj, mr, ctl.host, {}, tree=own, shipped=shipped)
    assert check(shipped=shipped)["result"] == "FAIL"                          # the merge was good, what ships is not
    assert control.decided(Change.of(mr, tree, shipped)) == "FAIL"
    assert control.for_merge(Change.of(mr, tree)).startswith("UNCHECKED") and control.decided(Change.of(mr, tree, "0" * 40)).startswith("UNCHECKED")
    (rec,) = [r for r in f.evidence.store(f.p.prj).all_evidence() if r["test_suite"]["suite_id"] == "asmh-constraints-shipped"]
    assert rec["result"]["outcome"] == "FAIL" and check(shipped=shipped) is None       # signed once
    with pytest.raises(ValidationError, match="answers no merge"):
        control.for_merge(Change.of(mr, tree, shipped))
    f.worker("phase2")
    assert control.for_merge(Change.of(mr)) is None                              # the merge has its own answer, as before
