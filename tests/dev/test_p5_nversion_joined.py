"""S5.3.1 (FR-TG-11) where the plane reads what was built: the candidate that lost its group's selection is no verified build of a criterion, is
not missing from the increment, and no change of the verification environment brings it back."""
from __future__ import annotations

from types import SimpleNamespace

from asmh.core.api import ReadView
from asmh.sched.composition import ControlPlane
from asmh.sched.nversion import not_selected
from asmh.sched.project import increment_excluded
from asmh.verify.system import integrated_baseline
from tests.dev import test_integration_flow as IF
from tests.dev.test_p5_nversion import Facts, opened


def test_the_losing_candidate_counts_as_no_build_and_is_not_missing():                                # AT-FR-TG-11
    p = opened()
    f = Facts(p)
    lost, won = f.done(1, 400), f.done(2, 310)
    criterion = p.c[1]
    # both verified at one moment, so the time does not tell them apart
    with p.eng.store.read() as u:
        v = ReadView(u)
        assert not not_selected(v, p.prj)                                                            # both are open work before the selection
        assert not increment_excluded(v, p.prj, lost, "1" * 40)
    f.gate(1)
    with p.eng.store.read() as u:
        v = ReadView(u)
        assert not_selected(v, p.prj) == {lost}
        assert increment_excluded(v, p.prj, lost, "1" * 40) and not increment_excluded(v, p.prj, won, "2" * 40)
        assert ControlPlane._verified_builds(v, p.prj)[criterion][1]["verification_job"]["candidate"] == "2" * 40


def test_before_the_first_merge_no_candidate_of_a_group_is_the_product():
    p = opened()
    Facts(p).done(1, 400, state="SUCCEEDED")
    t = p.proj("task", p.cands[0])
    p.eng.record_data("task", t.entity_id, {"verification_job": {"candidate": "1" * 40, "verified_at": "2026-12-12T09:00:00Z"}},
                      expected_version=t.version, project_id=p.prj, actor=IF.SVC, note="test")
    with p.eng.store.read() as u:
        v = ReadView(u)
        unmerged = SimpleNamespace(projections=lambda kind: [] if kind == "record:verified_baseline" else [
            t for t in v.projections(kind) if t.entity_id in p.cands])
        assert integrated_baseline(unmerged, p.prj) == (None, None)
