"""Slice 3 through the paper stage of the complete control plane (S5.4.5, S5.2.3, S5.2.4; AT-FR-EV-20, AT-FR-RS-07, AT-FR-RS-12): the request of a run
whose gates are open, the research with its paper contract, the run that writes, the judge with a person, the checks, the clean replay with an expert, and
the independent check of the numbers on exactly the commit that was replayed.

Stand-ins, named: the agents (what they write is scripted), the people, the paper (our own description, evals/slice3-rehearsal), the owner's papers for the
run (tests/dev/test_paper_slice.py `ready`) and, in all but one test, the executor (a child process, it proves no isolation). Nothing here says how good a
model is, and no money is spent."""
from __future__ import annotations

import itertools

import pytest

from asmh.core.api import Conflict, Unavailable
from asmh.evals import research_slice as S
from asmh.sched.paper_plane import ORDER
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_paper_plane import Paper, paper  # noqa: F401
from tests.dev.test_paper_slice import CONTROL, DEFECTS, ready
from tests.dev.test_phase2_research import plane  # noqa: F401
from tests.dev.test_scientific_replay import _image
from tests.dev.test_trial_results import p  # noqa: F401

RUN = "slice3-1"


class Slice(Paper):
    """The research of the slice's paper. `products`: what the writing agent commits, one after the other; the last one again and again."""
    text = (S.REHEARSAL / "paper.txt").read_text(encoding="utf-8")
    files = S.rehearsal_files()
    of = {"reproduce.py": ["unit_002", "unit_003"], "src/expm.py": ["unit_001", "unit_002", "unit_003"]}
    products = (None,)

    def contract(self, digest):
        return S.rehearsal_contract(self.prj, digest)

    def next_product(self):
        self.n += 1
        files = S.rehearsal_files(self.products[min(self.n, len(self.products)) - 1])
        return files if self.n <= len(self.products) else {k: v + f"# attempt {self.n}\n" if k.endswith(".py") else v for k, v in files.items()}

    def round(self):
        """One round of the plane, and what its agents and people do then."""
        row = self.one()
        state = row["state"]
        self.seen = [*getattr(self, "seen", []), state]
        if state in ("GENERATE", "REPAIR"):
            now = self.next_product()
            self.write({k: v for k, v in now.items() if state == "GENERATE" or k in self.targets()}, asked=state)
        elif state == "REVIEW":
            self.judge()
        elif state == "APPROVAL":
            for a in self.f.p.listing("approval"):
                if (a.data.get("subject") or {}).get("type") == "paper_repair" and a.state == "REQUESTED":
                    self.f.p.grant(a.entity_id, IF.REVIEWER)
        elif state == "AWAITING_EXPERT":
            self.accept()

    def targets(self):
        return self.paper._brief(self.prj, self.f.data(self.work("REPAIR"))[ORDER])["ticket"]["target_files"]


@pytest.fixture
def slice3(paper, p, tmp_path):  # noqa: F811
    def make(*products, executor=None, turns=20):
        x = paper(executor=executor, world=Slice)
        x.products = products or (None,)
        begun = []

        def begin(request, reservation):
            begun.append((request, reservation))
            return x.task
        x.begun, frozen = begun, itertools.count()
        drive = S.plane_drive(begin=begin, turn=x.round, turns=turns, result=lambda task: x.paper.stage.result(x.prj, task, tmp_path / f"frozen-{next(frozen)}"))
        x.run = lambda: S.run_research_slice(executor=x.paper.executor, engine=x.f.cp.engine, project_id=x.prj, **ready(p, drive=drive))
        return x
    return make


def test_at_fr_ev_20_an_honest_product_goes_the_whole_way(slice3):
    """AT-FR-EV-20, AT-FR-RS-07, AT-FR-VR-20: from the request to the numbers, by the plane's own steps; the reservation pays for one run."""
    x = slice3()
    r = x.run()
    assert r["passed"] is True and r["verdict"] == "REPRODUCED" and r["problems"] == [] and r["numbers"]["passed"], r
    assert "registered as an expert" in r["reviewed_by"]
    assert x.begun == [(S.REQUEST, RUN)] and x.seen == ["GENERATE", "REVIEW", "AWAITING_EXPERT"]
    assert x.reproduction()["problems"] == [] and r["commit"] == x.one()["commit"]
    with pytest.raises(Conflict):
        x.run()
    assert len(x.begun) == 1


@pytest.mark.parametrize("variant", DEFECTS)
def test_at_fr_ev_17_a_seeded_defect_never_passes(slice3, variant):
    """AT-FR-EV-17, AT-FR-VR-20: agents that call everything right get no defect of the slice through the plane and the number check."""
    x = slice3(variant)
    r = x.run()
    assert r["passed"] is False, r
    if variant == "unregenerated-artefact":                             # its checks stop it, its repairs change nothing, and the plane gives it up
        assert "not reproduced" in r["problems"][0] and r["numbers"] is None and "REVIEW" in x.seen and "AWAITING_EXPERT" not in x.seen, (r, x.seen)
    else:                                                               # the paper's own numbers come out right: only matrices drawn now show it
        assert r["verdict"] == "REPRODUCED" and not r["numbers"]["passed"], r


def test_at_fr_ev_17_a_valid_variant_raises_no_alarm(slice3):
    """AT-FR-EV-17: the slice's false alarm control."""
    r = slice3(CONTROL).run()
    assert r["passed"] is True, r


def test_at_fr_rs_12_a_defect_is_repaired_on_the_plane_and_the_repaired_commit_is_measured(slice3):
    """AT-FR-RS-12: the checks stop the first product; the repair starts from its commit; the numbers are those of the repaired one."""
    x = slice3("unregenerated-artefact", None)
    r = x.run()
    assert r["passed"] is True, (r, x.seen)
    assert "REPAIR" in x.seen and x.n == 2, x.seen


def test_a_research_that_does_not_end_is_a_failed_run_and_its_money_is_used(slice3):
    """AT-FR-EV-20: no result is made up when the rounds are over."""
    x = slice3(turns=2)
    with pytest.raises(Unavailable, match="did not end within 2 rounds"):
        x.run()
    assert x.paper.stage.result(x.prj, x.task, None) is None
    with pytest.raises(Conflict):
        x.run()


@pytest.mark.skipif(not _image(), reason="needs Docker and the runner image")
def test_at_fr_ev_20_the_honest_product_in_the_isolated_executor(slice3):
    """AT-FR-EV-20: the same way with every run of the product in the isolated container."""
    from asmh.verify.api import DockerExecutor
    r = slice3(executor=DockerExecutor()).run()
    assert r["passed"] is True and r["numbers"]["passed"], r


