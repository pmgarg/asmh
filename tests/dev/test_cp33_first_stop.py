"""The stop and the resume the protected free run has to show (independent review of ce67b616, evidence A): its first process stops at a
review the owner leaves open, and the next one still has waiting time for the owner's reviews."""
from __future__ import annotations

from asmh.evals.conductor import Conductor
from tests.dev import kvm_real_model_trial as K, kvm_real_protected_e05 as E
from tests.dev import test_integration_flow as F
from asmh.core.api import InMemoryStateStore

WAITING = {"qa_manifest": lambda pid: [{"kind": "HUMAN_QA_MANIFEST", "reason": "nobody signed yet"}]}


def test_the_first_process_waits_for_its_part_only_and_the_next_one_has_the_rest():
    p, _rec, op, _ = F.trial(InMemoryStateStore())

    def process(**kw):
        clock = F._Clockwork()
        return Conductor(p.cp, p.prj, **p.authority, human=op, wait=clock.wait, monotonic=clock, poll_s=60, human_wait_s=600,
                         durable_limits=True, human_dependencies=WAITING, **kw).run()
    first = process(process_wait_s=120)
    assert (first.outcome, first.human_wait_s) == ("AWAITING_HUMAN", 120) and first.pending_human
    # the trial's own limits are unchanged, so another process may go on, and its waits count on from there
    rest = process()
    assert (rest.outcome, rest.human_wait_s) == ("AWAITING_HUMAN", 600)
    # with nothing of the trial's own allowance left, a process that may still wait does not
    assert process(process_wait_s=300).human_wait_s == 600


def test_only_the_first_generation_of_the_protected_run_waits_less():
    first, later = (K.process_opts(E.CONDUCTOR_OPTS, g) for g in (0, 1))
    assert first["process_wait_s"] == E.FIRST_WAIT_S < first["human_wait_s"] == later["human_wait_s"]
    assert "process_wait_s" not in later and all("first_process_wait_s" not in o for o in (first, later))
    assert K.process_opts(K.CONDUCTOR_OPTS, 0) == K.CONDUCTOR_OPTS                       # a paid run waits as before
