"""Internal review P0A-07: waiting quietly for a person or a run does not use up a trial's rounds; what bounds it is the time given."""

from asmh.evals.conductor import LIMITS_RECORD, Conductor
from tests.dev.test_integration_flow import SVC, InMemoryStateStore, _Clockwork, trial


def _waits_for_a_person():
    """A trial whose next step is one approval that nobody but a person answers."""
    p, _rec, op, _ = trial(InMemoryStateStore())
    digest = p.proj("project", p.prj).data["discovery_report_digest"]
    p.approvals.request(project_id=p.prj, kind="ESCALATION", scope={"action": "approve.ESCALATION", "target": f"project/{p.prj}"},
                        binds={"artifact_digests": [digest]}, subject=("project", p.prj), requested_by=SVC, required_role="owner")
    return p, op


def _run(p, op, wait=None, **kw):
    clock = _Clockwork()
    c = Conductor(p.cp, p.prj, **p.authority, human=op, wait=wait or clock.wait, monotonic=clock, poll_s=5.0,
                  **{"max_rounds": 10, "human_wait_s": 600.0, "wall_limit_s": 1200.0, **kw})
    return c.run()


def test_a_person_has_the_whole_time_that_was_given(tmp_path):
    p, op = _waits_for_a_person()
    r = _run(p, op)
    assert r.outcome == "AWAITING_HUMAN" and r.pending_human and r.human_wait_s >= 600.0
    assert r.rounds > 100 and r.rounds - r.waited_rounds <= 10 and r.as_dict()["waited_rounds"] == r.waited_rounds


def test_the_wall_limit_still_ends_the_wait():
    p, op = _waits_for_a_person()
    r = _run(p, op, wall_limit_s=300.0)
    assert r.outcome == "WALL_LIMIT" and 300.0 < r.human_wait_s < 330.0


def test_a_driver_whose_clock_stands_still_ends_at_its_rounds():
    p, op = _waits_for_a_person()
    r = _run(p, op, wait=lambda s: None)
    assert r.outcome == "ROUND_LIMIT" and r.rounds == 10 and r.waited_rounds == 0


def test_rounds_in_which_something_moves_are_counted_as_before():
    p, op = _waits_for_a_person()
    n = iter(range(10 ** 6))
    r = _run(p, op, progress_sources={"ledger": lambda pid: next(n)})
    assert r.outcome == "ROUND_LIMIT" and r.rounds == 10 and r.waited_rounds == 0


def test_a_restarted_conductor_keeps_what_was_only_waited():
    p, op = _waits_for_a_person()
    first = _run(p, op, durable_limits=True)
    held = p.proj(f"record:{LIMITS_RECORD}", p.prj).data
    assert held["waited_rounds"] == first.waited_rounds > 100 and held["rounds"] == first.rounds
    again = _run(p, op, durable_limits=True)
    assert again.outcome == "AWAITING_HUMAN" and again.rounds == first.rounds + 1 and again.waited_rounds == first.waited_rounds
