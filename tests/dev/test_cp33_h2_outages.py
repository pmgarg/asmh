"""Internal review of phases 0 to 2, class SW2: an outage or one unexpected input stops one turn, never the trial."""
from __future__ import annotations

import pytest

from asmh.core.api import Unavailable
from asmh.evals import conductor as C
from asmh.verify.api import ExecutorUnavailable
from tests.dev.test_cp26_runtime_stall import _conductor, _plane


def _drive(fault, until_s, **kw):
    """The composed plane with one worker that raises ``fault`` until ``until_s`` seconds of plane time have passed."""
    p, _impl, clock = _plane()
    t0, waits, calls = clock.dt(), [], []

    def worker(pid):
        calls.append((clock.dt() - t0).total_seconds())
        if calls[-1] < until_s:
            raise fault
        return []
    clock_s = lambda: (clock.dt() - t0).total_seconds()  # noqa: E731
    c = _conductor(p, clock, waits, workers={"verification": worker}, monotonic=clock_s, human_wait_s=0.0, **kw)
    return c.run(), waits, calls


# ------------------------------------------------------------------------------------------------------------ SW2-03
@pytest.mark.parametrize("fault", [ExecutorUnavailable("docker restarts"), OSError(28, "No space left on device")])
def test_sw2_03_a_short_outage_is_waited_out(fault):
    rec, waits, calls = _drive(fault, 60)
    assert rec.outcome != "INFRASTRUCTURE_FAILURE" or not any(
        e.get("infrastructure") for e in rec.errors if e["round"] == rec.rounds)
    assert calls[-1] >= 60 and waits[:3] == list(C.INFRA_PAUSES_S[:3])      # seen again after it ended


def test_sw2_03_an_outage_that_lasts_ends_the_trial_as_an_infrastructure_failure():
    rec, waits, calls = _drive(ExecutorUnavailable("docker is gone"), 10 ** 9)
    assert rec.outcome == "INFRASTRUCTURE_FAILURE"
    assert calls[-1] >= C.INFRA_OUTAGE_S - max(C.INFRA_PAUSES_S) and rec.rounds < 30
    assert any("docker is gone" in str(b.get("error")) for b in rec.blockers)


def test_sw2_03_a_round_limit_reached_inside_an_outage_is_no_result_of_the_product():
    rec, _waits, _calls = _drive(ExecutorUnavailable("docker is gone"), 10 ** 9, max_rounds=5)
    assert rec.rounds == 5 and rec.outcome == "INFRASTRUCTURE_FAILURE"


def test_sw2_03_a_wait_that_returns_early_never_stretches_the_outage():
    p, _impl, clock = _plane()

    def down(pid):
        raise ExecutorUnavailable("docker is gone")
    rec = C.Conductor(p.cp, p.prj, human=object(), wait=lambda s: None, workers={"verification": down},
                      human_wait_s=0.0).run()
    assert rec.outcome == "INFRASTRUCTURE_FAILURE" and rec.rounds < 30


def test_sw2_03_an_unavailable_dependency_is_waited_for_before_the_trial_is_called_stalled():
    _rec, waits, calls = _drive(Unavailable("signer restarts"), 60)
    assert calls[-1] >= 60


@pytest.mark.parametrize("fault", [UnicodeDecodeError("utf-8", b"\xe9", 0, 1, "bad"), RecursionError("deep"), ValueError("NaN")])
def test_sw2_03_an_unexpected_exception_ends_one_turn_not_the_trial(fault):
    rec, _waits, calls = _drive(fault, 10 ** 9)
    assert len(calls) > 1 and rec.outcome not in ("DONE", "RUNNING")
    errs = [e for e in rec.errors if e.get("unexpected")]
    assert len(errs) == len(calls) and type(fault).__name__ in errs[0]["error"]
    if rec.outcome == "STALLED":
        assert any(b.get("unexpected_error") == "verification" for b in rec.blockers)


def test_sw2_03_a_process_stop_still_leaves_the_loop():
    with pytest.raises(KeyboardInterrupt):
        _drive(KeyboardInterrupt(), 10 ** 9)
