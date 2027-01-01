"""Whether the machine's time may be believed (review finding V-XE-03).

Deleting content at the end of its retention period cannot be undone, and a clock that is ahead ends periods that still run. The newest
event of a store proves nothing: after one round with a wrong clock it is wrong too. The trusted source is the kernel's own state of
the time synchronisation: it is "synchronised" only while a time service (NTP) corrects the clock, and setting the clock by hand ends
that state until the service has corrected it. Where nothing synchronises the clock, nothing is deleted, and the operator is told.

The same holds for a date that content gets while it is written (V-ZB-03): such content is noted as undated and its period counts from
when the clock is right again (asmh.security.project_crypto). The kernel does not notice at once that a computer slept with its clock
standing still. `clock_offset` shows it as soon as the clock is put right: the wall clock then moves against the time since the start."""
from __future__ import annotations

import ctypes
import time

TIME_ERROR = 5                    # adjtimex(2): the clock is not synchronised


def kernel_clock_state() -> int:
    """The return value of adjtimex(2), which only reads here; -1: it cannot be asked."""
    try:
        return int(ctypes.CDLL(None, use_errno=True).adjtimex(ctypes.byref((ctypes.c_long * 64)())))
    except (AttributeError, OSError):
        return -1


def clock_problem() -> str | None:
    """Why nothing may be destroyed on this machine's word for the time, or None."""
    state = kernel_clock_state()
    if state in (-1, TIME_ERROR):
        return ("the machine's clock is not synchronised with a time server, so nobody can say when content is written or that a retention "
                "period is over: switch the time synchronisation on (tools/restore.md, \"The clock\"; `timedatectl` then shows \"System "
                "clock synchronized: yes\")")
    return None


CLOCK_JUMP_S = 3600.0             # periods count in days; what a time service corrects while it runs is far below


def clock_offset() -> float:
    """The wall clock less the time since the machine started: the same at every look, until somebody sets the clock."""
    return time.time() - time.clock_gettime(time.CLOCK_BOOTTIME)


CLOCK_SLACK_S = 60.0


def dated_ahead(at: float, now: float) -> bool:
    """Whether something was dated by a clock that was ahead: a date later than now by more than two clocks of one computer or a corrected
    second may differ. Such a thing looks new until its date has come, so nobody takes its age for a fact."""
    return at - now > CLOCK_SLACK_S


__all__ = ["CLOCK_JUMP_S", "CLOCK_SLACK_S", "clock_offset", "clock_problem", "dated_ahead", "kernel_clock_state"]
