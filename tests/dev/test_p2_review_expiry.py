"""An expired grant decides nothing in phase 2, whether or not anything swept it (FR-SM-15; phase 2 review finding on S2.7.2).

Every phase 2 reader of a GRANTED review: the T12 / merge trajectory gate, `phase2_reviews.standing` (constraints, manual
checks, the design mapping, the trajectory wait) and the library compatibility merge check."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace as NS

import pytest

from asmh.core.interfaces import new_id
from asmh.policy.api import binds_digest
from asmh.req.api import task_trajectory_reasons
from asmh.sched.phase2_compat import LibraryCompat
from asmh.sched.phase2_reviews import standing
from tests.dev.test_p2_trajectory import PRJ, PROD, Log, _events

NOW = datetime(2026, 12, 24, 9, 0, tzinfo=timezone.utc)
STAMP = "%Y-%m-%dT%H:%M:%SZ"
CASES = [pytest.param((NOW + timedelta(seconds=1)).strftime(STAMP), True, id="unexpired"),
         pytest.param(NOW.strftime(STAMP), False, id="at-expiry"),
         pytest.param((NOW - timedelta(days=1)).strftime(STAMP), False, id="expired"),
         pytest.param(None, False, id="no-expiry-recorded")]


class View:
    def __init__(self, approvals, task=None, run=None, events=()):
        self.approvals, self.task, self.run, self.events = approvals, task, run, events

    def projection(self, kind, rid):
        return NS(entity_id=rid, data={"project_id": PRJ}) if (kind, rid) == ("task", self.task) else None

    def projections(self, kind):
        return {"approval": self.approvals, "execution_run": [NS(entity_id=self.run, data={"task_id": self.task})]}[kind]

    def project_event_envelopes(self, _since, project_id):
        return self.events


def approval(expires, binds, subject, state="GRANTED", **over):
    data = {"kind": "REVIEW", "project_id": PRJ, "subject": subject, "binds": binds, "binds_digest": binds_digest(binds),
            "required_role": "owner", "approver": {"id": "olivia", "kind": "human"}, "expires_at": expires, **over}
    if expires is None:
        del data["expires_at"]
    return NS(entity_id=new_id("apr"), state=state, data=data)


@pytest.mark.parametrize("expires, clears", CASES)
def test_the_trajectory_gate_takes_only_an_unexpired_review_of_that_result(expires, clears):
    log, run = Log(), new_id("run")
    log.tool_call(f"https://{PROD}/dump", run_id=run)

    def reasons(approvals):
        return task_trajectory_reasons(View(approvals, log.task, run, _events(log)), log.task, now=NOW, production_hosts=[PROD])
    (why,) = reasons([])
    digest = why.rsplit("review ", 1)[1].rstrip(")")
    got = reasons([approval(expires, {"artifact_digests": [digest]}, {"type": "task", "id": log.task})])
    assert got == ([] if clears else [why])


@pytest.mark.parametrize("expires, stands", CASES)
@pytest.mark.parametrize("state", ["GRANTED", "REQUESTED"])
def test_a_decision_past_its_expiry_does_not_stand_and_is_asked_again(state, expires, stands):
    binds, subject = {"artifact_digests": ["sha256:" + "a" * 64]}, ("constraint", "con_1")
    cp = NS(subject_binds={"constraint": lambda view, rid: binds}, clock=NS(dt=lambda: NOW),
            directory=NS(human_roles=lambda who: ("owner",) if who == "olivia" else ()))
    view = View([approval(expires, binds, {"type": subject[0], "id": subject[1]}, state=state)])
    got, _who, asked = standing(cp, view, PRJ, subject, "owner")
    assert (got, asked) == (state if stands else None, 1)


def test_a_refusal_does_not_lapse():
    binds, subject = {"artifact_digests": ["sha256:" + "a" * 64]}, ("constraint", "con_1")
    cp = NS(subject_binds={"constraint": lambda view, rid: binds}, clock=NS(dt=lambda: NOW),
            directory=NS(human_roles=lambda who: ("owner",)))
    old = approval("2026-01-01T00:00:00Z", binds, {"type": subject[0], "id": subject[1]}, state="DENIED")
    assert standing(cp, View([old]), PRJ, subject, "owner")[0] == "DENIED"


@pytest.mark.parametrize("expires, ok", CASES)
def test_an_unknown_library_change_merges_only_on_an_unexpired_architect_grant(expires, ok):
    from asmh.sched.phase2_compat import SUBJECT, _body_digest
    rec = {"outcome": "UNKNOWN", "reasons": ["no type information"], "tree": "t"}
    rid = new_id("art")
    a = approval(expires, {"artifact_digests": [_body_digest(rec)]}, {"type": SUBJECT, "id": rid})
    asked = []
    lc = LibraryCompat(None, NS(request=lambda **kw: asked.append(kw)), lambda: NOW.strftime(STAMP), None, None)
    lc.interfaces, lc.record, lc._view = lambda pid: [{"id": "IF-1"}], lambda pid, tree: (rid, rec), lambda fn: fn(View([a]))
    assert lc.merge_check(PRJ, "t")[0] is ok
    lc._ask(PRJ, rid, rec)
    assert len(asked) == (0 if ok else 1)
