"""The trial conductor runs the project's periodic maintenance (lease reaper, approval/waiver expiry, intent
reconciliation) by default, so a run that ended without an accepted result cannot hold its task RUNNING until the
wall limit (real-model run 9). A job's own claim/finish records are bookkeeping, never progress: a stuck trial is
still classified after one quiet round."""
from __future__ import annotations

from asmh.evals.conductor import Conductor
from tests.dev.test_integration_flow import store, trial  # noqa: F401 (fixture)


def test_the_conductor_runs_the_projects_maintenance_and_its_bookkeeping_is_not_progress(store):  # noqa: F811
    p, rec, op, _ = trial(store)
    assert rec.outcome == "STALLED"                            # the trial's own conductor ran the jobs, yet stalled
    assert any(a["actor"] == "jobs" and "lease_reap RAN" in a["action"] for a in rec.actions), rec.actions[-5:]
    c = Conductor(p.cp, p.prj, **p.authority, human=op, max_rounds=25, wait=lambda s: None)
    assert c.jobs is not None and {"lease_reap", "approval_expiry"} <= set(c.jobs.jobs)
    r = c.run()
    assert r.outcome == "STALLED" and r.rounds == 1, (r.outcome, r.rounds)


def test_an_explicit_jobs_port_is_kept(store):  # noqa: F811
    p, _, op, _ = trial(store)
    mine = p.cp.maintenance(p.prj)
    assert Conductor(p.cp, p.prj, **p.authority, human=op, jobs=mine, wait=lambda s: None).jobs is mine
