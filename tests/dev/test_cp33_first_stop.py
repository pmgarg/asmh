"""The stop and the resume the protected free run has to show (independent review of ce67b616, evidence A): its first process stops at a
review the owner leaves open, and the next one still has waiting time for the owner's reviews. The paid protected trial waits for its people through all
signing rounds."""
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


def e07_limits(monkeypatch) -> dict:
    """The limits the paid protected trial really hands to its driver: its body is run up to the driver's call."""
    from tests.dev import acceptance_run as A
    monkeypatch.setenv(A.PRIVATE_ENV, "1")
    monkeypatch.setenv("ASMH_LEDGER_RUN", "reservation:exit-cp31-e07-1")
    from tests.dev import kvm_real_e07_body as B
    seen = []
    monkeypatch.setattr(B, "acceptance_for", lambda reservation: {"reservation": reservation})
    monkeypatch.setattr(K, "_drive", lambda *a, **k: seen.append((dict(K.CONDUCTOR_OPTS), k["acceptance"])))
    monkeypatch.setattr(K, "job_clock", lambda *a: (60.0, "Runner.Worker"))          # (a job's real start; what it does without: test_e07_job_time)
    monkeypatch.setattr(B, "e05_gate", lambda report: "seen")
    B.test_one_protected_real_model_trial(*[None] * 6, monkeypatch)
    ((opts, acceptance),) = seen
    assert acceptance == {"reservation": "reservation:exit-cp31-e07-1"}
    return opts


def test_the_paid_protected_trial_waits_for_its_people_through_all_signing_rounds(monkeypatch):
    opts = e07_limits(monkeypatch)
    assert {k: v for k, v in opts.items() if k not in ("human_wait_s", "wall_limit_s", "poll_s")} == {"durable_limits": True}
    assert F.REAL_MODEL_HUMAN_WAIT_S == 300.0 and F.REAL_MODEL_WALL_S == 3600.0          # what it had: an unattended run's
    p, _rec, op, _ = F.trial(InMemoryStateStore())
    clock = F._Clockwork()
    r = Conductor(p.cp, p.prj, **p.authority, human=op, wait=clock.wait, monotonic=clock, human_dependencies=WAITING, max_rounds=K.TRIAL_ROUNDS, **opts).run()
    assert (r.outcome, r.human_wait_s) == ("AWAITING_HUMAN", opts["human_wait_s"]) and r.pending_human     # resumable, never WALL_LIMIT or ROUND_LIMIT


def test_the_paid_protected_trial_is_stopped_by_its_job_before_its_final_wall_limit(monkeypatch):
    import yaml
    jobs = yaml.safe_load((K.ROOT / ".github/workflows/real-model-trial.yml").read_text())["jobs"]
    longest = max(float(j["timeout-minutes"]) for j in jobs.values()) * 60
    opts = e07_limits(monkeypatch)
    assert opts["wall_limit_s"] > longest and opts["human_wait_s"] < opts["wall_limit_s"]
