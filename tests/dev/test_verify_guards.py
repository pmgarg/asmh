"""Guard predicates D offers A for S1.16.1 (asmh.verify.api.task_verification_guards): no_unresolved_gap (T12) and
candidate_current (T22), over the real Docker verifier and B's signed store on A's composed plane."""
from __future__ import annotations

from asmh.core.api import ReadView, thaw
from asmh.thread.api import CurrentVersions
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_composed import c  # noqa: F401 (the composed fixture)
from tests.dev.test_verify_service import needs_grader


# ------------------------------------------------------------------ guard predicates offered to A (S1.16.1)
class _View:
    """The guard context's ``view`` (checkpoint 28: T12 reads the task's provenance for the monitor audit's trust
    anchor), each call in its own read of the composed plane's store."""

    def __init__(self, engine):
        self.engine = engine

    def record_provenance(self, kind, entity_id):
        with self.engine.store.read() as u:
            return list(ReadView(u).record_provenance(kind, entity_id))

    def field_writer(self, kind, entity_id, key):       # checkpoint 30: the provenance of the obligation set (T12)
        with self.engine.store.read() as u:
            return ReadView(u).field_writer(kind, entity_id, key)


def _ctx(c, state=None, **data):
    from types import SimpleNamespace
    proj = c.p.proj("task", c.task)
    d = {**thaw(proj.data), **data}
    return SimpleNamespace(entity=SimpleNamespace(state=state or proj.state, data=d, entity_id=c.task),
                           command=SimpleNamespace(project_id=c.p.prj), view=_View(c.p.eng))


def _guards(c, store_of=None):
    from asmh.thread.api import evidence_status
    from asmh.verify.api import task_verification_guards
    return task_verification_guards(evidence_store_of=store_of or c.evidence.store,
                                    current_versions_of=lambda pid, d: c.cur.get(pid) or CurrentVersions(),
                                    evidence_status=evidence_status)


@needs_grader
def test_no_unresolved_gap_reads_the_controllers_obligation_set_and_current_signed_evidence(c):
    g = _guards(c)["no_unresolved_gap"]
    assert not g(_ctx(c))[0]                                         # nothing recorded yet: fail closed
    c.verify()
    assert g(_ctx(c)) == (True, "no unresolved gap")
    obs = thaw(c.p.proj("task", c.task).data["obligation_set"])
    assert not g(_ctx(c, obligation_set={**obs, "gaps": ["claim without evidence"]}))[0]
    assert not g(_ctx(c, obligation_set={**obs, "by": "builder"}))[0]

    class GapStore:                                                  # a CURRENT record of the candidate with gaps
        def __init__(self, real):
            self.real = real

        def revoked_ids(self):
            return self.real.revoked_ids()

        def get(self, eid):
            r = thaw(self.real.get(eid))
            r["result"]["gaps"] = ["unsupported claim"]
            return r
    assert not _guards(c, lambda pid: GapStore(c.evidence.store(pid)))["no_unresolved_gap"](_ctx(c))[0]
    assert not _guards(c, lambda pid: None)["no_unresolved_gap"](_ctx(c))[0]          # no store: fail closed


@needs_grader
def test_candidate_current_for_t22_reads_the_controllers_frozen_candidate(c):
    g = _guards(c)["candidate_current"]
    run = c.verify()
    job = thaw(c.p.proj("task", c.task).data["verification_job"])
    assert job["candidate"] == run.candidate.commit and job["by"] == IF.VERIFIER["id"]
    assert g(_ctx(c, "SUSPENDED", suspended_from="VERIFYING"))[0]
    assert not g(_ctx(c, "SUSPENDED", suspended_from="RUNNING"))[0]
    assert not g(_ctx(c, "VERIFYING"))[0]
    assert not g(_ctx(c, "SUSPENDED", suspended_from="VERIFYING", current_run_id="run_01J00000000000000000000009"))[0]
    assert not g(_ctx(c, "SUSPENDED", suspended_from="VERIFYING", verification_job={**job, "by": "builder"}))[0]
    from dataclasses import replace
    c.cur[c.p.prj] = replace(c.cur[c.p.prj], source_commit="f" * 40)        # a newer candidate is in force
    ok, why = g(_ctx(c, "SUSPENDED", suspended_from="VERIFYING"))
    assert not ok and "superseded" in why
