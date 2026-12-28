"""Public calls of the phase 5 parallel work (S5.1.1, S5.1.4, S5.4.3; FR-TG-04, FR-TG-09, FR-TG-14; LLD C03.7, C03.12).

`ParallelWriters` is the scheduler's one question about parallel builders, asked by its guard `write_lease_free` for every build task, in the
dry run and again in the lease transaction (T03). Below phase 5 its answer is the one-writer rule (FR-TG-03) as it was."""
from __future__ import annotations

from typing import Any, Callable, Sequence

from asmh.core.api import RUNTIME_PHASE, thaw
from asmh.sched.parallel.coordination import RECORD, Coordination
from asmh.sched.parallel.integration import BUILDS, MAX_WORKERS, beside, conflicts, obligations_beside, plan_parallel, same_group
from asmh.sched.parallel.workers import (Isolation, container_isolation, contract_problems, has_baseline, isolation_problems, own_tests,
                                         stable_design)
from asmh.sched.project import OPEN_MERGE_STATES, increment_excluded
from asmh.sched.proposals import Committed, ProposalContext

PHASE = 5


class ParallelWriters:
    """May `task` get a write lease beside `writers`, the build tasks that hold one now, and beside the work that is verified or merged at
    this moment? Everything is read from committed state through the caller's view; nothing is written.

    What it trusts: the design controller's record of the design in force and of what is implemented (their provenance is checked where they
    are read), the integration controller's baselines and merge requests, and `isolation`, the runtime's own statement of where the
    worker would run. An agent writes none of them."""

    isolation_of = staticmethod(container_isolation)       # what the composed runtime states of itself, for the plane that binds it

    def __init__(self, *, isolation: Isolation, max_workers: int = MAX_WORKERS, enabled_phase: int = RUNTIME_PHASE,
                 nversion: Callable[[Any, Any], str] | None = None):
        self.isolation, self.max_workers, self.enabled_phase, self.nversion = isolation, max_workers, enabled_phase, nversion

    def __call__(self, view: Any, task: Any, writers: Sequence[Any]) -> tuple[bool, str]:
        """(True, "") or (False, why)."""
        if self.enabled_phase < PHASE:
            return (False, f"write scope held by {writers[0].entity_id}") if writers else (True, "")
        if self.nversion is not None and (why := self.nversion(view, task)):
            return False, why                # its candidates are built instead (asmh.sched.nversion NVersion.waits)
        held = {w.entity_id for w in writers}
        others = [*writers, *(t for t in self._unmerged(view, task) if t.entity_id not in held)]
        if not others:
            return True, ""
        why = self._apart(view, task, list(writers), others)
        names = sorted(o.entity_id for o in others)
        return (False, f"works alone, not beside {names} (FR-TG-04, FR-TG-09): " + "; ".join(why)) if why else (True, "")

    @staticmethod
    def _unmerged(view: Any, task: Any) -> list[Any]:
        """Build tasks of the same tree that hold no write lease and whose work is still on its way into the product."""
        pid, tree = task.data.get("project_id"), task.data.get("tree", "main")
        merging = {m.data.get("task") for m in view.projections("record:merge_request") if m.data.get("project_id") == pid
                   and m.data.get("status") in OPEN_MERGE_STATES}
        out = []
        for t in view.projections("task"):
            if t.entity_id == task.entity_id or t.data.get("project_id") != pid or t.data.get("kind") not in BUILDS \
                    or t.data.get("tree", "main") != tree:
                continue
            if t.state == "VERIFYING" or (t.state == "SUCCEEDED" and t.entity_id in merging and not increment_excluded(
                    view, pid, t.entity_id, (t.data.get("verification_job") or {}).get("candidate"))):
                out.append(t)
        return out

    def _apart(self, view: Any, task: Any, writers: list[Any], others: list[Any]) -> list[str]:
        pid = task.data.get("project_id")
        comp, why = stable_design(view, pid)
        if comp is None:
            return [why]
        mine, out = thaw(task.data), []
        for o in others:
            theirs = thaw(o.data)
            if not same_group(mine, theirs):
                out += [f"{o.entity_id}: {c}" for c in conflicts(comp, mine, theirs)]
        if not writers:
            return out                       # nobody writes now: only the work it would collide with holds it back
        if len(writers) >= self.max_workers:
            out.append(f"{len(writers)} of at most {self.max_workers} builders are at work")
        if not has_baseline(view, pid):
            out.append("the first build task carries the whole installable product and is not merged yet (CR-0019)")
        out += isolation_problems(self.isolation, view, [task, *writers])
        tests: dict[str, str] = {}
        for t in (task, *writers):
            out += contract_problems(view, comp, t)
            if same_group(mine, thaw(t.data)):
                continue                     # the candidates of one group pass the same tests by design
            own = own_tests(view, comp, t, phase=self.enabled_phase)
            if not own:
                out.append(f"{t.entity_id} has no test obligation of its own")
            if shared := sorted(o for o in own if tests.setdefault(o, t.entity_id) != t.entity_id):
                out.append(f"{t.entity_id} and {tests[shared[0]]} would be judged by the same tests: {shared}")
        return out


def coordination_committers(coordination: Coordination) -> dict[str, Callable[[ProposalContext], Committed]]:
    """{"coordination_notice.submit": committer} for the proposal pipeline (S5.4.3). The kind is in no contract before CR-0150 is approved,
    and the pipeline refuses a committer for a kind the contract does not list."""
    def submit(ctx: ProposalContext) -> Committed:
        p = coordination.submit(ctx.run.project_id, ctx.run.task_id, ctx.run.run_id, ctx.proposal["fencing_token"], ctx.body,
                                key=ctx.idempotency_key)
        return Committed(f"record:{RECORD}", p.entity_id, int(p.version))
    return {"coordination_notice.submit": submit}


__all__ = ["Coordination", "Isolation", "MAX_WORKERS", "ParallelWriters", "beside", "container_isolation", "coordination_committers", "obligations_beside",
           "plan_parallel"]
