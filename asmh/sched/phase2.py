"""The phase 2 controllers of one control plane (deployed phase >= 2 only): constraints, production hosts and
trajectory reviews, trace construction and validation, architecture / quality gate evidence, the product package.

`ControlPlane.__post_init__` builds `Phase2(self)` when its `phase` is 2 or more; with phase 1 nothing here exists.

* maintenance jobs: constraint reviews, what people stated through K4 (environments, regression scenario reviews),
  trajectory reviews (every heartbeat);
* the plane's worker `phase2` (asmh.sched.integration.plane, before the integration worker): constraint checks and
  gate evidence on the exact tested tree of every open merge request, trace maintenance and validation of the latest
  integrated tree, the generated product package;
* read-only ports: `constraint_graph_of` (merge), `production_hosts` (T12 and merge), `p10_problems` (P10).
"""
from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import ReadView, ValidationError
from asmh.sched import performance_calibrations
from asmh.sched.phase2_constraints import CHECK_SUBJECT, SUBJECT, ConstraintControl, tree_texts
from asmh.sched.phase2_gates import MERGE_REQUEST, GateControl
from asmh.sched.phase2_package import PackageControl
from asmh.sched.phase2_statements import SUBJECT as STATEMENT_SUBJECT, Statements
from asmh.sched.phase2_trace import MAPPING_SUBJECT, TraceControl
from asmh.sched.phase2_trajectory import SUBJECT as TRAJECTORY_SUBJECT, TrajectoryControl

OPEN = ("AWAITING_VERIFICATION", "AUTHORISED")
PROTECTED_PATHS = ("tests/protected/*", ".github/*")


def subject_binds(cp: Any) -> dict[str, Any]:
    """REVIEW subjects of phase 2 (resolved when called: the controllers exist only once the engine does)."""
    return {SUBJECT: lambda view, i: cp.phase2.constraints.binds(view, i),
            CHECK_SUBJECT: lambda view, i: cp.phase2.constraints.check_binds(view, i),
            MAPPING_SUBJECT: lambda view, i: cp.subject_binds["artifact"](view, i),
            TRAJECTORY_SUBJECT: lambda view, i: cp.phase2.trajectory.binds(view, i),
            MERGE_REQUEST: lambda view, i: cp.phase2.gates.binds(view, i),
            STATEMENT_SUBJECT: lambda view, i: cp.phase2.statements.binds(view, i)}


class Phase2:
    protected_paths = PROTECTED_PATHS

    def __init__(self, cp: Any):
        self.cp = cp
        self.constraints = ConstraintControl(cp)
        self.trajectory = TrajectoryControl(cp)
        self.statements = Statements(cp)
        self.gates = GateControl(cp)
        self.trace = TraceControl(cp)
        self.package = PackageControl(cp)
        self._tree: tuple[str, str, dict[str, str]] | None = None          # the tree last read (immutable by its id)

    def register_jobs(self, jobs: Any, project_id: str, every: float) -> None:
        jobs.register("constraint_reviews", every, lambda: len(self.constraints.step(project_id)))
        jobs.register("human_statements", every, lambda: len(self.statements.step(project_id)))
        jobs.register("trajectory_reviews", every, lambda: len(self.trajectory.step(project_id)))
        performance_calibrations.register_jobs(self.cp, jobs, project_id, every)          # decision 9: the QA person's signed files

    # ------------------------------------------------------------------------------------------- the plane
    def attach(self, project_id: str, *, host: Any, executor: Any, publisher: Any, environment: Any, controller: Any,
               product_of: Any, branch: str) -> None:
        self.gates.attach(project_id, host=host, executor=executor, publisher=publisher, environment=environment)
        self.trace.hosts[project_id] = host
        self.package.attach(project_id, host=host, product_of=product_of, branch=branch)
        self._controllers = {**getattr(self, "_controllers", {}), project_id: controller}

    def files(self, host: Any, tree: str) -> dict[str, str]:
        key = (str(host.repo), tree)
        if self._tree is None or self._tree[:2] != key:
            with tempfile.TemporaryDirectory(prefix="asmh-p2-") as d:
                root = host.export_tree(tree, Path(d) / "tree", outside=False)
                self._tree = (*key, tree_texts(Path(root)))
        return self._tree[2]

    def work(self, project_id: str) -> list[dict]:
        ctl = self._controllers.get(project_id)
        if ctl is None:
            raise ValidationError(f"no integration plane of project {project_id} is attached")
        out: list[dict] = []
        for mr in sorted(ctl.project_requests().values(), key=lambda m: m.id):
            if mr.status not in OPEN or mr.integration is None or mr.integration.record.get("outcome") != "PASS":
                continue
            tree = mr.integration.record["tree"]
            files = self.files(ctl.host, tree)
            if (r := self.constraints.check(project_id, mr, ctl.host, files, publish=self._constraints_evidence)) \
                    and not r.get("unchanged"):
                out.append(r)
            with tempfile.TemporaryDirectory(prefix="asmh-p2-") as d:         # rule commands never see a used tree
                out += self.gates.check(project_id, mr, files, ctl.host.export_tree(tree, Path(d) / "tree"))
        out += self.cp.trace_maintainer().step(project_id)
        return out + self.package.step(project_id)

    def _constraints_evidence(self, *, scope: str, mr: Any, outcome: str, suite: Mapping[str, str], details: str) -> None:
        with self.cp.store.read() as u:
            pid = ReadView(u).projection("task", mr.task).data["project_id"]
        self.gates.publish(pid, scope=scope, commit=mr.requested_commit, tree=mr.integration.record["tree"],
                           outcome=outcome, suite=suite, details=details)


__all__ = ["OPEN", "Phase2", "subject_binds"]
