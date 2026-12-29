"""The ONE release decision (LLD C13.28 to C13.31; FR-RL-02; K2 `release_admissible`): what a release may be composed from, and whether a
composed release may still go to staging or to production. It runs at the composition, in L03, L05, L10, L11 and L14, again when the
executor claims a deploy (I01), on the release that serves, and on every release a rollback would restore.

What it trusts: the integration controller's `record:verified_baseline` (written only after the merged tree was observed to be the tested
one), the MERGE intents, the product host's objects, the project's dependency admissions, the stored constraint evaluations and the open
incidents. Nothing of it comes from the command or from the release entity: the entity names a commit, and what that commit holds is read
from the baselines. A source that is not composed refuses.

R31: P13-c, a constraint of ONE task is read on the tree that ships, not on the tree of that task's merge; REL-b, releases are ordered by
their composition number, which no two of them share (`order_problem`, checked where a release becomes a CANDIDATE), never by a clock.
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from asmh.core.api import AsmhError, PreconditionFailed, ReadView, thaw
from asmh.release.api import MANIFEST, PRODUCTION, STAGING, Composition
from asmh.sched.integration.controller import MergeRequest
from asmh.sched.phase2_constraints import Change

SETTLED = ("CONFIRMED", "RECONCILED", "ABORTED")
IN_STAGING = ("DEPLOYING_STAGING", "STAGING_VERIFYING")
IN_PRODUCTION = ("CANARY", "PROMOTING")
BASELINE = "record:verified_baseline"


def releases(view: Any, project_id: str) -> list[Any]:
    return [r for r in view.projections("release") if r.data.get("project_id") == project_id]


def manifest_of(view: Any, release_id: str) -> dict[str, Any] | None:
    p = view.projection(f"record:{MANIFEST}", release_id)
    return None if p is None else thaw(p.data)


# ---- which release serves production. Not kept anywhere: it follows from the numbers L14 (`serves`) and L13 (`restored`) leave on the releases
def serving_steps(view: Any, project_id: str) -> list[tuple[int, str | None]]:
    """[(number, the release that served from then on, None: nothing serves)], oldest first."""
    out: list[tuple[int, str | None]] = []
    for r in releases(view, project_id):
        if type(r.data.get("serves")) is int:
            out.append((r.data["serves"], r.entity_id))
        back = r.data.get("restored")
        if isinstance(back, Mapping):
            out.append((int(back["step"]), back.get("release_id")))
    return sorted(out, key=lambda s: s[0])


def serving_release(view: Any, project_id: str) -> str | None:
    steps = serving_steps(view, project_id)
    return steps[-1][1] if steps else None


def sequence_of(view: Any, release_id: str) -> int | None:
    n = (manifest_of(view, release_id) or {}).get("sequence")
    return n if type(n) is int else None


def order_problem(view: Any, project_id: str, release_id: str) -> str | None:
    """L01, REL-b: a release becomes a candidate only as the newest of its project. Two compositions made at once read the same number and
    perhaps different trees; the first to get here keeps it, the other is composed again."""
    mine = sequence_of(view, release_id)
    if mine is None or mine < 1:
        return "the release has no composition number"
    later = sorted(r.entity_id for r in releases(view, project_id) if r.entity_id != release_id and r.state != "DRAFT"
                   and ((n := sequence_of(view, r.entity_id)) is None or n >= mine))
    return f"composed before or together with {later}: compose it again" if later else None


class ReleaseTree:
    def __init__(self, cp: Any):
        self.cp = cp

    def _controller(self, project_id: str) -> Any:
        ctl = self.cp._integration.get(project_id)
        if ctl is None:
            raise PreconditionFailed(f"project {project_id} has no integration controller composed: nothing says what was merged")
        return ctl

    @staticmethod
    def _merged(view: Any, project_id: str) -> list[dict[str, Any]]:
        """The verified merges into the project's release branch, oldest first."""
        rows = sorted((thaw(p.data) for p in view.projections(BASELINE) if p.data.get("project_id") == project_id
                       and int(p.data.get("sequence", 0)) >= 1), key=lambda d: d["sequence"])
        return [r for r in rows if r["target_branch"] == rows[-1]["target_branch"]]

    # ------------------------------------------------------------------------------------------------ composition
    def compose(self, project_id: str) -> Composition:
        """What a release of the project would contain now; PreconditionFailed with every reason against it."""
        ctl = self._controller(project_id)
        with self.cp.store.read() as u:
            view = ReadView(u)
            rows = self._merged(view, project_id)
            if not rows:
                raise PreconditionFailed("nothing was merged and verified yet")
            last, branch = rows[-1], rows[-1]["target_branch"]
            open_merges = sorted(p.entity_id for p in view.projections("side_effect_intent") if p.data.get("kind") == "MERGE"
                                 and p.data.get("project_id") == project_id and p.data.get("target") == branch and p.state not in SETTLED)
            numbers = [n for r in releases(view, project_id) if (n := sequence_of(view, r.entity_id)) is not None]
            scope = [{"id": r.entity_id, "version": int(r.data.get("version", 1))} for r in view.projections("requirement")
                     if r.data.get("project_id") == project_id and r.state == "APPROVED"]
            bad = [f"merges {open_merges} are not settled: the branch may hold a tree nobody verified"] if open_merges else []
            if (head := ctl.host.head(branch)) != last["commit"]:
                bad.append(f"{branch} is at {head}, the last verified merge is {last['commit']}")
            if not scope:
                bad.append("no approved requirement is in scope")
            bad += self._contents(view, ctl, project_id, rows)
        if bad:
            raise PreconditionFailed("no release can be composed", failed=bad)
        return Composition(project_id=project_id, sequence=max(numbers, default=0) + 1, branch=branch, source_commit=last["commit"],
                           source_tree=last["tree"], merges=tuple(r["intent"] for r in rows),
                           dependency_lock=self._lock(ctl, last["tree"]), requirement_versions=tuple(sorted(scope, key=lambda r: r["id"])))

    @staticmethod
    def _lock(ctl: Any, tree: str) -> dict[str, str]:
        raw = ctl.host.file_reader(tree)("asmh.deps.json")
        return {} if raw is None else {str(d["name"]): str(d["version"]) for d in json.loads(raw).get("dependencies", ())}

    def _contents(self, view: Any, ctl: Any, project_id: str, rows: list[dict[str, Any]]) -> list[str]:
        """The two questions about a tree that may be answered differently today than when it was merged."""
        tree, tasks = rows[-1]["tree"], self._tasks(view, rows)
        if ctl.host.tree_of(rows[-1]["commit"]) != tree:
            return [f"commit {rows[-1]['commit']} does not hold the verified tree {tree}"]
        if ctl.checks.dependencies is not None:
            problems = [str(p) for p in ctl._dependency_problems(ctl.checks, tasks[-1], tree)[0]]
        else:                                     # as at the merge: a tree that declares none needs no controller
            problems = [f"{p} declares dependencies but no dependency controller is composed" for p in ctl._declarations(tree)]
        return [f"dependencies: {p}" for p in problems] + self._constraints(view, tasks, rows)

    @staticmethod
    def _tasks(view: Any, rows: list[dict[str, Any]]) -> list[str]:
        """The tasks whose changes the rows merged, the last merge last; one task once."""
        ids = []
        for r in rows:
            mr = view.projection("record:merge_request", r["merge_request"])
            if mr is None:
                raise PreconditionFailed(f"the merge request of merge {r['intent']} is gone")
            ids = [t for t in ids if t != mr.data["task"]] + [mr.data["task"]]
        return ids

    @staticmethod
    def _shipped(view: Any, task: str, rows: list[dict[str, Any]]) -> tuple[dict[str, Any], str | None]:
        """(the last of the rows that merged the task, the commit that ships its change); None: that merge's own tree ships."""
        mine = [r for r in rows if view.projection("record:merge_request", r["merge_request"]).data["task"] == task][-1]
        return mine, None if mine["tree"] == rows[-1]["tree"] else rows[-1]["commit"]

    def _constraints(self, view: Any, tasks: list[str], rows: list[dict[str, Any]]) -> list[str]:
        if self.cp.phase2 is None:
            return ["no constraint control is composed"]
        out = []
        for t in tasks:
            mine, shipped = self._shipped(view, t, rows)
            mr = MergeRequest.from_record(mine["merge_request"], 0, thaw(view.projection("record:merge_request", mine["merge_request"]).data))
            if (why := self.cp.phase2.constraints.decided(Change.of(mr, rows[-1]["tree"], shipped))) is not None:
                out.append(f"constraints of {t} on the tree that ships: {why}")
        return out

    # ------------------------------------------------------------------------------------------------- the decision
    def problems(self, view: Any, release_id: str, stage: str, *, tree_only: bool = False) -> list[str]:
        """Every reason why this release may not be deployed to `stage` now. `tree_only`: about what it contains, not about who else is
        deployed or what happens in production (the release that serves, the release a rollback restores)."""
        rel, man = view.projection("release", release_id), manifest_of(view, release_id)
        if rel is None or man is None:
            return [f"release {release_id} or its manifest does not exist"]
        project_id = str(rel.data.get("project_id"))
        if man.get("project_id", project_id) != project_id:
            return ["the manifest is of another project"]
        try:
            out = self._composed_from(view, project_id, man)
        except AsmhError as e:
            out = [f"what the release contains cannot be decided: {e.detail}"]
        if tree_only:
            return out
        others = [r for r in releases(view, project_id) if r.entity_id != release_id]
        if stage == STAGING:
            busy = sorted(r.entity_id for r in others if r.state in IN_STAGING)
            return out + ([f"staging is taken by {busy}"] if busy else [])
        if stage != PRODUCTION:
            return [*out, f"unknown stage {stage!r}"]
        busy = sorted(r.entity_id for r in others if r.state in IN_PRODUCTION or r.state == "ROLLING_BACK")
        if busy:
            out.append(f"{busy} is on its way through production: one at a time")
        serving = serving_release(view, project_id)
        if serving not in (None, release_id):
            mine, now = sequence_of(view, release_id), sequence_of(view, serving)
            if mine is None or now is None or mine <= now:
                out.append(f"composed before {serving}, which serves: releases reach production in the order of their composition")
        return out + self._operations(view, project_id, release_id)

    def _composed_from(self, view: Any, project_id: str, man: Mapping[str, Any]) -> list[str]:
        ctl, rows = self._controller(project_id), self._merged(view, project_id)
        at = next((i for i, r in enumerate(rows) if (r["commit"], r["tree"]) == (man.get("source_commit"), man.get("source_tree"))), None)
        if at is None:
            return ["the release was not built from a verified merge of its project"]
        rows = rows[:at + 1]
        if list(man.get("merges") or ()) != [r["intent"] for r in rows]:
            return ["the manifest does not name the merges its tree was made from"]
        return self._contents(view, ctl, project_id, rows)

    def _operations(self, view: Any, project_id: str, release_id: str) -> list[str]:
        """K10 (A-R7-2, A-R8-3): while an incident suspends production only its repair may go there."""
        ops = self.cp.operations
        if ops is None:
            return ["no operations component is composed: nobody would see this release fail"]
        held = sorted(i.incident_id for i in ops.open_incidents(view, project_id)
                      if i.suspends and (i.release_id == release_id or not ops.repairs(view, release_id, i.incident_id)))
        return ([f"production is suspended by incidents {held}"] if held else []) + [
            str(p) for p in ops.promotion_refusals(view, project_id, release_id, self.cp.clock.dt())]

    # ------------------------------------------------------------------------------------- the checks it reads (a worker's turn)
    def check_constraints(self, project_id: str) -> list[dict]:
        """P13-c: evaluates each merged task's constraints on the tree that would ship and on the trees of the releases under way or once
        deployed (what serves, and what a rollback may restore). A constraint accepted later is evaluated on them at the next turn; until then the decision says UNCHECKED and refuses."""
        ctl, p2 = self.cp._integration.get(project_id), self.cp.phase2
        if ctl is None or p2 is None:
            return []
        out = []
        with self.cp.store.read() as u:
            view = ReadView(u)
            rows = self._merged(view, project_id)
            commits = {str((manifest_of(view, r.entity_id) or {}).get("source_commit")) for r in releases(view, project_id)
                       if r.state not in ("FAILED", "ROLLED_BACK")}
            trees = [(r["tree"], [self._shipped(view, t, rows[:i + 1]) for t in self._tasks(view, rows[:i + 1])]) for i, r in enumerate(rows)
                     if i == len(rows) - 1 or r["commit"] in commits]
        for tree, asked in trees:
            for mine, shipped in asked:
                got = p2.constraints.check(project_id, ctl._get(mine["merge_request"]), ctl.host, p2.files(ctl.host, tree),
                                           publish=p2.gates.publish, tree=tree, shipped=shipped)
                if got and not got.get("unchanged"):
                    out.append({**got, "tree": tree})
        return out


__all__ = ["IN_PRODUCTION", "IN_STAGING", "ReleaseTree", "manifest_of", "order_problem", "releases", "sequence_of", "serving_release",
           "serving_steps"]
