"""The paper-to-code stage of a control plane: one object that holds the paper contracts, the builds and the clean replays together and takes them
as far as they go without a person or an agent (S5.2.3, S5.2.4, S5.3.4, S5.4.2; LLD C09.12, C13.11, C13.18; FR-RS-03, FR-RS-07, FR-RS-12, FR-VR-20,
FR-VR-27).

`turn(project_id)` is one round, safe to repeat and safe after a stop: everything it did is in the records of the three services, and it asks
`PaperBuilds.step` what is next. For each contract of a research that still asks its question:

  PROPOSED, AWAITING_APPROVAL      the controller's freeze step
  GENERATE, REPAIR, REVIEW         `generate` or `review` is asked for the work of an agent; None: it is asked for and not ready
  RUNTIME                          the runtime checks run here, in the isolated executor, on the frozen snapshot of the commit
  TICKET                           the failure is diagnosed: only the product's own fault is repaired; the checks run again for any other passing one
  APPROVAL                         the ticket is made, and admitted as soon as a person's approval of exactly this ticket stands
  REPLAY                           the clean replay runs here; then AWAITING_EXPERT, or REPLAYED with the computed verdict

A fault in one contract is told in its row and holds up no other. What an agent says decides nothing here: a commit is read from the project's own
repository, the task of a contract is the task the run was leased for, and a result counts when the controller computed it and an expert accepted it.

`reproduction` is the port of the research controller (S5.1.3): a decision that rests on level 3 research needs this contract frozen and reproduced.
"""
from __future__ import annotations

import os
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from threading import Lock
from typing import Any, Callable, Iterable, Iterator, Mapping, Protocol, Sequence

from asmh.core.api import (RUNTIME_PHASE, AsmhError, NotFound, PolicyDenied, ReadView, ValidationError, bounded, record_digest, thaw, workdirs)
from asmh.research.paper.contract import CONTRACT, FROZEN, PROPOSED, AWAITING, Approvals, PaperContracts, _rules
from asmh.research.paper.repair import BUILD, PaperBuilds, Step
from asmh.research.proposals import asks_no_more, run_actor
from asmh.research.semantics import derived_id

REPLAY_RECORD = "scientific_replay"
LEVEL = 3
MAX_WHY = 4000


class Research(Protocol):
    """The research controller (asmh.research.api.ResearchController)."""
    def root(self, task_id: str) -> str: ...

    def level(self, project_id: str, task_id: str) -> int | None: ...


class PaperStage:
    """Ports, none with a default, so that a plane that lacks one is not composed:

    approvals         granted and denied(project_id, kinds, subject_id, digest) -> approval id or None: current and bound
    clock             () -> datetime
    human_roles       (person id) -> roles, from the plane's register of people
    research          the research controller: `root` and `level` of a task
    executor          the isolated executor of the verification controller
    repo_of           (project_id) -> the project's own repository
    judges            (project_id) -> its JudgeRegistry (`route`)
    licence_of        (repository, commit) -> the licence the controller read itself, None: nobody but the agent says it
    datasets_of       (project_id, contract_id) -> datasets of the approved registry (asmh.verify.api.scientific.Dataset)
    generate, review  (project_id, task_id, brief) -> None while the agent's work is not there, else (commit, run id, provenance regions) and
                      (run id, judge, {unit: {verdict, evidence}}). The plane takes both from the records of the runs it leased
    ask               (project_id, question of `open_questions`): asks a person for the approval; called again in every turn, so it asks once

    `science_of(project_id)` -> its RemoteScience when the verification controller is a process of its own, which then runs the checks and the replay and
    signs; None: `executor` runs them here.
    `decision_problem(view, project_id, replay_id, record)`: why the expert's decision in a final replay does not count now (their key was revoked), "" when
    their signed file is not on record yet, None when it counts.
    `sign(record, bindings)` seals a final replay and `sealed(envelope, record, bindings)` says that a seal is good; both or neither."""

    def __init__(self, engine: Any, *, approvals: Approvals, clock: Callable[[], datetime], human_roles: Callable[[str], Iterable[str]], research: Research,
                 executor: Any, repo_of: Callable[[str], str | os.PathLike], judges: Callable[[str], Any],
                 licence_of: Callable[[str, str], str | None], datasets_of: Callable[[str, str], Sequence[Any]],
                 generate: Callable[[str, str, Mapping[str, Any]], tuple[str, str, list] | None],
                 review: Callable[[str, str, Mapping[str, Any]], tuple[str, Mapping, Mapping] | None], ask: Callable[[str, Mapping[str, Any]], Any],
                 sign: Callable[[Mapping, Mapping], Mapping] | None = None, sealed: Callable[[Any, Mapping, Mapping], bool] | None = None,
                 science_of: Callable[[str], Any] = lambda _project: None, timeout_s: int = 3600, phase: int = RUNTIME_PHASE,
                 decision_problem: Callable[[Any, str, str, Mapping], str | None] = lambda *_: None):
        if (sign is None) != (sealed is None):
            raise ValidationError("a plane that seals its replays also checks the seals: give `sign` and `sealed` together")
        self.engine, self.approvals, self.clock, self.human_roles, self.research, self.executor = engine, approvals, clock, human_roles, research, executor
        self.repo_of, self.judges, self.datasets_of = repo_of, judges, datasets_of
        self.generate, self.review, self.ask, self.sign, self.sealed, self.timeout_s, self.phase = generate, review, ask, sign, sealed, timeout_s, phase
        self.contracts = PaperContracts(engine, approvals=approvals, clock=clock, human_roles=human_roles, licence_of=licence_of, phase=phase)
        self.science_of, self.decision_problem = science_of, decision_problem
        self._busy: dict[str, Lock] = {}
        self._one = Lock()

    # ---------------------------------------------------------------- the three services
    def builds(self, project_id: str, files_of: Callable[[str, str], Mapping[str, str]] | None = None) -> PaperBuilds:
        """The builds of a project. A person's `decide_review` goes here."""
        return PaperBuilds(self.engine, self.contracts, files_of=files_of or _outside, clock=self.clock, judge_route=self.judges(project_id).route,
                           human_roles=self.human_roles, phase=self.phase)

    def replays(self, project_id: str, candidate_of: Callable[[str, str], Any] | None = None) -> Any:
        """The clean replays of a project. The expert's `review` goes here."""
        remote = self.science_of(project_id)
        return (_rules().ScientificReplays if remote is None else remote.replays)(
            self.engine, executor=self.executor, contract_of=self.contracts.frozen, candidate_of=candidate_of or _outside,
            unit_verdicts=self.builds(project_id).verdicts, clock=self.clock, datasets_of=self.datasets_of, human_roles=self.human_roles, sign=self.sign,
            timeout_s=self.timeout_s, phase=self.phase)

    # ---------------------------------------------------------------- what the plane composes
    def committers(self) -> dict[str, Callable[[Any], dict[str, Any]]]:
        """{proposal kind: committer} after the plane's own pipeline (lease, role, schema)."""
        return {"paper_contract.submit": self._commit}

    def _commit(self, ctx: Any) -> dict[str, Any]:
        """A contract belongs to the research its run was leased for (a later round hands in for the first task), and only level 3 research has one."""
        run, task = ctx.run, ctx.task or {}
        if task.get("kind") != "RESEARCH" or task.get("id") != run.task_id:
            raise PolicyDenied("paper_contract.submit is committed only for the proposing RESEARCH task")
        root = self.research.root(run.task_id)
        if (level := self.research.level(run.project_id, root) or 0) < LEVEL:
            raise PolicyDenied(f"C09.1: a paper contract belongs to level {LEVEL} research; this one is level {level or 'not known'}")
        c, actor = thaw(ctx.body)["contract"], run_actor(ctx)
        by = c.get("produced_by") or {}
        if dict(by.get("principal") or {}) != actor or by.get("run_id", run.run_id) != run.run_id or by.get("task_id", run.task_id) != run.task_id:
            raise PolicyDenied("produced_by must be the proposing run (principal <role>:<run_id>, agent_role)")
        p = self.contracts.submit(project_id=run.project_id, task_id=root, contract=c, actor=actor, idempotency_key=f"{run.run_id}:{ctx.idempotency_key}")
        return {"entity": f"record:{CONTRACT}", "id": p.entity_id, "version": int(p.version)}

    def subject_binds(self) -> dict[str, Callable[[Any, str], dict[str, Any] | None]]:
        """What the approvals of this stage are bound to, for the plane's approval guards."""
        reader = PaperBuilds(self.engine, self.contracts, files_of=_outside, clock=self.clock, phase=self.phase)
        def replay(view: Any, rid: str) -> dict[str, Any] | None:
            p = view.projection(f"record:{REPLAY_RECORD}", rid)
            return None if p is None or p.data["status"] != "FINAL" else {"artifact_digests": [record_digest(thaw(p.data["record"]))]}
        return {**self.contracts.subject_binds(), **reader.subject_binds(), REPLAY_RECORD: replay}

    def open_questions(self, project_id: str) -> list[dict[str, Any]]:
        """Every approval the stage waits for: {kind, subject, binds, questions, authors}. An author never answers."""
        with self.engine.store.read() as u:
            live = {cid: d["status"] for cid, _, d in self._live(ReadView(u), project_id)}
        out = [q for q in self.contracts.open_questions(project_id) if q["subject"][1].partition("#")[0] in live]
        for cid in (c for c, status in live.items() if status == FROZEN):
            out += self.builds(project_id).open_questions(project_id, cid)
        return out

    # ---------------------------------------------------------------- one round
    def turn(self, project_id: str) -> list[dict[str, Any]]:
        """[{contract_id, task_id, state, why, commit, verdict}] of every live contract after this round. A round that still works is not joined by
        a second one: that one returns an empty list."""
        _rules().require_phase(self.phase, "turn", "S5.2.3")
        with self._one:
            busy = self._busy.setdefault(project_id, Lock())
        if not busy.acquire(blocking=False):
            return []
        try:
            with self.engine.store.read() as u:
                live = [(cid, task) for cid, task, _ in self._live(ReadView(u), project_id)]
            return [self._contract(project_id, cid, task) for cid, task in live]
        finally:
            busy.release()

    def _live(self, view: Any, project_id: str) -> list[tuple[str, str, dict[str, Any]]]:
        """(contract, its task, record) of the contracts whose research still asks its question."""
        rows = [(p.entity_id, str(p.data["task_id"]), thaw(p.data)) for p in view.projections(f"record:{CONTRACT}") if p.data.get("project_id") == project_id]
        return sorted((r for r in rows if asks_no_more(view, project_id, r[1]) is None), key=lambda r: r[0])

    def _contract(self, project_id: str, cid: str, task: str) -> dict[str, Any]:
        from asmh.verify.api import ExecutorUnavailable
        row: dict[str, Any] = {"contract_id": cid, "task_id": task, "state": PROPOSED, "why": "", "commit": None, "verdict": None}
        try:
            d = self.contracts.record(project_id, cid)
            row["state"] = d["status"]
            if d["status"] in (PROPOSED, AWAITING):
                p = self.contracts.freeze(project_id=project_id, contract_id=cid, idempotency_key="turn")
                d = thaw(p.data)
                row["state"] = d["status"]
            if d["status"] != FROZEN:
                row["why"] = "; ".join([*(f"{v['unit_id']}: {v['rule']}" for v in d["violations"]), *(d["questions"] if d["status"] == AWAITING else ())])
                for q in self.contracts.open_questions(project_id) if d["status"] == AWAITING else ():
                    if q["subject"][1].partition("#")[0] == cid:
                        self.ask(project_id, q)
            else:
                with self._snapshots() as (candidate_of, files_of):
                    self._build(project_id, cid, task, row, candidate_of, files_of)
        except AsmhError as e:
            row["why"] = e.detail
        except ExecutorUnavailable as e:
            row["why"] = f"the isolated executor is not there, so nothing was judged: {e}"
        row["why"] = row["why"][:MAX_WHY]
        return row

    @contextmanager
    def _snapshots(self) -> Iterator[tuple[Callable[[str, str], Any], Callable[[str, str], dict[str, str]]]]:
        """(candidate_of, files_of) over one frozen snapshot of each commit, read from the project's own repository and gone afterwards."""
        from asmh.verify.api import freeze
        with workdirs.held("paper-stage") as work:
            held: dict[str, Any] = {}

            def candidate_of(project_id: str, commit: str) -> Any:
                if commit not in held:
                    held[commit] = freeze(Path(self.repo_of(project_id)), commit, work / f"c{len(held)}")
                return held[commit]
            yield candidate_of, lambda project_id, commit: texts(candidate_of(project_id, commit))

    def _build(self, project_id: str, cid: str, task: str, row: dict[str, Any], candidate_of: Callable, files_of: Callable) -> None:
        builds, where = self.builds(project_id, files_of), {"project_id": project_id, "contract_id": cid}
        before: str | None = None
        while True:
            s = builds.step(**where)
            row.update(state=s.state, why=s.why, commit=s.commit)
            mark = record_digest({"state": s.state, "commit": s.commit, "units": list(s.units), "why": s.why, "ticket": (s.ticket or {}).get("id")})
            if mark == before:                                     # nothing moved, so the same answer would come for ever
                row["why"] = f"waits for other work than what was handed in: {s.why}".rstrip(": ")
                return
            before = mark
            if s.state in ("GENERATE", "REPAIR"):
                if (made := self.generate(project_id, task, self.brief(project_id, cid, s))) is None:
                    return
                commit, run, regions = made
                builds.add_candidate(**where, commit=commit, run_id=run, provenance=regions, idempotency_key=commit)
            elif s.state == "REVIEW":
                if (read := self.review(project_id, task, self.brief(project_id, cid, s))) is None:
                    return
                run, judge, verdicts = read
                builds.record_review(**where, commit=s.commit, run_id=run, judge=judge, verdicts=verdicts, idempotency_key=mark)
            elif s.state == "RUNTIME":
                remote, held, datasets = self.science_of(project_id), self.contracts.frozen(project_id, cid), self.datasets_of(project_id, cid)
                if remote is not None:
                    checks = remote.runtime(held, s.commit, datasets, self.timeout_s)
                else:
                    c = candidate_of(project_id, s.commit)
                    checks = _rules().validate_runtime(c.root, c.files, contract=held["contract"], executor=self.executor, timeout_s=self.timeout_s,
                                                       datasets=datasets, phase=self.phase)
                builds.record_runtime(**where, commit=s.commit, checks=checks, idempotency_key=mark)
            elif s.state == "TICKET":
                d = builds.diagnose(**where, idempotency_key=mark)
                if d["recovery_action"] == "RETRY":
                    if gone := sorted(x.name for x in self.datasets_of(project_id, cid) if x.path is None):
                        row["why"] = f"waits for the dataset {', '.join(gone)}: {s.why}"
                        return
                    builds.rerun(**where, idempotency_key=mark)
                    before = None                                  # it may fail in the same way; `rerun` itself is bounded
                    continue
                if d["recovery_action"] != "REPAIR":
                    row["why"] = f"diagnosed {d['recovery_class']}, recovery {d['recovery_action']}, so nothing is repaired; a person decides. {s.why}"
                    return
                builds.open_ticket(**where, task_id=task, idempotency_key=mark)
            elif s.state == "APPROVAL":
                if self.approvals.granted(project_id, ("REVIEW",), s.ticket["id"], s.ticket["digest"]) is None:
                    for q in builds.open_questions(project_id, cid):
                        self.ask(project_id, q)
                    return
                builds.admit_ticket(**where, ticket_id=s.ticket["id"], idempotency_key=mark)
            elif s.state == "REPLAY":
                return self._replay(project_id, cid, s, row, candidate_of)
            else:                                                  # PERSON, STOPPED
                return

    def _replay(self, project_id: str, cid: str, s: Step, row: dict[str, Any], candidate_of: Callable) -> None:
        replays = self.replays(project_id, candidate_of)
        try:
            d = replays.get(project_id, replays.id_of(self.contracts.frozen(project_id, cid)["digest"], s.commit))
        except NotFound:
            d = None
        # a replay that could not run is not tried in every round: only when the dataset it lacked has come (`replays().replay` runs it on request)
        lacked = d is not None and d["status"] == "FINAL" and d["record"]["dataset_availability"] == "MISSING" \
            and all(x.path is not None for x in self.datasets_of(project_id, cid))
        if d is None or d["status"] == "OPEN" or lacked:
            _, d = replays.replay(project_id=project_id, contract_id=cid, commit=s.commit)
        rec = d["record"]
        if d["status"] == "AWAITING_EXPERT":
            row.update(state="AWAITING_EXPERT", why="an expert decides on exactly this record")
        else:
            row.update(state="REPLAYED", verdict=rec["verdict"], why=rec["replay"].get("failure") or "; ".join(d["remarks"]))

    def brief(self, project_id: str, contract_id: str, step: Step) -> dict[str, Any]:
        """What an agent is asked for: the frozen contract, how a product hands in its results, the failed units and the admitted ticket."""
        frozen = self.contracts.frozen(project_id, contract_id)
        return {"asked": step.state, **self.builds(project_id).asked(project_id, contract_id), "contract_id": contract_id, "contract_digest": frozen["digest"], "contract": frozen["contract"],
                "file_contracts": frozen["file_contracts"], "output_rules": _rules().OUTPUT_RULES, "commit": step.commit, "units": list(step.units),
                "why": step.why, "ticket": thaw(step.ticket["ticket"]) if step.state == "REPAIR" else None}

    # ---------------------------------------------------------------- what waits for a person beside the approvals
    def open_decisions(self, project_id: str) -> list[dict[str, Any]]:
        """Failures no repair and no other run may cure (the contract is withdrawn, or its cause removed), reviews by an uncalibrated judge (`builds(project).decide_review`, role qa or expert) and replays (`replays(project).review`, role expert),
        each with the record the person reads and its digest."""
        with self.engine.store.read() as u:
            rows = [(cid, d) for cid, _, d in self._live(ReadView(u), project_id) if d["status"] == FROZEN]
        out = []
        for cid, d in rows:
            s = self.builds(project_id).step(project_id, cid)
            if s.state == "PERSON":
                pending = self.builds(project_id).pending(project_id, cid)
                out.append({"what": "REQUIREMENT_REVIEW", "contract_id": cid, "commit": s.commit, "units": pending, "digest": record_digest(pending)})
            elif s.state == "TICKET" and (failure := self.builds(project_id).stuck(project_id, cid)) is not None:
                out.append({"what": "PAPER_FAILURE", "contract_id": cid, "commit": s.commit, "why": s.why, "diagnosis": failure, "digest": failure["failure_key"]})
            elif s.state == "REPLAY":
                rid = _rules().ScientificReplays.id_of(d["digest"], s.commit)
                try:
                    r = self.replays(project_id).get(project_id, rid)
                except NotFound:
                    continue
                if r["status"] == "AWAITING_EXPERT":
                    out.append({"what": "SCIENTIFIC_REPLAY", "contract_id": cid, "commit": s.commit, "replay_id": rid, "digest": record_digest(r["record"]),
                                "record": r["record"], "remarks": r["remarks"]})
        return out

    def stands(self, view: Any, project_id: str, contract_id: str, held: Mapping[str, Any]) -> tuple[Step, dict[str, Any]]:
        """(what is next, the build's record) of a frozen contract, as `view` has it."""
        bid = derived_id("art", f"{BUILD}:{contract_id}:{held['digest']}")
        p = view.projection(f"record:{BUILD}", bid)
        b = thaw(p.data) if p is not None and p.data.get("project_id") == project_id else {"rounds": [], "tickets": []}
        return self.builds(project_id).stands(project_id, held, bid, b), b

    # ---------------------------------------------------------------- the port of the research controller
    def reproduction(self, view: Any, project_id: str, research_task_id: str) -> dict[str, Any] | None:
        """{contract, frozen, problems} of the reproduction this research rests on. None: there is no result yet, so the decision waits. A build that
        used up its repairs, and a replay that ended in anything but REPRODUCED, are problems. Reads only `view`, which may be a guard's."""
        if view is None:
            with self.engine.store.read() as u:
                return self.reproduction(ReadView(u), project_id, research_task_id)
        cid = self.contracts.id_of(research_task_id)
        p = view.projection(f"record:{CONTRACT}", cid)
        if p is None or p.data.get("project_id") != project_id:
            return None
        held = thaw(p.data)
        if held["status"] != FROZEN or held.get("digest") != record_digest(held["contract"]):
            return {"contract": cid, "frozen": False, "problems": []}
        said = lambda *why: {"contract": cid, "frozen": True, "problems": list(why)}
        s, _ = self.stands(view, project_id, cid, held)
        if s.state == "STOPPED":
            return said(f"the paper was not reproduced: {s.why}"[:MAX_WHY])
        if s.state != "REPLAY":
            return None
        r = view.projection(f"record:{REPLAY_RECORD}", _rules().ScientificReplays.id_of(held["digest"], s.commit))
        if r is None or r.data.get("project_id") != project_id or r.data["status"] != "FINAL":
            return None
        d = thaw(r.data)
        rec = d["record"]
        if self.sealed is not None and self.sealed(d.get("envelope"), rec, {"project_id": project_id, "contract_digest": held["digest"], "source_commit": s.commit}) is not True:
            return said("the record of the replay does not carry a good seal of the verification controller")
        if d["contract_digest"] != held["digest"] or d["commit"] != s.commit or rec["submission"]["source_commit"] != s.commit:
            return said("the replay on record is of another contract or commit")
        if rec.get("expert_review") and (why := self.decision_problem(view, project_id, r.entity_id, rec)) is not None:
            return said(why) if why else None
        return said() if rec["verdict"] == "REPRODUCED" else said(f"the clean replay of the paper's results ended {rec['verdict']}")

    def result(self, project_id: str, research_task_id: str, into: Path) -> dict[str, Any] | None:
        """The ended reproduction for whoever measures the product: {commit, contract, candidate, replay, problems}, all read at one moment. `candidate`: the
        frozen snapshot of the commit that was replayed, written below `into`; it and `replay` are None when the repairs were used up. None: it goes on."""
        from asmh.verify.api import freeze
        with self.engine.store.read() as u:
            view, cid = ReadView(u), self.contracts.id_of(research_task_id)
            if (said := self.reproduction(view, project_id, research_task_id)) is None or not said["frozen"]:
                return None
            held = thaw(view.projection(f"record:{CONTRACT}", cid).data)
            s, _ = self.stands(view, project_id, cid, held)
            r = view.projection(f"record:{REPLAY_RECORD}", _rules().ScientificReplays.id_of(held["digest"], s.commit)) if s.state == "REPLAY" else None
        out = {"commit": s.commit, "contract": held["contract"], "candidate": None, "replay": None, "problems": said["problems"]}
        return out if r is None else {**out, "replay": thaw(r.data), "candidate": freeze(Path(self.repo_of(project_id)), s.commit, into)}


def texts(candidate: Any) -> dict[str, str]:
    """Every file of a frozen candidate as text, a link as where it points to and never followed. One that cannot be read is refused by name: left
    out, a repair could change it unseen."""
    out = {}
    for path in candidate.files:
        p = Path(candidate.root) / path
        data = f"link to {os.readlink(p)}".encode("utf-8", "surrogateescape") if p.is_symlink() else bounded.read_file(p)
        if data is None:
            raise ValidationError(f"{path} of commit {candidate.commit} is too large or cannot be read")
        out[path] = data.decode("utf-8", "surrogateescape")
    return out


def _outside(_project_id: str, commit: str) -> Any:
    raise ValidationError(f"the files of {commit} are read only within a round of the stage")


__all__ = ["PaperStage", "texts"]
