"""Paper-to-code on the control plane (phase 5: S5.2.3, S5.2.4, S5.3.4; LLD C09.12, C09.14 G03, C13.12; FR-RS-03, FR-RS-07, FR-RS-12, FR-VR-20): the
ports of `asmh.research.api.PaperStage`, answered from this plane's own records.

Both kinds of agent work are leased under the frozen task kinds:

  GENERATE, REPAIR  a RESEARCH task of the plan's REPRODUCTION subtask, in the `research_experiment` profile ("spikes and paper reproduction",
                    trust-zones.yaml). It writes in its own scratch workspace, paid from the experiment budget the owner granted, and is never merged.
                    Its deliverable is `artifact.register` of one TYPED_RECORD, the K5 implementation provenance of the commit its run ends with.
  REVIEW            a VERIFICATION_JOB (SEMANTIC_JUDGE) that the verification controller orders. Its deliverable is `rubric_score.submit`: three items
                    for each unit, from which the controller derives the unit's verdict.

What a run hands in decides nothing here. A candidate is the commit of the run's accepted result, fetched into a repository of the controller
(`ExperimentWorkspaces.take`), and it is read only from there. A repair starts from the commit its ticket is about. A task says in `paper_order`
what it was made for; the same order is given to one task, and a second one only when the first ended without anything to use.

The judge's verdicts count at once only when the owner's approved rubric of the family names the judge, its calibration is qualified and the run
used that judge's model. Otherwise a person decides on the job (`decide`).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Mapping

from asmh.adapters.api import run_result_of
from asmh.context.api import contains_secret
from asmh.core.api import (Conflict, NotFound, PolicyDenied, PreconditionFailed, ReadView, ValidationError, bytes_digest, new_id, record_digest, thaw,
                           workdirs)
from asmh.research import api as R
from asmh.schemas import k5
from asmh.sched.design_stage import binds_digest
from asmh.sched.phase2_reviews import review as ask_review
from asmh.sched.project import CONTROL_PLANE_PRINCIPAL
from asmh.verify.api import RemoteScience, freeze, order_verification_job, scientific

ORDER = "paper_order"                       # task data, written by the controller only: what this run is asked for
PROVENANCE = "paper_provenance"             # one per run: the implementation provenance it registered
REVIEW = "paper_review"                     # one per review job: the score it handed in, and the verdicts that follow from it
FAMILY = "requirement_review"
PROVENANCE_SCHEMA = "https://schemas.asmh.local/v1/artifacts/implementation-provenance.schema.json"
CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
CONTROL_PLANE = dict(CONTROL_PLANE_PRINCIPAL)
MAX_TRIES = 2                               # tasks for one order that ended without anything to use; then a person looks
MAX_REVIEWS = 3                             # reviews of one candidate that a person refused; then the same
MAX_CODE_CHARS = 400_000                    # of the files a review job is given
WITHHELD = "(withheld: it looks like it holds a secret)"
GONE = ("CANCELLED", "INVALIDATED", "FAILED_TERMINAL")
# what is asked about a unit, and the verdict of C09.12 that a FAIL means; the first that fails decides
ASPECTS = (("PRESENT", "MISSING", "The code of this unit exists and does something."),
           ("SURFACE", "WRONG_SURFACE", "It is where the contract declares it: these files, names and calls."),
           ("SOURCE", "INCONSISTENT_WITH_SOURCE", "It does what the quoted passages of the paper say."))


class PaperPlane:
    """`research` is the plane's ResearchPlane. Built with it, before the engine exists, so everything is read at use."""

    def __init__(self, research: Any):
        self.research, self.cp = research, research.cp
        self._stage: R.PaperStage | None = None
        self.executor: Any = None                          # None: the executor of the plane's verification controller

    @property
    def stage(self) -> R.PaperStage:
        if self._stage is None:
            cp = self.cp
            sign, sealed = cp.typed_seal("artifacts/scientific-replay-record.schema.json")
            self._stage = R.PaperStage(
                cp.engine, approvals=self.research.approvals, clock=cp.clock.dt, human_roles=cp.directory.human_roles, research=cp.research,
                executor=_Unlocked(self), repo_of=self._repository, judges=cp.judge_registry, licence_of=lambda _repo, _commit: None,
                datasets_of=self.datasets, generate=self.generate, review=self.review,
                ask=lambda pid, q: ask_review(cp, pid, tuple(q["subject"]), role="reviewer"), sign=sign, sealed=sealed, science_of=self._science,
                phase=cp.engine.enabled_phase, decision_problem=self._decision_problem)
        return self._stage

    def _decision_problem(self, view: Any, project_id: str, replay_id: str, record: Mapping[str, Any]) -> str | None:
        ops = self.cp.owner_operations
        return "this plane has no channel for an expert's signed decision" if ops is None else ops.decision_problem(view, project_id, replay_id, record)

    def reviewers(self, project_id: str, contract_id: str) -> list[str]:
        return self.stage.builds(project_id).reviewers(project_id, contract_id)

    def _science(self, project_id: str) -> Any:
        """The verification controller's process, when this project has one: it runs the product and signs the replay."""
        service = self.cp.service_of(project_id)
        return None if service is None else RemoteScience(service, repo_of=self._repository, bundle_of=self.cp.policy_bundle_in_force,
                                                          free=self.cp.mutations.released)

    def turn(self, project_id: str) -> int:
        """The plane's job: one round of every paper contract. The rows are kept in `rows` for whoever shows them."""
        self.rows = self.stage.turn(project_id)
        return len(self.rows)

    rows: list[dict[str, Any]] = []

    def committers(self) -> dict[str, Any]:
        return {**self.stage.committers(), "artifact.register": self._register}

    def subject_binds(self) -> dict[str, Any]:
        """By type, without building the stage: the plane asks for them before its engine exists."""
        return {k: (lambda view, i, k=k: self.stage.subject_binds()[k](view, i)) for k in R.PAPER_SUBJECTS}

    # ---------------------------------------------------------------------------------------------- what the plane has
    def _experiments(self) -> Any:
        if self.research.experiments is None:
            raise PreconditionFailed("no runtime with experiment workspaces is composed, so nobody can write the product")
        return self.research.experiments

    def _repository(self, project_id: str) -> Path:
        return self._experiments().candidates(project_id)

    def datasets(self, project_id: str, _contract_id: str) -> list[Any]:
        """The project's approved datasets under the names an experiment run finds them by."""
        return [scientific.Dataset(d.replace(":", "-"), d, Path(p) if Path(p).is_file() else None)
                for d, p in sorted(dict(self.research.s.datasets(project_id) or {}).items())]

    def reproductions(self, research_task: str) -> list[str]:
        """The REPRODUCTION subtasks of the research plan (C09.14: such a run needs one)."""
        return [x["id"] for x in self.cp.research.experiments_planned(research_task) if x.get("type") == "REPRODUCTION"]

    def reserved(self, view: Any, project_id: str, research_task: str) -> set[str]:
        """The planned experiments that only this module gives a task to: the reproductions of a level 3 research."""
        ctl = self.research.ctl.on_view(view)
        return set() if (ctl.level(project_id, research_task) or 0) < 3 else {
            x["id"] for x in ctl.experiments_planned(research_task) if x.get("type") == "REPRODUCTION"}

    @staticmethod
    def _tasks(view: Any, project_id: str, order: Mapping[str, Any]) -> list[Any]:
        return sorted((t for t in view.projections("task") if t.data.get("project_id") == project_id and thaw(t.data.get(ORDER)) == order),
                      key=lambda t: (str(t.data.get("created_at")), t.entity_id))

    def _view(self, read: Any) -> Any:
        with self.cp.store.read() as u:
            return read(ReadView(u))

    @staticmethod
    def _order(brief: Mapping[str, Any], **more: Any) -> dict[str, Any]:
        return {"contract_id": brief["contract_id"], "contract_digest": brief["contract_digest"], "asked": brief["asked"], "round": brief["round"],
                "commit": brief["commit"], **more}

    # ---------------------------------------------------------------------------------------------- the run that writes the product
    def generate(self, project_id: str, task_id: str, brief: Mapping[str, Any]) -> tuple[str, str, list] | None:
        experiments, order = self._experiments(), self._order(brief)
        tasks = self._view(lambda v: self._tasks(v, project_id, order))
        for t in tasks:
            if t.state == "SUCCEEDED" and (made := self._made(project_id, t, experiments)) is not None:
                return made
        self._still(tasks, f"candidate {brief['round'] + 1}")
        if tasks and tasks[-1].state != "SUCCEEDED":
            return None
        nodes = self.reproductions(task_id)
        if not nodes:
            raise PreconditionFailed(f"C09.14: the plan of research task {task_id} has no REPRODUCTION subtask, so no run may write the product")
        ready = set(self.cp.research.ready_experiments(project_id, task_id)) | self._view(lambda v: {
            i for t in v.projections("task") if t.data.get(R.RESEARCH_OF) == task_id and t.data.get(ORDER) for i in t.data.get("experiment_subtasks") or ()})
        if not ready & set(nodes):
            raise PreconditionFailed(f"SR-09: what the reproduction {', '.join(nodes)} of the plan needs is not answered yet")
        d = self._view(lambda v: thaw(v.projection("task", task_id).data))
        what = "Write the product of the frozen paper contract" if brief["asked"] == "GENERATE" else "Repair the product of the frozen paper contract as its ticket says"
        self.cp.engine.create("task", new_id("tsk"), project_id=project_id, actor=CONTROL_PLANE, idempotency_key=f"paper:{record_digest(order)}:{len(tasks)}", data={
            **{k: d[k] for k in self.research.LIKE if d.get(k) is not None}, "created_by": dict(CONTROL_PLANE), "depends_on": [], "attempt": 0,
            "created_at": self.cp.clock.iso(), R.RESEARCH_OF: task_id, "experiment_subtasks": [i for i in nodes if i in ready], ORDER: order,
            "objective": f"{what}: {brief['contract']['paper']['title']}",
            "completion_check": "an artifact.register of this run, the implementation provenance of the commit it ends with, is accepted"})
        return None

    @staticmethod
    def _still(tasks: list[Any], what: str) -> None:
        """Refuse to go on when only a person can: the last task ended for good, or too many ended with nothing to use."""
        if tasks and tasks[-1].state in GONE:
            t = tasks[-1]
            raise PreconditionFailed(f"{what}: its task {t.entity_id} is {t.state}: {t.data.get('cancel_reason') or t.data.get('last_failure_class') or 'no attempt is left'}")
        if len(tasks) >= MAX_TRIES and all(t.state == "SUCCEEDED" for t in tasks):
            raise PreconditionFailed(f"{what}: {len(tasks)} tasks ended without anything that can be used (last {tasks[-1].entity_id}); a person looks at them")

    def _made(self, project_id: str, task: Any, experiments: Any) -> tuple[str, str, list] | None:
        """(commit, run, regions) of an ended task: the commit of its run's accepted result, when the run registered the provenance of exactly it."""
        run = str(task.data.get("current_run_id"))
        commit, p = self._view(lambda v: ((run_result_of(v, dict(thaw(task.data), id=task.entity_id), run) or {}).get("commit"),
                                          v.projection(f"record:{PROVENANCE}", R.derived_id("art", f"{PROVENANCE}:{run}:{task.entity_id}"))))
        if p is None or p.data.get("project_id") != project_id or p.data["commit"] != commit or experiments.take(task.entity_id, commit) is not None:
            return None
        return commit, run, thaw(p.data["provenance"]["regions"])

    def wants(self, view: Any, task: Any) -> bool:
        """The stores of this ended task still hold a candidate nobody has fetched."""
        order = thaw(task.data.get(ORDER))
        if not order or task.state != "SUCCEEDED":
            return False
        held = self._frozen(view, str(task.data["project_id"]), order["contract_id"])
        if held is None or held["digest"] != order["contract_digest"]:
            return False
        s, b = self.stage.stands(view, str(task.data["project_id"]), order["contract_id"], held)
        return s.state == order["asked"] and len(b["rounds"]) == order["round"]

    @staticmethod
    def _frozen(view: Any, project_id: str, contract_id: str) -> dict[str, Any] | None:
        p = view.projection("record:paper_contract", contract_id)
        return thaw(p.data) if p is not None and p.data.get("project_id") == project_id and p.data["status"] == "FROZEN" else None

    def _register(self, ctx: Any) -> dict[str, Any]:
        """`artifact.register`: only the implementation provenance of the product that this run was ordered to write. The bytes are the run's own
        uploaded output; the record is the run's word about its commit and is checked against the files when the candidate is taken."""
        run, body, task = ctx.run, thaw(ctx.body), thaw(ctx.task or {})
        order = task.get(ORDER) or {}
        if task.get("id") != run.task_id or order.get("asked") not in ("GENERATE", "REPAIR"):
            raise PolicyDenied("artifact.register is taken only from a run that writes the product of a paper contract")
        if body["kind"] != "TYPED_RECORD" or body.get("artifact_schema") != PROVENANCE_SCHEMA:
            raise PolicyDenied(f"this run registers one record: kind TYPED_RECORD, artifact_schema {PROVENANCE_SCHEMA}")
        data = self.research.output_of(run.run_id, body["digest"])
        if data is None or bytes_digest(data) != body["digest"] or len(data) != body["bytes"]:
            raise ValidationError("the run has no output with this digest and size: write it to outputs/ and name it with {{output:<name>}}")
        try:
            d = json.loads(data.decode("utf-8"))
        except (ValueError, RecursionError) as e:
            raise ValidationError(f"the implementation provenance is no JSON document: {str(e)[:200]}") from None
        k5().validate("artifacts/implementation-provenance.schema.json", d)
        by, me = d["produced_by"], R.run_actor(ctx)
        if d["project_id"] != run.project_id or d["run_id"] != run.run_id or dict(by["principal"]) != me \
                or by.get("run_id", run.run_id) != run.run_id or by.get("task_id", run.task_id) != run.task_id:
            raise PolicyDenied("the provenance names the submitting run, its task and its project")
        if contains_secret(json.dumps(d)):
            raise PolicyDenied("the provenance looks like it holds a secret")
        rid = R.derived_id("art", f"{PROVENANCE}:{run.run_id}:{run.task_id}")
        prior = self._view(lambda v: v.projection(f"record:{PROVENANCE}", rid))          # the last one before the run ends is the run's word
        p = self.cp.engine.put_record(PROVENANCE, rid, {"task_id": run.task_id, "run_id": run.run_id, "commit": d["source_commit"], "provenance": d},
                                      project_id=run.project_id, actor=me, idempotency_key=f"{PROVENANCE}:{ctx.idempotency_key}",
                                      expected_version=0 if prior is None else prior.version)
        return {"entity": f"record:{PROVENANCE}", "id": rid, "version": int(p.version)}

    def writer_items(self, task: Mapping[str, Any]) -> list[tuple[str, str]]:
        """(ref, text) for the context of the run that writes the product; the contract and the ticket quote the paper and agents, so they are data."""
        order = task.get(ORDER)
        if not order:
            return []
        brief = self._brief(str(task["project_id"]), order)
        how = {"asked": brief["asked"], "output_rules": brief["output_rules"], "deliver": {
            "1": "commit the product in the workspace. Its last commit is the candidate, and what is not committed is lost",
            "2": f"write the implementation provenance of exactly that commit (JSON, schema {PROVENANCE_SCHEMA}) to outputs/provenance.json, not into the product: "
                 "every region of every file that realises a unit, with the unit ids in `realises`",
            "3": "artifact.register with kind TYPED_RECORD, path outputs/provenance.json, media_type application/json, bytes, that artifact_schema and digest "
                 "{{output:provenance.json}}"}}
        if brief["asked"] == "REPAIR":
            how["rules"] = f"the workspace holds the product at commit {brief['commit']}. Change only the target_files of the ticket; you may add a file, never remove one"
        data = json.dumps({k: brief[k] for k in ("contract", "file_contracts", "ticket", "why") if brief[k]}, indent=1, ensure_ascii=False)
        return [("paper-work", json.dumps(how, indent=1, ensure_ascii=False)), ("paper-contract", _data(data))]

    def _brief(self, project_id: str, order: Mapping[str, Any]) -> dict[str, Any]:
        """The brief of an order that is still asked."""
        step = self.stage.builds(project_id).step(project_id, order["contract_id"])
        brief = self.stage.brief(project_id, order["contract_id"], step)
        if any(brief[k] != order[k] for k in ("contract_digest", "asked", "round", "commit")):
            raise ValidationError("the paper contract or its product has moved on: there is nothing left to do for this task")
        return brief

    # ---------------------------------------------------------------------------------------------- the review job
    def review(self, project_id: str, task_id: str, brief: Mapping[str, Any]) -> tuple[str, Mapping, Mapping] | None:
        items = self._items(brief)
        rubric = {"artifact_id": R.derived_id("art", f"paper_rubric:{brief['contract_id']}:{record_digest(items)}"), "digest": record_digest(items)}
        order = self._order(brief, units=sorted(brief["units"]), refused=brief["refused_reviews"], rubric=rubric)
        jobs = self._view(lambda v: self._tasks(v, project_id, order))
        for j in jobs:
            p = self._view(lambda v, j=j: v.projection(f"record:{REVIEW}", R.derived_id("art", f"{REVIEW}:{j.entity_id}")))
            if j.state == "SUCCEEDED" and p is not None and p.data.get("project_id") == project_id:
                return str(p.data["run_id"]), self._judge(project_id, p), thaw(p.data["verdicts"])
        self._still(jobs, f"the review of commit {brief['commit']}")
        if brief["refused_reviews"] >= MAX_REVIEWS:
            raise PreconditionFailed(f"{brief['refused_reviews']} reviews of commit {brief['commit']} were refused; a person gives the verdicts or withdraws the contract")
        if jobs and jobs[-1].state != "SUCCEEDED":
            return None
        root, budget = self._view(lambda v: thaw(v.projection("task", task_id).data)), self.research._check_budget(project_id)
        tid = new_id("tsk")
        task = order_verification_job(
            ordered_by=CONTROLLER, task_id=tid, project_id=project_id, assurance_type="SEMANTIC_JUDGE", subject_ref={
                "artifact_id": brief["contract_id"], "digest": brief["contract_digest"]}, request_ref=rubric, requirement_refs=[],
            objective=f"Independent requirement review of commit {brief['commit']} against its paper contract", budget=dict(budget),
            completion_check="rubric_score.submit accepted for exactly the items of the order", risk_class=str(root.get("risk_class") or "MEDIUM"),
            created_at=self.cp.clock.iso(), max_attempts=2, **({"data_class": root["data_class"]} if root.get("data_class") else {}))
        self.cp.engine.create("task", tid, project_id=project_id, actor=dict(CONTROLLER), idempotency_key=f"paper-review:{record_digest(order)}:{len(jobs)}",
                              data={**{k: v for k, v in task.items() if k not in ("id", "version", "state")}, ORDER: order})
        return None

    @staticmethod
    def _items(brief: Mapping[str, Any]) -> list[dict[str, Any]]:
        return [{"item": f"{u}:{name}", "question": text} for u in sorted(brief["units"]) for name, _, text in ASPECTS]

    def _judge(self, project_id: str, score: Any) -> dict[str, Any]:
        """The configuration whose calibration counts: the one the owner's approved rubric of the family names, if this run used its model and could
        answer everything. {}: none, so a person decides."""
        rubric = self.cp.rubric_of(project_id, FAMILY) if self.cp.rubric_of is not None else None
        judge = thaw(rubric["judge"]) if isinstance(rubric, Mapping) and isinstance(rubric.get("judge"), Mapping) else None
        run = self._view(lambda v: v.projection("execution_run", str(score.data["run_id"])))
        if judge is None or score.data["open"] or run is None or not judge.get("model") or thaw(run.data.get("model")) != judge["model"]:
            return {}
        return judge

    def _files(self, project_id: str, commit: str) -> dict[str, str]:
        with workdirs.held("paper-review") as work:
            return R.paper_texts(freeze(self._repository(project_id), commit, work / "candidate"))

    @staticmethod
    def _of_units(contract: Mapping[str, Any], units: Iterable[str]) -> dict[str, Mapping[str, Any]]:
        return {u["unit_id"]: u for u in contract["units"] if u["unit_id"] in set(units)}

    def review_items(self, task: Mapping[str, Any]) -> list[tuple[str, str]]:
        """(ref, text) for the context of a review job: the items, the units without the numbers they have to reach, and the files they live in."""
        order = thaw(task[ORDER])
        pid, brief = str(task["project_id"]), self._brief(str(task["project_id"]), order)
        units, files = self._of_units(brief["contract"], order["units"]), self._files(pid, order["commit"])
        mine = sorted({p for u in units.values() for p in u["file_contracts"] if p in files})
        code = "\n\n".join(f"=== {p} (digest {_digest(files[p])})\n{WITHHELD if contains_secret(files[p]) else files[p]}" for p in mine)
        if len(code) > MAX_CODE_CHARS:
            raise ValidationError(f"the files of {len(units)} units are {len(code)} characters, more than a review job is given")
        how = {"proposal": "rubric_score.submit, exactly one", "rubric": order["rubric"], "candidate": {
            "source_commit": order["commit"], "artifact_digests": [order["contract_digest"]]}, "items": self._items(brief), "rules": [
            "answer every item once: PASS with score 1 to 10, FAIL, or UNVERIFIABLE with score 0 when the given text does not let you tell",
            "PASS and every score above 0 needs evidence: kind CODE_REF, ref the path of a file of that unit, digest the one written beside it",
            "leave out mandatory_all_pass, weighted_score and verdict: the controller derives them"]}
        told = [{k: u.get(k) for k in ("unit_id", "type", "statement", "paper_evidence", "implementation_surfaces", "code_obligations", "file_contracts")}
                for _, u in sorted(units.items())]
        return [("paper-review", json.dumps(how, indent=1, ensure_ascii=False)), ("paper-review-units", _data(json.dumps(told, indent=1, ensure_ascii=False))),
                ("paper-review-code", _data(code))]

    def score_committer(self, other: Any) -> Any:
        """`rubric_score.submit`: a paper review job's is taken here, every other one by `other`."""
        def submit(ctx: Any) -> dict[str, Any]:
            task = thaw(ctx.task or {})
            if not task.get(ORDER):
                if other is None:
                    raise NotFound("no rubric scorer is composed for this verification job (fail closed)")
                return other(ctx)
            return self._scored(ctx, task, thaw(ctx.body)["score"])
        return submit

    def _scored(self, ctx: Any, task: Mapping[str, Any], score: Mapping[str, Any]) -> dict[str, Any]:
        run, order = ctx.run, task[ORDER]
        if task.get("id") != run.task_id or task.get("kind") != "VERIFICATION_JOB" or dict(task.get("created_by") or {}) != CONTROLLER or order["asked"] != "REVIEW":
            raise PolicyDenied("rubric scores come only from the job that the verification controller ordered")
        brief = self._brief(run.project_id, order)
        by = score["produced_by"]
        if score["project_id"] != run.project_id or by.get("run_id", run.run_id) != run.run_id or by.get("task_id", run.task_id) != run.task_id:
            raise PolicyDenied("produced_by must be the submitting run and its project")
        if score["rubric"] != order["rubric"] or score["candidate"] != {"source_commit": order["commit"], "artifact_digests": [order["contract_digest"]]}:
            raise PolicyDenied("the score is of another rubric, commit or contract than the job was ordered for")
        want, got = [x["item"] for x in self._items(brief)], [x["item"] for x in score["items"]]
        if sorted(want) != sorted(got):
            raise ValidationError(f"every item once: missing {sorted(set(want) - set(got))}, not asked or twice {sorted(x for x in set(got) if x not in want or got.count(x) > 1)}")
        units, files = self._of_units(brief["contract"], order["units"]), self._files(run.project_id, order["commit"])
        rows, bad = {x["item"]: x for x in score["items"]}, []
        for i, x in rows.items():
            mine = {p: _digest(files[p]) for p in units[i.rpartition(":")[0]]["file_contracts"] if p in files}
            if any(e["kind"] != "CODE_REF" or mine.get(e["ref"]) != e["digest"] for e in x["evidence"]):
                bad.append(f"{i}: its evidence is not a file of the unit at this commit")
            elif x["verdict"] == "PASS" and not x["evidence"]:
                bad.append(f"{i}: a PASS without evidence")
        if bad:
            raise ValidationError("; ".join(bad[:20]))
        verdicts, unsure = {}, []
        for u in units:
            found = next(((v, x) for name, v, _ in ASPECTS if (x := rows[f"{u}:{name}"])["verdict"] != "PASS"), None)
            verdicts[u] = {"verdict": "PASS" if found is None else found[0], "evidence": "; ".join(
                f"{name}: {rows[f'{u}:{name}']['verdict']}, {rows[f'{u}:{name}']['rationale']}" for name, _, _ in ASPECTS)}
            if any(rows[f"{u}:{name}"]["verdict"] == "UNVERIFIABLE" for name, _, _ in ASPECTS):
                unsure.append(u)
        rid = R.derived_id("art", f"{REVIEW}:{run.task_id}")
        if self._view(lambda v: v.projection(f"record:{REVIEW}", rid)) is not None:
            raise Conflict("this job has its score already")
        self.cp.engine.put_record(REVIEW, rid, {"job_id": run.task_id, "run_id": run.run_id, "score": score, "verdicts": verdicts, "open": sorted(unsure)},
                                  project_id=run.project_id, actor=dict(CONTROLLER), idempotency_key=f"{REVIEW}:{ctx.idempotency_key}", expected_version=0)
        return {"entity": f"record:{REVIEW}", "id": rid, "version": 1}

    def decide(self, job: Any, verdict: str, rationale: str, actor: Mapping[str, Any]) -> dict[str, Any]:
        """A person's decision on the review of an uncalibrated judge: PASS takes its verdicts as they were read, FAIL refuses them and another
        review is ordered. A person who sees it differently gives verdicts of their own with `stage.builds(project).decide_review`."""
        pid, order = str(job.data["project_id"]), thaw(job.data[ORDER])
        p = self._view(lambda v: v.projection(f"record:{REVIEW}", R.derived_id("art", f"{REVIEW}:{job.entity_id}")))
        if p is None or p.data.get("project_id") != pid:
            raise PreconditionFailed(f"review job {job.entity_id} has no score to decide on")
        builds, where = self.stage.builds(pid), {"project_id": pid, "contract_id": order["contract_id"], "commit": order["commit"], "principal": dict(actor)}
        waits = builds.pending(pid, order["contract_id"])
        if {(v["by"] or {}).get("id") for v in waits.values()} != {p.data["run_id"]}:
            raise PreconditionFailed(f"the review of job {job.entity_id} does not wait for a decision")
        if verdict == "PASS":
            said = {u: {**v, "evidence": f"accepted: {rationale[:1000]}; {v['evidence']}"} for u, v in waits.items()}
            builds.decide_review(**where, verdicts=said, idempotency_key=f"{job.entity_id}:PASS")
        elif verdict == "FAIL":
            builds.refuse_review(**where, reason=rationale, idempotency_key=job.entity_id)
        else:
            raise ValidationError("the decision on a review is PASS or FAIL")
        return thaw(p.data["score"])

    def human_needs(self, project_id: str) -> list[dict[str, Any]]:
        """What only a person can do for a paper now, beside the approvals: without it a trial would end as stalled while it waits for them."""
        out = []
        for w in self.stage.open_decisions(project_id):
            row = {"kind": w["what"], "contract_id": w["contract_id"], "commit": w["commit"], "digest": w["digest"]}
            if w["what"] == "SCIENTIFIC_REPLAY":
                out.append({**row, "replay_id": w["replay_id"], "action": "an expert reads the record of the clean replay and signs their decision on it "
                            "(tools/reviewer_cli.py owner-operation, REPLAY_DECISION decide; questions.json lists the replay)"})
            elif w["what"] == "REQUIREMENT_REVIEW":
                runs = {(v["by"] or {}).get("id") for v in w["units"].values()}
                jobs = self._view(lambda v: sorted(p.data["job_id"] for p in v.projections(f"record:{REVIEW}")
                                                   if p.data.get("project_id") == project_id and p.data["run_id"] in runs))
                out.append({**row, "jobs": jobs, "action": "the judge is not calibrated: a person with the role qa or expert decides on its review of the code "
                            f"(K4 POST /v1/projects/{project_id}/verification-jobs/{', '.join(jobs) or '<job>'}:human-decision)"})
            else:
                out.append({**row, "why": w["why"], "action": "no repair and no other run can cure this failure: a person withdraws the contract or removes the cause"})
        return out

    # ---------------------------------------------------------------------------------------------- the research it belongs to
    def reproduction(self, view: Any, project_id: str, research_task: str) -> dict[str, Any] | None:
        return self.stage.reproduction(view, project_id, research_task)

    def open(self, view: Any, project_id: str, research_task: str) -> str | None:
        """Why the reproduction can still find something, so that nobody is asked about the plan yet; None: it has ended, there is none, or only
        something that may never come (money, a failed task opened again, a failure that is a person's) would move it."""
        cid = self.stage.contracts.id_of(research_task)
        p = view.projection("record:paper_contract", cid)
        if p is None or p.data.get("project_id") != project_id:
            return None
        if p.data["status"] in ("PROPOSED", "AWAITING_APPROVAL"):
            return f"paper contract {cid} of research task {research_task} is {p.data['status']}"
        held = self._frozen(view, project_id, cid)
        if held is None or self.stage.reproduction(view, project_id, research_task) is not None:
            return None
        s, b = self.stage.stands(view, project_id, cid, held)
        why = f"the product of paper contract {cid} is at {s.state}"
        if s.state == "TICKET" and R.PaperBuilds.stuck_in(b) is not None:
            return None
        if s.state in ("GENERATE", "REPAIR"):
            tasks = self._tasks(view, project_id, {"contract_id": cid, "contract_digest": held["digest"], "asked": s.state, "round": len(b["rounds"]), "commit": s.commit})
            if any(t.state in GONE for t in tasks[-1:]) or len(tasks) >= MAX_TRIES and all(t.state == "SUCCEEDED" for t in tasks) \
                    or not self.reserved(view, project_id, research_task):
                return None
            if tasks and tasks[-1].state != "SUCCEEDED":
                return why if self.research.stands.of_task(view, tasks[-1]).holds else None
            return why if self.research.stands.payable(view, project_id, view.projection("task", research_task)).holds else None
        return why


class _Unlocked:
    """The verification controller's executor. A run of it takes long and touches no state of the plane, so the plane's lock is free meanwhile."""

    def __init__(self, plane: PaperPlane):
        self.plane = plane

    def _real(self) -> Any:
        if self.plane.executor is None:
            mine = getattr(getattr(self.plane.cp.verification_controller, "verifier", None), "executor", None)
            self.plane.executor = mine if mine is not None else self.plane.cp.verification_executor()
        return self.plane.executor

    def build(self, *a: Any, **kw: Any) -> Any:
        real = self._real()
        with self.plane.cp.mutations.released():
            return real.build(*a, **kw)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real(), name)


def denied_on(view: Any, project_id: str, kinds: Iterable[str], subject_id: str, digest: str) -> str | None:
    """The approval by which a person said no to exactly this content, unless a later one of the same content says yes."""
    found = [a for a in view.projections("approval") if a.state in ("GRANTED", "DENIED") and a.data.get("project_id") == project_id
             and a.data.get("kind") in set(kinds) and (a.data.get("subject") or {}).get("id") == subject_id
             and digest in ((b := thaw(a.data.get("binds") or {})).get("artifact_digests") or ()) and a.data.get("binds_digest") == binds_digest(b)]
    last = max(found, key=lambda a: a.last_seq, default=None)
    return last.entity_id if last is not None and last.state == "DENIED" else None


def _digest(text: str) -> str:
    return bytes_digest(text.encode("utf-8", "surrogateescape"))


def _data(text: str) -> str:
    text = text.encode("utf-8", "replace").decode("utf-8")
    dg = bytes_digest(text.encode("utf-8"))
    return R.as_model_input(R.FetchedSource(dg, "", "", dg, "", "text/plain", text), max_chars=len(text) + 1)


__all__ = ["ORDER", "PaperPlane", "denied_on"]
