"""Constraints on the running control plane from phase 2 (S2.2.1, S2.2.5; FR-RQ-04, FR-RQ-09; LLD C06.3; CR-0023).

`ConstraintControl(cp)` connects asmh.req's ConstraintRegister and evaluator to the plane:

1. `constraint.add` (asmh.req.proposals) enters the register as PROPOSED when an evaluator of this plane can decide its
   check; a check nothing here evaluates keeps the CR-0023 refusal and its CR-0024 rewrite.
2. `step` (maintenance): every PROPOSED constraint gets a REVIEW bound to its content digest; the owner's grant accepts
   it in the register (whose own rules apply). A constraint that would contradict an accepted MANDATORY one is not
   accepted: the owner gets an escalation naming the conflict. A denied proposal stays PROPOSED and binds nothing.
3. `check` (the plane's "constraints" worker): for every merge request with a tested merge tree, the controller collects
   the evidence of exactly that tree (diff against the target revision it was built on, the tree's files, the
   candidate's commit message, the tool calls of the task's runs from the event log, asmh.deps.json), runs the rule
   checkers, takes MANUAL / LLM_JUDGE results only from a QA human's REVIEW of that constraint for that tree, and stores
   the K5 constraint evaluation with signed CONSTRAINTS evidence. With the verification controller's service nothing on this plane signs: the
   service evaluates again itself (asmh/verify/controller_constraints.py) and signs only when it finds the same.
4. `graph_of(change)` is the merge decision's port (read-only: it also runs inside the I01 recheck): None when no
   accepted constraint applies or the stored evaluation of exactly this constraint set and change PASSes; "FAIL" when a
   check failed; "UNREADABLE: ..." when a check lacks content the tree only points at, or the task's tool calls do not show
   whether a command ran (all go back to planning: only a builder can change it); otherwise the
   reason the request waits.

Trusts: the event log, the product host's objects and the register. A `Change` is a task's candidate commit, the target revision and the tree that
their merge has: a constraint reads the commit's message and what the change adds to its target, so the same tree of another commit or target is
another change. An evaluation is never read for another change, project, constraint set or other runs and tool calls of the task (its id is derived from all of
them), a person's check and a stored rule result neither, and an altered evaluation is refused by digest.
"""
from __future__ import annotations

from typing import Any, Mapping, NamedTuple

from asmh.core.api import AsmhError, PolicyDenied, ReadView, ValidationError, new_id, record_digest, thaw
from asmh.policy.api import signed_approvals
from asmh.req.api import (CheckEvidence, ConstraintRegister, checked_evidence, constraint_evaluation_record,
                          constraint_calls, constraint_statement, constraint_verdict, outside_tree as outside, trajectory_events, tree_entries, tree_texts)
from asmh.sched.phase2_reviews import review, standing

VERIFIER = {"id": "asmh-verification-controller", "kind": "service"}
EVALUATION_RECORD = "constraint_evaluation"
CHECK_REQUEST = "constraint_check_request"
SUBJECT, CHECK_SUBJECT = "constraint", "constraint_check"
# K4 role -> the register's roles: the reviewer role is the product's architect and QA (K4 section 2)
ROLES = {"owner": ("OWNER",), "reviewer": ("ARCHITECT", "QA")}


class Change(NamedTuple):
    """What an evaluation is about (P2-IR01)."""
    task: str
    tree: str
    commit: str
    target: str
    shipped: str | None = None                  # the later commit whose tree this is (a release's question, R31 P13-c); None: the merge's own tree

    @classmethod
    def of(cls, mr: Any, tree: str | None = None, shipped: str | None = None) -> "Change":
        return cls(mr.task, tree or mr.integration.record["tree"], mr.requested_commit, mr.integration.record["target_revision"], shipped)

    def named(self) -> dict[str, str]:
        """As a record holds it."""
        return {k: v for k, v in self._asdict().items() if v is not None}

    @property
    def checked(self) -> dict[str, str]:
        """As the register names what a check is about."""
        return {"tree": self.tree, "commit": self.commit, "target": self.target}


def derived(prefix: str, *parts: Any) -> str:
    d = bytes.fromhex(record_digest(["phase2", *parts])[7:])
    return new_id(prefix, ms=int.from_bytes(d[:6], "big") % (2 ** 48), rand=d[6:16])


def trajectory_evidence(events: Any, run_ids: Any) -> tuple[list[dict], list[dict]]:
    """(commands, network targets) of the admitted actions of `run_ids`, from stored policy decisions."""
    import re
    runs, commands, network = set(run_ids), [], []
    for e in events:
        env = getattr(e, "envelope", e)
        if env.get("type") != "policy.decided":                      # most events: not worth a copy
            continue
        env = thaw(env)
        pl = env.get("payload") or {}
        if pl.get("run_id") not in runs or pl.get("decision") not in ("ALLOW", "MODIFY"):
            continue
        act = (pl.get("input_redacted") or {}).get("action") or {}
        params = act.get("params") if isinstance(act.get("params"), Mapping) else {}
        if pl.get("action_type") == "net.egress":
            network.append({"seq": env["seq"], "target": str(act.get("target"))})
        elif pl.get("action_type") == "tool.call":
            argv = params.get("argv")
            commands.append({"seq": env["seq"], "argv": [str(a) for a in argv] if isinstance(argv, list) and argv
                             else [str(act.get("target"))]})
            for a in argv or [] if isinstance(argv, list) else [params.get("url")]:
                network += [{"seq": env["seq"], "target": u}
                            for u in re.findall(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>;|&)]+", str(a or ""))]
    return commands, network


class _Roles:
    """The register's port `roles`: what the plane's people are to a constraint, in the project it is of (P7-IR07)."""

    def __init__(self, people: Any):
        self.people = people

    @staticmethod
    def named(held: Any) -> set[str]:
        return {r for k in held for r in ROLES.get(k, ())}

    def __call__(self, principal: str) -> set[str]:
        return self.named(self.people(principal))

    def of(self, project_id: str, view: Any = None) -> Any:
        return lambda principal: self.named(self.people.of(project_id, view)(principal))


class ConstraintControl:
    def __init__(self, cp: Any):
        self.cp = cp
        self.register = ConstraintRegister(cp.engine, roles=_Roles(cp.people), current=self._version,
                                           task_state=self._task_state)
        self.held: Any = None                      # (project, what an evaluation states) -> its signed evidence is stored (asmh.sched.phase2)
        self.service: Any = None                   # project -> what has the verification controller's service sign an evaluation; None: this plane signs
        self.refused: dict[str, str] = {}          # evaluation -> why the service did not sign it when it was last asked

    # ------------------------------------------------------------------------------------------- register ports
    def _version(self, ref: str) -> int | None:
        with self.cp.store.read() as u:
            p = u.projections.get("requirement", ref.split(".", 1)[0])
        return None if p is None else int(p.data.get("version", 1))

    def _task_state(self, tid: str) -> str | None:
        with self.cp.store.read() as u:
            p = u.projections.get("task", tid)
        return None if p is None else p.state

    # ------------------------------------------------------------------------------------------- approval binds
    def binds(self, view: Any, cid: str) -> dict | None:
        """REVIEW of a constraint: the content of its newest version (not its status, so accepting it changes
        nothing)."""
        p = view.projection("record:constraint", cid)
        versions = thaw(p.data).get("versions") if p is not None else None
        if not versions:
            return None
        return self._constraint_binds(versions[max(versions, key=int)]["constraint"])

    @staticmethod
    def _constraint_binds(c: Mapping[str, Any]) -> dict:
        return {"artifact_digests": [record_digest({"constraint": c})]}

    def check_binds(self, view: Any, rid: str) -> dict | None:
        p = view.projection(f"record:{CHECK_REQUEST}", rid)
        return None if p is None else {"artifact_digests": [record_digest(thaw(p.data))]}

    # ------------------------------------------------------------------------------------------- intake
    def propose(self, constraint: Mapping[str, Any]) -> int:
        """Called by the constraint.add committer with the complete K5 constraint."""
        self.register.propose(constraint, actor=dict(constraint["created_by"]))
        with self.cp.store.read() as u:
            return u.projections.get("record:constraint", constraint["id"]).version

    def step(self, project_id: str) -> list[dict]:
        """Accept each proposed constraint its owner granted: `standing` counts only a human owner's unexpired grant whose
        binds digest is the constraint's current one."""
        out = []
        with self.cp.store.read() as u:
            rows = [thaw(p.data) for p in u.projections.list("record:constraint")
                    if p.data.get("project_id") == project_id and p.data.get("versions")]
        newest = [d["versions"][max(d["versions"], key=int)] for d in rows]
        # atoms first: a composite is accepted only over accepted members
        for e in sorted(newest, key=lambda e: (bool(e["constraint"].get("relation")), e["constraint"]["id"])):
            c = e["constraint"]
            if e["status"] != "PROPOSED":
                continue
            key = f"{c['id']}@{c['version']}"
            state, who = review(self.cp, project_id, (SUBJECT, c["id"]), role="owner")
            if state != "GRANTED":
                out.append({"action": "CONSTRAINT_REVIEW", "constraint": key, "state": state})
                continue
            try:
                self.register.accept(project_id, key, actor=who, at=self.cp.clock.iso(),                # the grant was theirs to give, and stands
                                     granted_as=_Roles.named(self.cp.directory.human_roles(who["id"])))
                out.append({"action": "CONSTRAINT_ACCEPTED", "constraint": key})
            except PolicyDenied as ex:
                self.cp.waits.escalate(project_id, f"constraint:{key}", f"constraint {key} cannot be accepted: {ex}",
                                       details={"constraint": key, "statement": c["statement"][:500]}, hold=False)
                out.append({"action": "CONSTRAINT_CONFLICT", "constraint": key, "reason": str(ex)})
        return out

    # ------------------------------------------------------------------------------------------- evaluation
    def applicable(self, project_id: str, task_id: str) -> list[dict]:
        """Accepted constraints of the task, with the accepted members of every composite among them."""
        with self.cp.store.read() as u:
            t = u.projections.get("task", task_id)
            if t is None or t.data.get("project_id") != project_id:
                raise ValidationError(f"task {task_id} is not a task of project {project_id}")
            d = thaw(t.data)
        cons = self.register.applicable(project_id, {
            "id": task_id, "requirements": [f"{r['id']}@{r['version']}" for r in d.get("requirement_refs") or []],
            "criteria": list(d.get("acceptance_criteria_refs") or [])})
        have = {f"{c['id']}@{c['version']}" for c in cons}
        for c in list(cons):
            for m in (c.get("relation") or {}).get("members") or []:
                k = f"{m['id']}@{m['version']}"
                e = self.register.get(project_id, k)
                if k not in have and e is not None and e["status"] == "ACCEPTED":
                    cons.append(e["constraint"])
                    have.add(k)
        return sorted(cons, key=lambda c: (c["id"], c["version"]))

    @staticmethod
    def _set_digest(cons: list[dict]) -> str:
        return record_digest([thaw(c) for c in cons])

    def _runs(self, task_id: str) -> list[str]:
        with self.cp.store.read() as u:
            return sorted(r.entity_id for r in ReadView(u).projections("execution_run") if r.data.get("task_id") == task_id)

    def _evaluation_id(self, project_id: str, of: Change, cons: list[dict], calls: str) -> str:
        """``calls``: the runs of the task and their tool calls; what a run did later is not in an evaluation that was made before it."""
        return derived("art", EVALUATION_RECORD, project_id, of.named(), calls, self._set_digest(cons))

    def for_merge(self, of: Change) -> str | None:
        """The merge decision's answer: `decided`, never about a tree that ships later changes too."""
        if of.shipped is not None:
            raise ValidationError("an evaluation of the tree of a later commit answers no merge")
        return self.decided(of)

    def decided(self, of: Change) -> str | None:
        """`graph_of`, and a decided evaluation counts only once its signed evidence is held (FR-VR-11). A stop or a signer that was away
        between the two leaves UNSIGNED, a wait: the next `check` signs what is stored. With `of.shipped` it is the release's question: the
        tree is that of this later commit, which holds the task's merge (R31 P13-c)."""
        with self.cp.store.read() as u:
            t = u.projections.get("task", of.task)
        pid = None if t is None else t.data.get("project_id")
        calls = "" if t is None else self._facts(pid, of.task)["calls"]
        got = self.graph_of(of, calls)
        if got not in (None, "FAIL"):
            return got
        cons = self.applicable(pid, of.task)
        if not cons:
            return got
        rid = self._evaluation_id(pid, of, cons, calls)
        with self.cp.store.read() as u:
            data = thaw(u.projections.get(f"record:{EVALUATION_RECORD}", rid).data)
        if self.held is None or not self.held(pid, **self._statement(data, cons)):
            why = self.refused.get(rid)
            return f"UNSIGNED: the evaluation of tree {of.tree} has no signed CONSTRAINTS evidence" + (
                " yet" if why is None else f": the verification controller's service does not sign it: {why}")
        return got

    @staticmethod
    def _statement(data: Mapping[str, Any], cons: list[dict]) -> dict[str, Any]:
        return constraint_statement(data["evaluation"], cons, **data["change"], calls=data["facts"]["calls"])

    def graph_of(self, of: Change, calls: str | None = None) -> str | None:
        """``calls``: what the task's runs did until now (:meth:`_facts`), when the caller has read it already."""
        with self.cp.store.read() as u:
            t = u.projections.get("task", of.task)
        if t is None:
            return f"UNKNOWN: no task {of.task}"
        pid, tree = t.data.get("project_id"), of.tree
        cons = self.applicable(pid, of.task)
        if not cons:
            return None
        now = self._facts(pid, of.task)["calls"] if calls is None else calls
        rid = self._evaluation_id(pid, of, cons, now)
        with self.cp.store.read() as u:
            p = u.projections.get(f"record:{EVALUATION_RECORD}", rid)
        d = thaw(p.data) if p is not None else None
        if d is None:
            return f"UNCHECKED: {len(cons)} accepted constraints have no evaluation of tree {tree} for this commit, target revision and what the task's runs did"
        ev = d.get("evaluation") or {}
        if (d.get("project_id"), d.get("change"), (ev.get("candidate") or {}).get("source_commit"), (d.get("facts") or {}).get("calls")) != (
                pid, of.named(), of.commit, now) \
                or d.get("digest") != record_digest(ev) or d.get("set_digest") != self._set_digest(cons):
            return f"UNKNOWN: the stored evaluation of tree {tree} does not match what it names"
        return constraint_verdict(ev, cons)

    def _manual(self, project_id: str, c: Mapping[str, Any], of: Change) -> dict | None:
        """A MANUAL / LLM_JUDGE constraint of this change: the QA human's REVIEW, bound to this constraint version, tree, commit and target
        (`standing` compares the binds digest), decides it, once."""
        key = f"{c['id']}@{c['version']}"
        done = self.register.check_for(project_id, key, of.checked)
        if done is not None:
            return {"verdict": done["verdict"], "ref": f"check by {done['by']['id']}"}
        rid = self._check_id(project_id, key, of)
        want = {"constraint": key, "statement": c["statement"], **of.checked}
        with self.cp.store.read() as u:
            p = u.projections.get(f"record:{CHECK_REQUEST}", rid)
        if p is None:
            self.cp.engine.put_record(CHECK_REQUEST, rid, want, project_id=project_id, actor=VERIFIER,
                                      idempotency_key=f"check-request:{rid}", expected_version=0)
        state, who = review(self.cp, project_id, (CHECK_SUBJECT, rid), role="reviewer")
        if state not in ("GRANTED", "DENIED"):
            return None
        out = self.register.record_check(project_id, key, of.checked, {
            "verdict": "PASS" if state == "GRANTED" else "FAIL", "evidence": [f"REVIEW {state} of {rid}"]}, actor=who)
        return {"verdict": out["verdict"], "ref": f"check by {who['id']}"}

    @staticmethod
    def _check_id(project_id: str, key: str, of: Change) -> str:
        return derived("art", CHECK_REQUEST, project_id, key, of.checked)

    def _facts(self, project_id: str, task_id: str) -> dict[str, Any]:
        """Which runs' tool calls count, up to where in the log, and the digest of both: an evaluation keeps them, so that it can be made again exactly
        (the verification controller's service signs only what it finds itself) and counts only while the task's runs did nothing more."""
        with self.cp.store.read() as u:
            runs, events = self._runs(task_id), list(ReadView(u).project_event_envelopes(0, project_id=project_id))
        return {"runs": runs, "until": max((getattr(e, "envelope", e)["seq"] for e in events), default=0), "calls": constraint_calls(runs, *trajectory_evidence(events, runs))}

    def _calls(self, project_id: str, facts: Mapping[str, Any]) -> tuple[list[dict], list[dict]]:
        with self.cp.store.read() as u:
            commands, network = trajectory_evidence(ReadView(u).project_event_envelopes(0, project_id=project_id), facts["runs"])
        return tuple([c for c in calls if c["seq"] <= facts["until"]] for calls in (commands, network))

    def evidence(self, project_id: str, mr: Any, host: Any, files: Mapping[str, str], facts: Mapping[str, Any] | None = None,
                 on: str | None = None) -> CheckEvidence:
        """`on`: another tree that holds the change (a release's): its files are read there; what the task itself changed, ran and wrote in
        its commit stays what it was."""
        facts = facts or self._facts(project_id, mr.task)
        commands, network = self._calls(project_id, facts)
        of = Change.of(mr)
        return checked_evidence(host.repo, target=of.target, tree=of.tree, commit=of.commit, files=files,
                                commands=commands, network=network, runs=facts["runs"], on=on)

    def check(self, project_id: str, mr: Any, host: Any, files: Mapping[str, str], publish: Any = None,
              tree: str | None = None, shipped: str | None = None) -> dict | None:
        """Evaluate the merge request's tested tree, or `tree`, the one of the later commit `shipped` that holds its change (`files`: that tree's;
        R31 P13-c); such an evaluation is the release's and never answers a merge. A decided evaluation (every mandatory check PASS or one FAIL) is
        final for its constraint set and change; an undecided one is evaluated again each round. What follows a stored evaluation (the rule
        checks of the register, the signed evidence) is finished from what is stored at every call: a stop in between loses none of it."""
        cons = self.applicable(project_id, mr.task)
        if not cons:
            return None
        of = Change.of(mr, tree, shipped)
        if (shipped is None) != (of.tree == mr.integration.record["tree"]):
            raise ValidationError("another tree than that of the merge itself is evaluated as the tree of the later commit that ships it, and only that one")
        facts = self._facts(project_id, mr.task)
        rid = self._evaluation_id(project_id, of, cons, facts["calls"])
        if self.graph_of(of, facts["calls"]) in (None, "FAIL"):
            with self.cp.store.read() as u:
                stored = thaw(u.projections.get(f"record:{EVALUATION_RECORD}", rid).data)
            self._complete(stored, cons, publish, host)
            return None
        recorded = {f"{c['id']}@{c['version']}": r for c in cons
                    if not c.get("relation") and c["check_kind"] in ("MANUAL", "LLM_JUDGE")
                    and (r := self._manual(project_id, c, of)) is not None}
        ev = self.evidence(project_id, mr, host, files, facts, on=of.tree)
        with self.cp.store.read() as u:
            prior = u.projections.get(f"record:{EVALUATION_RECORD}", rid)
            run = u.projections.get("task", mr.task).data.get("current_run_id")
        rec = constraint_evaluation_record(
            cons, ev, project_id=project_id, version=(prior.version if prior else 0) + 1, created_at=self.cp.clock.iso(),
            produced_by={"principal": dict(VERIFIER)}, source_commit=mr.requested_commit, run_id=run, recorded=recorded)
        rows = [{k: r[k] for k in ("constraint", "verdict", "evidence")} for r in rec["results"]]
        if prior is not None and [{k: r[k] for k in ("constraint", "verdict", "evidence")}
                                  for r in thaw(prior.data)["evaluation"]["results"]] == rows:
            self._complete(thaw(prior.data), cons, publish, host)
            return {"action": "CONSTRAINTS", "merge_request": mr.id, "result": rec["strict_all_mandatory"], "unchanged": True}
        data = {"project_id": project_id, "change": of.named(), "merge_request": mr.id,
                "set_digest": self._set_digest(cons), "evaluation": rec, "digest": record_digest(rec), "facts": facts}
        self.cp.engine.put_record(EVALUATION_RECORD, rid, data, project_id=project_id, actor=VERIFIER,
                                  idempotency_key=f"constraints:{rid}:{rec['version']}",
                                  expected_version=prior.version if prior else 0)
        self._complete(data, cons, publish, host)
        return {"action": "CONSTRAINTS", "merge_request": mr.id, "result": rec["strict_all_mandatory"]}

    def _complete(self, data: Mapping[str, Any], cons: list[dict], publish: Any, host: Any) -> None:
        project_id, of = data["project_id"], Change(**data["change"])
        for r in data["evaluation"]["results"]:
            key = f"{r['constraint']['id']}@{r['constraint']['version']}"
            c = next(x for x in cons if f"{x['id']}@{x['version']}" == key)
            if not c.get("relation") and c["check_kind"] == "RULE" and r["verdict"] in ("PASS", "FAIL") \
                    and self.register.check_for(project_id, key, of.checked) is None:
                self.register.record_check(project_id, key, of.checked, r, actor=VERIFIER)
        if publish is None:
            return
        said, sign = self._statement(data, cons), self.service and self.service(project_id)
        if sign is None:
            publish(project_id, **said)
        elif not self.held(project_id, **said):
            self._ask_service(data, cons, said, host, sign)

    def _ask_service(self, data: Mapping[str, Any], cons: list[dict], said: Mapping[str, Any], host: Any, sign: Any) -> None:
        """The service evaluates again, from the owner's and the QA person's own signatures and its own copy of the commits, and signs what it finds,
        UNVERIFIABLE too: that decides nothing, and the evaluation is made again each round."""
        project_id, of, facts = data["project_id"], Change(**data["change"]), data["facts"]
        rid = self._evaluation_id(project_id, of, cons, facts["calls"])
        try:
            accepted, kept = self.signed_acceptances(project_id)
            checks = []
            for c in cons:
                key = f"{c['id']}@{c['version']}"
                if not c.get("relation") and c["check_kind"] in ("MANUAL", "LLM_JUDGE") and self.register.check_for(project_id, key, of.checked) is not None:
                    want = self._check_id(project_id, key, of)
                    with self.cp.store.read() as u:
                        binds = self.check_binds(ReadView(u), want)
                    checks.append(self._signature(kept, CHECK_SUBJECT, want, binds, f"the check of constraint {key}"))
            commands, network = self._calls(project_id, facts)
            sign(repo=host.repo, commit=of.commit, target=of.target, tree=of.tree, task=of.task, accepted=accepted, checks=checks,
                 evaluated=[f"{c['id']}@{c['version']}" for c in cons], calls={"runs": facts["runs"], "commands": commands, "network": network},
                 said={k: said[k] for k in ("outcome", "suite", "details")}, **({} if of.shipped is None else {"shipped": of.shipped}))
            self.refused.pop(rid, None)
        except (PolicyDenied, ValidationError) as e:
            self.refused[rid] = e.detail[:1500]

    def signed_acceptances(self, project_id: str) -> tuple[list[dict[str, Any]], list[dict]]:
        """({packet, signed} of the owner's acceptance of every constraint in force, the kept signatures)."""
        with self.cp.store.read() as u:
            kept = signed_approvals(ReadView(u), project_id)
        return [self._signature(kept, SUBJECT, c["id"], self._constraint_binds(c), f"the owner's acceptance of constraint {c['id']}@{c['version']}")
                for c in (r["constraint"] for r in self.register.accepted(project_id))], kept

    @staticmethod
    def _signature(kept: list[dict], kind: str, sid: str, binds: Mapping[str, Any] | None, what: str) -> dict[str, Any]:
        found = next((k for k in kept if k["packet"]["approval"]["subject"] == {"type": kind, "id": sid} and binds is not None
                      and k["packet"]["approval"]["binds"] == binds), None)
        if found is None:
            raise PolicyDenied(f"OWNER: {what} was given without a signature (tools/reviewer_cli.py approval-review), and only a signed one counts there")
        return {"packet": found["packet"], "signed": found["signed"]}


def merge_port(control: ConstraintControl, prohibition: Any) -> Any:
    """The merge decision's `constraint_graph_of`: the human source review of prohibitions (CR-0017, unchanged) and the
    constraint graph. A failure of either is reported before a wait of the other."""
    def graph(task_id: str, tree: str, commit: str, target: str) -> str | None:
        first = prohibition(task_id, tree) if prohibition is not None else None
        try:
            second = control.for_merge(Change(task_id, tree, commit, target))
        except AsmhError as e:
            second = f"UNKNOWN: {e}"
        if second == "FAIL" or str(first or "").startswith("FAIL"):
            return "FAIL" if second == "FAIL" else first
        return first if first not in (None, "PASS") else second
    return graph


__all__ = ["CHECK_SUBJECT", "Change", "ConstraintControl", "SUBJECT", "derived", "merge_port", "outside", "standing", "trajectory_events",
           "tree_entries", "tree_texts"]
