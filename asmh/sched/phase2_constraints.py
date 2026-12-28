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
   the K5 constraint evaluation with signed CONSTRAINTS evidence.
4. `graph_of(task, tree)` is the merge decision's port (read-only: it also runs inside the I01 recheck): None when no
   accepted constraint applies or the stored evaluation of exactly this constraint set and tree PASSes; "FAIL" when a
   check failed; "UNREADABLE: ..." when a check lacks content the tree only points at, or the task's tool calls do not show
   whether a command ran (all go back to planning: only a builder can change it); otherwise the
   reason the request waits.

Trusts: the event log, the product host's objects and the register. An evaluation of another tree, task, project or
constraint set is never read for this one (its id is derived from all four), and an altered one is refused by digest.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import AsmhError, PolicyDenied, ReadView, ValidationError, new_id, record_digest, thaw
from asmh.repo.api import git_text
from asmh.req.api import (NOT_READ, NOT_SHOWN, CheckEvidence, ConstraintRegister, constraint_evaluation_record, diff_evidence,
                          trajectory_events)
from asmh.sched.phase2_reviews import review, standing

VERIFIER = {"id": "asmh-verification-controller", "kind": "service"}
UNREADABLE = "UNREADABLE"             # graph_of: what the checks lack is not in the tree, which only its builder can change
EVALUATION_RECORD = "constraint_evaluation"
CHECK_REQUEST = "constraint_check_request"
SUBJECT, CHECK_SUBJECT = "constraint", "constraint_check"
# K4 role -> the register's roles: the reviewer role is the product's architect and QA (K4 section 2)
ROLES = {"owner": ("OWNER",), "reviewer": ("ARCHITECT", "QA")}


def derived(prefix: str, *parts: Any) -> str:
    d = bytes.fromhex(record_digest(["phase2", *parts])[7:])
    return new_id(prefix, ms=int.from_bytes(d[:6], "big") % (2 ** 48), rand=d[6:16])


MAX_LINKED = 20_000                    # entries reached through links of one tree; past it no link counts as read


def tree_texts(root: Any) -> dict[str, str]:
    """{path: text} of an exported tree (bytes that are not UTF-8 are replaced, in a name escaped as git's listing gives it). A symbolic link is what the running product finds there:
    the text of the file it leads to, or every file below the folder it leads to, under the link's own path. A link that leads nowhere, out of
    the tree or to nothing that can be read is not in the result (:func:`outside` names it)."""
    root = Path(root)
    base, out, linked, steps = root.resolve(), {}, {}, 0

    def below(d: Path, at: str, seen: tuple[Path, ...], into: dict[str, str]) -> None:
        nonlocal steps
        for p in sorted(d.iterdir()):
            name = f"{at}{p.name}"
            steps += into is linked
            if into is linked and steps > MAX_LINKED:                            # the tree's own files are always read
                return
            if p.is_symlink():
                try:
                    to = p.resolve(strict=True)
                except (OSError, RuntimeError):                                  # it leads nowhere, or in a circle
                    continue
                if not to.is_relative_to(base):
                    continue
                if to.is_dir():
                    if to not in seen:                                           # a folder within itself is read once
                        below(to, name + "/", (*seen, to), linked)
                elif to.is_file():
                    linked[name] = to.read_text(encoding="utf-8", errors="replace")
            elif p.is_dir():
                below(p, name + "/", seen, into)
            elif p.is_file():
                into[name] = p.read_text(encoding="utf-8", errors="replace")
    below(root, "", (), out)
    return dict(sorted((git_text(os.fsencode(f)), t) for f, t in (out if steps > MAX_LINKED else {**linked, **out}).items()))


def tree_entries(host: Any, tree: str) -> list[list[str]]:
    """[mode, type, object, size, path] of every entry of a tree."""
    return [[*r.split("\t", 1)[0].split(), r.split("\t", 1)[1]] for r in host._git("ls-tree", "-r", "-l", "-z", tree).stdout.split("\0") if r]


def outside(host: Any, tree: str, files: Mapping[str, str]) -> list[str]:
    """What the tree only points at, so that no count of it covers the product: submodules, symbolic links that lead to nothing in the tree
    (``files`` holds what the others lead to, under the link's path) and Git LFS pointers."""
    held = {p[:i] for p in files for i in (*(n for n, c in enumerate(p) if c == "/"), len(p))}
    return [r[4] for r in tree_entries(host, tree) if r[1] == "commit" or r[0] == "120000" and r[4] not in held] + sorted(
        p for p, t in files.items() if t.startswith("version https://git-lfs.github.com/spec/"))


def commit_message(repo: Any, commit: str) -> str | None:
    r = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%B", commit], capture_output=True,
                       text=True, encoding="utf-8", errors="backslashreplace",
                       timeout=60)
    return r.stdout if r.returncode == 0 else None


def trajectory_evidence(events: Any, run_ids: Any) -> tuple[list[dict], list[dict]]:
    """(commands, network targets) of the admitted actions of `run_ids`, from stored policy decisions."""
    import re
    runs, commands, network = set(run_ids), [], []
    for e in events:
        env = thaw(getattr(e, "envelope", e))
        pl = env.get("payload") or {}
        if env.get("type") != "policy.decided" or pl.get("run_id") not in runs \
                or pl.get("decision") not in ("ALLOW", "MODIFY"):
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


class ConstraintControl:
    def __init__(self, cp: Any):
        self.cp = cp
        self.register = ConstraintRegister(cp.engine, roles=self._roles, current=self._version,
                                           task_state=self._task_state)
        self.held: Any = None                      # (project, what an evaluation states) -> its signed evidence is stored (asmh.sched.phase2)
        self.signs: Any = None                     # project -> whether this plane signs evidence of its own

    # ------------------------------------------------------------------------------------------- register ports
    def _roles(self, principal: str) -> set[str]:
        return {r for k in self.cp.directory.human_roles(principal) for r in ROLES.get(k, ())}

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
        c = versions[max(versions, key=int)]["constraint"]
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
                self.register.accept(project_id, key, actor=who, at=self.cp.clock.iso())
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

    def _evaluation_id(self, project_id: str, task_id: str, tree: str, cons: list[dict]) -> str:
        return derived("art", EVALUATION_RECORD, project_id, task_id, tree, self._set_digest(cons))

    def for_merge(self, task_id: str, tree: str) -> str | None:
        """The merge decision's answer: `graph_of`, and a decided evaluation counts only once its signed evidence is held (FR-VR-11). A stop
        or a signer that was away between the two leaves UNSIGNED, a wait: the next `check` signs what is stored."""
        got = self.graph_of(task_id, tree)
        if got not in (None, "FAIL"):
            return got
        with self.cp.store.read() as u:
            pid = u.projections.get("task", task_id).data.get("project_id")
        cons = self.applicable(pid, task_id)
        if not cons:
            return got
        with self.cp.store.read() as u:
            data = thaw(u.projections.get(f"record:{EVALUATION_RECORD}", self._evaluation_id(pid, task_id, tree, cons)).data)
        if self.held is None or not self.held(pid, **self._statement(data, cons)):
            return f"UNSIGNED: the evaluation of tree {tree} has no signed CONSTRAINTS evidence" + (
                " yet" if self.signs is None or self.signs(pid) else ", and the verification controller's service signs only what it ran itself: this "
                "version merges no task with an accepted constraint there")
        return got

    def _statement(self, data: Mapping[str, Any], cons: list[dict]) -> dict[str, Any]:
        """What the signed evidence of a stored evaluation says: the same at every call, so a repeat signs nothing twice."""
        rec = data["evaluation"]
        undecided = any(r["verdict"] == "UNVERIFIABLE" for r in rec["results"]) and self._verdict(rec, cons) != "FAIL"
        return {"scope": "CONSTRAINTS", "commit": rec["candidate"]["source_commit"], "tree": data["tree"],
                "outcome": "PASS" if rec["strict_all_mandatory"] == "PASS" else "UNVERIFIABLE" if undecided else "FAIL",
                "suite": {"suite_id": "asmh-constraints", "digest": rec["constraint_set_digest"]},
                "details": json.dumps([{k: r[k] for k in ("constraint", "verdict", "evidence")} for r in rec["results"]], sort_keys=True)}

    def graph_of(self, task_id: str, tree: str) -> str | None:
        with self.cp.store.read() as u:
            t = u.projections.get("task", task_id)
        if t is None:
            return f"UNKNOWN: no task {task_id}"
        pid = t.data.get("project_id")
        cons = self.applicable(pid, task_id)
        if not cons:
            return None
        with self.cp.store.read() as u:
            p = u.projections.get(f"record:{EVALUATION_RECORD}", self._evaluation_id(pid, task_id, tree, cons))
        d = thaw(p.data) if p is not None else None
        if d is None:
            return f"UNCHECKED: {len(cons)} accepted constraints have no evaluation of tree {tree}"
        ev = d.get("evaluation") or {}
        if (d.get("project_id"), d.get("task"), d.get("tree")) != (pid, task_id, tree) \
                or d.get("digest") != record_digest(ev) or d.get("set_digest") != self._set_digest(cons):
            return f"UNKNOWN: the stored evaluation of tree {tree} does not match what it names"
        return self._verdict(ev, cons)

    @staticmethod
    def _verdict(ev: Mapping[str, Any], cons: list[dict]) -> str | None:
        if ev.get("strict_all_mandatory") == "PASS":
            return None
        mandatory = {f"{c['id']}@{c['version']}" for c in cons if str(c.get("priority")).strip().upper() != "PREFERRED"}
        bad = {v: [f"{r['constraint']['id']}@{r['constraint']['version']}" for r in ev.get("results") or []
                   if r["verdict"] == v and f"{r['constraint']['id']}@{r['constraint']['version']}" in mandatory]
               for v in ("FAIL", "UNVERIFIABLE")}
        if not bad["FAIL"] and (gone := sorted({e for r in ev.get("results") or [] for e in r["evidence"] if r["verdict"] == "UNVERIFIABLE"
                                                and e.startswith((NOT_READ, NOT_SHOWN)) and f"{r['constraint']['id']}@{r['constraint']['version']}" in mandatory})):
            how = [text for start, text in ((NOT_READ, "put the content into the repository or remove the path"),
                                            (NOT_SHOWN, "run a required command by itself, as a tool call of its own"))
                   if any(e.startswith(start) for e in gone)]
            return f"{UNREADABLE}: {gone[:10]}: {'; '.join(how)}"
        return "FAIL" if bad["FAIL"] else f"UNVERIFIABLE: {bad['UNVERIFIABLE'] or ev.get('conflicts')}"

    def _manual(self, project_id: str, c: Mapping[str, Any], tree: str, mr: Any) -> dict | None:
        """A MANUAL / LLM_JUDGE constraint of this tree: the QA human's REVIEW, bound to this constraint version, tree and commit
        (`standing` compares the binds digest), decides it, once."""
        key = f"{c['id']}@{c['version']}"
        done = self.register.check_for(project_id, key, tree)
        if done is not None:
            return {"verdict": done["verdict"], "ref": f"check by {done['by']['id']}"}
        rid = derived("art", CHECK_REQUEST, project_id, key, tree)
        want = {"constraint": key, "statement": c["statement"], "tree": tree, "commit": mr.requested_commit}
        with self.cp.store.read() as u:
            p = u.projections.get(f"record:{CHECK_REQUEST}", rid)
        if p is None:
            self.cp.engine.put_record(CHECK_REQUEST, rid, want, project_id=project_id, actor=VERIFIER,
                                      idempotency_key=f"check-request:{rid}", expected_version=0)
        state, who = review(self.cp, project_id, (CHECK_SUBJECT, rid), role="reviewer")
        if state not in ("GRANTED", "DENIED"):
            return None
        out = self.register.record_check(project_id, key, tree, {
            "verdict": "PASS" if state == "GRANTED" else "FAIL", "evidence": [f"REVIEW {state} of {rid}"]}, actor=who)
        return {"verdict": out["verdict"], "ref": f"check by {who['id']}"}

    def evidence(self, project_id: str, mr: Any, host: Any, files: Mapping[str, str], on: str | None = None) -> CheckEvidence:
        """`on`: another tree that holds the change (a release's): its files are read there; what the task itself changed, ran and wrote in
        its commit stays what it was."""
        tree, base = mr.integration.record["tree"], mr.integration.record["target_revision"]
        with self.cp.store.read() as u:
            view = ReadView(u)
            runs = [r.entity_id for r in view.projections("execution_run") if r.data.get("task_id") == mr.task]
            commands, network = trajectory_evidence(view.project_event_envelopes(0, project_id=project_id), runs)
        deps = None
        if "asmh.deps.json" in files:
            try:
                doc = json.loads(files["asmh.deps.json"])
                deps = {str(e["name"]): str(e["version"]) for e in doc["dependencies"]}
            except (ValueError, KeyError, TypeError):
                deps = None                                                     # unreadable: not collected
        return CheckEvidence(changed=diff_evidence(str(host.repo), base, tree), files=files, commands=commands,
                             network=network, commit_message=commit_message(host.repo, mr.requested_commit), unread=outside(host, on or tree, files),
                             dependencies=deps, source={"DIFF": f"{base}..{tree}", "SOURCE": on or tree,
                                                        "TRAJECTORY": f"runs {runs}", "COMMIT_MESSAGE": mr.requested_commit,
                                                        **({"dependencies": "asmh.deps.json"} if deps is not None else {})})

    def check(self, project_id: str, mr: Any, host: Any, files: Mapping[str, str], publish: Any = None,
              tree: str | None = None) -> dict | None:
        """Evaluate the merge request's tested tree, or `tree`, a later one that holds its change (`files`: that tree's;
        R31 P13-c). A decided evaluation (every mandatory check PASS or one FAIL) is final
        for its constraint set and tree; an undecided one is evaluated again each round. What follows a stored evaluation (the rule
        checks of the register, the signed evidence) is finished from what is stored at every call: a stop in between loses none of it."""
        cons = self.applicable(project_id, mr.task)
        tree = tree or mr.integration.record["tree"]
        if not cons:
            return None
        rid = self._evaluation_id(project_id, mr.task, tree, cons)
        if self.graph_of(mr.task, tree) in (None, "FAIL"):
            with self.cp.store.read() as u:
                stored = thaw(u.projections.get(f"record:{EVALUATION_RECORD}", rid).data)
            self._complete(stored, cons, publish)
            return None
        recorded = {f"{c['id']}@{c['version']}": r for c in cons
                    if not c.get("relation") and c["check_kind"] in ("MANUAL", "LLM_JUDGE")
                    and (r := self._manual(project_id, c, tree, mr)) is not None}
        ev = self.evidence(project_id, mr, host, files, tree)
        with self.cp.store.read() as u:
            prior = u.projections.get(f"record:{EVALUATION_RECORD}", rid)
            run = u.projections.get("task", mr.task).data.get("current_run_id")
        rec = constraint_evaluation_record(
            cons, ev, project_id=project_id, version=(prior.version if prior else 0) + 1, created_at=self.cp.clock.iso(),
            produced_by={"principal": dict(VERIFIER)}, source_commit=mr.requested_commit, run_id=run, recorded=recorded)
        rows = [{k: r[k] for k in ("constraint", "verdict", "evidence")} for r in rec["results"]]
        if prior is not None and [{k: r[k] for k in ("constraint", "verdict", "evidence")}
                                  for r in thaw(prior.data)["evaluation"]["results"]] == rows:
            self._complete(thaw(prior.data), cons, publish)
            return {"action": "CONSTRAINTS", "merge_request": mr.id, "result": rec["strict_all_mandatory"], "unchanged": True}
        data = {"project_id": project_id, "task": mr.task, "tree": tree, "merge_request": mr.id,
                "set_digest": self._set_digest(cons), "evaluation": rec, "digest": record_digest(rec)}
        self.cp.engine.put_record(EVALUATION_RECORD, rid, data, project_id=project_id, actor=VERIFIER,
                                  idempotency_key=f"constraints:{rid}:{rec['version']}",
                                  expected_version=prior.version if prior else 0)
        self._complete(data, cons, publish)
        return {"action": "CONSTRAINTS", "merge_request": mr.id, "result": rec["strict_all_mandatory"]}

    def _complete(self, data: Mapping[str, Any], cons: list[dict], publish: Any) -> None:
        project_id, tree = data["project_id"], data["tree"]
        for r in data["evaluation"]["results"]:
            key = f"{r['constraint']['id']}@{r['constraint']['version']}"
            c = next(x for x in cons if f"{x['id']}@{x['version']}" == key)
            if not c.get("relation") and c["check_kind"] == "RULE" and r["verdict"] in ("PASS", "FAIL") \
                    and self.register.check_for(project_id, key, tree) is None:
                self.register.record_check(project_id, key, tree, r, actor=VERIFIER)
        if publish is not None:
            publish(project_id, **self._statement(data, cons))


def merge_port(control: ConstraintControl, prohibition: Any) -> Any:
    """The merge decision's `constraint_graph_of`: the human source review of prohibitions (CR-0017, unchanged) and the
    constraint graph. A failure of either is reported before a wait of the other."""
    def graph(task_id: str, tree: str) -> str | None:
        first = prohibition(task_id, tree) if prohibition is not None else None
        try:
            second = control.for_merge(task_id, tree)
        except AsmhError as e:
            second = f"UNKNOWN: {e}"
        if second == "FAIL" or str(first or "").startswith("FAIL"):
            return "FAIL" if second == "FAIL" else first
        return first if first not in (None, "PASS") else second
    return graph


__all__ = ["CHECK_SUBJECT", "ConstraintControl", "SUBJECT", "derived", "merge_port", "outside", "standing", "trajectory_events",
           "tree_entries", "tree_texts"]
