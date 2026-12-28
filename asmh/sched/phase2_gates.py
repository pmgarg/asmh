"""Architecture, quality and trace evidence into the gates (S2.2.2, S2.2.3, S2.5.2; FR-AC-01 to FR-AC-03; C10.8, C13.19).

For the exact merge tree of a merge request the controller runs the compiled ADR checks and measures the quality
targets, and signs one GATE_ITEM record per item (ARC-1, ARC-3, QLT-1; the trace step adds REQ-2 and ARC-2). A record
binds the candidate commit, the digest of the tree and the digest of the rules it applied (its suite), so evidence of
another tree is not gate evidence, and a changed ADR, rule spec, target or design makes it STALE. The project's
GateService evaluates them with the merge request as the subject.

* ADRs: accepted ones only (an acceptance record of exactly the ADR's current content). A check's `ref` is either the
  rule itself (`json:{...}`: it was accepted with the ADR) or the name of a rule spec recorded by the owner or a
  reviewer (`register_rule_spec`). A check without a usable spec is a suite gap, which fails ARC-1.
* Commands run in the verifier's isolated executor on the exported tree; only the exit code and the duration the
  controller measured are used, never a number the candidate printed.
* Quality targets (S2.2.3): the APPROVED NON_FUNCTIONAL requirements (asmh.verify.test_plan.nfrs_of). The checks of phase 2
  (asmh.verify.quality_route): what the controller counts in the tree, and what the verifier observed while the protected tests of the
  target's own criteria ran against the exact merge tree: response time, memory of the product's sandbox, throughput. A value is over ALL the target covers or there is none: every
  obligation of its criteria that the controller observes has a PASS run on this exact tree (:meth:`GateControl.measure`), and a count of the
  tree speaks for every source file (:func:`tree_counts`). While a criterion of the target belongs to a task that is not merged yet, no tree
  can show the target: it is listed UNVERIFIABLE (never PASS, the QUALITY gate of that merge request does not pass) and does not hold that
  merge, as the missing task may depend on it. The merge that brings the last criterion, and every later one, runs all the target's tests
  on its merge tree (:meth:`with_targets`) and needs it PASS; the system verification of the release scope measures every target again
  and is never PASS with an unmeasured or missed one (:meth:`system_targets`). A target nothing can measure in phase 2 is listed as UNVERIFIABLE with that reason: it is no pass, and
  as QLT-1 is mandatory it holds the QUALITY gate until the target changes or the owner waives the item. A target set after
  coding of this change started FAILS (FR-AC-03 "before coding"). The merge decision reads the same rows (`unmet`): a tree
  whose measured target is missed does not merge, unless a waiver of QLT-1 is in force for exactly that merge request. Every target is a row of the signed evidence's evaluation
  record (record:quality_evaluation, never shortened), which the evidence names by digest.
"""
from __future__ import annotations

import ast
import re
import subprocess
import time
from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import Any, Mapping, Sequence

from asmh.arch.api import (ARC1_KINDS, compile_adr_checks, adr_check_items, current_design_record, import_graph, inline_rule, quality_gate, rule_spec_problems,
                           run_adr_check, adr_suite_problems, set_before_coding, unread_imports, unread_source)
from asmh.core.api import PolicyDenied, ReadView, ValidationError, bytes_digest, new_id, record_digest, thaw, workdirs
from asmh.gates.api import ApplicabilityContext, GateInputs
from asmh.repo.api import UNKNOWN_LANGUAGE, source_language
from asmh.sched import phase2_adaptation as AD
from asmh.sched.design_stage import ADR, ADR_ACCEPTANCE, MAX_REWORK, acceptance_id, adr_refusal, compilation_of, content_digest
from asmh.sched.integration.githost import GitHost
from asmh.sched.phase2_constraints import VERIFIER, derived, outside, tree_entries
from asmh.sched.project import open_planning_task
from asmh.verify.api import (CAPABILITIES, MEASURED, SIZES, ExecutorUnavailable, Reason, attempt_tests, criteria_texts, expected_obligations, measured_by, measures,
                             obligation_route, of_run, of_tree)

ENDED = ("SUCCEEDED", "CANCELLED", "INVALIDATED", "FAILED_TERMINAL")
RULE_REASON = "ARCHITECTURE_RULE"                          # why a repair of what the target branch already broke is planned (CR-0078)
RULE_SPEC, EVALUATION, BROKEN = "architecture_rule_spec", "quality_evaluation", "architecture_evaluation"
STATEMENT = "gate_statement"                                # what this plane found where the verification controller's service alone signs: unsigned
ARCH_SUITE, QUALITY_SUITE, TRACE_SUITE = "asmh-architecture-checks", "asmh-quality-targets", "asmh-trace-validation"
_EXIT = re.compile(r" -> exit -?\d+$")                       # a command that failed before and after is one violation
MERGE_REQUEST = "merge_request"                             # the gates' subject, and what a waiver of one of their items is for
_LINE = re.compile(r"\bline \d+")
GATES = ("REQUIREMENTS", "ARCHITECTURE", "QUALITY")
COMMAND_TIMEOUT_S = 600
WORSE = {"UNVERIFIABLE": 0, "PASS": 1, "FAIL": 2}          # an evaluation that measured replaces one that could not
NOTHING_MEASURES = ("nothing in phase 2 measures this metric (measured are, over the tests of its criteria, a bound on the response time or "
                    "memory from above and on the throughput from below, and per tree: " + ", ".join((*MEASURED, *SIZES)) + ")")


def tree_digest(tree: str) -> str:
    return record_digest({"git_tree": tree})


def tree_counts(files: Mapping[str, str]) -> tuple[dict[str, int], dict[str, str]]:
    """({metric: count}, {metric: why it is not counted}) of a tree's source. Modules' lines are counted in every known source language;
    functions, imports and syntax are read in Python only, so with source of another language those metrics have no value here (the ones
    that name Python have). A file that may be source and is not known to be blocks every count: what it holds is in none of them. The
    language comes from the file's name, then its content (asmh.repo.sources), both the candidate's: what is not trusted to be data stops the
    count, but code kept under a data file's name (.txt, .json) without a "#!" line is taken for data, as the repository index takes it."""
    other = unread_source(files)
    if unknown := [p for p, lang in other.items() if lang == UNKNOWN_LANGUAGE]:
        return {}, dict.fromkeys(MEASURED, f"{len(unknown)} files of the tree are of no known kind and may hold source (a name that "
                                       f"says what each holds, or its removal, settles it): {unknown[:10]}")
    graph, bad = import_graph(files)
    python = {p: t for p, t in files.items() if p not in other and source_language(p, t) == "python"}
    source = [len(t.splitlines()) for t in (*python.values(), *(files[p] for p in other))]
    if not source:
        return {}, dict.fromkeys(MEASURED, "the tree has no source file")
    out = {"max module lines": max(source)}
    why = dict.fromkeys(("python modules", "python lines", "max python function lines", "python import cycles"), "the tree has no Python file")
    if python:
        out |= {"python modules": len(python), "python lines": sum(len(t.splitlines()) for t in python.values())}
        why = dict.fromkeys(("max python function lines", "python import cycles"), f"Python files that do not parse: {bad[:10]}")
        if not bad:
            out |= {"python import cycles": _cycles(graph), "max python function lines": max((
                n.end_lineno - n.lineno + 1 for t in python.values() for n in ast.walk(ast.parse(t))
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))), default=0)}
    if python and not bad and (hidden := unread_imports(files)):
        out.pop("python import cycles")
        why["python import cycles"] = f"imports whose target the text does not name: {[f'{p} {h[0]}' for p, h in hidden.items()][:10]}"
    if other:
        partly = f"it is read in Python only and the tree has source it does not read: {[f'{p} ({lang})' for p, lang in other.items()][:10]}"
        return out, {**why, **dict.fromkeys(("max function lines", "import cycles", "unparsable files"), partly)}
    out["unparsable files"] = len(bad)
    if not bad:
        out["max function lines"] = out["max python function lines"]
        out |= {"import cycles": out["python import cycles"]} if "python import cycles" in out else {}
    return out, why | {k: why[f"python {k}" if k == "import cycles" else "max python function lines"] for k in ("import cycles", "max function lines") if k not in out}


def static_metrics(files: Mapping[str, str]) -> dict[str, int]:
    """What the controller measures itself from the tree (:func:`tree_counts`); a metric without a value is not in it."""
    return tree_counts(files)[0]


def tree_sizes(host: Any, tree: str) -> dict[str, int]:
    """Count and bytes of the files of a tree, from Git's own object sizes (every file, whatever its language)."""
    sizes = [int(r[3]) for r in tree_entries(host, tree) if r[1] == "blob"]
    return {"files": len(sizes), "source size": sum(sizes), "largest file size": max(sizes)} if sizes else {}


def _cycles(graph: Mapping[str, set[str]]) -> int:
    """Number of strongly connected groups of two or more modules (Tarjan, iterative)."""
    edges = {m: [d for d in deps if d in graph and d != m] for m, deps in graph.items()}
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    on: set[str] = set()
    found = 0
    for root in sorted(graph):
        if root in index:
            continue
        work = [(root, iter(edges[root]))]
        index[root] = low[root] = len(index)
        stack.append(root)
        on.add(root)
        while work:
            m, it = work[-1]
            nxt = next(it, None)
            if nxt is None:
                work.pop()
                if work:
                    low[work[-1][0]] = min(low[work[-1][0]], low[m])
                if low[m] == index[m]:
                    group = []
                    while not group or group[-1] != m:
                        group.append(stack.pop())
                        on.discard(group[-1])
                    found += len(group) > 1
            elif nxt not in index:
                index[nxt] = low[nxt] = len(index)
                stack.append(nxt)
                on.add(nxt)
                work.append((nxt, iter(edges[nxt])))
            elif nxt in on:
                low[m] = min(low[m], index[nxt])
    return found


def _hidden_by(now: Mapping[str, Any], base: Mapping[str, Any] | None) -> list[str]:
    """What this change itself keeps the check of a rule from seeing (CR-0078 clause 5): each place it cannot read that the target branch does not
    have, and, where the target branch could be decided and the change cannot, the reason."""
    left, new = Counter(_LINE.sub("", b) for b in (base or {}).get("blind") or ()), []
    for b in now.get("blind") or ():
        if left[k := _LINE.sub("", b)] > 0:
            left[k] -= 1
        else:
            new.append(b)
    return new or (list(now["evidence"]) if now["verdict"] == "UNVERIFIABLE" and (base or {}).get("verdict") in ("PASS", "FAIL") else [])


class GateControl:
    def __init__(self, cp: Any):
        self.cp = cp
        self.composed: dict[str, dict[str, Any]] = {}              # project -> {host, executor, publisher, environment}
        self._mine: set[str] = set()

    def attach(self, project_id: str, **ports: Any) -> None:
        self.composed[project_id] = ports

    # ------------------------------------------------------------------------------------------- rules in force
    def register_rule_spec(self, project_id: str, ref: str, kind: str, spec: Mapping[str, Any], *,
                           actor: Mapping[str, str]) -> dict[str, Any]:
        if actor.get("kind") != "human" or not set(self.cp.directory.human_roles(actor.get("id"))) & {"owner", "reviewer"}:
            raise PolicyDenied("only the owner or a reviewer records an architecture rule spec")
        if not isinstance(ref, str) or not ref or ref.startswith("json:"):
            raise ValidationError("a rule spec needs a name")
        if (E := rule_spec_problems(kind, spec)):
            raise ValidationError(f"rule spec refused: {E[:3]}")
        rid = derived("art", RULE_SPEC, project_id, ref)
        with self.cp.store.read() as u:
            prior = u.projections.get(f"record:{RULE_SPEC}", rid)
        v = prior.version if prior else 0
        data = {"project_id": project_id, "ref": ref, "kind": kind, "spec": thaw(dict(spec)), "recorded_by": dict(actor)}
        self.cp.engine.put_record(RULE_SPEC, rid, data, project_id=project_id, actor=dict(actor),
                                  idempotency_key=f"rule-spec:{v + 1}:{record_digest(data)}", expected_version=v)
        return data

    def rules(self, view: Any, project_id: str) -> tuple[list[dict], dict[str, dict], list[str]]:
        """(accepted ADRs, {ref: spec}, problems) in force for the project."""
        adrs, specs, problems = [], {}, []
        for p in view.projections(f"record:{ADR}"):
            if p.data.get("project_id") != project_id:
                continue
            acc = view.projection(f"record:{ADR_ACCEPTANCE}", acceptance_id(p.entity_id))
            if acc is None or acc.data.get("adr_digest") != content_digest(p.data) or adr_refusal(view, p) is not None:
                continue
            a = {**thaw(p.data), "id": p.entity_id, "status": "ACCEPTED"}
            a.setdefault("version", p.version)
            adrs.append(a)
            for c in a.get("checks") or []:
                ref = str(c.get("ref"))
                if ref.startswith("json:"):
                    spec, why = inline_rule(ref)
                    if spec is None:
                        problems.append(f"{a['id']}: the inline rule is not usable JSON ({why})")
                    else:
                        specs[ref] = spec
                    continue
                r = view.projection(f"record:{RULE_SPEC}", derived("art", RULE_SPEC, project_id, ref))
                if r is not None and r.data.get("project_id") == project_id and r.data.get("ref") == ref \
                        and r.data.get("kind") == c.get("kind"):
                    specs[ref] = thaw(r.data)["spec"]
        return sorted(adrs, key=lambda a: a["id"]), specs, problems

    def targets(self, view: Any, project_id: str) -> list[dict[str, Any]]:
        from asmh.verify.api import test_plan
        out = []
        for n in test_plan.nfrs_of(view, project_id):
            p = view.projection("requirement", n["id"])
            out.append({"id": n["id"], "version": p.data.get("version", 1), "characteristic": n.get("characteristic"),
                        "metric": n.get("metric"), "operator": n.get("comparator"), "value": n.get("target"),
                        "unit": n.get("unit"), "check": {"kind": "METRIC", "ref": str(n.get("metric") or "")}})
        return out

    def suites(self, view: Any, project_id: str) -> dict[str, str]:
        adrs, specs, _ = self.rules(view, project_id)
        return {ARCH_SUITE: record_digest({"adrs": [[a["id"], a["version"], a.get("checks") or []] for a in adrs],
                                           "specs": specs}),
                QUALITY_SUITE: record_digest({"targets": (ts := self.targets(view, project_id)), "obligations": [
                    [o["id"], o.get("tier"), sorted(o.get("criteria") or ()), sorted(o.get("interfaces") or ())]
                    for o in self._design(view, project_id).get("test_obligations") or ()
                    if set(o.get("criteria") or ()) & set().union(*(self._criteria(view, t["id"]) for t in ts))] if ts else []}),
                TRACE_SUITE: self.cp.phase2.trace.baseline_digest(view, project_id)}

    # ------------------------------------------------------------------------------------------- evidence
    def publish(self, project_id: str, *, scope: str, commit: str, tree: str, outcome: str, suite: Mapping[str, str],
                details: str, gate_item: Mapping[str, str] | None = None, extra: Mapping[str, Any] | None = None
                ) -> str | None:
        """Sign and store one controller record; the same facts already held (and not revoked) are not signed again. With the verification
        controller's service nothing on this plane signs, and the service signs what it ran itself only: the finding is kept as this plane's own
        unsigned statement, so that it is made once. It is no gate evidence, and None is returned."""
        ports = self.composed.get(project_id) or {}
        pub = ports.get("publisher")
        if pub is None or not (env := ports["environment"].current_digest()):
            return None                                              # no verification environment pinned yet
        if (held := self.recorded(project_id, scope=scope, commit=commit, tree=tree, outcome=outcome, suite=suite, details=details,
                                  gate_item=gate_item)) is not None:
            return held
        subject, logs = self._subject(commit, tree, gate_item), bytes_digest(details.encode())
        if not self.signs(project_id):
            body = {"scope": scope, "subject": subject, "result": {"outcome": outcome, "logs_digest": logs}, "test_suite": dict(suite),
                    "environment_digest": env, "policy_bundle": dict(pub.bundle_in_force()), "signed": False}
            rid = derived("art", STATEMENT, project_id, record_digest(body))
            self.cp.engine.put_record(STATEMENT, rid, {"id": rid, "project_id": project_id, **body, "details": details[:2000]}, project_id=project_id,
                                      actor=VERIFIER, idempotency_key=f"gate-statement:{rid}", expected_version=0)
            return None
        rec = {"id": new_id("evd"), "version": 1, "project_id": project_id, "data_class": "EVIDENCE_AUDIT",
               "created_at": pub.clock(), "created_by": dict(VERIFIER), "scope": scope, "subject": subject,
               "test_suite": {"tier": 2, "suite_id": suite["suite_id"], "digest": suite["digest"]},
               "environment_digest": env, "policy_bundle": pub.bundle_in_force(),
               "verifier": {"kind": "service", "identity": VERIFIER["id"], "version": pub.verifier_version},
               "execution_profile": "static", "level": 1,
               "result": {"outcome": outcome, "details": details[:2000], "logs_digest": logs, "gaps": []},
               "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}, **dict(extra or {})}
        return pub.store.append_evidence(pub.producer.produce(rec))

    @staticmethod
    def _subject(commit: str, tree: str, gate_item: Mapping[str, str] | None) -> dict[str, Any]:
        return {"source_commit": commit, "artifact_digests": [tree_digest(tree)], **({"gate_item": dict(gate_item)} if gate_item else {})}

    def signs(self, project_id: str) -> bool:
        """Whether this plane has a signer of evidence of its own; not with the verification controller's service."""
        return getattr((self.composed.get(project_id) or {}).get("publisher"), "producer", None) is not None

    def _rows(self, project_id: str, pub: Any, scope: str, subject: Mapping[str, Any]) -> list[Mapping[str, Any]]:
        """The records in `scope` about `subject` that count here: signed evidence that was not revoked, or this plane's own statements."""
        if self.signs(project_id):
            revoked = pub.store.revoked_ids()
            return [r for r in pub.store.by_subject({"scope": scope, "subject": subject}) if r["id"] not in revoked]
        with self.cp.store.read() as u:
            return [d for p in u.projections.list(f"record:{STATEMENT}") if (d := thaw(p.data))["project_id"] == project_id and d["scope"] == scope
                    and d["subject"].get("gate_item") == subject.get("gate_item")]

    def recorded(self, project_id: str, *, scope: str, commit: str, tree: str, outcome: str, suite: Mapping[str, str], details: str,
                 gate_item: Mapping[str, str] | None = None) -> str | None:
        """The id of the record that says exactly this under the environment and policy bundle in force, unless it was revoked."""
        ports = self.composed.get(project_id) or {}
        if (pub := ports.get("publisher")) is None:
            return None
        subject, logs, env = self._subject(commit, tree, gate_item), bytes_digest(details.encode()), ports["environment"].current_digest()
        for r in self._rows(project_id, pub, scope, subject):
            if (r["subject"] == subject and r["result"]["outcome"] == outcome
                    and r["result"]["logs_digest"] == logs and r["test_suite"]["digest"] == suite["digest"]
                    and r["environment_digest"] == env and r["policy_bundle"] == pub.bundle_in_force()):
                return r["id"]
        return None

    # ------------------------------------------------------------------------------------------- checks of one tree
    def check(self, project_id: str, mr: Any, files: Mapping[str, str], root: Any) -> list[dict]:
        self._service(project_id)                                     # also after a restart: the effects and expiry of a waiver need it
        tree, commit = mr.integration.record["tree"], mr.requested_commit
        with self.cp.store.read() as u:
            view = ReadView(u)
            adrs, specs, problems = self.rules(view, project_id)
            targets, suites = self.targets(view, project_id), self.suites(view, project_id)
        have = {i["item"] for i in self.held(project_id, commit, tree, suites)}
        out = []
        checks, gaps = compile_adr_checks(adrs, specs)
        known = self._broken_record(project_id, mr, suites[ARCH_SUITE])
        if not {"ARC-1", "ARC-3"} <= have or checks and known is None:
            results = self._results(project_id, checks, tree, files, root)
            if checks and known is None:
                self._record_broken(project_id, mr, suites[ARCH_SUITE], checks, results)
        if not {"ARC-1", "ARC-3"} <= have:
            items = adr_check_items(results, sorted({*problems, *gaps, *adr_suite_problems(adrs, checks)}))
            for item, r in items.items():
                self.publish(project_id, scope="GATE_ITEM", gate_item={"gate": "ARCHITECTURE", "item": item}, commit=commit,
                             tree=tree, outcome=r["verdict"], suite={"suite_id": ARCH_SUITE, "digest": suites[ARCH_SUITE]},
                             details="; ".join(r["evidence"] + [e for x in results for e in x["evidence"]]))
                out.append({"action": "GATE_EVIDENCE", "merge_request": mr.id, "item": item, "result": r["verdict"]})
        if "QLT-1" not in have or not self._judged(project_id, mr, suites[QUALITY_SUITE]):
            targets, host = self.dated(targets, mr.task), self.composed[project_id]["host"]
            runs = self.cp.phase2.trace.runs_of(project_id, {"tree": tree, "merge_request": mr.id}, host)
            q = quality_gate(targets, self.measure(project_id, targets, files, tree, host, runs))
            verdict = q["verdict"] if any(r["verdict"] == "FAIL" for r in q["rows"]) or q["verdict"] == "PASS" else "UNVERIFIABLE"
            listing = self._listing(project_id, mr, commit, tree, suites[QUALITY_SUITE], verdict, q["rows"])
            self.publish(project_id, scope="GATE_ITEM", gate_item={"gate": "QUALITY", "item": "QLT-1"}, commit=commit,
                         tree=tree, outcome=verdict, suite={"suite_id": QUALITY_SUITE, "digest": suites[QUALITY_SUITE]},
                         details=f"{len(q['rows'])} targets in {EVALUATION} {listing}: " + (
                             "; ".join(f"{r['target']} {r['verdict']}" for r in q["rows"]) or "; ".join(q["failures"])))
            out.append({"action": "GATE_EVIDENCE", "merge_request": mr.id, "item": "QLT-1", "result": verdict})
        if out:
            out += self.evaluate(project_id, mr.id)
        return out

    def _results(self, project_id: str, checks: Sequence[Any], tree: str, files: Mapping[str, str], root: Any) -> list[dict[str, Any]]:
        files = {**files, **{f"{p}/(elsewhere)": "not in this tree" for p in outside(self.composed[project_id]["host"], tree, files)}}
        comp, (metrics, why), runner = self.cp._compilation(project_id), tree_counts(files), self._runner(project_id, root)
        return [self._result(c, files=files, compilation=comp, runner=runner, metrics=metrics, unmeasured=why) for c in checks]

    # ------------------------------------------------------------------------------------------- broken rules (CR-0078)
    @staticmethod
    def _broken_id(project_id: str, mr: Any, suite: str) -> str:
        r = mr.integration.record
        return derived("art", BROKEN, project_id, mr.requested_commit, r["tree"], str(r.get("target_revision")), suite)

    def _broken_record(self, project_id: str, mr: Any, suite: str) -> Any:
        with self.cp.store.read() as u:
            return u.projections.get(f"record:{BROKEN}", self._broken_id(project_id, mr, suite))

    def _record_broken(self, project_id: str, mr: Any, suite: str, checks: Sequence[Any], results: Sequence[Mapping[str, Any]]) -> None:
        """What of the accepted architecture rules this change breaks: the evidence of every FAIL that the target branch does not show without the
        change, and what this change keeps the rule from seeing. The checks concerned run once more on the target's own tree; one that cannot be
        decided there hides nothing (a FAIL's evidence stays the change's). An operation the contract lacks is left out while a task that is not
        merged yet still builds it."""
        failed = {r["check_id"]: r for r in results if r["verdict"] == "FAIL"}
        unsure = {r["check_id"]: r for r in results if r["verdict"] == "UNVERIFIABLE" or r.get("blind")}
        host, target, base = self.composed[project_id]["host"], str(mr.integration.record.get("target_revision") or ""), {}
        if (failed or unsure) and target:
            tree = host.tree_of(target)
            with workdirs.held("p2") as d:
                base = {r["check_id"]: r for r in self._results(project_id, [c for c in checks if c.check_id in failed or c.check_id in unsure], tree,
                                                                self.cp.phase2.files(host, tree), host.export_tree(tree, Path(d) / "tree"))}
        before = {k: {_EXIT.sub("", e) for e in (failed[k] if r["kind"] == "FITNESS_FUNCTION" else r)["evidence"]} if r["verdict"] == "FAIL" else set()
                  for k, r in base.items() if k in failed}                 # a limit that was missed already is one violation, whatever is measured now
        with self.cp.store.read() as u:
            view = ReadView(u)
            have, later = self._delivered(view, project_id, mr.task), set()
            for i in (comp := self._design(view, project_id)).get("interfaces") or ():
                served = {c for o in comp.get("test_obligations") or () if i["id"] in (o.get("interfaces") or ()) for c in o.get("criteria") or ()}
                later |= {i["id"]} if served - have else set()
        broken = [{"check_id": k, "adr": dict(r["adr"]), "kind": r["kind"], "evidence": new} for k, r in sorted(failed.items()) if (
            new := [e for e in r["evidence"] if _EXIT.sub("", e) not in before.get(k, ())
                    and not (r["kind"] == "CONTRACT_TEST" and e.partition(": ")[0] in later)])]
        rid, already = self._broken_id(project_id, mr, suite), sorted(set(failed) - {b["check_id"] for b in broken})
        broken += [{"check_id": k, "adr": dict(r["adr"]), "kind": r["kind"], "evidence": new[:50], "undecided": True}
                   for k, r in sorted(unsure.items()) if (new := _hidden_by(r, base.get(k)))]
        old = [r for r in failed.values() if r["check_id"] in {k for k, e in before.items() if e}]
        self.cp.engine.put_record(BROKEN, rid, {
            "project_id": project_id, "commit": mr.requested_commit, "tree": mr.integration.record["tree"], "target_revision": target, "suite": suite,
            "broken": broken, "already": already}, project_id=project_id, actor=VERIFIER,
            idempotency_key=f"architecture:{rid}", expected_version=0, then=(lambda ctx: self._plan_repair(ctx, project_id, old, mr.task)) if old else None)
        for r in old:
            busy, planned = self._repairs(project_id, r["check_id"], mr.task)
            if not busy and planned >= MAX_REWORK:
                self.cp.waits.escalate(project_id, f"architecture-rule:{r['check_id']}", (
                    f"the code has broken the accepted architecture rule {r['adr'].get('id')} ({r['check_id']}) since before the current changes, and "
                    f"{MAX_REWORK} planned repairs did not end it: {'; '.join(r['evidence'][:3])}. The owner changes the decision or the plan; GRANT "
                    "and DENY both leave the rule in force and the gate item FAIL")[:1500], details={"check_id": r["check_id"]}, hold=False)

    def _repairs(self, project_id: str, check_id: str, merging: str | None, view: Any = None) -> tuple[bool, int]:
        """(whether a planned repair of this rule may still be under way, how many were planned); ``merging``: the task whose change is judged now."""
        def of(v: Any) -> tuple[bool, int]:
            mine = [t for t in v.projections("task") if t.data.get("project_id") == project_id and any(
                isinstance(x, Mapping) and x.get("type") == RULE_REASON and x.get("id") == check_id for x in t.data.get("reason") or ())]
            building = any(t.data.get("project_id") == project_id and t.data.get("kind") in AD.BUILDS and t.state not in ENDED
                           and t.entity_id != merging for t in v.projections("task"))
            return bool(mine) and (building or any(t.state not in ENDED for t in mine)), len(mine)
        if view is not None:
            return of(view)
        with self.cp.store.read() as u:
            return of(ReadView(u))

    def _plan_repair(self, ctx: Any, project_id: str, old: Sequence[Mapping[str, Any]], merging: str | None) -> None:
        """A rule the target branch already breaks is not this change's to repair, and not only reported either: its repair is planned, once at a
        time and at most ``MAX_REWORK`` times (then the owner is told)."""
        due = [r for r in old if not (now := self._repairs(project_id, r["check_id"], merging, ctx.view))[0] and now[1] < MAX_REWORK]
        if due:
            open_planning_task(ctx, project_id, "PLANNING", reason=[
                {"type": RULE_REASON, "id": r["check_id"], "adr": dict(r["adr"]), "evidence": list(r["evidence"])[:20]} for r in due])

    def broken_rules(self, project_id: str, mr_id: str | None) -> list[Reason]:
        """CR-0078: a merge request that breaks an accepted architecture rule, or keeps its check from deciding, is the builder's to repair. A rule
        without a usable check, one the target branch leaves undecided and what it already broke refuse nothing here (the signed gate items show them)."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            mr = view.projection("record:merge_request", mr_id) if mr_id else None
            if mr is None or not mr.data.get("integration"):
                return []
            adrs, specs, _ = self.rules(view, project_id)
            if not compile_adr_checks(adrs, specs)[0]:
                return []
            r, suite = mr.data["integration"]["record"], self.suites(view, project_id)[ARCH_SUITE]
            p = view.projection(f"record:{BROKEN}", derived("art", BROKEN, project_id, mr.data["requested_commit"], r["tree"],
                                                            str(r.get("target_revision")), suite))
        if p is None:
            return [Reason("ARCHITECTURE_NOT_CHECKED", "ARC-1, ARC-3: the accepted architecture rules are not checked on this tree yet")]
        return [Reason("ARCHITECTURE_RULE_BROKEN", (
            f"{'ARC-1' if b['kind'] in ARC1_KINDS else 'ARC-3'}: this change {'keeps the check of' if b.get('undecided') else 'breaks'} {b['adr'].get('id')} "
            f"({b['check_id']}){' from deciding' if b.get('undecided') else ''}: {'; '.join(b['evidence'])}")[:1500]) for b in thaw(p.data)["broken"]]

    def refusals(self, project_id: str, tree: str, task_id: str | None = None, merge_request: str | None = None) -> list[Reason]:
        """The merge decision's port: broken architecture rules and unmet quality targets of the merge tree."""
        return [*self.broken_rules(project_id, merge_request), *self.unmet(project_id, tree, task_id, merge_request)]

    @staticmethod
    def _result(c: Any, **inputs: Any) -> dict[str, Any]:
        """One compiled check. What the rule or the candidate's files make it raise is this check's UNVERIFIABLE with the reason, recorded
        once: the same rule on the same tree raises again in every round (P2C-03). Trouble of the machine is no result of a rule."""
        try:
            return run_adr_check(c, **inputs)
        except (ExecutorUnavailable, OSError, subprocess.SubprocessError):
            raise
        except Exception as e:                    # noqa: BLE001 - named in the signed evidence, and never a pass
            return {"check_id": c.check_id, "adr": dict(c.adr), "kind": c.kind, "level": c.level, "spec_digest": c.spec_digest,
                    "verdict": "UNVERIFIABLE", "evidence": [f"{c.check_id} could not be decided: {type(e).__name__}: {str(e)[:200]}"]}

    # ------------------------------------------------------------------------------------------- quality targets
    def dated(self, targets: Sequence[Mapping[str, Any]], task_id: str) -> list[dict]:
        """Each target with ``set_at`` (the time its requirement version was first APPROVED) and, when coding of this
        change had started before that, ``late``. Both times are the event log's; a target without one is late."""
        ids = {t["id"]: int(t["version"] or 1) for t in targets}
        set_at: dict[str, str] = {}
        start = None
        for e in self.cp.store.iter_events() if targets else ():
            sub, proj = e.envelope["subject"], (e.payload or {}).get("projection") or {}
            if sub["id"] == task_id and sub["type"] == "task" and start is None and proj.get("state") in ("LEASED", "RUNNING"):
                start = str(e.envelope["ts"])
            elif sub["id"] in ids and sub["type"] == "requirement" and proj.get("state") == "APPROVED" and sub["id"] not in set_at \
                    and int((proj.get("data") or {}).get("version") or 1) == ids[sub["id"]]:
                set_at[sub["id"]] = str(e.envelope["ts"])
        out = [{**t, "set_at": set_at.get(t["id"])} for t in targets]
        for t in out:
            if why := set_before_coding([t], start):
                t["late"] = why[0]
        return out

    @staticmethod
    def _design(view: Any, project_id: str) -> dict[str, Any]:
        return compilation_of(current_design_record(view, project_id))[0] or {}

    @staticmethod
    def _criteria(view: Any, requirement: str) -> set[str]:
        return {str(c if isinstance(c, str) else c.get("id")) for c in thaw(view.projection("requirement", requirement).data).get("criteria") or []}

    def _scope(self, view: Any, project_id: str, target: str) -> dict[str, Any]:
        """What a target measured in a run covers under the CURRENT design: {obligations: [ids], bare: [criteria], criteria}. The
        obligations are those of its criteria whose route the controller observes; one that only the candidate's own process reports (an
        in-process unit test) shows nothing of the product's time or memory and is no part of it, and one without any route counts, so
        that it is missed. ``bare``: criteria with no such obligation. ``criteria``: every criterion these obligations serve, as an
        obligation runs only once all of them are built."""
        comp, own, texts = self._design(view, project_id), self._criteria(view, target), criteria_texts(view, project_id)
        obls = []
        for o in comp.get("test_obligations") or []:
            if set(o.get("criteria") or ()) & own:
                route, _ = obligation_route(o, comp, criteria_texts=texts, phase=self.cp.deployed_phase)
                if route is None or CAPABILITIES[route]["channel"] == "CONTROLLER_OBSERVED":
                    obls.append(o)
        served = {c for o in obls for c in o["criteria"]}
        return {"obligations": sorted(o["id"] for o in obls), "bare": sorted(own - served), "criteria": own | served}

    @staticmethod
    def _delivered(view: Any, project_id: str, task_id: str | None) -> set[str]:
        """The criteria of the tasks the product holds once ``task_id`` merges: those of the MERGED merge requests and its own."""
        tasks = {str(p.data["task"]) for p in view.projections("record:merge_request")
                 if p.data.get("project_id") == project_id and p.data.get("status") == "MERGED"} | ({task_id} if task_id else set())
        return {c for i in tasks if (t := view.projection("task", i)) is not None for c in t.data.get("acceptance_criteria_refs") or ()}

    def measure(self, project_id: str, targets: Sequence[Mapping[str, Any]], files: Mapping[str, str], tree: str, host: Any,
                runs: Sequence[Mapping[str, Any]]) -> dict[str, dict]:
        """{target id: {value, by, ref, why}} the controller measured, or {why, ref?} when it could not. ``runs``: the controller's
        verifications of exactly this tree, oldest first, each {attempt, outcome, tests}. A target of a run needs, in the LATEST one,
        for every criterion an obligation the controller observes and for every such obligation a PASS with the observation; what is
        missing is named, and ``ref`` names only what ran. Every run that observed all of it counts: the worst value stands."""
        (counts, why), out = tree_counts(files), {}
        metrics = {**counts, **tree_sizes(host, tree)}
        if away := outside(host, tree, files):
            metrics, why = {}, dict.fromkeys((*MEASURED, *SIZES), f"the tree only points at a part of the product: {away[:10]}")
        with self.cp.store.read() as u:
            view = ReadView(u)
            kinds = {t["id"]: measures(thaw(view.projection("requirement", t["id"]).data)) for t in targets}
            scopes = {t: self._scope(view, project_id, t) for t, how in kinds.items() if how not in (None, "TREE")}
        for t in targets:
            how = kinds[t["id"]]
            if how is None:
                out[t["id"]] = {"why": NOTHING_MEASURES}
            elif how == "TREE":
                value = of_tree(t["metric"], t["unit"], metrics)
                out[t["id"]] = {"why": why.get(str(t["metric"]).strip().lower(), "the tree has nothing this metric counts")} if value is None else {
                    "value": value, "by": VERIFIER["id"], "ref": f"tree {tree}"}
            else:
                out[t["id"]] = self._of_runs(t, scopes[t["id"]], runs)
        return out

    @staticmethod
    def _of_runs(t: Mapping[str, Any], scope: Mapping[str, Any], runs: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        if not runs or runs[-1]["outcome"] not in ("PASS", "UNVERIFIABLE"):
            return {"why": "the verifier has no completed run of this tree" if not runs else f"the last run of this tree ended {runs[-1]['outcome']}"}

        def read(run: Mapping[str, Any]) -> tuple[list[str], list[str], float | None, str]:
            missing = [f"criterion {c} has no obligation the verifier observes" for c in scope["bare"]]
            ran, seen = [], []
            for o in scope["obligations"]:
                rows = run["tests"].get(o) or ()
                if not rows:
                    missing.append(f"obligation {o} has no run on this tree")
                    continue
                ran.append(o)
                if bad := sorted({str(x.get("outcome")) for x in rows} - {"PASS"}):
                    missing.append(f"obligation {o} ended {', '.join(bad)}")
                elif (got := of_run(t["metric"], t["operator"], t["unit"], [x.get("behaviour") for x in rows]))[0] is None:
                    missing.append(f"obligation {o}: {got[1]}")
                seen += [x.get("behaviour") for x in rows]
            value, why = (None, "") if missing or not seen else of_run(t["metric"], t["operator"], t["unit"], seen)
            return missing or ([] if value is not None else [why or "nothing was observed"]), ran, value, why
        missing, ran, value, why = read(runs[-1])
        ref = f"attempt {runs[-1]['attempt']} obligations {ran}"
        if missing:
            return {"why": "not measured, as a value of a part is none: " + "; ".join(missing), **({"ref": ref} if ran else {})}
        whole = [(value, why, ref)] + [(v, w, f"attempt {r['attempt']} obligations {o}") for r in runs[:-1] for m, o, v, w in [read(r)] if not m]
        value, why, ref = (max if t["operator"] in ("<", "<=") else min)(whole, key=lambda x: x[0])
        return {"value": value, "by": VERIFIER["id"], "ref": ref, "why": why + (f", the worst of {len(whole)} runs" if len(whole) > 1 else "")}

    def with_targets(self, project_id: str, task_id: str, job: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
        """The merge-tree verification job of a task, with the obligations of every target whose criteria are all in the product once
        this task merges: their tests run on the merge tree too and are expected there like the task's own (a FAIL refuses the merge,
        an undecided one is verified again)."""
        if not job:
            return job
        with self.cp.store.read() as u:
            view = ReadView(u)
            have, extra = self._delivered(view, project_id, task_id), {}
            comp = self._design(view, project_id)
            by_id = {o["id"]: o for o in comp.get("test_obligations") or []}
            for t in self.targets(view, project_id):
                if measured_by(view, project_id, thaw(view.projection("requirement", t["id"]).data)) in (None, "TREE"):
                    continue
                s = self._scope(view, project_id, t["id"])
                if not s["bare"] and s["criteria"] <= have:
                    extra.update({o: tuple(by_id[o]["criteria"]) for o in s["obligations"]})
            for o in {e["id"] for e in job.get("expected") or ()} & set(extra):
                del extra[o]
            versions = {p.entity_id: int(p.data.get("version", 1)) for p in view.projections("requirement")
                        if set(p.data.get("criteria") or ()) & {c for cs in extra.values() for c in cs} and p.state == "APPROVED"}
        if not extra:
            return job
        more = [e for e in expected_obligations(comp, {c for cs in extra.values() for c in cs}) if e["id"] in extra]
        return {**job, "plan": replace(job["plan"], target_obligations=tuple(sorted(extra.items()))),
                "expected": [*(job.get("expected") or ()), *more],
                "requirement_versions": {**versions, **job["requirement_versions"]},
                "obligation_criteria": {**(job.get("obligation_criteria") or {}), **{o: list(cs) for o, cs in extra.items()}}}

    def system_targets(self, project_id: str, repo: Any, commit: str, attempt: str, run: Any) -> tuple[str, list[str], list[dict], list[dict]]:
        """QLT-1 over the release scope: (worst outcome, problems, failures, rows) of every approved target on the integrated candidate,
        from the system run that verified it. (When a target was set is judged at the merges, on the change that was coded then.)"""
        host = GitHost(Path(repo))
        with self.cp.store.read() as u:
            targets = self.targets(ReadView(u), project_id)
        if not targets:
            return "PASS", [], [], []
        tree = host._git("rev-parse", f"{commit}^{{tree}}").stdout.strip()
        rows = quality_gate(targets, self.measure(project_id, targets, self.cp.phase2.files(host, tree), tree, host, [
            {"attempt": attempt, "outcome": run.outcome, "tests": attempt_tests(run)}]))["rows"]
        missed = [r for r in rows if r["verdict"] == "FAIL"]
        return ("FAIL" if missed else "PASS" if all(r["verdict"] == "PASS" for r in rows) else "UNVERIFIABLE",
                [f"QLT-1: target {r['target']} is {r['verdict']}: {r['why']}"[:600] for r in rows if r["verdict"] != "PASS"],
                [{"obligation_id": f"QLT-1-{r['target']}", "failure_class": "TEST_FAILED"} for r in missed], rows)

    def binds(self, view: Any, mr_id: str) -> dict | None:
        """What a waiver of a gate item of this merge request accepts (C04.3; FR-AD-06: the exact scope): its commit on its tested tree, the
        targets in force and the rules of both gates. A new tree, target or rule makes the waiver STALE; None (no waiver) without a tested tree."""
        p = view.projection("record:merge_request", mr_id)
        rec = ((p.data.get("integration") or {}).get("record") or {}) if p is not None else {}
        if rec.get("outcome") != "PASS" or not rec.get("tree"):
            return None
        pid = p.data["project_id"]
        suites = self.suites(view, pid)
        return {"requirement_versions": [{"id": t["id"], "version": t["version"]} for t in self.targets(view, pid)],
                "artifact_digests": [tree_digest(rec["tree"]), suites[ARCH_SUITE], suites[QUALITY_SUITE], record_digest(
                    {"merge_request": mr_id, "project_id": pid, "task": p.data["task"], "commit": p.data["requested_commit"], "tree": rec["tree"]})]}

    def unmet(self, project_id: str, tree: str, task_id: str | None = None, merge_request: str | None = None) -> list[Reason]:
        """The merge decision's port: why the targets this gate measures do not let the tree merge. A target counts once
        a protected test of its criteria is in force for the current design (that test's PASS would otherwise stand for
        the target); a target nothing measures is the capability register's gap and the QUALITY gate's. A target listed UNVERIFIABLE
        on this tree does not hold the merge of ``task_id`` while a criterion of its tests is of a task that is neither merged nor this
        one: no tree before that task's can show it, and that task may wait for this merge. The merge of that task has no such excuse.

        ``merge_request`` is judged on the evaluation over its own latest verification, and on a miss any request of the tree showed. A tree
        that has no value for a target is the builder's to change (planning, like a miss); a run that showed too little is run again (wait). A
        waiver of QLT-1 in force for exactly this merge request (GateService.waived) lifts what an evaluation listed, never a missing evaluation."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            comp, mine = self._design(view, project_id), {}
            for t in self.targets(view, project_id):
                if how := measures(thaw(view.projection("requirement", t["id"]).data)):
                    mine[t["id"]] = how
            suite = self.suites(view, project_id)[QUALITY_SUITE] if mine else None
            covered = {c for o in comp.get("test_obligations") or [] for c in o.get("criteria") or ()}
            mine = {t: how for t, how in mine.items() if self._criteria(view, t) & covered}
            have = self._delivered(view, project_id, task_id)
            later = {t for t, how in mine.items() if how != "TREE" and self._scope(view, project_id, t)["criteria"] - have}
            own = view.projection("record:merge_request", merge_request) if merge_request else None
            latest = (merge_request, ((own.data.get("integration") or {}) if own is not None else {}).get("attempt_id"))
            rows: dict[str, dict] = {}
            for p in view.projections(f"record:{EVALUATION}"):
                if (p.data.get("project_id"), p.data["tree"], p.data["suite"]) == (project_id, tree, suite):
                    mine_too = merge_request is None or (p.data["merge_request"], p.data.get("attempt")) == latest
                    for r in thaw(p.data)["targets"]:                  # several evaluations of one tree: a miss is never outvoted
                        if not mine_too and r["verdict"] != "FAIL":
                            continue
                        if r["target"] not in rows or WORSE[r["verdict"]] > WORSE[rows[r["target"]]["verdict"]]:
                            rows[r["target"]] = r
        out = []
        svc = self._service(project_id) if merge_request and rows else None
        waived = svc is not None and "QLT-1" in svc.waived(merge_request, "QUALITY")
        for t in sorted(mine):
            r = rows.get(t)
            if r is None:
                out.append(Reason("QUALITY_NOT_MEASURED", f"QLT-1: target {t} is not measured on this tree yet"))
            elif waived:
                continue
            elif r["verdict"] == "UNVERIFIABLE" and mine[t] == "TREE":
                out.append(Reason("QUALITY_TREE_NOT_MEASURABLE", f"QLT-1: target {t} cannot be measured on this tree: {r['why']}. Change the tree so "
                                                                 "that it can, or let the owner decide on the target"))
            elif r["verdict"] == "FAIL" or r["verdict"] != "PASS" and t not in later:
                out.append(Reason("QUALITY_TARGET_MISSED" if r["verdict"] == "FAIL" else "QUALITY_NOT_MEASURED",
                                  f"QLT-1: target {t} is {r['verdict']}: {r['why']}"))
        return out

    def _judged(self, project_id: str, mr: Any, suite: str) -> bool:
        """Whether the targets were evaluated on this tree for this merge request over its latest verification. An evaluation for another
        request of the same commit and tree does not count: a target is shown by the run of a request (C13.19: verified by an
        obligation with a metric), and each has its own. (An ADR check has no run: its evidence of the commit, tree and rules is every request's.)"""
        with self.cp.store.read() as u:
            seen = {p.data.get("attempt") for p in ReadView(u).projections(f"record:{EVALUATION}") if (p.data.get("project_id"), p.data.get(
                "merge_request"), p.data.get("tree"), p.data.get("suite")) == (project_id, mr.id, mr.integration.record["tree"], suite)}
        return mr.integration.attempt_id in seen

    def _listing(self, project_id: str, mr: Any, commit: str, tree: str, suite: str, verdict: str, rows: list) -> str:
        """The evaluation as a record (every target, whole); returns "<record id> <digest>"."""
        body = {"project_id": project_id, "merge_request": mr.id, "attempt": mr.integration.attempt_id, "commit": commit, "tree": tree,
                "suite": suite, "verdict": verdict, "targets": rows}
        dg = record_digest(body)
        rid = derived("art", EVALUATION, project_id, dg)
        with self.cp.store.read() as u:
            known = u.projections.get(f"record:{EVALUATION}", rid) is not None
        if not known:
            self.cp.engine.put_record(EVALUATION, rid, {**body, "digest": dg}, project_id=project_id, actor=VERIFIER,
                                      idempotency_key=f"quality:{rid}", expected_version=0)
        return f"{rid} {dg}"

    def held(self, project_id: str, commit: str, tree: str, suites: Mapping[str, str]) -> list[dict]:
        """Gate items of exactly this commit, tree and rule set that are already decided here."""
        ports = self.composed.get(project_id) or {}
        pub = ports.get("publisher")
        if pub is None:
            return []
        out = []
        env, bundle = ports["environment"].current_digest(), pub.bundle_in_force()
        for gate, item in (("ARCHITECTURE", "ARC-1"), ("ARCHITECTURE", "ARC-3"), ("QUALITY", "QLT-1")):
            for r in self._rows(project_id, pub, "GATE_ITEM", {"gate_item": {"gate": gate, "item": item}}):
                if (r["subject"]["source_commit"] == commit
                        and r["subject"]["artifact_digests"] == [tree_digest(tree)] and r["environment_digest"] == env
                        and r["policy_bundle"] == bundle
                        and suites.get(r["test_suite"]["suite_id"]) == r["test_suite"]["digest"]):
                    out.append({"gate": gate, "item": item})
                    break
        return out

    def _runner(self, project_id: str, root: Any) -> Any:
        build = getattr((self.composed.get(project_id) or {}).get("executor"), "build", None)
        if not callable(build):
            return None

        def run(argv: Any, _spec: Mapping[str, Any]) -> dict[str, Any]:
            start = time.monotonic()
            r = build(root, list(argv), COMMAND_TIMEOUT_S)
            return {"exit_code": None if r.timed_out else r.exit_code,
                    "metrics": {"duration_ms": round((time.monotonic() - start) * 1000, 1)}}
        return run

    # ------------------------------------------------------------------------------------------- gate evaluation
    def inputs(self, project_id: str, mr_id: str) -> GateInputs:
        from asmh.thread.api import CurrentVersions
        with self.cp.store.read() as u:
            view = ReadView(u)
            p = view.projection("record:merge_request", mr_id)
            if p is None or p.data.get("project_id") != project_id or not p.data.get("integration"):
                raise ValidationError(f"{mr_id} is not a merge request of the project with a tested tree")
            risk = view.projection("project", project_id).data.get("risk_class") or "HIGH"
            tree, commit, suites = p.data["integration"]["record"]["tree"], p.data["requested_commit"], self.suites(view, project_id)
        ports = self.composed[project_id]
        cur = CurrentVersions(source_commit=commit, artifact_digests=frozenset({tree_digest(tree)}), suites=suites,
                              environment_digest=ports["environment"].current_digest(),
                              policy_bundle_digest=ports["publisher"].bundle_in_force()["digest"])
        return GateInputs("CANDIDATE", ApplicabilityContext(risk, frozenset({"CODE"})), cur,
                          required_artifacts=(tree_digest(tree),))

    def _service(self, project_id: str) -> Any:
        """The project's one gate service, composed here when nobody did (None: this plane signs no evidence)."""
        ports = self.composed.get(project_id)
        if ports is None or ports.get("publisher") is None:
            return None
        if project_id not in self.cp._gates:
            self.cp.gates(project_id, inputs=lambda sid: self.inputs(project_id, sid), evidence_store=ports["publisher"].store)
            self._mine.add(project_id)
        return self.cp._gates[project_id]

    def evaluate(self, project_id: str, mr_id: str) -> list[dict]:
        """Record the three gates for the merge request through the project's one gate service. A gate service somebody
        else composed keeps its own subjects: the signed evidence is there for it, nothing is recorded here."""
        svc, out = self._service(project_id), []
        if svc is None or project_id not in self._mine:
            return []
        for g in GATES:
            ev, _ = svc.record(mr_id, g)
            out.append({"action": "GATE", "merge_request": mr_id, "gate": g, "result": ev.state})
        return out


__all__ = ["ARCH_SUITE", "GATES", "GateControl", "MEASURED", "MERGE_REQUEST", "QUALITY_SUITE", "RULE_SPEC", "TRACE_SUITE", "outside",
           "static_metrics", "tree_digest"]
