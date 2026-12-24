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
  target's own criteria ran against the exact merge tree: response time, memory of the product's sandbox, throughput. A target nothing can measure in phase 2 is listed as UNVERIFIABLE with that reason: it is no pass, and
  as QLT-1 is mandatory it holds the QUALITY gate until the target changes or the owner waives the item. A target set after
  coding of this change started FAILS (FR-AC-03 "before coding"). The merge decision reads the same rows (`unmet`): a tree
  whose measured target is missed does not merge. Every target is a row of the signed evidence's evaluation
  record (record:quality_evaluation, never shortened), which the evidence names by digest.
"""
from __future__ import annotations

import ast
import json
import time
from typing import Any, Mapping, Sequence

from asmh.arch.api import (compile_adr_checks, adr_check_items, import_graph, quality_gate, rule_spec_problems,
                           run_adr_check, adr_suite_problems, set_before_coding)
from asmh.core.api import PolicyDenied, ReadView, ValidationError, bytes_digest, new_id, record_digest, thaw
from asmh.gates.api import ApplicabilityContext, GateInputs
from asmh.sched.design_stage import ADR, ADR_ACCEPTANCE, acceptance_id, content_digest
from asmh.sched.phase2_constraints import VERIFIER, derived
from asmh.verify.api import MEASURED, SIZES, Reason, measures, of_run, of_tree

RULE_SPEC, EVALUATION = "architecture_rule_spec", "quality_evaluation"
ARCH_SUITE, QUALITY_SUITE, TRACE_SUITE = "asmh-architecture-checks", "asmh-quality-targets", "asmh-trace-validation"
GATES = ("REQUIREMENTS", "ARCHITECTURE", "QUALITY")
COMMAND_TIMEOUT_S = 600
NOTHING_MEASURES = ("nothing in phase 2 measures this metric (measured are, over the tests of its criteria, a bound on the response time or "
                    "memory from above and on the throughput from below, and per tree: " + ", ".join((*MEASURED, *SIZES)) + ")")


def tree_digest(tree: str) -> str:
    return record_digest({"git_tree": tree})


def static_metrics(files: Mapping[str, str]) -> dict[str, int]:
    """What the controller measures itself from the tree. No Python file: nothing is measured."""
    py = {p: t for p, t in files.items() if p.endswith(".py")}
    if not py:
        return {}
    graph, bad = import_graph(py)
    longest = 0
    for p, t in py.items():
        if p not in bad:
            longest = max([longest, *(n.end_lineno - n.lineno + 1 for n in ast.walk(ast.parse(t))
                                      if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))])
    out = {"python modules": len(py), "python lines": sum(len(t.splitlines()) for t in py.values()),
           "max module lines": max(len(t.splitlines()) for t in py.values()), "unparsable files": len(bad)}
    return out if bad else out | {"max function lines": longest, "import cycles": _cycles(graph)}


def tree_sizes(host: Any, tree: str) -> dict[str, int]:
    """Count and bytes of the files of a tree, from Git's own object sizes (every file, whatever its language)."""
    rows = [r.split("\t", 1)[0].split() for r in host._git("ls-tree", "-r", "-l", "-z", tree).stdout.split("\0") if r]
    sizes = [int(r[3]) for r in rows if r[1] == "blob"]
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
            if acc is None or acc.data.get("adr_digest") != content_digest(p.data):
                continue
            a = {**thaw(p.data), "id": p.entity_id, "status": "ACCEPTED"}
            a.setdefault("version", p.version)
            adrs.append(a)
            for c in a.get("checks") or []:
                ref = str(c.get("ref"))
                if ref.startswith("json:"):
                    try:
                        specs[ref] = json.loads(ref[5:])
                        if not isinstance(specs[ref], dict):
                            raise ValueError("not an object")
                    except ValueError as e:
                        specs.pop(ref, None)
                        problems.append(f"{a['id']}: the inline rule is not JSON ({e})")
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
                QUALITY_SUITE: record_digest({"targets": self.targets(view, project_id)}),
                TRACE_SUITE: self.cp.phase2.trace.baseline_digest(view, project_id)}

    # ------------------------------------------------------------------------------------------- evidence
    def publish(self, project_id: str, *, scope: str, commit: str, tree: str, outcome: str, suite: Mapping[str, str],
                details: str, gate_item: Mapping[str, str] | None = None, extra: Mapping[str, Any] | None = None
                ) -> str | None:
        """Sign and store one controller record; the same facts already held (and not revoked) are not signed again."""
        ports = self.composed.get(project_id) or {}
        pub = ports.get("publisher")
        if pub is None:
            return None
        subject = {"source_commit": commit, "artifact_digests": [tree_digest(tree)],
                   **({"gate_item": dict(gate_item)} if gate_item else {})}
        env, logs, revoked = ports["environment"].current_digest(), bytes_digest(details.encode()), pub.store.revoked_ids()
        if not env:
            return None                                              # no verification environment pinned yet
        for r in pub.store.by_subject({"scope": scope, "subject": subject}):
            if (r["id"] not in revoked and r["subject"] == subject and r["result"]["outcome"] == outcome
                    and r["result"]["logs_digest"] == logs and r["test_suite"]["digest"] == suite["digest"]
                    and r["environment_digest"] == env and r["policy_bundle"] == pub.bundle_in_force()):
                return r["id"]
        rec = {"id": new_id("evd"), "version": 1, "project_id": project_id, "data_class": "EVIDENCE_AUDIT",
               "created_at": pub.clock(), "created_by": dict(VERIFIER), "scope": scope, "subject": subject,
               "test_suite": {"tier": 2, "suite_id": suite["suite_id"], "digest": suite["digest"]},
               "environment_digest": env, "policy_bundle": pub.bundle_in_force(),
               "verifier": {"kind": "service", "identity": VERIFIER["id"], "version": pub.verifier_version},
               "execution_profile": "static", "level": 1,
               "result": {"outcome": outcome, "details": details[:2000], "logs_digest": logs, "gaps": []},
               "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}, **dict(extra or {})}
        return pub.store.append_evidence(pub.producer.produce(rec))

    # ------------------------------------------------------------------------------------------- checks of one tree
    def check(self, project_id: str, mr: Any, files: Mapping[str, str], root: Any) -> list[dict]:
        tree, commit = mr.integration.record["tree"], mr.requested_commit
        with self.cp.store.read() as u:
            view = ReadView(u)
            adrs, specs, problems = self.rules(view, project_id)
            targets, suites = self.targets(view, project_id), self.suites(view, project_id)
        have = {i["item"] for i in self.held(project_id, commit, tree, suites)}
        out = []
        if not {"ARC-1", "ARC-3"} <= have:
            checks, gaps = compile_adr_checks(adrs, specs)
            comp, metrics, runner = self.cp._compilation(project_id), static_metrics(files), self._runner(project_id, root)
            results = [run_adr_check(c, files=files, compilation=comp, runner=runner, metrics=metrics) for c in checks]
            items = adr_check_items(results, sorted({*problems, *gaps, *adr_suite_problems(adrs, checks)}))
            for item, r in items.items():
                self.publish(project_id, scope="GATE_ITEM", gate_item={"gate": "ARCHITECTURE", "item": item}, commit=commit,
                             tree=tree, outcome=r["verdict"], suite={"suite_id": ARCH_SUITE, "digest": suites[ARCH_SUITE]},
                             details="; ".join(r["evidence"] + [e for x in results for e in x["evidence"]]))
                out.append({"action": "GATE_EVIDENCE", "merge_request": mr.id, "item": item, "result": r["verdict"]})
        if "QLT-1" not in have:
            targets = self.dated(targets, mr.task)
            q = quality_gate(targets, self.measure(project_id, mr, targets, files))
            verdict = q["verdict"] if any(r["verdict"] == "FAIL" for r in q["rows"]) or q["verdict"] == "PASS" else "UNVERIFIABLE"
            listing = self._listing(project_id, mr.id, commit, tree, suites[QUALITY_SUITE], verdict, q["rows"])
            self.publish(project_id, scope="GATE_ITEM", gate_item={"gate": "QUALITY", "item": "QLT-1"}, commit=commit,
                         tree=tree, outcome=verdict, suite={"suite_id": QUALITY_SUITE, "digest": suites[QUALITY_SUITE]},
                         details=f"{len(q['rows'])} targets in {EVALUATION} {listing}: " + (
                             "; ".join(f"{r['target']} {r['verdict']}" for r in q["rows"]) or "; ".join(q["failures"])))
            out.append({"action": "GATE_EVIDENCE", "merge_request": mr.id, "item": "QLT-1", "result": verdict})
        if out:
            out += self.evaluate(project_id, mr.id)
        return out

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

    def measure(self, project_id: str, mr: Any, targets: Sequence[Mapping[str, Any]], files: Mapping[str, str]) -> dict[str, dict]:
        """{target id: {value, by, ref, why}} the controller measured, or {why} when nothing measures the target."""
        tree, host, out = mr.integration.record["tree"], self.composed[project_id]["host"], {}
        metrics = {**static_metrics(files), **tree_sizes(host, tree)}
        comp = self.cp._compilation(project_id) or {}
        run = self.cp.phase2.trace.run_of(project_id, {"tree": tree, "merge_request": mr.id}, host)
        with self.cp.store.read() as u:
            view = ReadView(u)
            kinds = {t["id"]: measures(thaw(view.projection("requirement", t["id"]).data)) for t in targets}
            criteria = {t["id"]: {c if isinstance(c, str) else c.get("id") for c in thaw(view.projection(
                "requirement", t["id"]).data).get("criteria") or []} for t in targets}
        for t in targets:
            how = kinds[t["id"]]
            if how is None:
                out[t["id"]] = {"why": NOTHING_MEASURES}
                continue
            if how == "TREE":
                value = of_tree(t["metric"], t["unit"], metrics)
                out[t["id"]] = {"why": "the tree has nothing this metric counts"} if value is None else {
                    "value": value, "by": VERIFIER["id"], "ref": f"tree {tree}"}
                continue
            obls = sorted(o["id"] for o in comp.get("test_obligations") or [] if set(o.get("criteria") or ()) & criteria[t["id"]])
            ran = [x for o in obls for x in run["tests"].get(o) or ()]
            value, why = of_run(t["metric"], t["operator"], t["unit"], [x.get("behaviour") for x in ran])
            out[t["id"]] = {"why": why} if value is None else {
                "value": value, "by": VERIFIER["id"], "ref": f"attempt {run['attempt']} obligations {obls}", "why": why}
        return out

    def unmet(self, project_id: str, tree: str) -> list[Reason]:
        """The merge decision's port: why the targets this gate measures do not let the tree merge. A target counts once
        a protected test of its criteria is in force for the current design (that test's PASS would otherwise stand for
        the target); a target nothing measures is the capability register's gap and the QUALITY gate's."""
        with self.cp.store.read() as u:
            view = ReadView(u)
            mine = {}
            for t in self.targets(view, project_id):
                d = thaw(view.projection("requirement", t["id"]).data)
                if measures(d):
                    mine[t["id"]] = {c if isinstance(c, str) else c.get("id") for c in d.get("criteria") or []}
            suite = self.suites(view, project_id)[QUALITY_SUITE] if mine else None
            rows = {r["target"]: r for p in view.projections(f"record:{EVALUATION}") if p.data.get("project_id") == project_id
                    and p.data["tree"] == tree and p.data["suite"] == suite for r in thaw(p.data)["targets"]}
        covered = {c for o in (self.cp._compilation(project_id) or {}).get("test_obligations") or [] for c in o.get("criteria") or ()}
        out = []
        for t in sorted(i for i, crit in mine.items() if crit & covered):
            r = rows.get(t)
            if r is None:
                out.append(Reason("QUALITY_NOT_MEASURED", f"QLT-1: target {t} is not measured on this tree yet"))
            elif r["verdict"] != "PASS":
                out.append(Reason("QUALITY_TARGET_MISSED" if r["verdict"] == "FAIL" else "QUALITY_NOT_MEASURED",
                                  f"QLT-1: target {t} is {r['verdict']}: {r['why']}"))
        return out

    def _listing(self, project_id: str, mr_id: str, commit: str, tree: str, suite: str, verdict: str, rows: list) -> str:
        """The evaluation as a record (every target, whole); returns "<record id> <digest>"."""
        body = {"project_id": project_id, "merge_request": mr_id, "commit": commit, "tree": tree, "suite": suite,
                "verdict": verdict, "targets": rows}
        dg = record_digest(body)
        rid = derived("art", EVALUATION, project_id, dg)
        with self.cp.store.read() as u:
            known = u.projections.get(f"record:{EVALUATION}", rid) is not None
        if not known:
            self.cp.engine.put_record(EVALUATION, rid, {**body, "digest": dg}, project_id=project_id, actor=VERIFIER,
                                      idempotency_key=f"quality:{rid}", expected_version=0)
        return f"{rid} {dg}"

    def held(self, project_id: str, commit: str, tree: str, suites: Mapping[str, str]) -> list[dict]:
        """Gate items of exactly this commit, tree and rule set that already have usable evidence."""
        ports = self.composed.get(project_id) or {}
        pub = ports.get("publisher")
        if pub is None:
            return []
        out, revoked = [], pub.store.revoked_ids()
        env, bundle = ports["environment"].current_digest(), pub.bundle_in_force()
        for gate, item in (("ARCHITECTURE", "ARC-1"), ("ARCHITECTURE", "ARC-3"), ("QUALITY", "QLT-1")):
            for r in pub.store.by_subject({"scope": "GATE_ITEM", "subject": {"gate_item": {"gate": gate, "item": item}}}):
                if (r["id"] not in revoked and r["subject"]["source_commit"] == commit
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

    def evaluate(self, project_id: str, mr_id: str) -> list[dict]:
        """Record the three gates for the merge request through the project's one gate service. A gate service somebody
        else composed keeps its own subjects: the signed evidence is there for it, nothing is recorded here."""
        ports = self.composed.get(project_id)
        if ports is None or ports.get("publisher") is None:
            return []
        if project_id not in self.cp._gates:
            self.cp.gates(project_id, inputs=lambda sid: self.inputs(project_id, sid), evidence_store=ports["publisher"].store)
            self._mine.add(project_id)
        if project_id not in self._mine:
            return []
        svc, out = self.cp._gates[project_id], []
        for g in GATES:
            ev, _ = svc.record(mr_id, g)
            out.append({"action": "GATE", "merge_request": mr_id, "gate": g, "result": ev.state})
        return out


__all__ = ["ARCH_SUITE", "GATES", "GateControl", "MEASURED", "QUALITY_SUITE", "RULE_SPEC", "TRACE_SUITE",
           "static_metrics", "tree_digest"]
