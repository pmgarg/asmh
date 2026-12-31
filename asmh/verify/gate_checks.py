"""What the architecture and quality gates find in one merge tree (S2.2.2, S2.2.3; FR-AC-01 to FR-AC-03; LLD C10.8, C13.19), as plain functions of the
rules, the design, the files and the runs: the control plane (asmh/sched/phase2_gates.py) and the verification controller's service
(asmh/verify/controller_gates.py) decide with the same code, each from what it holds itself."""
from __future__ import annotations

import ast
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.arch.api import (adr_check_items, adr_suite_problems, compile_adr_checks, import_graph, inline_rule, quality_gate, run_adr_check, unread_imports,
                           unread_source)
from asmh.core.api import record_digest, thaw
from asmh.repo.api import UNKNOWN_LANGUAGE, source_language
from asmh.verify.capabilities import CAPABILITIES, obligation_route
from asmh.verify.quality_route import MEASURED, SIZES, measures, of_run, of_tree
from asmh.verify.service import ExecutorUnavailable
from asmh.verify.signed_evidence import VERIFIER_ID

ARCH_SUITE, QUALITY_SUITE, TRACE_SUITE = "asmh-architecture-checks", "asmh-quality-targets", "asmh-trace-validation"
COMMAND_TIMEOUT_S = 600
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


# ------------------------------------------------------------------------------------------------------ architecture
def rule_specs(adrs: Iterable[Mapping[str, Any]], recorded: Callable[[str, Any], Mapping[str, Any] | None]) -> tuple[dict[str, dict], list[str]]:
    """({ref: spec}, problems) of the checks of the accepted decisions. A rule stands in the check itself (``json:``) or has a name; ``recorded(name,
    kind)`` gives the one that a person recorded."""
    specs: dict[str, dict] = {}
    problems = []
    for a in adrs:
        for c in a.get("checks") or []:
            ref = str(c.get("ref"))
            if ref.startswith("json:"):
                spec, why = inline_rule(ref)
                if spec is None:
                    problems.append(f"{a['id']}: the inline rule is not usable JSON ({why})")
            else:
                spec = recorded(ref, c.get("kind"))
            if spec is not None:
                specs[ref] = thaw(spec)
    return specs, problems


def architecture_suite(adrs: Iterable[Mapping[str, Any]], specs: Mapping[str, Any], design: Mapping[str, Any] | None) -> str:
    """The accepted decisions, their rules and the content of the approved design (P2-IR02): a contract rule compares the tree with the design's
    interfaces, so evidence that was made under another design is not reused."""
    return record_digest({"design": record_digest(design or {}), "adrs": [[a["id"], a["version"], a.get("checks") or []] for a in adrs], "specs": specs})


def sandbox_commands(executor: Any, root: Path) -> Callable[[Any, Mapping[str, Any]], dict[str, Any]] | None:
    """What runs the command of a rule on the exported tree, in the executor's sandbox: only the exit code and the time measured here count."""
    build = getattr(executor, "build", None)
    if not callable(build):
        return None

    def run(argv: Any, _spec: Mapping[str, Any]) -> dict[str, Any]:
        start = time.monotonic()
        r = build(root, list(argv), COMMAND_TIMEOUT_S)
        return {"exit_code": None if r.timed_out else r.exit_code, "metrics": {"duration_ms": round((time.monotonic() - start) * 1000, 1)}}
    return run


def check_result(c: Any, **inputs: Any) -> dict[str, Any]:
    """One compiled check. What the rule or the candidate's files make it raise is this check's UNVERIFIABLE with the reason, recorded
    once: the same rule on the same tree raises again in every round (P2C-03). Trouble of the machine is no result of a rule."""
    try:
        return run_adr_check(c, **inputs)
    except (ExecutorUnavailable, OSError, subprocess.SubprocessError):
        raise
    except Exception as e:                    # noqa: BLE001 - named in the signed evidence, and never a pass
        return {"check_id": c.check_id, "adr": dict(c.adr), "kind": c.kind, "level": c.level, "spec_digest": c.spec_digest,
                "verdict": "UNVERIFIABLE", "evidence": [f"{c.check_id} could not be decided: {type(e).__name__}: {str(e)[:200]}"]}


def architecture_results(checks: Iterable[Any], files: Mapping[str, str], elsewhere: Iterable[str], compilation: Mapping[str, Any] | None,
                         runner: Any) -> list[dict[str, Any]]:
    """The result of every check on the files of a tree; ``elsewhere``: what the tree only points at (outside_tree)."""
    files = {**files, **{f"{p}/(elsewhere)": "not in this tree" for p in elsewhere}}
    metrics, why = tree_counts(files)
    return [check_result(c, files=files, compilation=compilation, runner=runner, metrics=metrics, unmeasured=why) for c in checks]


def architecture_items(adrs: Sequence[Mapping[str, Any]], checks: Sequence[Any], results: Sequence[Mapping[str, Any]], problems: Iterable[str]) -> dict[str, dict[str, str]]:
    """{gate item: {outcome, details}} of ARC-1 and ARC-3."""
    said = [e for x in results for e in x["evidence"]]
    return {item: {"outcome": r["verdict"], "details": "; ".join(r["evidence"] + said)} for item, r in adr_check_items(
        list(results), sorted({*problems, *adr_suite_problems(adrs, checks)})).items()}


# ------------------------------------------------------------------------------------------------------ quality
def quality_targets(requirements: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The targets of the approved NON_FUNCTIONAL requirements {id: content}."""
    from asmh.verify.test_plan import nfr_of_requirement
    found = [(nfr_of_requirement(r, d), d) for r, d in sorted(requirements.items()) if d.get("kind") == "NON_FUNCTIONAL"]
    return [{"id": n["id"], "version": d.get("version", 1), "characteristic": n.get("characteristic"), "metric": n.get("metric"), "operator": n.get("comparator"),
             "value": n.get("target"), "unit": n.get("unit"), "check": {"kind": "METRIC", "ref": str(n.get("metric") or "")}} for n, d in found]


def quality_rules(targets: Sequence[Mapping[str, Any]], approved: str, phase: int) -> str:
    """What the targets are and what decides which tests measure them. ``approved``: asmh.verify.trace_facts.approved_inputs."""
    return record_digest({"targets": list(targets), "approved": approved, "phase": phase})


def quality_suite(rules: str, *, merge_request: str, commit: str, target: str, attempt: str, tests: Mapping[str, Sequence[Sequence[str]]]) -> str:
    """The rules (:func:`quality_rules`) for one merge request (P2-IR03): what a run measured belongs to the request whose verification it was, so a
    result is never reused for another request, commit or target revision, nor after a newer verification or when another protected test decides.
    ``attempt``: the verifying run; "" when no target is measured in a run. ``tests``: :func:`measuring_tests`."""
    return record_digest({"rules": rules, "merge_request": merge_request, "commit": commit, "target": target, "attempt": attempt, "tests": tests})


def measuring_tests(design: Mapping[str, Any], criteria: Iterable[str], in_force: Callable[[str], Iterable[tuple[str, str]]]) -> dict[str, list[list[str]]]:
    """{obligation: [handle, body digest] of its protected tests in force} of every obligation that serves one of ``criteria``: those of the targets that are
    measured in a run."""
    own = set(criteria)
    return {o["id"]: sorted(map(list, in_force(o["id"]))) for o in design.get("test_obligations") or () if own & set(o.get("criteria") or ())}


def of_these_inputs(runs: Iterable[Mapping[str, Any]], *, latest: str, target: str, commit: str, environment: str, approved: str) -> list[dict[str, Any]]:
    """Those of a merge request's runs, oldest first, that verified the merge of ``commit`` into ``target`` in this environment and under these approvals.
    ``runs``: each with {run, parents, environment, approved}; what a run does not say is not taken for granted. ``latest``: the run that the question is
    about. None counts when that one is not the last of all, or is none of these itself: an older run never speaks in its place."""
    rows = [dict(r) for r in runs]
    mine = [r for r in rows if (list(r.get("parents") or ()), r.get("environment"), r.get("approved")) == ([target, commit], environment, approved)]
    return mine if mine and rows[-1].get("run") == mine[-1].get("run") == latest else []


def target_scope(compilation: Mapping[str, Any], own: set[str], texts: Mapping[str, Any], phase: int) -> dict[str, Any]:
    """What a target measured in a run covers under the design: {obligations: [ids], bare: [criteria], criteria}. The
    obligations are those of its criteria whose route the controller observes; one that only the candidate's own process reports (an
    in-process unit test) shows nothing of the product's time or memory and is no part of it, and one without any route counts, so
    that it is missed. ``bare``: criteria with no such obligation. ``criteria``: every criterion these obligations serve, as an
    obligation runs only once all of them are built."""
    obls = []
    for o in compilation.get("test_obligations") or []:
        if set(o.get("criteria") or ()) & own:
            route, _ = obligation_route(o, compilation, criteria_texts=texts, phase=phase)
            if route is None or CAPABILITIES[route]["channel"] == "CONTROLLER_OBSERVED":
                obls.append(o)
    served = {c for o in obls for c in o["criteria"]}
    return {"obligations": sorted(o["id"] for o in obls), "bare": sorted(own - served), "criteria": own | served}


def tree_measures(files: Mapping[str, str], entries: Iterable[Sequence[str]], elsewhere: Sequence[str]) -> tuple[dict[str, int], dict[str, str]]:
    """({metric: value}, {metric: why there is none}): the counts of the source, and count and bytes of the files of the tree from Git's own object
    sizes (every file, whatever its language). ``entries``: asmh.req.api.tree_entries of the tree."""
    if elsewhere:
        return {}, dict.fromkeys((*MEASURED, *SIZES), f"the tree only points at a part of the product: {list(elsewhere)[:10]}")
    counts, why = tree_counts(files)
    return {**counts, **tree_sizes(entries)}, why


def tree_sizes(entries: Iterable[Sequence[str]]) -> dict[str, int]:
    """Count and bytes of the files of a tree, from Git's own object sizes (every file, whatever its language)."""
    sizes = [int(r[3]) for r in entries if r[1] == "blob"]
    return {"files": len(sizes), "source size": sum(sizes), "largest file size": max(sizes)} if sizes else {}


def measure_targets(targets: Sequence[Mapping[str, Any]], requirements: Mapping[str, Mapping[str, Any]], scopes: Mapping[str, Mapping[str, Any]],
                    measured: tuple[Mapping[str, int], Mapping[str, str]], tree: str, runs: Sequence[Mapping[str, Any]],
                    in_force: Callable[[str], Iterable[tuple[str, str]]]) -> dict[str, dict]:
    """{target id: {value, by, ref, why}} the controller measured, or {why, ref?} when it could not. ``measured``: :func:`tree_measures`. ``runs``: the
    controller's verifications of exactly this tree, oldest first, each {attempt, outcome, tests}. A target of a run needs, in the LATEST one,
    for every criterion an obligation the controller observes and for every such obligation a PASS with the observation; what is
    missing is named, and ``ref`` names only what ran. Every run that observed all of it counts: the worst value stands. ``in_force``: (handle, body
    digest) of the protected tests that decide an obligation now; a run of other ones is no run of it."""
    (metrics, why), out = measured, {}
    for t in targets:
        how = measures(requirements[t["id"]])
        if how is None:
            out[t["id"]] = {"why": NOTHING_MEASURES}
        elif how == "TREE":
            value = of_tree(t["metric"], t["unit"], metrics)
            out[t["id"]] = {"why": why.get(str(t["metric"]).strip().lower(), "the tree has nothing this metric counts")} if value is None else {
                "value": value, "by": VERIFIER_ID, "ref": f"tree {tree}"}
        else:
            out[t["id"]] = _of_runs(t, scopes[t["id"]], runs, in_force)
    return out


def other_tests(run: Mapping[str, Any], obligations: Iterable[str], in_force: Callable[[str], Iterable[tuple[str, str]]]) -> list[str]:
    """The obligations for which ``run`` ran other protected tests than those in force."""
    return [o for o in obligations if (rows := run["tests"].get(o)) and {(x.get("handle"), x.get("test_digest")) for x in rows} != set(map(tuple, in_force(o)))]


def _of_runs(t: Mapping[str, Any], scope: Mapping[str, Any], runs: Sequence[Mapping[str, Any]],
             in_force: Callable[[str], Iterable[tuple[str, str]]]) -> dict[str, Any]:
    if not runs or runs[-1]["outcome"] not in ("PASS", "UNVERIFIABLE"):
        return {"why": "the verifier has no completed run of this tree for this merge request, in this environment and under what is approved now" if not runs else f"the last run of this tree ended {runs[-1]['outcome']}"}

    def read(run: Mapping[str, Any]) -> tuple[list[str], list[str], float | None, str]:
        missing = [f"criterion {c} has no obligation the verifier observes" for c in scope["bare"]]
        missing += [f"obligation {o} ran other protected tests than those in force" for o in other_tests(run, scope["obligations"], in_force)]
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
    return {"value": value, "by": VERIFIER_ID, "ref": ref, "why": why + (f", the worst of {len(whole)} runs" if len(whole) > 1 else "")}


def quality_result(targets: Sequence[Mapping[str, Any]], measured: Mapping[str, Mapping[str, Any]]) -> tuple[str, list[dict], str]:
    """(outcome of QLT-1, a row for every target, the rows in words)."""
    q = quality_gate(targets, measured)
    verdict = q["verdict"] if any(r["verdict"] == "FAIL" for r in q["rows"]) or q["verdict"] == "PASS" else "UNVERIFIABLE"
    return verdict, q["rows"], "; ".join(f"{r['target']} {r['verdict']}" for r in q["rows"]) or "; ".join(q["failures"])


# CR-0111 point 5: what a person or another program meets at the edge of the product, and for which no function of the code has "the" signature
SEEN_FROM_OUTSIDE = frozenset({"API_OPERATION", "CLI_COMMAND", "UI_VIEW"})


def stated_errors(interface: Mapping[str, Any]) -> list[str]:
    """The error behaviour an approved interface states: its error codes, and for a command every exit status that is no success."""
    codes = [str(e.get("code")) for e in (interface.get("semantics") or {}).get("errors") or ()]
    if interface.get("kind") == "CLI_COMMAND":
        codes += [f"exit {c}" for c in (interface.get("signature") or {}).get("exit_codes") or () if str(c) != "0"]
    return sorted(set(codes))


def _expects(obligation: Mapping[str, Any], code: str) -> bool:
    """The obligation says that this error is what must be seen: in `expected.errors`, or word for word in what an assertion expects."""
    contract = obligation.get("contract") or {}
    said = [str(x) for x in (contract.get("expected") or {}).get("errors") or ()] + [
        str(x.get("expected")) for x in contract.get("assertions") or () if x.get("operator") != "NOT_EQUALS"]
    status = re.fullmatch(r"exit (\d+)", code)
    word = rf"\bexit(?:s|ed)?(?: with)?(?: status| code)? {status[1]}(?![\w.])" if status else rf"(?<![\w.]){re.escape(code)}(?![\w.])"
    return any(re.search(word, x) for x in said)


def observed_interfaces(design: Mapping[str, Any], passed: Iterable[str], unmatched: Iterable[str]) -> tuple[dict[str, list[str]], list[str]]:
    """CR-0111: (the test obligations about each interface that tests decide, why some interface is not shown to be implemented). `unmatched`: the
    interfaces for which the trace found no comparable signature; the others are shown by their signature. Tests decide only an interface that is
    seen from outside. For a function whose signature could not be read they decide nothing. Shown is one whose every obligation is among `passed`,
    and that has an obligation about itself for each criterion it realises and for each error it states."""
    obligations, passed, unmatched = design.get("test_obligations") or (), set(passed), set(unmatched)
    scope = [i for i in design.get("interfaces") or () if i.get("realises") and i["id"] in unmatched]
    about = {i["id"]: [o for o in obligations if i["id"] in (o.get("interfaces") or ())] for i in scope}
    lacking = [f"{x}: no interface of the design that realises a criterion" for x in unmatched - set(about)]
    for i in scope:
        mine, name = about[i["id"]], i["id"]
        if i.get("kind") not in SEEN_FROM_OUTSIDE:
            lacking.append(f"{name}: its source signature could not be compared, and tests do not replace that")
            continue
        lacking += [f"{name}: {o['id']} did not pass" for o in mine if o["id"] not in passed]
        lacking += [f"{name}: no test of {c}" for c in sorted(set(i["realises"]) - {c for o in mine for c in o.get("criteria") or ()})]
        lacking += [f"{name}: no test of its error {c}" for c in stated_errors(i) if not any(_expects(o, c) for o in mine)]
    return {i: sorted(o["id"] for o in rows) for i, rows in about.items()}, sorted(lacking)


NOT_DUE = "level 3 mutation testing is NOT applicable: no merged task of high risk, and nothing that touches security by the approved requirements and the design"


def adversarial(levels: Mapping[str, Any], risky: Sequence[str]) -> tuple[str, str]:
    """SEC-2 by one passed run of the whole product (CR-0132 point 4), the same for the control plane and for the verification service. `levels`:
    attempts.level_selection of that run; `risky`: the merged tasks of high risk."""
    from asmh.verify.mutation import threshold_met
    from asmh.verify.policy import policy_threshold
    if 3 in (levels.get("levels") or ()):
        outcome, why = threshold_met(levels.get("level3"), policy_threshold("verifier_min_mutation_score", None, "higher"))
        return outcome, f"level 3 mutation testing is applicable and ran: {why}"
    if risky or levels.get("security_relevant") is not False:
        return "UNVERIFIABLE", (f"level 3 mutation testing is applicable and did NOT run: merged tasks of high risk {sorted(risky)[:10]}, "
                                f"or security ({levels.get('reason')})")[:600]
    return "PASS", NOT_DUE


__all__ = ["adversarial", "ARCH_SUITE", "QUALITY_SUITE", "TRACE_SUITE", "architecture_items", "architecture_results", "architecture_suite", "check_result", "compile_adr_checks",
           "measure_targets", "measuring_tests", "observed_interfaces", "of_these_inputs", "other_tests", "quality_result", "quality_rules", "quality_suite", "quality_targets", "rule_specs", "sandbox_commands",
           "stated_errors", "static_metrics", "target_scope", "tree_counts", "tree_digest", "tree_measures", "tree_sizes"]
