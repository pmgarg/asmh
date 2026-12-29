"""S2.2.3 (FR-AC-03, C13.19, QLT-1): a target's value covers all the target covers, or there is none (review r3, D4 and D5).

On the composed phase 2 plane, one target whose two criteria belong to two tasks, the second depending on the first: the first merge lists
the target UNVERIFIABLE (no pass) and is not held for it, as no tree before the second task's can show it; the second merge runs the tests of both on its own tree and
needs the target met; the system verification of the release scope is never PASS with a target that is missed or not measured. Then
the parts: what a run must hold, what a count of a tree speaks for, what an architecture rule reads.

What it trusts: the attempts the verification controller recorded, the merge request records and the current design, the tree itself. Probed: no
run, an obligation without a run, without the observation or not PASS, a criterion without an obligation, an older run that was worse, a run of
another merge request or another tree, a changed design, source in another language, of unknown kind, behind a pointer, that does not parse."""
from __future__ import annotations

import subprocess

import pytest

from asmh.arch.adr_checks import check_layering, import_graph
from asmh.core.api import ReadView, ValidationError, thaw
from asmh.sched.integration.githost import init_bare
from asmh.sched.phase2_gates import outside, static_metrics, tree_counts
from asmh.verify.gate_checks import _of_runs
from asmh.verify.api import obligation_route
from asmh.verify.system import request_system_rerun, system_failure, system_jobs
from tests.dev import test_integration_flow as IF
from tests.dev import test_p2_lane_b_composed as LB
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_lane_b_composed import flow, git  # noqa: F401
from tests.dev.test_verify_service import needs_grader

CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
SLOW = TVI.SERVER.replace("        body = json", "        import time; time.sleep(3 if q['a'][0] == '40' else 0)\n        body = json")
MUL_TEST = TVI.BB_TEST.replace(b"_add(2, 3) == 5", b"_add(40, 2) == 42")
assert SLOW != TVI.SERVER and MUL_TEST != TVI.BB_TEST
real_compilation, real_to_implementation = LB.compilation, IF.to_implementation


class SplitFlow(LB.Flow):
    """The lane B flow with one target of two criteria: task 1 builds the first, task 2 (which depends on it) the second."""

    def _target(self, n, characteristic, target):
        elic = self.p.tasks("ELICITATION")[0]
        return self.p.req.draft({**thaw(elic.data), "id": elic.entity_id}, {
            "title": "Speed", "statement": "The service meets its target.", "kind": "NON_FUNCTIONAL", "priority": "PREFERRED",
            "quality_characteristic": characteristic, "target": target,
            "acceptance_criteria": [{"given": f"a running service {i}", "when": f"two numbers of kind {i} are added", "then": f"answer {i} is their sum"}
                                    for i in (1, 2)],
            "source_refs": [{"source_id": "request", "kind": "SECTION", "value": "S1"}], "assumption_ids": []}, idempotency_key=f"nfr-{n}")

    def _candidate(self, tmp_path, extra):
        (n,), store = self.nfrs, self.p.protected_store(self.p.prj)
        rec = {**TVS.ptest(f"{n}.AC2", MUL_TEST, "TO-SECOND"), "project_id": self.p.prj, "requirement": {"id": n, "version": 1}, "mode": "BLACK_BOX"}
        store.admit(CONTROLLER, rec, MUL_TEST, critical=False, approved_criteria=[f"{n}.AC2"],
                    obligation={"id": "TO-SECOND", "criteria": [f"{n}.AC2"], "contract": {"polarity": "POSITIVE"}})
        return super()._candidate(tmp_path, extra)

    def _result(self, view, d, run_id):
        return {"commit": self.sha, "claims": [f"{c}: done" for c in d["acceptance_criteria_refs"]]} if run_id == d.get("current_run_id") else None

    def second(self, files):
        """Task 2 on the merged product: leased, built, proposed for merge."""
        p = self.p
        for _ in range(4):
            p.clock.advance(minutes=1)
            p.tick()
        self.task = self.tasks[1]
        self.tok = IF.run_task(p, self.task)
        git(self.wc, "fetch", "-q", str(self.host.repo), "main")
        git(self.wc, "checkout", "-q", "-B", "cand2", "FETCH_HEAD")
        for k, v in files.items():
            (self.wc / k).write_text(v)
        git(self.wc, "add", "-A")
        git(self.wc, "commit", "-qm", "second")
        self.sha = git(self.wc, "rev-parse", "HEAD")
        git(self.wc, "push", "-q", str(self.host.repo), "cand2:cand2")
        ack = self.propose(self.task, self.tok, "merge.request", {"source_branch": "cand2", "target_branch": "main", "commit": self.sha}, "key-merge-02")
        assert ack["status"] == "ACCEPTED", ack
        self.mr = ack["committed"]["id"]
        p.fire("task", self.task, "T06", IF.RUNTIME, token=self.tok)
        p.clock.advance(days=1)
        p.cp.dispatcher.drain()

    def system(self, request):
        """The system verification of the integrated product, as the plane runs it, over the committed scope."""
        job = system_jobs(self.p.eng, repo_of=lambda _pid: self.host.repo, product_of=lambda _pid: IF.TRIAL_PRODUCT,
                          protected_store_of=self.p.cp.protected_store_of, phase=2)({"subject": {"id": self.p.prj}, "request_id": request})
        return self.plane.system.verify(self.p.prj, request, **job)

    def row(self):
        """The target's latest listed row for the open merge request, and the signed QLT-1 outcome of its commit."""
        got = [q for q in self.rows("quality_evaluation") if q["merge_request"] == self.mr]
        (ev,) = [e for e in self.gate_items("QLT-1") if e["subject"]["source_commit"] == self.sha]
        return got[-1]["targets"][0], ev["result"]["outcome"]


@pytest.fixture
def split(flow, monkeypatch):  # noqa: F811
    def compilation(pid, rid, obligations):
        (oid, tier, crits), = obligations
        n = crits[-1].split(".")[0]
        return real_compilation(pid, rid, [(oid, tier, crits), ("TO-SECOND", 2, [f"{n}.AC2"])])
    tasks = []

    def to_implementation(p, *a, **k):
        rid, planner = IF.to_planning(p)
        one = IF.build_item(rid)                               # the flow's own item: its criterion and the target's first
        refs, n = one["requirement_refs"], one["requirement_refs"][-1]["id"]
        two = {**one, "client_ref": "impl-2", "requirement_refs": refs[-1:], "acceptance_criteria_refs": [f"{n}.AC2"], "depends_on": ["impl-1"]}
        tasks[:] = IF.PlannerAdmission(p.eng, p.leases).submit(planner.entity_id, planner.data["lease_token"], {
            "objectives": ["o1"], "add_tasks": [one, two], "remove_task_ids": []}, idempotency_key="g1")
        return rid, tasks[0]
    monkeypatch.setattr(LB, "Flow", SplitFlow)
    monkeypatch.setattr(LB, "compilation", compilation)
    monkeypatch.setattr(IF, "to_implementation", to_implementation)

    def make(target="max response time <= 1500 ms", **kw):
        f = flow(nfrs=[("performance efficiency", target)], **kw)
        f.tasks = tasks
        assert f.verify()[0]["action"] == "T12"
        return f
    return make


def integrate(f):
    f.worker("integration")
    f.worker("phase2")
    (a,) = [x for x in f.worker("integration") if x["merge_request"] == f.mr]
    return a


@needs_grader
def test_a_target_split_over_two_tasks_is_measured_whole_at_the_merge_that_completes_it(split):
    f = split()
    gates = f.p.cp.phase2.gates
    assert integrate(f)["action"] == "AUTHORISED"               # not held: only the second task can complete the target
    row, signed = f.row()
    assert (row["verdict"], signed, row["measured"]) == ("UNVERIFIABLE", "UNVERIFIABLE", None)     # listed, and no pass of the QUALITY gate
    assert "TO-SECOND has no run on this tree" in row["why"] and "TO-SECOND" not in row["measurement_ref"] and "TO-ADD" in row["measurement_ref"]
    tree = f.request().integration.record["tree"]
    assert [r.code for r in gates.unmet(f.p.prj, tree, f.tasks[1])] == []            # still another task's
    f.merge()
    # ---- the last criterion's task is the one that must show it: the same row holds it
    assert [r.code for r in gates.unmet(f.p.prj, tree, f.tasks[1])] == ["QUALITY_NOT_MEASURED"]
    f.second({"notes.md": "second\n"})
    assert [x["action"] for x in f.verify()] == ["T12"]
    assert integrate(f)["action"] == "AUTHORISED"
    row, signed = f.row()
    assert (row["verdict"], signed) == ("PASS", "PASS"), row
    assert "TO-ADD" in row["measurement_ref"] and "TO-SECOND" in row["measurement_ref"] and "of 6 answers" in row["why"]      # two of each test: AC1 of both requirements and AC2 (E2E-04)
    f.merge()
    # ---- a later merge of any other task measures the whole target on its tree too
    job = {**f.plane.build_job({"subject": {"id": f.tasks[0]}}), "expected": []}
    more = gates.with_targets(f.p.prj, f.tasks[0], job)
    assert [o for o, _ in more["plan"].target_obligations] == ["TO-ADD", "TO-SECOND"] == [e["id"] for e in more["expected"]]
    # ---- the release scope: measured again on the integrated product; without the observation it is no PASS
    good = f.system("art_01J00000000000000000000001")
    assert good["outcome"] == "PASS" and good["quality_targets"][0]["verdict"] == "PASS", good["problems"]
    f.plane.verifier.executor.observes_exchanges = False
    blind = f.system("art_01J00000000000000000000002")
    assert blind["outcome"] == "UNVERIFIABLE" and "is UNVERIFIABLE: not measured" in str(blind["problems"])
    f.plane.system.quality_of = None                             # a plane that does not compose the gate: closed too
    assert "does not compose" in str(f.system("art_01J00000000000000000000003")["problems"])


@needs_grader
def test_the_second_half_of_a_split_target_cannot_miss_it_unseen(split):
    f = split()
    assert integrate(f)["action"] == "AUTHORISED"
    f.merge()
    f.second({"server.py": SLOW % {"probes": [], "skew": 0}})
    assert [x["action"] for x in f.verify()] == ["T12"]              # its own test passes, slowly
    a = integrate(f)
    row, signed = f.row()
    assert (row["verdict"], signed) == ("FAIL", "FAIL") and row["measured"] >= 3000
    assert a["action"] == "RETURNED_TO_PLANNING" and "is FAIL" in str(a), a


@needs_grader
def test_the_first_half_broken_by_the_second_task_is_seen_on_the_merge_tree(split):
    """The case a check of the second task's own tests alone would pass: it slows what the first task built."""
    f = split()
    integrate(f)
    f.merge()
    f.second({"server.py": SLOW.replace("== '40'", "== '2'") % {"probes": [], "skew": 0}})
    assert [x["action"] for x in f.verify()] == ["T12"]
    a = integrate(f)
    row, _ = f.row()
    assert row["verdict"] == "FAIL" and row["measured"] >= 3000 and a["action"] == "RETURNED_TO_PLANNING", (row, a)


@needs_grader
def test_the_release_scope_fails_on_a_missed_target_and_sends_it_to_repair(split):
    f = split(extra={"server.py": SLOW % {"probes": [], "skew": 0}})
    integrate(f)                                                 # task 1's own part is fast enough; the product is not
    f.merge()
    rec = f.system(request_system_rerun(f.p.eng, f.p.prj, "first", clock=f.p.clock.iso, reason="the plane's system request"))
    assert rec["outcome"] == "FAIL" and rec["quality_targets"][0]["measured"] >= 3000
    assert (f"QLT-1-{f.nfrs[0]}", "TEST_FAILED") in {(x["obligation_id"], x["failure_class"]) for x in rec["failures"]}
    with f.p.store.read() as u:
        assert system_failure(ReadView(u), f.p.prj)["failure_class"]             # repairable: K2 P11


@needs_grader
def test_source_in_another_language_is_counted_or_leaves_the_target_and_the_rule_without_a_pass(flow):  # noqa: F811
    """D5 on the plane: a Python service with a long JavaScript file in the layer an accepted ADR rules on, which loads a file of another part
    (CR-0078: a script that loads nothing may stand there)."""
    f = flow(nfrs=[("maintainability", "max module lines <= 100 count"), ("maintainability", "import cycles <= 0 count"),
                   ("maintainability", "python import cycles <= 0 count")], extra={
                       "calc/app.js": "import '../service/a.js';\n" + "let x = 1;\n" * 499})
    f.adr([{"kind": "LAYERING", "ref": LB.LAYERS},
           {"kind": "FITNESS_FUNCTION", "ref": 'json:{"metric": "max function lines", "max": 50}'}])
    assert f.verify()[0]["action"] == "T12"
    a = integrate(f)
    (q,) = f.rows("quality_evaluation")
    lines, cycles, python = (next(r for r in q["targets"] if r["target"] == n) for n in f.nfrs)
    assert (lines["verdict"], lines["measured"]) == ("FAIL", 500) and python["verdict"] == "PASS"
    assert cycles["verdict"] == "UNVERIFIABLE" and "calc/app.js" in cycles["why"] and a["action"] == "RETURNED_TO_PLANNING"
    assert f.p.cp.phase2.gates.unmet(f.p.prj, q["tree"], f.task)[0].code in ("QUALITY_TARGET_MISSED", "QUALITY_NOT_MEASURED")
    assert LB.outcomes(f, "ARC-1") == ["FAIL"] and LB.outcomes(f, "ARC-3") == ["FAIL"]
    assert "calc/app.js" in f.gate_items("ARC-1")[0]["result"]["details"]


# ------------------------------------------------------------------------------------------------ a run
def rows(ms, outcome="PASS", **kw):
    return [{"handle": "h", "test_digest": "d", "outcome": outcome, "behaviour": {"latency_ms": ms, **kw}}]


def run(attempt="A1", outcome="PASS", **tests):
    return {"attempt": attempt, "outcome": outcome, "tests": tests}


T = {"id": "T", "metric": "max response time", "operator": "<=", "unit": "ms"}
SCOPE = {"obligations": ["A", "B"], "bare": [], "criteria": {"c1", "c2"}}


def NOW_TESTS(_obligation):
    return {("h", "d")}


@pytest.mark.parametrize("scope,runs,missing", [
    (SCOPE, [], "no completed run"),
    (SCOPE, [run(A=rows([10.0]))], "obligation B has no run"),
    (SCOPE, [run(A=rows([10.0]), B=[])], "obligation B has no run"),
    (SCOPE, [run(A=rows([10.0]), B=rows([]))], "obligation B: "),
    (SCOPE, [run(A=rows([10.0]), B=[{"outcome": "PASS"}])], "obligation B: "),
    (SCOPE, [run(A=rows([10.0]), B=rows([9.0]) + rows(None))], "obligation B: "),
    (SCOPE, [run(A=rows([10.0]), B=rows([10.0], "UNVERIFIABLE"))], "obligation B ended UNVERIFIABLE"),
    (SCOPE, [run(A=rows([10.0]), B=rows([10.0], "FAIL"))], "obligation B ended FAIL"),
    ({**SCOPE, "bare": ["c3"]}, [run(A=rows([10.0]), B=rows([10.0]))], "criterion c3 has no obligation"),
    ({**SCOPE, "obligations": []}, [run(A=rows([10.0]))], "nothing was observed"),
    (SCOPE, [run(A=rows([10.0]), B=rows([10.0])), run("A2", "FAIL", A=rows([10.0]), B=rows([10.0]))], "ended FAIL"),
    (SCOPE, [run(A=rows([10.0]), B=rows([10.0])), run("A2", A=rows([10.0]))], "obligation B has no run")])
def test_a_part_of_a_targets_obligations_is_no_measurement_and_names_what_is_missing(scope, runs, missing):
    got = _of_runs(T, scope, runs, NOW_TESTS)
    assert "value" not in got and "by" not in got and missing in got["why"], got
    assert "'B'" not in got.get("ref", "") or runs[-1]["tests"].get("B")


def test_every_run_of_the_tree_counts_and_the_worst_stands():
    slow, fast, part = run("A1", A=rows([900.0]), B=rows([1.0])), run("A2", A=rows([5.0]), B=rows([6.0])), run("A0", A=rows([9000.0]))
    got = _of_runs(T, SCOPE, [part, slow, fast], NOW_TESTS)
    assert got["value"] == 900.0 and "A1" in got["ref"] and "worst of 2 runs" in got["why"]
    assert _of_runs(T, SCOPE, [fast], NOW_TESTS)["value"] == 6.0
    pace = {"id": "T", "metric": "throughput", "operator": ">=", "unit": "requests/s"}

    def load(n):
        return rows([1.0], load={"answered": 100, "span_ms": n, "max_ms": 1.0})
    got = _of_runs(pace, SCOPE, [run("A1", A=load(1000.0), B=load(1000.0)), run("A2", A=load(10.0), B=load(10.0))], NOW_TESTS)
    assert got["value"] == 100.0 and "A1" in got["ref"]


def test_a_route_that_never_observes_the_metric_is_refused_with_the_design():
    comp = real_compilation("prj_x", "REQ-1", [("TO-1", 2, ["REQ-1.AC1"])])
    comp["interfaces"][0].update(kind="LIBRARY_API", signature={"symbol": "add"}, binding={"language": "cpp", "ref": "add"})
    o = comp["test_obligations"][0]
    o["contract"].update(trigger={"kind": "CALL", "ref": comp["interfaces"][0]["id"]})

    def why(how):
        text = {"id": "REQ-1.AC1", "given": "a", "when": "b", "then": "c", "requirement": {
            "id": "REQ-1", "version": 1, "kind": "NON_FUNCTIONAL", "statement": "It meets its target.", "measured": how}}
        return str(obligation_route(o, comp, criteria_texts={"REQ-1.AC1": text}, phase=2)[1])
    assert "THROUGHPUT target" in why("THROUGHPUT") and "target of requirement" not in why("RESPONSE_TIME") and "target of requirement" not in why("TREE")


# ------------------------------------------------------------------------------------------------ a tree
PY = {"calc/__init__.py": "def add(a, b):\n    return a + b\n"}
LONG = "x = 1;\n" * 50_000


def test_a_count_speaks_for_every_source_file_or_there_is_none():
    m, why = tree_counts({**PY, "web/app.js": LONG, "README.md": "text\n" * 90_000, "web/a.html": "<p>text</p>\n" * 90_000})
    assert m["max module lines"] == 50_000 and m["python modules"] == 1 and m["python lines"] == 2 and m["python import cycles"] == 0
    assert not {"max function lines", "import cycles", "unparsable files"} & set(m) and "web/app.js" in why["import cycles"]
    assert static_metrics({"main.go": LONG}) == {"max module lines": 50_000}
    whole = static_metrics(PY)
    assert (whole["max function lines"], whole["import cycles"], whole["unparsable files"]) == (2, 0, 0)


@pytest.mark.parametrize("name,text", [("a.nb", "code\n"), ("tool", "print(1)\n"), ("book.ipynb", "{}\n"), ("README.xyz", "text\n")])
def test_a_file_of_no_known_kind_stops_every_count(name, text):
    m, why = tree_counts({**PY, name: text})
    assert m == {} and name in why["max module lines"] and name in why["python lines"]


@pytest.mark.parametrize("name,text,counted", [
    ("bin/tool", "#!/usr/bin/env python3\n" + "x = 1\n" * 99, True), ("bin/run", "#!/bin/sh\necho 1\n", False), ("a.PY", "x = 1\n" * 100, True),
    ("a.pyw", "x = 1\n" * 100, True), ("bin/tool.txt", "#!/usr/bin/python3.12 -I\n" + "x = 1\n" * 99, True),
    ("page.html", "<script src='a.js'></script><script>\nlet a = 1\n</script>\n", False), ("up.sql", "CREATE FUNCTION f() ...\n", False)])
def test_source_is_found_by_content_too(name, text, counted):
    m = static_metrics({**PY, name: text})
    assert (m["python lines"], "max function lines" in m) == ((102, True) if counted else (2, False)), m


def test_data_and_configuration_block_nothing_and_an_empty_tree_measures_nothing():
    assert "import cycles" in static_metrics({**PY, "Dockerfile": "FROM x\n", ".gitignore": "x\n", "a.json": "{}", "logo.png": "\x89PNG\0\0", "up.sql": "create table t (a int);",
                                              "LICENSE": "text", "a.css": "a {}", "i.html": "<script src='x.js'></script>", "asmh.deps.json": "{}", "py.typed": ""})
    assert static_metrics({}) == {} == static_metrics({"README.md": "x\n"}) and "no source" in tree_counts({})[1]["max module lines"]


def test_python_that_does_not_parse_has_no_function_or_import_count():
    for bad in ("def f(:\n", "x = '\0'\n"):
        m, why = tree_counts({**PY, "bad.py": bad})
        assert m["unparsable files"] == 1 and "import cycles" not in m and "bad.py" in why["import cycles"]


def test_cycles_are_found_below_a_source_folder():
    pkg = {"src/shop/__init__.py": "", "src/shop/a.py": "import shop.b\n", "src/shop/b.py": "from shop import a\n"}
    assert static_metrics(pkg)["import cycles"] == 1
    assert static_metrics({"shop/__init__.py": "", "shop/json.py": "from shop import b\n", "shop/b.py": "import json\n"})["import cycles"] == 0


def test_a_module_and_its_package_or_stub_lose_no_import():
    g, _ = import_graph({"a.py": "import x\n", "a/__init__.py": "import y\n", "a.pyi": "import z\n"})
    assert g == {"a": {"x", "y", "z"}}


def test_what_a_tree_only_points_at_is_counted_nowhere(tmp_path):
    host = init_bare(tmp_path / "h.git")

    def g(*a, stdin=None):
        return subprocess.run(["git", "-C", str(host.repo), *a], check=True, capture_output=True, text=True, input=stdin).stdout.strip()
    blob = g("hash-object", "-w", "--stdin", stdin="x\n")
    plain = g("mktree", stdin=f"100644 blob {blob}\ta.py\n")
    sub = g("mktree", "--missing", stdin=f"100644 blob {blob}\ta.py\n160000 commit {'1' * 40}\tlib\n")
    assert outside(host.repo, plain, {"a.py": "x\n"}) == [] and outside(host.repo, sub, {}) == ["lib"]
    lfs = "version https://git-lfs.github.com/spec/v1\noid sha256:0\nsize 9\n"
    assert outside(host.repo, plain, {"model.py": lfs}) == ["model.py"]
    with pytest.raises(ValidationError):
        outside(host.repo, "0" * 40, {})


# ------------------------------------------------------------------------------------------------ an architecture rule
RULE = {"layers": [{"name": "service", "modules": ["service"]}, {"name": "core", "modules": ["core"]}]}
OK = {"service/a.py": "import core.b\n", "core/b.py": "x = 1\n"}


@pytest.mark.parametrize("extra,verdict", [
    ({}, "PASS"), ({"web/app.js": "import '../service/a'\n"}, "PASS"), ({"core/README.md": "text\n"}, "PASS"),       # outside the rule, or no source
    ({"core/b.js": "import '../service/a'\n"}, "UNVERIFIABLE"), ({"core/tool": "import service.a\n"}, "UNVERIFIABLE"),
    ({"core/_fast.c": "int x;\n"}, "UNVERIFIABLE"), ({"core.go": "package core\n"}, "UNVERIFIABLE"),
    ({"core/lib/(elsewhere)": "not in this tree"}, "UNVERIFIABLE"),
    ({"core/run": "#!/usr/bin/env python3\nimport service.a\n"}, "FAIL"), ({"core/b.js": "x\n", "core/c.py": "import service.a\n"}, "FAIL")])
def test_a_layering_rule_never_passes_over_a_language_it_does_not_read(extra, verdict):
    got = check_layering(RULE, {**OK, **extra})
    assert got["verdict"] == verdict, got
    if verdict == "UNVERIFIABLE":
        assert next(iter(extra)) in str(got["evidence"])


def test_forbidden_and_independent_rules_read_the_same_and_imports_from_a_source_folder_are_seen():
    js, still = {**OK, "core/b.js": "import '../service/a'\n"}, {**OK, "core/b.js": "let x = 1\n", "web/c.py": "y = 1\n"}
    base = {"layers": [{"name": "service", "modules": ["service"]}]}
    for rule in ({"forbidden": [{"from": "core", "to": "service"}]}, {"independent": [["core", "web"]]}):
        assert check_layering({**base, **rule}, js)["verdict"] == "UNVERIFIABLE"
        assert check_layering({**base, **rule}, still)["verdict"] == "PASS"                # CR-0078: this script loads nothing
    src = {f"src/{k}": v for k, v in {**OK, "core/b.py": "import service.a\n"}.items()}
    rule = {"layers": [{"name": x, "modules": [f"src.{x}"]} for x in ("service", "core")]}
    assert check_layering(rule, src)["verdict"] == "FAIL" and check_layering({**RULE, "root": "src/"}, src)["verdict"] == "FAIL"


def test_a_part_of_an_answers_time_is_not_its_time():
    """The recorder in the driver: an answer ends with its body, not with its first line. One of unknown length is not
    read by the recorder: it has no time until the test read it to its end. A small one of a known length is read whole."""
    import json
    import os
    import sys
    import tempfile

    from asmh.verify.behaviour import RECORDER
    code = '''
import http.server, os, threading, time, urllib.request
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.path == "/sized" and self.send_header("Content-Length", "4"); self.end_headers()
        self.wfile.write(b"ab"); self.wfile.flush(); time.sleep(0.4); self.wfile.write(b"cd")
    def log_message(self, *a): pass
s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=s.serve_forever, daemon=True).start()
os.environ.update(ASMH_TARGET_HOST="127.0.0.1", ASMH_TARGET_PORT=str(s.server_port))
''' + RECORDER.replace("/out/observed.json", "%s/observed.json") + '''
u = "http://127.0.0.1:%%d/" %% s.server_port
assert urllib.request.urlopen(u).read() == b"abcd"
held = urllib.request.urlopen(u)
sized = urllib.request.urlopen(u + "sized")
_asmh_write()
'''
    with tempfile.TemporaryDirectory() as d:
        subprocess.run([sys.executable, "-c", code.replace("%s/observed.json", f"{d}/observed.json").replace("%%", "%")], check=True, timeout=30, env={**os.environ})
        whole, held, sized = json.load(open(f"{d}/observed.json"))["exchanges"]
    assert whole["ms"] >= 400 and held["ms"] is None
    assert sized["ms"] >= 400 and sized["whole"] is True


@pytest.mark.parametrize("now", [{("h", "another body")}, {("another", "d")}, {("h", "d"), ("added", "d")}, set()])
def test_a_run_of_tests_that_were_replaced_is_no_measurement(now):
    """P2-IR03: the numbers of a test that no longer decides the obligation, or without one that was added, are of other inputs."""
    whole = run(A=rows([10.0]), B=rows([10.0]))
    got = _of_runs(T, SCOPE, [whole], lambda o: now if o == "B" else {("h", "d")})
    assert "value" not in got and "obligation B ran other protected tests than those in force" in got["why"], got
    slow = run("A0", A=rows([900.0]), B=[{**rows([900.0])[0], "test_digest": "old"}])                    # nor does it make the worst of all runs
    assert _of_runs(T, SCOPE, [slow, whole], NOW_TESTS)["value"] == 10.0
