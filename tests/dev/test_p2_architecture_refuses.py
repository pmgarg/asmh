"""CR-0078 (P2C-06): a change that breaks an accepted architecture rule is not merged; it goes back to its builder with the evidence. What
the target branch already broke, a check nobody can decide and an operation a later task builds refuse nothing."""
from __future__ import annotations

import copy
import json
import time
from types import SimpleNamespace
from pathlib import Path

import pytest

from asmh.arch.adr_checks import check_layering
from asmh.core.api import thaw
from asmh.sched import phase2_gates as PG
from asmh.sched.phase2_gates import _EXIT, GateControl
from tests.dev import test_p2_lane_b_composed as LB
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_lane_b_composed import flow  # noqa: F401
from tests.dev.test_verify_service import GOOD, needs_grader

BACK = {"calc/deep.py": "def f():\n    import server\n    return server\n"}             # core imports service
RULE = [{"kind": "LAYERING", "ref": LB.LAYERS}]


def rounds(f, n=3):
    return [a for _ in range(n) for w in ("integration", "phase2") for a in f.worker(w)]


@needs_grader
def test_a_change_that_breaks_a_rule_goes_back_to_its_builder(flow):  # noqa: F811
    f = flow(extra=BACK)
    adr = f.adr(RULE)
    assert f.verify()[0]["action"] == "T12"
    (wait,) = f.worker("integration")
    assert wait["action"] == "WAITING"
    f.worker("phase2")
    (out,) = f.worker("integration")
    assert out["action"] == "RETURNED_TO_PLANNING" and adr in str(out["reasons"]) and "calc.deep" in str(out["reasons"]), out
    (rec,) = f.rows("architecture_evaluation")
    assert [b["kind"] for b in rec["broken"]] == ["LAYERING"] and rec["already"] == []
    assert f.gate_items("ARC-1")[0]["result"]["outcome"] == "FAIL"
    # ---- the same commit and tree for another build task: what is not charged to a change depends on its task, so this record is none of its own
    mine, other = f.request(), "art_01J00000000000000000000007"
    with f.p.store.read() as u:
        data = thaw(u.projections.get("record:merge_request", mine.id).data)
    for v, (task, code) in enumerate(((mine.task, "ARCHITECTURE_RULE_BROKEN"), ("tsk_01J00000000000000000000007", "ARCHITECTURE_NOT_CHECKED"))):
        f.p.eng.put_record("merge_request", other, {**data, "task": task}, project_id=f.p.prj, actor=LB.IF.SVC, idempotency_key=task, expected_version=v)
        assert [r.code for r in f.p.cp.phase2.gates.broken_rules(f.p.prj, other)] == [code]


@needs_grader
def test_what_the_target_branch_already_broke_does_not_refuse_the_change(flow, monkeypatch):  # noqa: F811
    real = LB.Flow._candidate

    def candidate(self, tmp_path, extra):
        wc = real(self, tmp_path, extra)
        LB.git(wc, "checkout", "-q", "main")                          # the same violation is on main before the change
        for k, v in {**BACK, "calc/__init__.py": GOOD, "server.py": (wc / "server.py").read_text() if (wc / "server.py").exists() else "X = 1\n"}.items():
            (wc / k).parent.mkdir(parents=True, exist_ok=True)
            (wc / k).write_text(v)
        LB.git(wc, "add", "-A")
        LB.git(wc, "commit", "-qm", "old code")
        LB.git(wc, "checkout", "-q", "cand")
        LB.git(wc, "merge", "-q", "-X", "ours", "main", "-m", "take main")
        self.sha = LB.git(wc, "rev-parse", "HEAD")
        return wc
    monkeypatch.setattr(LB.Flow, "_candidate", candidate)
    f = flow()
    f.adr(RULE)
    assert f.verify()[0]["action"] == "T12"
    f.merge()
    (rec,) = f.rows("architecture_evaluation")
    assert rec["broken"] == [] and len(rec["already"]) == 1
    assert f.gate_items("ARC-1")[0]["result"]["outcome"] == "FAIL"           # the signed evidence still says so
    planned = lambda: [t.data for t in f.p.listing("task") if any(x.get("type") == "ARCHITECTURE_RULE" for x in t.data.get("reason") or ())]  # noqa: E731
    (repair,) = planned()                                                    # and it is not only reported: its repair is planned, once
    assert repair["kind"] == "PLANNING" and rec["already"] == [x["id"] for x in repair["reason"]] and "calc.deep" in str(repair["reason"])
    f.worker("phase2")
    assert len(planned()) == 1


@needs_grader
def test_a_rule_nobody_can_decide_refuses_nothing(flow):  # noqa: F811
    f = flow()
    f.adr([{"kind": "LAYERING", "ref": "json:" + json.dumps({"layers": [{"name": "ui", "modules": ["ui"]}, {"name": "core", "modules": ["calc"]}]})}])
    assert f.verify()[0]["action"] == "T12"
    f.merge()
    assert f.rows("architecture_evaluation")[0]["broken"] == [] and f.gate_items("ARC-1")[0]["result"]["outcome"] == "FAIL"


@pytest.mark.parametrize("have, before, broken", [
    (set(), None, []), ({"REQ-2.AC1"}, None, ["IFC-2"]), ({"REQ-2.AC1"}, ["IFC-2: GET /b not in the OpenAPI document"], [])])
def test_a_missing_operation_counts_once_its_task_is_merged(monkeypatch, have, before, broken):
    """Without a plane: the rule is asked for one evaluation at a time."""
    row = lambda ev: {"check_id": "ADR-1@1#0:CONTRACT_TEST", "adr": {"id": "ADR-1"}, "kind": "CONTRACT_TEST", "verdict": "FAIL", "evidence": ev}  # noqa: E731
    g, put = GateControl.__new__(GateControl), []
    comp = {"interfaces": [{"id": "IFC-1"}, {"id": "IFC-2"}], "test_obligations": [{"interfaces": ["IFC-2"], "criteria": ["REQ-2.AC1"]}]}
    monkeypatch.setattr(GateControl, "_design", staticmethod(lambda *_a: comp))
    monkeypatch.setattr(GateControl, "_delivered", staticmethod(lambda *_a: have))
    g._results = lambda *_a: [row(before)] if before else [{**row([]), "verdict": "UNVERIFIABLE"}]

    class Read:
        projections = SimpleNamespace(list=lambda _t: [])                    # no task yet

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False
    g.cp = SimpleNamespace(store=SimpleNamespace(read=Read), phase2=SimpleNamespace(files=lambda *_a: {}),
                           engine=SimpleNamespace(put_record=lambda _k, _i, body, **_kw: put.append(body)))
    g.composed = {"p": {"host": SimpleNamespace(tree_of=lambda c: "t", export_tree=lambda t, d: d)}}
    mr = SimpleNamespace(task="tsk", requested_commit="c", integration=SimpleNamespace(record={"tree": "t", "target_revision": "b"}))
    g._record_broken("p", mr, "s", [SimpleNamespace(check_id="ADR-1@1#0:CONTRACT_TEST")], [row(["IFC-2: GET /b not in the OpenAPI document"])])
    assert [e.partition(":")[0] for b in put[0]["broken"] for e in b["evidence"]] == broken


def fitness(limit):
    return {"kind": "FITNESS_FUNCTION", "ref": "json:" + json.dumps({"metric": "python lines", "max": limit})}


@needs_grader
@pytest.mark.parametrize("extra, checks, says", [
    ({"calc/deep.py": "import importlib, os\nS = importlib.import_module(os.environ.get('M', 'server'))\n"}, RULE, "keeps the check of"),
    ({"calc/deep.js": "const s = require('../server.js');\n"}, RULE, "../server.js is outside calc"),
    ({"calc/big.py": "X = 1\n" * 50}, [fitness(1), *RULE], "python lines")], ids=["an import nobody can read", "another language", "a missed limit"])
def test_a_change_that_hides_a_rule_or_misses_a_limit_goes_back_to_its_builder(flow, monkeypatch, extra, checks, says):  # noqa: F811
    """V-UE-03, V-UE-04: the target branch could be judged and kept the limit; this change ends that."""
    if "calc/big.py" in extra:
        monkeypatch.setattr("asmh.verify.gate_checks.tree_counts", lambda files: ({"python lines": 50.0 if "calc/big.py" in files else 1.0}, {}))
    f = flow(extra=extra)
    adr = f.adr(checks)
    assert f.verify()[0]["action"] == "T12"
    f.worker("integration")
    f.worker("phase2")
    (out,) = f.worker("integration")
    assert out["action"] == "RETURNED_TO_PLANNING" and adr in str(out["reasons"]) and says in str(out["reasons"]), out


WEB = {"layers": [{"name": "web", "modules": ["shop.web"]}, {"name": "core", "modules": ["shop.core"]}]}
SHOP = {"shop/__init__.py": "", "shop/core/__init__.py": "X = 1\n", "shop/web/__init__.py": "from shop import core\n", "shop/core/a.js": "export default 1\n"}


@pytest.mark.parametrize("path, text, read", [
    ("static/app.js", "document.title = 'shop'; fetch('/api')\n", True), ("static/a.js", "import {b} from './b.js';\nexport * from \"./c.js\"\n", True),
    ("static/min.js", 'import{a}from"./b";import"./c.js";const x=`a ${1}`;', True), ("static/r.tsx", "import React from 'react'\nimport { q } from '@tanstack/query'\n", True),
    ("static/late.js", "import('./b.js').then(go)", True), ("templates/list.html", "<p>imported from 'shop.core'</p><script>go()</script>", True),
    ("templates/m.html", "<script type=module>import b from '/static/b.js'</script>", True), ("static/cdn.js", "import x from 'https://cdn.example/x.js'", True),
    ("x.js", "import a from '../core/a.js'", False), ("x.js", "const a = require('../core/a')", False), ("x.js", "import(name)", False), ("x.js", "import('./' + name)", False),
    ("x.js", "import('../core/' + name)", False), ("x.js", "import(`./${name}`)", False), ("x.js", "import a from 'shop/core/a'", False), ("x.js", "import a from '@/core/a'", False),
    ("x.js", "import a from '#core'", False), ("x.html", "<script type=module>import a from '/core/a.js'</script>", False),
    ("x.js", "require('child_process').exec('python -m shop.core')", False), ("run.sh", "#!/bin/sh\npython -m shop.core\n", False)])
def test_a_pages_own_script_keeps_no_python_rule_from_being_decided(path, text, read):
    """V-WD-03: the ordinary shape of a Python web product. A script that takes files of another part, or that nobody can follow, still does."""
    now, base = check_layering(WEB, {**SHOP, f"shop/web/{path}": text}), check_layering(WEB, SHOP)
    assert base["verdict"] == "PASS"
    assert bool(PG._hidden_by(now, base)) is not read, now
    if not read:
        assert "outside" in now["evidence"][0] and path in str(now["evidence"][1:]), now


CASES = json.loads((Path(__file__).parent / "data/script_loads_cases.json").read_text())


@pytest.mark.parametrize("kind, case", [(k, c) for k in ("wrong", "honest") for c in CASES[k]], ids=lambda x: x if isinstance(x, str) else x["name"].replace(" ", "-"))
def test_a_page_and_its_script_are_judged_by_what_they_load(kind, case):
    """V-YB-02, CR-0078 clause 5: read from the syntax, so words, comments and texts are no imports, and every way to load a file is one."""
    base = {"shop/__init__.py": "", "shop/core/__init__.py": "X = 1\n", "shop/core/db.js": "export const db = 1;\n", "shop/web/__init__.py": "from shop import core\n",
            "shop/web/static/util.js": "export const u = 1;\n", **case.get("files", {})}
    was, now = check_layering(WEB, base), check_layering(WEB, {**base, f"shop/web/{case['path']}": case["text"]})
    assert was["verdict"] == "PASS"
    hidden = PG._hidden_by(now, was)
    assert bool(hidden) is (kind == "wrong") and all(case["path"] in h for h in hidden) and all("line " in h for h in hidden), now


def test_a_large_or_odd_script_is_read_in_bounded_work_or_named_as_not_read(monkeypatch):
    """V-YEE, avoid list kind 13: one text cannot hold the check for minutes, and one that would is a place the check could not read."""
    from asmh.repo import script_loads as S
    end = "import('./a.js')"
    for text in ("if(a){}" + "else if(a){f(1)}" * 5000 + end, "(" * 5000 + "a" + ")" * 5000 + ";" + end, "function f(e,t){var n=e[t];return n&&n.b('x')}\n" * 10000 + end,
                 "import(" + "+".join(["'a'"] * 3000) + ")"):
        t0, got = time.monotonic(), S.script_loads(text)
        assert len(got.named) == 1 and not got.unread and time.monotonic() - t0 < 20
    t0 = time.monotonic()
    S.page_loads("<p>{{ a </p>" * 50000), S.page_loads("<style>" + "@media print{#a{b:c}}" * 50000 + "</style>")
    assert time.monotonic() - t0 < 20
    monkeypatch.setattr(S, "MAX_WORK", 1000)
    (why,) = S.script_loads("x();" * 2000 + end).unread
    assert "too large" in why


ONE = {"layers": [{"name": "ui", "modules": ["ui"]}, {"name": "core", "modules": ["calc"]}]}
HIDDEN = "import importlib, os\nS = importlib.import_module(os.environ['M'])\n"
CLEAN = {"ui.py": "import calc\n", "calc.py": "X = 1\n"}


@pytest.mark.parametrize("base, now, refused", [
    (CLEAN, {**CLEAN, "calc.py": HIDDEN}, True), (CLEAN, {**CLEAN, "calc.py": "def ("}, True), (CLEAN, {"calc.py": "X = 1\n"}, True),      # its layer is gone
    ({**CLEAN, "calc.py": HIDDEN}, {**CLEAN, "calc.py": "Y = 2\n" + HIDDEN}, False),                             # the same place, two lines further down
    ({**CLEAN, "calc.py": HIDDEN}, {**CLEAN, "calc.py": HIDDEN + "T = importlib.import_module(os.environ['M'])\n"}, True),                 # a second one
    ({**CLEAN, "calc.py": HIDDEN}, {**CLEAN, "calc.py": HIDDEN, "new.py": "X = 1\n"}, False),
    ({"calc.py": "import ui\n", "ui.py": "\n"}, {"calc.py": "import ui\n" + HIDDEN, "ui.py": "\n"}, True),       # beside a violation that was there before
    ({}, {"calc.py": "X = 1\n"}, False), ({}, {"calc.py": HIDDEN}, True)])                                      # the first change of a new product
def test_only_what_the_change_itself_hides_refuses_it(base, now, refused):
    was, now = check_layering(ONE, base), check_layering(ONE, now)
    assert bool(PG._hidden_by({"verdict": "PASS", **now}, was)) is refused, (was, now)
    assert PG._hidden_by({"verdict": "PASS", **was}, copy.deepcopy(was)) == []


def test_a_command_that_failed_before_and_after_is_one_violation():
    assert _EXIT.sub("", "alembic check -> exit 1") == _EXIT.sub("", "alembic check -> exit -9") == "alembic check"


def test_a_repair_of_old_code_is_planned_once_at_a_time_and_ends_with_the_owner():
    tasks, asked, opened = [], [], []
    task = lambda i, kind, state, why=(): SimpleNamespace(entity_id=i, state=state, data={"project_id": "p", "kind": kind, "reason": list(why)})  # noqa: E731
    why, old = [{"type": "ARCHITECTURE_RULE", "id": "C1"}], [{"check_id": "C1", "adr": {"id": "ADR-1"}, "evidence": ["a imports b"]}]
    view = SimpleNamespace(projections=lambda _t: tasks)
    g = GateControl.__new__(GateControl)
    with pytest.MonkeyPatch.context() as m:
        m.setattr("asmh.sched.phase2_gates.open_planning_task", lambda ctx, pid, kind, reason: opened.append((kind, reason)))
        plan = lambda: g._plan_repair(SimpleNamespace(view=view), "p", old, "now")  # noqa: E731
        tasks.append(task("now", "IMPLEMENTATION", "AWAITING_MERGE"))
        plan()
        assert [k for k, _r in opened] == ["PLANNING"] and opened[0][1][0]["evidence"] == ["a imports b"]
        tasks.append(task("t1", "PLANNING", "RUNNING", why))
        plan()                                                       # it is being planned
        tasks[-1].state = "SUCCEEDED"
        tasks.append(task("t2", "REPAIR", "READY"))
        plan()                                                       # it is being built
        assert len(opened) == 1 and g._repairs("p", "C1", "now", view) == (True, 1)
        tasks[-1].state = "SUCCEEDED"
        plan()                                                       # the rule is still broken: one more
        tasks.append(task("t3", "PLANNING", "SUCCEEDED", why))
        plan()
        assert len(opened) == 2 and g._repairs("p", "C1", "now", view) == (False, 2) and not asked      # now the owner is told
