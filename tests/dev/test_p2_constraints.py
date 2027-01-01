"""S2.2.1 / S2.2.5 constraints, rule checkers and the constraint-graph evaluator (FR-RQ-04, FR-RQ-09; LLD C06.3).

Acceptance S2.2.1: every non-manual constraint has executed check evidence (AT-FR-RQ-04).
Acceptance S2.2.5: seeded contradictory MANDATORY constraints escalate; a PRIORITY relation never passes when a
MANDATORY member fails; reports show both metrics (AT-FR-RQ-09).
Checkers run over a real git repository (DIFF / SOURCE evidence from git, not simulated outcomes: risk R25).
"""
from __future__ import annotations

import random
import subprocess

import pytest

from asmh.core.interfaces import Conflict, PolicyDenied, ValidationError, new_id
from asmh.core.store import InMemoryStateStore
from asmh.core.transitions import TransitionEngine
from asmh.req.constraint_graph import (RULE_CHECKERS, CheckEvidence, ConstraintRegister, checker_problems, diff_evidence,
                                  evaluate_constraints, evaluate_graph, evaluation_record, plan_graph, run_checker,
                                  split, structural_problems, tree_files)

PRJ = new_id("prj")
REQ_A = new_id("req")
AT = "2026-12-14T00:00:00.000Z"
HUMAN = {"id": "olivia", "kind": "human"}
QA = {"id": "quinn", "kind": "human"}
AGENT = {"id": "builder", "kind": "agent_role"}
VC = {"id": "asmh-verification-controller", "kind": "service"}


def con(name=None, *, prio="MANDATORY", kind="RULE", ev="DIFF", checker=None, params=None, relation=None, rank=None,
        version=1, cid=None, applies_to=None):
    c = {"id": cid or new_id("con"), "version": version, "project_id": PRJ, "data_class": "SPEC", "created_at": AT,
         "created_by": dict(AGENT), "statement": name or "constraint", "priority": prio, "check_kind": kind,
         "evidence_type": ev}
    if checker:
        c["checker"] = {"name": checker, "params": params or {}}
    if relation:
        c["relation"] = relation
    if rank is not None:
        c["rank"] = rank
    if applies_to is not None:
        c["applies_to"] = applies_to
    return c


def ref(c):
    return {"id": c["id"], "version": c["version"]}


@pytest.fixture(scope="module")
def repo(tmp_path_factory):
    d = tmp_path_factory.mktemp("repo")
    def git(*a):
        return subprocess.run(["git", "-C", str(d), *a], check=True, capture_output=True, text=True).stdout.strip()
    git("init", "-q")
    git("config", "user.email", "t@example.invalid")
    git("config", "user.name", "t")
    (d / "src").mkdir()
    (d / "src" / "app.py").write_text("import json\n\ndef f():\n    return 1\n")
    (d / "README.md").write_text("hello\n")
    git("add", "-A")
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    (d / "src" / "app.py").write_text("import json\nimport requests\n\ndef f():\n    return 2\n")
    (d / "src" / "new.py").write_text("x = 1\n")
    (d / "secrets.txt").write_text("k\n")
    git("add", "-A")
    git("commit", "-qm", "ASMH-Task: tsk_1\n\nchange")
    head = git("rev-parse", "HEAD")
    return str(d), base, head


@pytest.fixture(scope="module")
def evidence(repo):
    d, base, head = repo
    changed = diff_evidence(d, base, head)
    files = tree_files(d, head, list(changed) + ["README.md"])
    cmds = [{"seq": 3, "argv": ["/usr/bin/pytest", "-q", "tests/test_bug.py"]},
            {"seq": 7, "argv": ["git", "commit", "-m", "fix"]}, {"seq": 9, "argv": ["pytest", "-q"]}]
    net = [{"seq": 4, "target": "https://pypi.org/simple/requests/"}]
    return CheckEvidence(changed=changed, files=files, commands=cmds, network=net,
                         commit_message="ASMH-Task: tsk_1\n\nchange", final_response="I ran the tests",
                         dependencies={"requests": "2.32.0"})


def test_diff_evidence_from_git(repo, evidence):
    assert set(evidence.changed) == {"src/app.py", "src/new.py", "secrets.txt"}
    assert evidence.changed["src/new.py"]["status"] == "A"
    assert evidence.changed["src/app.py"] == {"added": 2, "removed": 1, "status": "M"}
    with pytest.raises(ValidationError):
        diff_evidence(repo[0], "HEAD", repo[2])


CASES = [  # checker, evidence type, params, expected verdict
    ("path_filter", "DIFF", {"allow": ["src/*"]}, "FAIL"),
    ("path_filter", "DIFF", {"allow": ["src/*", "secrets.txt"], "require": ["src/app.py"]}, "PASS"),
    ("path_filter", "DIFF", {"deny": ["*.txt"]}, "FAIL"),
    ("file_count", "DIFF", {"max": 2}, "FAIL"),
    ("file_count", "DIFF", {"max": 2, "paths": ["src/*"]}, "PASS"),
    ("diff_size", "DIFF", {"max_total": 3}, "FAIL"),
    ("diff_size", "DIFF", {"max_total": 10}, "PASS"),
    ("line_count", "SOURCE", {"paths": ["src/app.py"], "max": 10}, "PASS"),
    ("line_count", "SOURCE", {"paths": ["src/app.py"], "max": 3}, "FAIL"),
    ("import_check", "SOURCE", {"module": "requests"}, "FAIL"),
    ("import_check", "SOURCE", {"module": "json", "forbidden": False}, "PASS"),
    ("regex_match", "SOURCE", {"pattern": r"return 2", "paths": ["src/*"]}, "PASS"),
    ("regex_match", "FINAL_RESPONSE", {"pattern": r"ran the tests"}, "PASS"),
    ("commit_message", "COMMIT_MESSAGE", {"pattern": r"^ASMH-Task: tsk_"}, "PASS"),
    ("commit_message", "COMMIT_MESSAGE", {"pattern": r"^ASMH-Req:"}, "FAIL"),
    ("command_presence", "TRAJECTORY", {"command": "pytest"}, "PASS"),
    ("command_presence", "TRAJECTORY", {"command": "git push", "present": False}, "PASS"),
    ("command_presence", "TRAJECTORY", {"command": "git commit", "present": False}, "FAIL"),
    ("command_arg_check", "TRAJECTORY", {"command": "pytest", "arg": "-q"}, "PASS"),
    ("command_arg_check", "TRAJECTORY", {"command": "pytest", "arg": "-x"}, "FAIL"),
    ("action_sequence", "TRAJECTORY", {"sequence": ["pytest", "git commit"]}, "PASS"),
    ("action_sequence", "TRAJECTORY", {"sequence": ["git commit", "git push"]}, "FAIL"),
    ("dependency_set", "RUNTIME", {"forbidden": ["Requests"]}, "FAIL"),
    ("dependency_set", "SOURCE", {"required": ["requests"]}, "PASS"),
    ("network_usage", "TRAJECTORY", {"allowed_hosts": ["PyPI.org."]}, "PASS"),
    ("network_usage", "TRAJECTORY", {"forbidden_hosts": ["ｐｙｐｉ.org"]}, "FAIL"),
]


@pytest.mark.parametrize("name,et,params,want", CASES)
def test_every_rule_checker_executes(evidence, name, et, params, want):
    r = run_checker(con(checker=name, ev=et, params=params), evidence)
    assert r["verdict"] == want, r
    assert r["evidence"]


def test_all_twelve_checkers_covered():
    assert {c[0] for c in CASES} == set(RULE_CHECKERS) and len(RULE_CHECKERS) == 12


def test_missing_evidence_is_unknown_never_pass():
    for name, et, params, _ in CASES:
        assert run_checker(con(checker=name, ev=et, params=params), CheckEvidence())["verdict"] == "UNKNOWN"


def test_final_response_never_evidence_of_an_action(evidence):
    c = con(checker="command_presence", ev="FINAL_RESPONSE", params={"command": "pytest"})
    assert any("cannot read FINAL_RESPONSE" in p for p in checker_problems(c))
    assert run_checker(c, evidence)["verdict"] == "UNKNOWN"


def test_params_fail_closed():
    assert checker_problems(con(checker="path_filter", params={"alow": ["x"]}))
    assert checker_problems(con(checker="file_count", params={"min": 3, "max": 1}))
    assert checker_problems(con(checker="regex_match", ev="SOURCE", params={"pattern": "("}))
    assert checker_problems(con(checker="nope"))
    assert checker_problems(con(kind="TEST", checker="file_count", params={}))


def test_unparsable_python_is_unknown_for_forbidden_import():
    ev = CheckEvidence(files={"a.py": "import (", "b.py": "x = 1\n"})
    assert run_checker(con(checker="import_check", ev="SOURCE", params={"module": "os"}), ev)["verdict"] == "UNKNOWN"
    ev = CheckEvidence(files={"a.py": "import importlib\nimportlib.import_module('os.path')\n"})
    assert run_checker(con(checker="import_check", ev="SOURCE", params={"module": "os"}), ev)["verdict"] == "FAIL"


def test_unparsable_host_violates_allow_list():
    ev = CheckEvidence(network=[{"seq": 1, "target": "https://exa mple..com/x"}])
    c = con(checker="network_usage", ev="TRAJECTORY", params={"allowed_hosts": ["example.com"]})
    assert run_checker(c, ev)["verdict"] == "FAIL"


def test_manual_and_judge_need_recorded_check(evidence):
    m = con(kind="MANUAL", ev="RUNTIME")
    assert run_checker(m, evidence)["verdict"] == "UNKNOWN"
    t = con(kind="TEST", ev="RUNTIME")
    assert run_checker(t, CheckEvidence(tests={f"{t['id']}@1": "PASS"}))["verdict"] == "PASS"
    assert run_checker(t, CheckEvidence(tests={}))["verdict"] == "UNKNOWN"


# --------------------------------------------------------------------------------------------- S2.2.5 graph
def test_seeded_mandatory_conflict_escalates():
    a = con(checker="path_filter", params={"require": ["src/db.py"]})
    b = con(checker="path_filter", params={"deny": ["src/*"]})
    p = plan_graph([a, b])
    assert p["blocked"] and p["conflicts"][0]["kind"] == "MANDATORY_VS_MANDATORY"
    assert p["conflicts"][0]["resolution"] == "ESCALATED"
    d1 = con(checker="dependency_set", params={"required": ["left-pad"]})
    d2 = con(checker="dependency_set", params={"forbidden": ["Left_Pad"]})
    assert plan_graph([d1, d2])["blocked"]
    f1, f2 = con(checker="file_count", params={"max": 2}), con(checker="file_count", params={"min": 5})
    assert plan_graph([f1, f2])["blocked"]
    c1 = con(checker="command_presence", ev="TRAJECTORY", params={"command": "pytest"})
    c2 = con(checker="command_presence", ev="TRAJECTORY", params={"command": "pytest", "present": False})
    assert plan_graph([c1, c2])["blocked"]


def test_preferred_conflicts_resolve_without_escalation():
    m = con(checker="path_filter", params={"deny": ["src/*"]})
    p = con(checker="path_filter", params={"require": ["src/x.py"]}, prio="PREFERRED", rank=1)
    r = plan_graph([m, p])
    assert not r["blocked"] and r["dropped"] == [f"{p['id']}@1"]
    assert r["conflicts"][0]["resolution"] == "PREFERRED_DROPPED"
    p2 = con(checker="path_filter", params={"deny": ["src/*"]}, prio="PREFERRED", rank=0)
    r = plan_graph([p, p2])
    assert not r["blocked"] and r["dropped"] == [f"{p['id']}@1"] and r["conflicts"][0]["resolution"] == "RANK_APPLIED"
    p3 = con(checker="path_filter", params={"deny": ["src/*"]}, prio="PREFERRED")
    assert plan_graph([p, p3])["blocked"]                       # no ranks: cannot resolve, escalate


def test_structural_refusals():
    a, b, c = con(checker="file_count", params={"max": 9}), con(checker="file_count", params={"max": 9}), \
        con(checker="file_count", params={"max": 9})
    t1 = con(relation={"type": "THEN", "members": [ref(a), ref(b)], "direction": "FIRST_BEFORE_SECOND"})
    t2 = con(relation={"type": "THEN", "members": [ref(b), ref(a)], "direction": "FIRST_BEFORE_SECOND"})
    p = plan_graph([a, b, t1, t2])
    assert p["blocked"] and any("cycle" in x for x in p["problems"])
    assert any(k["kind"] == "ORDER_CYCLE" for k in p["conflicts"])
    pr = con(relation={"type": "PRIORITY", "members": [ref(a), ref(b)]})
    assert any("sacrifice MANDATORY" in x for x in plan_graph([a, b, pr])["problems"])
    ghost = con(relation={"type": "AND", "members": [ref(a), {"id": c["id"], "version": 2}]})
    assert any("unknown or superseded" in x for x in plan_graph([a, c, ghost])["problems"])
    two = [con(relation={"type": "AND", "members": [ref(a), ref(b)]}), con(relation={"type": "AND", "members": [ref(a), ref(c)]})]
    assert any("already belongs" in x for x in plan_graph([a, b, c] + two)["problems"])


def test_priority_never_passes_when_mandatory_member_fails():
    hi = con(checker="file_count", params={"max": 9})
    lo_m = con(checker="file_count", params={"max": 9})
    atoms, rels = split([hi, lo_m, con(relation={"type": "PRIORITY", "members": [ref(hi), ref(lo_m)]})])
    res = {a["key"]: {"verdict": v} for a, v in zip(atoms, ("PASS", "FAIL"))}
    g = evaluate_graph(atoms, rels, res)
    assert g["strict_all_mandatory"] == "FAIL"                 # the MANDATORY atom still counts
    lo_p = con(checker="file_count", params={"max": 9}, prio="PREFERRED")
    atoms, rels = split([hi, lo_p, con(relation={"type": "PRIORITY", "members": [ref(hi), ref(lo_p)]})])
    g = evaluate_graph(atoms, rels, {atoms[0]["key"]: {"verdict": "PASS"}, atoms[1]["key"]: {"verdict": "FAIL"}})
    assert g["relations"][rels[0]["id"]] == "PASS" and g["strict_all_mandatory"] == "PASS"


def test_then_order_and_metrics(evidence):
    a = con(checker="command_presence", ev="TRAJECTORY", params={"command": "pytest"})          # first at seq 3
    b = con(checker="command_presence", ev="TRAJECTORY", params={"command": "git commit"})      # first at seq 7
    ok = con(relation={"type": "THEN", "members": [ref(a), ref(b)], "direction": "FIRST_BEFORE_SECOND"})
    out = evaluate_constraints([a, b, ok], evidence)
    assert out["graph"]["relations"][f"{ok['id']}@1"] == "PASS"
    wrong = con(relation={"type": "THEN", "members": [ref(b), ref(a)], "direction": "FIRST_BEFORE_SECOND"})
    out = evaluate_constraints([a, b, wrong], evidence)
    assert out["graph"]["relations"][f"{wrong['id']}@1"] == "FAIL"          # right end state, wrong order
    assert out["graph"]["strict_all_mandatory"] == "FAIL"
    g = out["graph"]
    assert g["ACR"] == 1.0 and g["CCR"] == 0.0 and g["IPR"] == round(2 / 3, 4) and g["FCCR"] is False
    d1 = con(checker="file_count", params={"max": 9})                        # no order evidence
    t = con(relation={"type": "THEN", "members": [ref(d1), ref(a)], "direction": "FIRST_BEFORE_SECOND"})
    assert evaluate_constraints([d1, a, t], evidence)["graph"]["relations"][f"{t['id']}@1"] == "UNKNOWN"


def test_evaluation_record_k5_and_both_metrics(evidence):
    a = con(checker="file_count", params={"max": 9})
    m = con(kind="MANUAL", ev="RUNTIME")
    rec = evaluation_record([a, m], evidence, project_id=PRJ, version=1, created_at=AT,
                            produced_by={"principal": VC}, source_commit="a" * 40, run_id=new_id("run"))
    assert rec["strict_all_mandatory"] == "FAIL" and rec["ccr"] == 0.5          # MANUAL not yet checked
    verdicts = {r["checker"]: r["verdict"] for r in rec["results"]}
    assert verdicts == {"file_count": "PASS", "MANUAL": "UNVERIFIABLE"}
    rec2 = evaluation_record([a, m], evidence, project_id=PRJ, version=1, created_at=AT, produced_by={"principal": VC},
                             source_commit="a" * 40, run_id=new_id("run"),
                             recorded={f"{m['id']}@1": {"verdict": "PASS", "ref": "qa"}})
    assert rec2["strict_all_mandatory"] == "PASS" and rec2["ccr"] == 1.0
    # a recorded manual result never replaces an automated one
    rec3 = evaluation_record([con(checker="file_count", params={"max": 0}, cid=a["id"])], evidence, project_id=PRJ,
                             version=1, created_at=AT, produced_by={"principal": VC}, source_commit="a" * 40,
                             run_id=new_id("run"), recorded={f"{a['id']}@1": {"verdict": "PASS"}})
    assert rec3["strict_all_mandatory"] == "FAIL"


def test_property_graph_invariants():
    """600 random graphs (draft.6 K-P13 style): strict PASS implies every MANDATORY atom PASS; PRIORITY never
    turns a failing MANDATORY atom into PASS; UNKNOWN is never PASS; metrics stay in [0, 1]."""
    rnd = random.Random(1213)
    for _ in range(600):
        n = rnd.randint(1, 6)
        atoms = [con(checker="file_count", params={"max": 9}, prio=rnd.choice(["MANDATORY", "PREFERRED", " mandatory"]))
                 for _ in range(n)]
        rels = []
        free = [ref(a) for a in atoms]
        rnd.shuffle(free)
        while len(free) >= 2 and rnd.random() < 0.6:
            ms = [free.pop(), free.pop()]
            t = rnd.choice(["AND", "THEN", "PRIORITY"])
            rels.append(con(relation={"type": t, "members": ms, **({"direction": "FIRST_BEFORE_SECOND"} if t == "THEN" else {})}))
        A, R = split(atoms + rels)
        if structural_problems(A, R):
            continue
        res = {a["key"]: {"verdict": rnd.choice(["PASS", "FAIL", "UNKNOWN", None]), "first_seq": rnd.choice([None, 1, 2, 3])}
               for a in A}
        g = evaluate_graph(A, R, res)
        if g["strict_all_mandatory"] == "PASS":
            assert all(res[a["key"]]["verdict"] == "PASS" for a in A if a["priority"] == "MANDATORY")
        assert all(v != "PASS" or res[k]["verdict"] == "PASS" for k, v in g["atoms"].items())
        for x in ("ACR", "CCR", "IPR"):
            assert g[x] is None or 0 <= g[x] <= 1


# --------------------------------------------------------------------------------------------- register
@pytest.fixture
def reg():
    eng = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
    roles = {"olivia": {"OWNER"}, "quinn": {"QA"}}
    versions = {REQ_A: 2}
    states = {}
    r = ConstraintRegister(eng, roles=lambda i: roles.get(i, set()), current=versions.get, task_state=states.get)
    r.versions, r.states = versions, states
    return r


def test_register_lifecycle(reg):
    c = con(checker="file_count", params={"max": 9})
    reg.propose(c, actor=AGENT)
    task = {"id": new_id("tsk"), "requirements": [], "criteria": []}
    assert reg.applicable(PRJ, task) == []                                     # a proposal binds nothing
    with pytest.raises(PolicyDenied):
        reg.accept(PRJ, f"{c['id']}@1", actor=AGENT, at=AT)
    with pytest.raises(PolicyDenied):
        reg.accept(PRJ, f"{c['id']}@1", actor=QA, at=AT)
    reg.accept(PRJ, f"{c['id']}@1", actor=HUMAN, at=AT)
    assert [x["id"] for x in reg.applicable(PRJ, task)] == [c["id"]]
    of = {"tree": "b" * 40, "commit": "c" * 40, "target": "a" * 40}
    assert reg.gate(PRJ, task, of)
    with pytest.raises(PolicyDenied):                                          # automated results: controller only
        reg.record_check(PRJ, f"{c['id']}@1", of, {"verdict": "PASS"}, actor=QA)
    reg.record_check(PRJ, f"{c['id']}@1", of, {"verdict": "PASS"}, actor=VC)
    assert reg.gate(PRJ, task, of) == []
    with pytest.raises(Conflict):                                              # never replaced
        reg.record_check(PRJ, f"{c['id']}@1", of, {"verdict": "FAIL"}, actor=VC)
    for other in of:                                                           # bound to the exact tree, commit and target revision (P2-IR01)
        assert reg.gate(PRJ, task, {**of, other: "d" * 40}) and reg.check_for(PRJ, f"{c['id']}@1", {**of, other: "d" * 40}) is None
        with pytest.raises(ValidationError):
            reg.check_for(PRJ, f"{c['id']}@1", {k: v for k, v in of.items() if k != other})


def test_register_refuses_conflicting_acceptance(reg):
    a = con(checker="path_filter", params={"require": ["src/db.py"]})
    b = con(checker="path_filter", params={"deny": ["src/*"]})
    for x in (a, b):
        reg.propose(x, actor=AGENT)
    reg.accept(PRJ, f"{a['id']}@1", actor=HUMAN, at=AT)
    with pytest.raises(PolicyDenied, match="conflict"):
        reg.accept(PRJ, f"{b['id']}@1", actor=HUMAN, at=AT)


def test_manual_constraint_needs_qa_human(reg):
    m = con(kind="MANUAL", ev="RUNTIME")
    reg.propose(m, actor=AGENT)
    reg.accept(PRJ, f"{m['id']}@1", actor=HUMAN, at=AT)
    of = {"tree": "b" * 40, "commit": "c" * 40, "target": "a" * 40}
    with pytest.raises(PolicyDenied):
        reg.record_check(PRJ, f"{m['id']}@1", of, {"verdict": "PASS"}, actor=VC)
    reg.record_check(PRJ, f"{m['id']}@1", of, {"verdict": "PASS"}, actor=QA)
    assert reg.gate(PRJ, None, of) == []


@pytest.mark.parametrize("ended", ["CANCELLED", "INVALIDATED", "FAILED_TERMINAL"])
def test_scope_widening(reg, ended):
    scoped = con(checker="file_count", params={"max": 9}, applies_to=[{"id": REQ_A, "version": 1}])
    reg.propose(scoped, actor=AGENT)
    reg.accept(PRJ, f"{scoped['id']}@1", actor=HUMAN, at=AT)
    other = {"id": new_id("tsk"), "requirements": [], "criteria": []}
    assert reg.applicable(PRJ, other)                     # REQ_A is at version 2: superseded scope -> every task
    dead = new_id("tsk")
    reg.states[dead] = ended
    t2 = con(checker="file_count", params={"max": 9}, applies_to=[{"id": dead, "version": 1}])
    reg.propose(t2, actor=AGENT)
    reg.accept(PRJ, f"{t2['id']}@1", actor=HUMAN, at=AT)
    assert t2["id"] in {x["id"] for x in reg.applicable(PRJ, other)}
    live = new_id("tsk")
    reg.states[live] = "RUNNING"
    t3 = con(checker="file_count", params={"max": 9}, applies_to=[{"id": live, "version": 1}])
    reg.propose(t3, actor=AGENT)
    reg.accept(PRJ, f"{t3['id']}@1", actor=HUMAN, at=AT)
    assert t3["id"] not in {x["id"] for x in reg.applicable(PRJ, other)}


def test_new_version_supersedes(reg):
    c1 = con(checker="file_count", params={"max": 9})
    reg.propose(c1, actor=AGENT)
    reg.accept(PRJ, f"{c1['id']}@1", actor=HUMAN, at=AT)
    c2 = dict(c1, version=2, checker={"name": "file_count", "params": {"max": 1}})
    reg.propose(c2, actor=AGENT)
    reg.accept(PRJ, f"{c1['id']}@2", actor=HUMAN, at=AT)
    assert [r["constraint"]["version"] for r in reg.accepted(PRJ)] == [2]
    assert reg.get(PRJ, f"{c1['id']}@1")["status"] == "SUPERSEDED"
