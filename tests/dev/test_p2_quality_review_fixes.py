"""Independent review of the quality gate (S2.2.1 to S2.2.3; FR-AC-01 to FR-AC-03, FR-GT-04; LLD C13.19, C14.1): what stands behind a link, what a
file that is no source is, an import the text does not name, and a merge that waits for nobody.

On the composed phase 2 plane: a tree with a file of no known kind goes back to planning with the file's name, and merges once the builder settled
it; a waiver of QLT-1 for exactly that merge request lets it merge, and one that is expired, revoked, for another request or for another item does
not; a second merge request of the same commit and tree is judged on its own run; a link that leaves the tree refuses the candidate instead of
ending the worker. Trusted: the tree Git holds, the attempts and records of the controllers, the waiver machine (W01 needs the owner's signed
authorization). The names and texts of files are the candidate's."""
from __future__ import annotations

import os

import pytest

from asmh.arch.adr_checks import check_layering, import_graph, unread_imports
from asmh.core.api import PreconditionFailed, ReadView, ValidationError, thaw
from asmh.policy.waiver_authority import WaiverAuthority
from asmh.repo.api import build_index, analyse, diff_change, discover, source_language
from asmh.req.constraint_graph import CheckEvidence, run_checker
from asmh.sched.integration.githost import init_bare
from asmh.sched.phase2_constraints import outside, tree_texts
from asmh.sched.phase2_gates import tree_counts
from asmh.verify.failure_route import REPORT_RECORD
from tests.dev import test_integration_flow as IF
from tests.dev import test_p2_lane_b_composed as LB
from tests.dev.test_approvals import owner_authorization, owner_trust
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_lane_b_composed import flow, git  # noqa: F401
from tests.dev.test_verify_service import needs_grader

LINES = ("maintainability", "max module lines <= 1000 count")
RULE = {"layers": [{"name": "service", "modules": ["service"]}, {"name": "core", "modules": ["core"]}]}
OK = {"service/a.py": "import core.b\n", "core/b.py": "x = 1\n"}
WALLY = {"id": "wally", "kind": "human"}
REASON = {"gate": "QUALITY", "items": ["QLT-1"], "authority": "waiver_authority", "reason": "the file is a data file of a supplier",
          "risk_accepted": "its lines are not counted", "compensating_controls": ["a person read the file"]}


# ------------------------------------------------------------------------------------------------ the plane
def rounds(f, n=2):
    out = []
    for _ in range(n):
        out += f.worker("phase2")
        out += [a for a in f.worker("integration") if a["merge_request"] == f.mr]
        f.p.clock.advance(seconds=30)
        f.p.cp.dispatcher.drain()
    return out


def codes(f, mr=None):
    m = f.plane.integration.requests[mr or f.mr]
    return [r.code for r in f.p.cp.phase2.gates.unmet(f.p.prj, m.integration.record["tree"], f.task, m.id)]


def rebuild(f, change):
    """The planning task the refusal opened plans the work again; its builder's candidate is the first one with ``change`` made to it."""
    p = f.p
    for _ in range(4):
        p.clock.advance(minutes=1)
        p.tick()
    planner = [t for t in p.tasks("PLANNING") if t.state == "LEASED"][-1]
    sig = {"importance": 0.9, "severity": 0.0, "dependency_criticality": 0.5, "repair_cost": 0.3, "regression_history": 0.0, "budget_fit": 1,
           "expected_gain": 0.9, "evidence_uncertainty": 0.1}
    p.cp.capabilities.plan_cycle(p.prj, [{"objective": "o2", "class": "REPAIR", "capability": "CAP-1", "signals": sig}], actor=IF.SVC,
                                 idempotency_key="plan-2")       # what the refused candidate had verified is not verified any more (SR-17)
    item = {**IF.build_item(f.rid), "client_ref": "impl-2", "objective": "o2"}
    item["requirement_refs"] = item["requirement_refs"] + [{"id": r, "version": 1} for r in f.nfrs]
    item["acceptance_criteria_refs"] = item["acceptance_criteria_refs"] + [f"{r}.AC1" for r in f.nfrs]
    (f.task,) = IF.PlannerAdmission(p.eng, p.leases).submit(planner.entity_id, planner.data["lease_token"], {
        "objectives": ["o2"], "add_tasks": [item], "remove_task_ids": []}, idempotency_key="g2")
    p.clock.advance(minutes=1)
    p.tick()
    f.tok = IF.run_task(p, f.task)
    git(f.wc, "checkout", "-q", "-b", "cand2", f.sha)
    change(f.wc)
    git(f.wc, "add", "-A")
    git(f.wc, "commit", "-qm", "settled")
    f.sha = git(f.wc, "rev-parse", "HEAD")
    git(f.wc, "push", "-q", str(f.host.repo), "cand2:cand2")
    ack = f.propose(f.task, f.tok, "merge.request", {"source_branch": "cand2", "target_branch": "main", "commit": f.sha}, "key-merge-02")
    assert ack["status"] == "ACCEPTED", ack
    f.mr = ack["committed"]["id"]
    p.fire("task", f.task, "T06", IF.RUNTIME, token=f.tok)
    p.cp.dispatcher.drain()


@needs_grader
def test_names_people_give_to_documents_and_settings_hold_no_merge(flow):  # noqa: F811
    f = flow(nfrs=[LINES], extra={"LICENSE-MIT": "Permission is hereby granted\n", ".clang-format": "BasedOnStyle: LLVM\n", "NOTICE": "Parts by B.\n",
                                  "CODEOWNERS": "* @b\n"})
    assert f.verify()[0]["action"] == "T12"
    f.merge()


@needs_grader
def test_a_tree_nobody_can_measure_goes_back_to_the_builder_by_name_and_merges_once_it_is_settled(flow):  # noqa: F811
    f = flow(nfrs=[LINES], extra={"calc/rules.zzz": "a -> b\n"})
    assert f.verify()[0]["action"] == "T12"
    (a,) = [x for x in rounds(f) if x["action"] == "RETURNED_TO_PLANNING"]
    assert "calc/rules.zzz" in str(a["reasons"]) and "a name that says what each holds" in str(a["reasons"])
    told = thaw(f.p.proj("task", f.task).data)["integration_refusal"]
    assert "calc/rules.zzz" in str(told["reasons"])                       # what the planner and the next builder read
    with f.p.store.read() as u:
        assert len(list(u.projections.list("record:integration_return"))) == 1     # the bounded return: past its bound the owner decides
    rebuild(f, lambda wc: (wc / "calc/rules.zzz").rename(wc / "calc/rules.txt"))
    assert f.verify()[0]["action"] == "T12"
    f.merge()
    assert "calc/rules.txt" in f.host.tree_paths(f.host.tree_of(f.host.head("main")))


@needs_grader
def test_only_a_waiver_in_force_for_exactly_this_merge_request_lifts_the_target(flow):  # noqa: F811
    f = flow(nfrs=[LINES], extra={"calc/rules.zzz": "a -> b\n"})
    p, g = f.p, f.p.cp.phase2.gates
    assert f.verify()[0]["action"] == "T12"
    f.worker("integration")                                               # the merge tree is verified; nothing is measured yet
    p.cp.directory.principals["wally"] = {"kind": "human", "roles": ["waiver_authority"]}
    p.cp.approval_guards.waiver_authority = WaiverAuthority(owner_authorization(projects=[p.prj], expires_at="2027-12-31T00:00:00Z"), owner_trust(),
                                                            lambda: {}, clock=p.clock.dt)

    def ask(mr=None, hours=2, grant=True, **changes):
        mr = mr or f.mr
        with p.store.read() as u:
            binds = g.binds(ReadView(u), mr) or {"artifact_digests": ["sha256:" + "0" * 64]}
        rid = p.approvals.request(project_id=p.prj, kind="WAIVER", scope={"action": "waive", "target": f"merge_request/{mr}"}, binds=binds,
                                  subject=("merge_request", mr), requested_by=IF.SVC, waiver={**REASON, **changes}, expires_in_s=hours * 3600)
        if grant:
            p.approvals.grant(rid, WALLY, p.approvals.record(rid, "waiver")["binds_digest"], machine="waiver")
            p.cp.dispatcher.drain()
        return rid
    early = ask(hours=100)
    assert codes(f) == ["QUALITY_NOT_MEASURED"]                           # it lifts what an evaluation listed, not a missing evaluation
    f.worker("phase2")
    assert codes(f) == []
    p.approvals.revoke(early, WALLY, machine="waiver")
    want = ["QUALITY_TREE_NOT_MEASURABLE"]
    assert codes(f) == want                                               # revoked
    ask(grant=False)
    assert codes(f) == want                                               # asked for, not granted
    ask(gate="ARCHITECTURE", items=["ARC-3"])
    assert codes(f) == want                                               # another gate's item
    with pytest.raises(PreconditionFailed):
        ask(mr="art_01J00000000000000000000009")                          # a request nobody made
    ask(hours=1)
    assert codes(f) == []
    p.clock.advance(hours=1)                                              # expired: by the clock, whether or not a job moved it
    assert codes(f) == want
    # ---- one for another request, and one for an older target or tree, are not for this one
    ask(hours=5)
    real = p.cp.approval_guards.subject_binds["merge_request"]
    p.cp.approval_guards.subject_binds["merge_request"] = lambda v, i: {**real(v, i), "artifact_digests": ["sha256:" + "1" * 64]}
    assert codes(f) == want
    p.cp.approval_guards.subject_binds["merge_request"] = real
    assert codes(f) == [] and [r.code for r in g.unmet(p.prj, f.request().integration.record["tree"], f.task, "art_01J00000000000000000000009")] != []
    f.p.cp._gates.clear()                                                 # a plane started again composes its gate service itself
    g._mine.clear()
    f.merge()
    assert [q["verdict"] for q in f.rows("quality_evaluation")] == ["UNVERIFIABLE"]          # the record stays what was measured


@needs_grader
def test_a_waiver_that_ends_after_the_authorisation_stops_the_merge_itself(flow):  # noqa: F811
    f = flow(nfrs=[("performance efficiency", "source size <= 10 bytes")])
    f.verify()
    f.worker("integration")
    f.worker("phase2")
    m = f.request()
    assert codes(f) == ["QUALITY_TARGET_MISSED"]
    f.p.cp._gates[f.p.prj].waived = lambda *a: {"QLT-1": ["apr_x"]}
    assert not [r for r in f.plane.integration.merge_decision(m.id)[0] if "QLT-1" in r]
    del f.p.cp._gates[f.p.prj].waived
    assert [r.code for r in f.plane.integration.merge_decision(m.id)[0] if "QLT-1" in r] == ["QUALITY_TARGET_MISSED"]


@needs_grader
def test_a_second_request_of_the_same_commit_and_tree_is_judged_on_its_own_run(flow):  # noqa: F811
    def twice(f):
        f.first = f.propose(f.task, f.tok, "merge.request", {"source_branch": "cand", "target_branch": "main", "commit": f.sha}, "key-merge-00")["committed"]["id"]
    f = flow(nfrs=[("performance efficiency", "max response time <= 5000 ms"), LINES], before_merge=twice)
    assert f.first != f.mr and f.verify()[0]["action"] == "T12"
    f.worker("integration")
    a, b = (f.plane.integration.requests[i] for i in (f.first, f.mr))
    assert a.integration.record["tree"] == b.integration.record["tree"] and a.integration.attempt_id != b.integration.attempt_id
    g, host = f.p.cp.phase2.gates, f.host
    files = f.p.cp.phase2.files(host, a.integration.record["tree"])
    assert g.check(f.p.prj, a, files, None) and codes(f, a.id) == []
    assert codes(f, b.id) == ["QUALITY_NOT_MEASURED"] * 2                  # the other request's evaluation is not this one's
    assert [x["item"] for x in g.check(f.p.prj, b, files, None) if x["action"] == "GATE_EVIDENCE"] == ["QLT-1"]
    rows = {q["merge_request"]: q for q in f.rows("quality_evaluation")}
    assert sorted(rows) == sorted([a.id, b.id]) and codes(f, b.id) == []
    for m in (a, b):
        q = rows[m.id]
        assert q["attempt"] == m.integration.attempt_id and m.integration.attempt_id in str(q["targets"]) and q["verdict"] == "PASS"
    assert g.check(f.p.prj, a, files, None) == [] == g.check(f.p.prj, b, files, None)      # each once
    # ---- a miss blocks the request whose latest verification showed it, and no other one (P2-IR03)
    for n, (of, over) in enumerate(((a, {}), (a, {"attempt": "att_x"}), (b, {"attempt": "att_x"}), (b, {"suite": rows[a.id]["suite"]}))):
        bad = {**rows[of.id], **over, "targets": [{**t, "verdict": "FAIL", "why": "slow"} for t in rows[of.id]["targets"][:1]]}
        f.p.eng.put_record("quality_evaluation", f"art_01J0000000000000000000000{n}", bad, project_id=f.p.prj, actor=IF.SVC, idempotency_key=f"x{n}", expected_version=0)
        assert (codes(f, a.id), codes(f, b.id)) == (["QUALITY_TARGET_MISSED"], []), (n, over)
    own = {**rows[b.id], "targets": [{**t, "verdict": "FAIL", "why": "slow"} for t in rows[b.id]["targets"][:1]]}
    f.p.eng.put_record("quality_evaluation", "art_01J00000000000000000000008", own, project_id=f.p.prj, actor=IF.SVC, idempotency_key="x", expected_version=0)
    assert codes(f, b.id) == ["QUALITY_TARGET_MISSED"]


@needs_grader
def test_signed_evidence_is_not_used_again_when_other_protected_tests_decide(flow, monkeypatch):  # noqa: F811
    """P2-IR03: the same request, commit, target, run, environment and approvals, but another protected test in force. What was signed is no answer now."""
    f = flow(nfrs=[("performance efficiency", "max response time <= 5000 ms")])
    assert f.verify()[0]["action"] == "T12"
    f.worker("integration")
    f.worker("phase2")
    g, m = f.p.cp.phase2.gates, f.request()
    tree, commit = m.integration.record["tree"], m.requested_commit

    def counts():
        with f.p.store.read() as u:
            suites = g.suites(ReadView(u), f.p.prj, m.id)
        return "QLT-1" in {i["item"] for i in g.held(f.p.prj, commit, tree, suites)}, g._judged(f.p.prj, m, suites["asmh-quality-targets"]), codes(f)
    assert counts() == (True, True, [])
    real = g._in_force
    for tests in (lambda now: [*now, ("tst_new", "sha256:" + "1" * 64)], lambda now: [(now[0][0], "sha256:" + "1" * 64)], lambda now: []):
        with monkeypatch.context() as mp:
            mp.setattr(g, "_in_force", lambda project, tests=tests: lambda o: tests(real(project)(o)))
            assert counts() == (False, False, ["QUALITY_NOT_MEASURED"])
            assert f.plane.integration.merge_decision(m.id)[0]
    assert counts() == (True, True, [])                                    # the order in which the store names them says nothing
    monkeypatch.setattr(g, "_in_force", lambda project: lambda o: real(project)(o)[::-1])
    assert counts() == (True, True, [])
    monkeypatch.setattr(g, "_in_force", lambda project: lambda o: [*real(project)(o), ("tst_new", "sha256:" + "1" * 64)])
    acts = g.check(f.p.prj, m, f.p.cp.phase2.files(f.host, tree), None)     # asked again: what this run ran decides nothing now
    assert [(x["item"], x["result"]) for x in acts if x["action"] == "GATE_EVIDENCE"] == [("QLT-1", "UNVERIFIABLE")]
    assert codes(f) == ["QUALITY_NOT_MEASURED"] and "with other protected tests of" in g.outdated(f.p.prj, m.id)


def link(monkeypatch, *links):
    real = LB.Flow._candidate

    def candidate(self, tmp, extra):
        wc = real(self, tmp, extra)
        for at, to in links:
            os.symlink(to, wc / at)
        git(wc, "add", "-A")
        git(wc, "commit", "-qm", "links")
        self.sha = git(wc, "rev-parse", "HEAD")
        return wc
    monkeypatch.setattr(LB.Flow, "_candidate", candidate)


@needs_grader
def test_what_a_link_leads_to_is_measured_and_ruled_on_and_a_dangling_one_is_the_builders_to_settle(flow, monkeypatch):  # noqa: F811
    link(monkeypatch, ("calc/long.py", "../data.txt"))
    f = flow(nfrs=[LINES], extra={"data.txt": "import server\n" + "x = 1\n" * 5000})
    f.adr([{"kind": "LAYERING", "ref": LB.LAYERS}])
    assert f.verify()[0]["action"] == "T12"
    out = rounds(f)
    assert LB.outcomes(f, "ARC-1") == ["FAIL"] and "calc.long" in f.gate_items("ARC-1")[0]["result"]["details"]
    assert f.rows("quality_evaluation")[0]["targets"][0]["measured"] == 5001 and "RETURNED_TO_PLANNING" in [a["action"] for a in out]


@needs_grader
def test_a_dangling_link_is_named_to_the_builder_by_the_target_and_by_the_constraint(flow, monkeypatch):  # noqa: F811
    link(monkeypatch, ("calc/gone.py", "nowhere.py"))
    f = flow(nfrs=[LINES], constraints=[LB.NO_PICKLE])
    f.maintain()
    for a in f.reviews("constraint"):
        f.p.grant(a.entity_id, LB.OWNER)
    f.maintain()
    f.adr([{"kind": "LAYERING", "ref": LB.LAYERS}])
    assert f.verify()[0]["action"] == "T12"
    (a,) = [x for x in rounds(f) if x["action"] == "RETURNED_TO_PLANNING"]
    assert sum("calc/gone.py" in r for r in a["reasons"]) == 3, a          # the import rule, QLT-1 and, since CR-0078, the layers
    assert any(r.startswith("ARC-1") and "calc/gone.py" in r for r in a["reasons"]), a
    assert LB.outcomes(f, "ARC-1") == ["FAIL"] and "calc/gone.py" in f.gate_items("ARC-1")[0]["result"]["details"]


@needs_grader
@pytest.mark.parametrize("to", ["/etc/hostname", "../../x"])
def test_a_link_out_of_the_tree_refuses_the_candidate_and_never_ends_the_worker(flow, monkeypatch, to):  # noqa: F811
    link(monkeypatch, ("calc/out.py", to))
    f = flow(nfrs=[LINES])
    (act,) = [a for _ in range(6) for a in f.verify()]                     # V-RD-04: a FAIL of the candidate, once, and its builder is told why
    assert (act["action"], act["run_outcome"], act["route"]["action"]) == ("T12_REFUSED", "FAIL", "T13"), act
    with f.p.eng.store.read() as u:
        said = str([r.data for r in u.projections.list(f"record:{REPORT_RECORD}")])
    assert "calc/out.py" in said and "leaves it" in said and f.p.proj("task", f.task).state == "FAILED_RETRYABLE", said
    tree = f.host.tree_of(f.host.head("cand"))
    files = f.p.cp.phase2.files(f.host, tree)                             # the release scope and the trace still read such a tree
    assert "calc/out.py" not in files and outside(f.host.repo, tree, files) == ["calc/out.py"]
    with pytest.raises(ValidationError, match="leaves it"):
        f.host.export_tree(tree, f.wc.parent / "x")


@needs_grader
def test_a_repository_that_is_refused_itself_refuses_the_candidate_and_never_ends_the_worker(flow):  # noqa: F811
    """V-VA-07: nobody can say which tree the commit has: a FAIL of the candidate with the reason, once, never an exception of the verifier."""
    f = flow(nfrs=[LINES])
    for g in (f.wc / ".git", f.host.repo):
        (g / "refs" / "heads" / "elsewhere").symlink_to("/etc")
    (act,) = [a for _ in range(6) for a in f.verify()]
    assert (act["action"], act["run_outcome"], act["route"]["action"]) == ("T12_REFUSED", "FAIL", "T13"), act
    with f.p.eng.store.read() as u:
        said = str([r.data for r in u.projections.list(f"record:{REPORT_RECORD}")])
    assert "link" in said and f.p.proj("task", f.task).state == "FAILED_RETRYABLE", said


# ------------------------------------------------------------------------------------------------ files
@pytest.mark.parametrize("name,text", [
    ("LICENSE-MIT", "Permission is hereby granted, free of charge, to any person; subject to:\n"), ("LICENSE.Apache-2.0", "x\n"), ("NOTICE", "x\n"),
    ("COPYING.LESSER", "GNU\n"), ("CODEOWNERS", "* @a\n"), ("MAINTAINERS", "Bo <b@x>\n"), (".clang-format", "BasedOnStyle: LLVM\nIndentWidth: 4\n"),
    (".clang-tidy", "Checks: '-*,bugprone-*'\n"), (".prettierignore", "dist/\n"), ("VERSION", "1.2.3\n"), (".node-version", "20\n"),
    ("ROADMAP", "We plan more of this for next year.\nIt is listed in the tracker.\n\nNothing else is planned at all.\n")])
def test_known_names_and_prose_are_no_source(name, text):
    assert source_language(name, text) is None


@pytest.mark.parametrize("name,text,lang", [
    ("LICENSE-MIT", "import service.a\n", "unknown"), ("LICENSE", "x = 1\n" * 50, "unknown"), ("NOTICE-2", "function f() { return 1 }\n", "unknown"),
    ("PATENTS", "for a in b; do\n rm x\ndone\n", "unknown"), ("COPYING", "package main\n\nfunc main() {}\n", "unknown"), (".fooignore", "from a import b\n", "unknown"),
    (".clang-format", "f()\n", "unknown"), ("LICENSE.py", "x = 1\n", "python"), ("LICENSE", "#!/bin/sh\n", "sh"), ("ROADMAP", "Rm.\nrm -rf x\n", "unknown"),
    ("PLAN", "import os\n", "unknown"), ("PLAN", "make all\n", "unknown"), ("PLAN", "We call f(x) to do it.\n", "unknown"), ("PLAN", "Run the file a.sh now please.\n", "unknown"),
    ("PLAN", "Look at this now.\nmake\n", "unknown"), ("Jenkinsfile", "x\n", "groovy"), ("Gemfile", "gem 'x'\n", "ruby"), ("x.ipynb", "{}\n", "unknown")])
def test_code_under_a_documents_name_or_in_no_known_file_is_never_data(name, text, lang):
    assert source_language(name, text) == lang


def host_with(tmp_path, files, links):
    host, wc = init_bare(tmp_path / "h.git"), tmp_path / "w"
    wc.mkdir()
    git(wc, "init", "-q", "-b", "main")
    for k, v in files.items():
        (wc / k).parent.mkdir(parents=True, exist_ok=True)
        (wc / k).write_text(v)
    for at, to in links.items():
        (wc / at).parent.mkdir(parents=True, exist_ok=True)
        os.symlink(to, wc / at)
    git(wc, "add", "-A")
    git(wc, "commit", "-qm", "x")
    git(wc, "push", "-q", str(tmp_path / "h.git"), "main:main")
    tree = git(wc, "rev-parse", "HEAD^{tree}")
    return host, wc, tree, tree_texts(host.export_tree(tree, tmp_path / "e", outside=False))


def test_a_link_is_read_under_its_own_path_and_one_that_leads_nowhere_is_named(tmp_path):
    host, _, tree, files = host_with(tmp_path, {**OK, "data/big.txt": "import service.a\n" + "x = 1\n" * 5000, "ext/deep/m.py": "y = 1\n"}, {
        "core/c.py": "../data/big.txt", "core/d": "../ext", "core/up": "..", "gone.py": "no.py", "a": "b", "b": "a", "abs.py": "/etc/hostname", "o.py": "../x"})
    assert files["core/c.py"] == files["data/big.txt"] and files["core/d/deep/m.py"] == "y = 1\n" and "core/up/service/a.py" in files
    assert not [p for p in files if "up/core/up" in p] and sorted(outside(host.repo, tree, files)) == ["a", "abs.py", "b", "gone.py", "o.py"]
    m, _ = tree_counts(files)
    assert m["max module lines"] == 5001
    got = check_layering(RULE, files)
    assert got["verdict"] == "FAIL" and "core.c (core) imports service.a" in str(got["evidence"])
    assert "core.up.service.a" in import_graph(files)[0]


def test_links_that_multiply_are_not_read_without_end(tmp_path):
    names = [f"d{i:02}" for i in range(14)]
    host, _, tree, files = host_with(tmp_path, {f"{n}/x.py": "x = 1\n" for n in names}, {f"{a}/{b}": f"../{b}" for a in names for b in names if a != b})
    assert sorted(files) == [f"{n}/x.py" for n in names] and len(outside(host.repo, tree, files)) == 14 * 13


# ------------------------------------------------------------------------------------------------ imports
@pytest.mark.parametrize("text", [
    "import importlib\nimportlib.import_module('..service.a', __package__)\n", "import importlib\nimportlib.import_module('..service.a', package='core')\n",
    "from importlib import import_module as m\nm('service.a')\n", "import importlib as i\ni.import_module(name='service.a')\n", "__import__('service.a')\n",
    "__import__('service', fromlist=['a'])\n", "import builtins\nbuiltins.__import__('service.a')\n", "import runpy\nrunpy.run_module('service.a')\n",
    "exec('import service.a')\n", "from importlib import *\nimport_module('service' + '.a')\n", "import pkgutil\npkgutil.resolve_name('service.a:f')\n",
    "import importlib\nimportlib.import_module(f'service.{\"a\"}')\n",
    # review 4, FD4: a finder, the table of loaded modules, a resource's package, a name of an object
    "import importlib.util as u\ns = u.find_spec('service.a')\nm = s.loader.load_module()\n", "from importlib.machinery import PathFinder\nPathFinder.find_spec('service')\n",
    "import sys\na = sys.modules['service.a']\n", "import sys as s\na = s.modules.get('service' + '.a')\n", "from sys import modules as m\na = m['service.a']\n",
    "from importlib.resources import files\nfiles('service') / 'x'\n", "import pydoc\npydoc.locate('service.a.f')\n", "import pkgutil\npkgutil.get_loader('service.a')\n",
    "from django.utils.module_loading import import_string\nimport_string('service.a.f')()\n", "from .tools import import_string\nimport_string('service.a:f')\n"])
def test_a_dynamic_import_with_a_readable_target_is_an_import(text):
    where = "core/sub/c.py" if "package='core'" in text else "core/c.py"
    files = {"core/__init__.py": "", "service/__init__.py": "", **OK, where: text}
    if "'..service.a'" in text:                                            # relative: one level above the package it starts from
        files = {f"app/{k}": v.replace("core.b", "app.core.b").replace("'core'", "'app.core'") for k, v in files.items()} | {"app/__init__.py": ""}
        rule = {"layers": [{"name": x, "modules": [f"app.{x}"]} for x in ("service", "core")]}
    else:
        rule = RULE
    got = check_layering(rule, files)
    assert got["verdict"] == "FAIL" and "upward dependency" in str(got), got


@pytest.mark.parametrize("text", [
    "import importlib\nn = input()\nimportlib.import_module(n)\n", "from importlib import import_module as m\nlist(map(m, open('x')))\n",
    "import importlib\nf = importlib.import_module\nf('service.a')\n", "import importlib\ngetattr(importlib, 'import_' + 'module')('service.a')\n",
    "import runpy\nrunpy.run_path('service/a.py')\n", "from importlib.util import spec_from_file_location as s\ns('a', 'service/a.py')\n",
    "exec(open('x').read())\n", "import importlib\nimportlib.import_module('.a', input())\n", "__import__(*['service.a'])\n",
    "import importlib\nimportlib.__dict__['import_module']('service.a')\n", "__package__ = 'service'\nfrom importlib import import_module\nimport_module('.a', __package__)\n",
    # review 4, FD4
    "import importlib.util as u\ns = u.find_spec(input())\ns.loader.exec_module(u)\n", "from importlib.machinery import PathFinder as P\nP().find_spec(input())\n",
    "from importlib.metadata import entry_points\nfor e in entry_points(group='x'):\n    e.load()\n", "from importlib import metadata\nmetadata.distribution('x').entry_points[0].load()\n",
    "import pkgutil\nfor f, n, _ in pkgutil.walk_packages():\n    pass\n", "import pkgutil\nfor f, n, _ in pkgutil.iter_modules():\n    f.find_spec(n).loader.load_module(n)\n",
    "import sys\na = sys.modules[input()]\n", "import sys\nfor m in sys.modules.values():\n    m.f()\n", "import sys\nm = sys.modules\nm['service.a']\n",
    "import sys\ngetattr(sys, 'mod' + 'ules')['service.a']\n", "import sys\nsys.meta_path.append(object())\n", "import sys\nsys.__dict__['modules']['service.a']\n",
    "import code\ncode.InteractiveInterpreter().runsource('import service.a')\n", "import timeit\ntimeit.timeit('import service.a')\n"])
def test_an_import_nobody_can_read_leaves_the_rule_and_the_cycles_without_a_verdict_where_it_stands(text):
    got = check_layering(RULE, {**OK, "core/c.py": text})
    assert got["verdict"] == "UNVERIFIABLE" and "core/c.py" in str(got["evidence"]), got
    assert check_layering(RULE, {**OK, "tools/c.py": text})["verdict"] == "PASS"       # in no prefix the rule names
    m, why = tree_counts({**OK, "core/c.py": text})
    assert "import cycles" not in m and "python import cycles" not in m and "core/c.py" in why["import cycles"] and "max function lines" in m
    assert list(unread_imports({**OK, "core/c.py": text})) == ["core/c.py"]


def test_plain_uses_of_the_same_names_hide_nothing():
    text = ("import re, importlib.metadata\nfrom importlib import resources\nimportlib.metadata.version('x')\nre.compile('a')\nm.eval()\nself.exec('x')\n"
            "import importlib.util\nimportlib.util.find_spec('x')\nHAS = importlib.util.find_spec('service.a') is not None\n"
            "import sys\ngetattr(sys, 'frozen', False)\nsys.path.insert(0, 'x')\nold = 'service.a' in sys.modules\nme = sys.modules[__name__]\n"
            "sys.modules.pop('x', None)\nresources.files(__package__)\nresources.files(re)\nresources.files()\n")
    assert unread_imports({"core/c.py": text}) == {} and check_layering(RULE, {**OK, "core/c.py": text})["verdict"] == "PASS"


def test_a_source_folder_that_is_a_package_is_still_imported_without_its_name():
    files = {f"src/{k}": v for k, v in OK.items()} | {"src/core/c.py": "import service.a\n"}
    rule = {"layers": [{"name": x, "modules": [f"src.{x}"]} for x in ("service", "core")]}
    for init in ({}, {"src/__init__.py": ""}, {"src/__init__.py": "", "src/service/__init__.py": "", "src/core/__init__.py": ""}):
        assert check_layering(rule, {**files, **init})["verdict"] == "FAIL", init
    assert import_graph({"src/__init__.py": "", "src/json.py": "", "src/a.py": "import json\n"})[0]["src.a"] == {"json"}     # the standard library's


def test_an_import_rule_and_a_source_rule_read_the_same_way():
    def run(name, params, files, unread=()):
        return run_checker({"check_kind": "RULE", "evidence_type": "SOURCE", "checker": {"name": name, "params": params}},
                           CheckEvidence(files=files, unread=unread))["verdict"]
    rule = {"module": "pickle"}
    assert run("import_check", rule, {"a.py": "x = 1\n"}) == "PASS"
    assert run("import_check", rule, {"a.py": "from importlib import import_module as m\nm('pickle')\n"}) == "FAIL"
    assert run("import_check", rule, {"a.py": "__import__(input())\n"}) == "UNKNOWN" == run("import_check", rule, {"a.py": "x = 1\n"}, ["lib"])
    for name, params in (("line_count", {"paths": ["src/*"], "max": 9}), ("regex_match", {"pattern": "secret", "must_match": False, "paths": ["src/*"]})):
        assert [run(name, params, {"src/a": "x\n"}, u) for u in ((), ["src/gone"], ["src"], ["doc"])] == ["PASS", "UNKNOWN", "UNKNOWN", "PASS"]
    assert run("line_count", {"paths": ["src/*"], "max": 0}, {"src/a": "x\n"}, ["src/gone"]) == "FAIL"


# ------------------------------------------------------------------------------------------------ the repository index
def test_the_index_the_discovery_and_the_impact_follow_links_inside_the_repository_only(tmp_path):
    secret = tmp_path / "secret.py"
    secret.write_text("def leaked():\n    pass\n")
    _, wc, _, _ = host_with(tmp_path, {**OK, "data/big.txt": "def big():\n    return 1\n", "tests/test_c.py": "from core import c\n\n\ndef test_c():\n    c.big()\n"}, {
        "core/c.py": "../data/big.txt", "core/leak.py": str(secret), "conf.yaml": "gone.yaml", "package.json": "gone.json", "go.mod": "/nowhere", "all": "service", "q.sql": "no.sql"})
    ix = build_index(wc)
    assert not [s for s in ix.symbols.values() if s.name == "leaked"] and [s.file for s in ix.symbols.values() if s.name == "big"] == ["core/c.py"]
    assert {"core/leak.py", "conf.yaml", "package.json", "go.mod", "q.sql"} <= set(ix.unparsed) and ix.files["all"]["link"] == "service"
    assert "core/leak.py" in ix.coverage()["unsupported_source"]
    assert any("package.json" in p for p in discover(wc).problems)
    (wc / "data/big.txt").write_text("def big():\n    return 2\n")
    git(wc, "commit", "-qam", "y")
    rep = analyse(ix, diff_change(wc, "HEAD~1", "HEAD"), project_id="prj_01J00000000000000000000001", produced_by={"principal": dict(IF.SVC)}, root=wc)
    assert "tests/test_c.py" in str(rep["affected"]["tests"]) and "core/c.py" in str(rep["uncertainty"])

