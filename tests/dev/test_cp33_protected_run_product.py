"""Rehearsal of the protected free run's content (tests/dev/protected_run_product.py): its requirements state the whole
rehearsal task of the independent reviewer, its product meets them and the reviewer's own checks, and the scripted loop takes them to a
verified increment under a runtime manifest a (synthetic) QA key signed over that suite: no development QA stand-in. No model spend. The
protected run itself (tests/dev/kvm_real_protected_e05.py) uses the same content with Pi, microVMs and the owner's
signed reviews."""
from __future__ import annotations

import ast
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile

import pytest

from asmh.core.api import thaw
from asmh.evals import qa_review as Q
from asmh.req.api import coverage_findings
from asmh.req.linter import lint_criteria
from tests.dev import protected_run_product as P
from tests.dev import test_integration_flow as F
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's fixtures)
from tests.dev.test_integration_flow import evidence, needs_grader  # noqa: F401 (fixture)
from tests.dev.test_e07_signed_escalation import _Signs
from tests.dev.test_cp33_independent_qa import signer as qa_person, typed


class _Project:
    prj = "prj_text"


def test_the_requirements_state_every_part_of_the_request(monkeypatch):
    monkeypatch.setitem(F.REQUEST_TEXT, _Project.prj, P.TASK)
    drafts = P.drafts(_Project)
    for d in drafts:
        assert lint_criteria(d["acceptance_criteria"]) == [], d["title"]
    reqs = [{"id": f"r{n}", "state": "APPROVED", **d} for n, d in enumerate(drafts, 1)]
    assert list(coverage_findings(P.TASK, reqs)) == []


def answer(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            code, body = r.status, json.load(r)
    except urllib.error.HTTPError as e:
        code, body = e.code, json.load(e)
    return {"code": code, **{f"body.{k}": v for k, v in body.items()}}


def test_the_product_meets_every_criterion_with_a_request(tmp_path):
    (tmp_path / "server.py").write_text(P.SERVER)
    run = tmp_path / "run"
    run.mkdir()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = subprocess.Popen([sys.executable, "-I", str(tmp_path / "server.py")], cwd=run,
                              env={"PATH": os.environ["PATH"], "PORT": str(port)})
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5).close()
                break
            except urllib.error.URLError:
                time.sleep(0.1)
        monkey = {"ASMH_TARGET": f"http://127.0.0.1:{port}"}
        cases = [c for _t, _s, _c, cs, _p in P.REQUIREMENTS for c in cs if c.calls]
        (tmp_path / "test_all.py").write_bytes(P.test_body(cases))
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(tmp_path / "test_all.py")],
                           cwd=tmp_path, env={**os.environ, **monkey}, capture_output=True, text=True, timeout=120)
        assert r.returncode == 0 and f"{len(cases)} passed" in r.stdout, r.stdout[-3000:]
        for c in Q.load_suite(P.REHEARSAL / "checks.json")["suite"]["checks"]:       # the reviewer's checks, beside the builder's
            got = answer(f"http://127.0.0.1:{port}{c['path']}")
            assert {e["field"]: got.get(e["field"]) for e in c["expect"]} == {e["field"]: e["equals"] for e in c["expect"]}, c["id"]
    finally:
        server.terminate()
        server.wait(timeout=20)
    assert list(run.iterdir()) == []                                   # nothing was written
    names = {(a.name if isinstance(n, ast.Import) else n.module).split(".")[0]
             for n in ast.walk(ast.parse(P.SERVER)) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
    assert names <= sys.stdlib_module_names, names


def test_build_and_install_carry_the_source_unchanged(tmp_path):
    repo = tmp_path / "repo"
    for k, v in P.FILES.items():
        (repo / k).parent.mkdir(parents=True, exist_ok=True)
        (repo / k).write_text(v)
    env = {"PATH": os.environ["PATH"]}
    subprocess.run(["sh", "build.sh"], cwd=repo, env=env, check=True, timeout=60)
    for artifact, target in ((repo / "dist/product.tar.gz", tmp_path / "a"), (repo, tmp_path / "b")):
        subprocess.run(["sh", str(repo / "install.sh"), str(artifact), str(target)], env=env, check=True, timeout=60)
        assert (target / "server.py").read_text() == P.SERVER and len(list(target.iterdir())) == 1


def _build(p, t):
    """The scripted builder without Pi (as test_integration_flow._build): this product's files, committed and pushed."""
    from tests.dev import test_verify_service as TVS
    ws, branch = p.work / t.entity_id, f"task/{t.entity_id}"
    TVS.git(p.work, "clone", "-q", str(p.product_repo), str(ws))
    TVS.git(ws, "checkout", "-q", "-B", branch, "origin/main")
    for k, v in P.FILES.items():
        (ws / k).parent.mkdir(parents=True, exist_ok=True)
        (ws / k).write_text(v)
    TVS.git(ws, "add", "-A")
    TVS.git(ws, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "Add service")
    TVS.git(ws, "push", "-q", "origin", branch)
    sha = TVS.git(ws, "rev-parse", "HEAD")
    p.repos[t.data["current_run_id"]] = ws
    crit = thaw(t.data["acceptance_criteria_refs"])[0]
    return [("merge.request", "task", {"source_branch": branch, "target_branch": "main", "commit": sha}),
            ("result", None, {"commit": sha, "claims": [f"{crit}: the service answers GET /duration"]})]


class QaPerson(Q.QaManifestChannel):
    """The real channel with a person at the other end: a synthetic key signs each packet as soon as it is written."""

    def step(self, pv, project_id):
        out = super().step(pv, project_id)
        d = self.folder(project_id)
        if out and not (d / Q.DECISION_FILE).exists() and pv.manifest_ready(project_id)[0] is False:
            packet = json.loads((d / Q.PACKET_FILE).read_text())
            n = len(packet["criteria"]) - len(packet["cli_only_criteria"])
            (d / Q.DECISION_FILE).write_text(json.dumps(Q.answer(packet, self.suite, ask=typed("", *["ALL"] * n), **qa_person())))
            out += super().step(pv, project_id)
        return out


@pytest.fixture
def suite(tmp_path):
    f = tmp_path / "suite.zip"
    with zipfile.ZipFile(f, "w") as z:
        for name in ("task.txt", "checks.json"):
            z.write(P.REHEARSAL / name, name)
    return Q.load_suite(f)


@needs_grader
def test_the_scripted_loop_takes_it_to_a_verified_increment(evidence, base_registry, tmp_path, monkeypatch, suite):  # noqa: F811
    from asmh.core.api import SqliteStateStore
    s = SqliteStateStore(tmp_path / "s.db")
    monkeypatch.setattr(F, "TRIAL_REQUEST", {"text": suite["task"]})
    monkeypatch.setattr(F, "dev_qa_register", lambda *a: pytest.fail("the development QA stand-in ran"))
    lines = []
    qa = QaPerson(tmp_path / "review", F.qa_register, suite, require_use="DEVELOPMENT", log=lines.append)
    try:
        clock, port = F.Clock(), []
        p, rec, _op, agents = F.trial(s, evidence=evidence, rounds=120, work=tmp_path / "w", merges=True, clock=clock,
                                      policy_registry=base_registry, qa_review=qa,
                                      human=lambda op: port.append(_Signs(op.p, F.TrialSourceReviewer(op.p, op), tmp_path)) or port[0],
                                      conductor_opts={"human_wait_s": 0, "wait": lambda s: clock.advance(seconds=s)},
                                      script={**P.compose(monkeypatch)["script"], "IMPLEMENTATION": _build})
        # (the planner is asked a second time when building begins; its double hands in the same graph again)
        refused = [a for a in agents.acks if a[2] != "ACCEPTED" and a[0] != "PLANNING"]
        # what stopped E07, on purpose: each test job of one requirement refused in all its attempts, reopened by the owner's signed answer.
        # Phase 2: the compiler makes the test obligations from the approved criteria and the interfaces, so the names in the designer's own
        # steps never reach a reader of needs (names of a criterion do: test_p2_e07_join.py), and the interface's own test job may be
        # for this requirement too (its criterion is the one with the first id)
        cases = P.approved_cases(p)
        health = [t for t in p.tasks("VERIFICATION_JOB") if cases[thaw(t.data)["test_order"]["criteria"][0]][0] == "Health answer"]
        assert health and [a[1] for a in refused] == ["protected_test.submit"] * 3 * len(health), str(refused)
        assert len(port[0].signed) == len(health) and not port[0].refused
        assert not rec.errors, rec.errors
        seen = [f"{a['actor']}: {str(a['action'])[:400]}" for a in rec.actions if a["actor"] not in ("jobs", "scheduler")]
        assert rec.outcome == "DONE", str((rec.outcome, rec.final_state, rec.blockers, sorted(
            (t.data.get("kind"), t.state) for t in p.tasks()), list(dict.fromkeys(seen))[-12:]))
        assert p.conductor.verified_increment() is True
        assert len(p.listing("requirement")) == len(P.REQUIREMENTS)
        # phase 2: the design compiler gives every criterion a request can observe a test of its own; none was sent back to its author
        ordered = [thaw(t.data)["test_order"] for t in p.tasks("VERIFICATION_JOB")]
        served = {i for i, (_t, c) in P.approved_cases(p).items() if c.calls}
        assert {c for o in ordered for c in o["criteria"]} == served and len(ordered) == len({o["obligation_id"] for o in ordered})
        # one protected test per criterion a request can show (E2E-04)
        # beside them a design of the phase 2 compiler has one obligation per interface, with a test of its own (FR-VR-23)
        per_interface = [o for o in ordered if p.cp._obligation(p.prj, o["obligation_id"])["tier"] == 1]
        assert len(ordered) - len(per_interface) == sum(1 for _t, _s, _c, cases, _p in P.REQUIREMENTS for c in cases if c.calls)
        (sv,) = p.listing("record:system_verification")
        assert sv.data["outcome"] == "PASS"
        (man,) = p.listing("record:runtime_manifest")
        assert "installed-package-is-source" in str(thaw(man.data))
        # the verdict packet names what ran: every check of the independent suite passed on the delivered tree
        packet = Q.verdict_packet(p.cp, p.pv, p.prj, suite, isolation={"local": "CONTAINER_NOT_MICROVM"})
        assert Q.readiness_problems(packet) == [], Q.readiness_problems(packet)
        assert {c["id"] for c in Q.suite_checks(suite["suite"])} <= set(packet["session"]["checks"])
        verdict = Q.decide(packet, ask=typed("PASS read the session and the source"), **qa_person())
        assert Q.verdict_problems(packet, verdict, F.qa_register()) == []
        assert Q.verdict_problems({**packet, "delivered": {**packet["delivered"], "commit": "0" * 40}}, verdict, F.qa_register())
        # no agent was shown the suite: no context, task or run record holds one of its texts
        texts = [c["behaviour"] for c in suite["suite"]["checks"]] + [c["id"] + "." + e["field"] for c in suite["suite"]["checks"]
                                                                       for e in c["expect"]]
        with p.store.read() as u:
            shown = {k: json.dumps([thaw(x.data) for x in u.projections.list(k)], default=str)
                     for k in ("task", "execution_run", "record:context_bundle", "record:context_manifest")}
        assert shown["task"] != "[]" and shown["execution_run"] != "[]"
        assert [(k, t) for k, v in shown.items() for t in texts if t in v] == []
    finally:
        s.close()
