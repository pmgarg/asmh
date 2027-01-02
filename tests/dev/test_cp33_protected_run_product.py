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
from tests.dev import package_start_checks as START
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
    assert len({d["title"] for d in drafts}) == len(drafts)


def test_each_limit_of_the_request_is_a_requirement_of_its_own(monkeypatch):
    """The owner refused "No login, database, outside service or web page" as not singular in the free run of 1 January."""
    monkeypatch.setitem(F.REQUEST_TEXT, _Project.prj, P.TASK)
    for d in P.drafts(_Project):
        for text in (d["title"], d["statement"]):
            named = [w for w in ("login", "database", "outside service", "web page", "8080", "standard library", "file or", "between requests") if w in text.lower()]
            assert len(named) <= 1, (d["title"], named)
        assert len(d["prohibitions"]) <= 1, d["title"]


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


def test_the_start_commands_make_the_condition_that_they_are_named_for(tmp_path):
    """Each passes for this product and fails for one that breaks just its condition."""
    def ends(server, how, beside=()):
        d = tmp_path / f"{len(list(tmp_path.iterdir()))}" / "target"
        d.mkdir(parents=True)
        (d / "server.py").write_text(server)
        for name, text in beside:
            (d / name).write_text(text)
        _python, *rest = START.argv(str(d / "server.py"), how)
        r = subprocess.run([sys.executable, *rest], env={"PATH": os.environ["PATH"]}, capture_output=True, text=True, timeout=60)
        return r.returncode, r.stderr
    for how in ("installed", "alone", "stdlib"):
        assert ends(P.SERVER, how) == (0, ""), how
        code, said = ends("import sys\nsys.exit('no start')\n", how)
        assert code == 1 and "no start" in said, (how, said)
    helper = ("import helper\n" + P.SERVER, (("helper.py", ""),))
    assert ends(helper[0], "installed", helper[1])[0] == 0 and "No module named 'helper'" in ends(helper[0], "alone", helper[1])[1]
    outside = "import importlib.metadata as m\nassert any(True for _ in m.distributions()), 'no package outside the standard library'\n" + P.SERVER
    assert "no package outside the standard library" in ends(outside, "stdlib")[1]
    silent = P.SERVER.replace('"/health"', '"/other"')
    assert all(ends(silent, how)[0] == 1 for how in ("installed", "alone", "stdlib"))
    # the answer itself counts: no redirect is followed (found by the independent reviewer), no later answer makes up for the first one
    for first in ("302", "301", "204", "500", "503"):
        for when in ("True", "'site' not in sys.modules"):
            once = f"""import sys
from http.server import BaseHTTPRequestHandler as B
_send, _seen = B.send_response, []
def send(self, code, *a):
    other = ({when}) and self.path == "/health" and not _seen
    _seen.append(1) if other else None
    _send(self, {first} if other else code, *a)
    if other and {first} in (301, 302):
        self.send_header("Location", "/health?again")
B.send_response = send
""" + P.SERVER
            for how in ("installed", "alone", "stdlib"):
                code, said = ends(once, how)
                assert (code, f"answered {first}" in said) == ((1, True) if when == "True" or how == "stdlib" else (0, False)), (first, when, how, said)
    # only the started process may be the one that listens: a helper that has left it does not stand for it
    left = "import os, signal, time\nif os.fork() == 0:\n    os.setsid()\n    if os.fork():\n        os._exit(0)\n    signal.alarm(15)\nelse:\n" \
           "    os.wait()\n    time.sleep(60)\n" + P.SERVER
    code, said = ends(left, "installed")
    assert code == 1 and "answered 200" in said and "something else listens" in said, said


def test_a_manifest_without_the_start_commands_is_named():
    """What the protected run asks of the manifest that the QA person signed."""
    def manifest(names, change=None, mandatory=True):
        cli = [{"name": n, "argv": START.argv("{target}/from-package/server.py", how)} for n, how in START.COMMANDS if n in names]
        if change is not None:
            cli[0]["argv"] = change
        steps = [{"do": "cli", "command": n} for n in ("install-package", *names)]
        return {"interfaces": {"cli": cli}, "journeys": [{"id": "j", "mandatory": mandatory, "steps": steps}]}
    every = [n for n, _how in START.COMMANDS]
    assert START.missing(manifest(every)) == [] and START.missing(manifest(every[1:])) == every[:1]
    assert START.missing(manifest(every, change=["true"])) == every[:1] and START.missing(manifest(every, mandatory=False)) == every
    assert START.missing({}) == every and START.in_signed(None, None)["missing"] == every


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
    monkeypatch.setattr(Q, "_packaging", Q._packaging)          # (put back after the test)
    START.extend(Q)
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
        # what stopped E07, on purpose: the design's own names once, corrected in the same run; one test job refused in all three attempts,
        # reopened by the owner's signed answer
        assert [a[1] for a in refused] == ["design_compilation.submit"] + ["protected_test.submit"] * 3, str(refused)
        assert "from STARTING" in str(refused[0]) and "to READY" in str(refused[0])
        assert len(port[0].signed) == 1 and not port[0].refused
        assert not rec.errors, rec.errors
        seen = [f"{a['actor']}: {str(a['action'])[:400]}" for a in rec.actions if a["actor"] not in ("jobs", "scheduler")]
        assert rec.outcome == "DONE", str((rec.outcome, rec.final_state, rec.blockers, sorted(
            (t.data.get("kind"), t.state) for t in p.tasks()), list(dict.fromkeys(seen))[-12:]))
        assert p.conductor.verified_increment() is True
        assert len(p.listing("requirement")) == len(P.REQUIREMENTS)
        # one protected test per criterion a request can show (E2E-04)
        assert len(p.tasks("VERIFICATION_JOB")) == sum(1 for _t, _s, _c, cases, _p in P.REQUIREMENTS for c in cases if c.calls)
        (sv,) = p.listing("record:system_verification")
        assert sv.data["outcome"] == "PASS"
        (man,) = p.listing("record:runtime_manifest")
        assert "installed-package-is-source" in str(thaw(man.data))
        # the start of the installed service, of server.py alone and on the standard library alone is shown by the package journey, which makes
        # each condition itself: no protected test, which starts server.py from the whole source tree, stands for it
        said = {c: case.when for c, (_t, case) in P.approved_cases(p).items() if "TARGET/server.py`" in case.when}
        (methods,) = p.listing("record:verification_methods")
        ways = {c["criterion"]: {(w["obligation"], w["route"]) for w in c["ways"]} for c in thaw(methods.data)["table"]["criteria"]}
        assert {w for c in said for w in ways[c]} == {(o, "PRODUCT_JOURNEY") for o in (
            "TO-START-INSTALLED", "TO-START-FILE-ALONE", "TO-START-STANDARD-LIBRARY")} and len(said) == 3
        (journey,) = thaw(man.data)["record"]["manifest"]["journeys"]
        assert set(said) <= set(journey["criteria"]) and [s["command"] for s in journey["steps"] if s.get("command") in dict(START.COMMANDS)] == [
            n for n, _how in START.COMMANDS]
        from tests.dev import acceptance_run as AR            # as the protected run reports it (protected_run_product.compose)
        channel = type("C", (), {"needs": lambda self, pv, pid: [], "folder": lambda self, pid: tmp_path})()
        told = AR.qa_report(p, {"name": "rehearsal", "loaded": {**suite, "file_sha256": "0" * 64, "checks": 13}, "require_use": "DEVELOPMENT"}, channel, {})
        assert told["start_commands"]["missing"] == [] and told["start_commands"]["manifest"] == told["manifest"]["digest"]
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
