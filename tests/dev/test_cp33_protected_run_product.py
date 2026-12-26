"""Rehearsal of the protected free run's content (tests/dev/protected_run_product.py): its requirements state the whole
trial request, its product meets them, and the scripted loop takes them to a verified increment. No model spend. The
protected run itself (tests/dev/kvm_real_protected_e05.py) uses the same content with Pi, microVMs and the owner's
signed reviews."""
from __future__ import annotations

import ast
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

from asmh.core.api import thaw
from asmh.req.api import coverage_findings
from asmh.req.linter import lint_criteria
from tests.dev import protected_run_product as P
from tests.dev import test_integration_flow as F
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's fixtures)
from tests.dev.test_integration_flow import evidence, needs_grader  # noqa: F401 (fixture)


class _Project:
    prj = "prj_text"


def test_the_requirements_state_every_part_of_the_request(monkeypatch):
    monkeypatch.setitem(F.REQUEST_TEXT, _Project.prj, F.TRIAL_REQUEST["text"])
    drafts = P.drafts(_Project)
    for d in drafts:
        assert lint_criteria(d["acceptance_criteria"]) == [], d["title"]
    reqs = [{"id": f"r{n}", "state": "APPROVED", **d} for n, d in enumerate(drafts, 1)]
    assert list(coverage_findings(F.TRIAL_REQUEST["text"], reqs)) == []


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
            ("result", None, {"commit": sha, "claims": [f"{crit}: the add service answers GET /add"]})]


@needs_grader
def test_the_scripted_loop_takes_it_to_a_verified_increment(evidence, base_registry, tmp_path, monkeypatch):  # noqa: F811
    from asmh.core.api import SqliteStateStore
    s = SqliteStateStore(tmp_path / "s.db")
    try:
        p, rec, _op, agents = F.trial(s, evidence=evidence, rounds=60, work=tmp_path / "w", merges=True,
                                      policy_registry=base_registry,
                                      script={**P.compose(monkeypatch)["script"], "IMPLEMENTATION": _build})
        refused = [a for a in agents.acks if a[2] != "ACCEPTED"]
        assert not refused, str(refused)
        assert not rec.errors, rec.errors
        seen = [f"{a['actor']}: {str(a['action'])[:400]}" for a in rec.actions if a["actor"] not in ("jobs", "scheduler")]
        assert rec.outcome == "DONE", str((rec.outcome, rec.final_state, rec.blockers, sorted(
            (t.data.get("kind"), t.state) for t in p.tasks()), list(dict.fromkeys(seen))[-12:]))
        assert p.conductor.verified_increment() is True
        assert len(p.listing("requirement")) == len(P.REQUIREMENTS)
        assert len(p.tasks("VERIFICATION_JOB")) == 5
        (sv,) = p.listing("record:system_verification")
        assert sv.data["outcome"] == "PASS"
        (man,) = p.listing("record:runtime_manifest")
        assert "installed-package-is-source" in str(thaw(man.data))
    finally:
        s.close()
