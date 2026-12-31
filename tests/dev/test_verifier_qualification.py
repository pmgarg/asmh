"""S1.9.9 / checkpoint 12 review D5: verifier qualification bound to the exact verifier (code + executor) and to the exact
suite. The real verifier runs from a suite directory (the format the owner or independent verifier uses for the Z6
held-out suite on their machine); the public development suite here is DESCRIPTIVE and never qualifies a release."""
from __future__ import annotations

import json
import shutil

import pytest

from asmh.core.api import ValidationError
from asmh.verify import qualification as Q
from tests.dev import test_verifier_validation as TVV
from tests.dev.test_evidence import signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_service import C1, C2, VISIBLE, needs_grader

C3 = TVV.C3


def write_suite(root, kind="PUBLIC_DEV"):
    root.mkdir(parents=True)
    cands = [("good-0", "KNOWN_GOOD", None, None, TVV.GOOD), ("good-1", "KNOWN_GOOD", None, None, TVV.GOOD2),
             ("good-2", "KNOWN_GOOD", None, None, TVV.GOOD3)]
    cands += [(k, "SEEDED", m, lv, src) for k, (m, lv, src) in TVV.SEEDED.items()]
    out = []
    for cid, kd, m, lv, src in cands:
        t = root / "candidates" / cid
        (t / "calc").mkdir(parents=True)
        (t / "tests").mkdir()
        (t / "calc" / "__init__.py").write_text(src)
        (t / "tests" / "test_calc.py").write_text(VISIBLE)
        out.append({"id": cid, "kind": kd, "method": m, "level": lv, "tree": f"candidates/{cid}"})
    tests = []
    for n, (crit, body) in enumerate(sorted(dict(TVV.STRONG, **TVV.SEC).items())):
        f = root / "protected" / f"test_{n}.py"
        f.parent.mkdir(exist_ok=True)
        f.write_bytes(body)
        tests.append({"criterion": crit, "obligation_id": f"TO-{n}", "file": f"protected/test_{n}.py",
                      "interface": "calc"})
    (root / "suite.json").write_text(json.dumps({
        "format": Q.SUITE_FORMAT, "id": "calc-dev-1", "kind": kind,
        "plan": {"criteria": [C1, C2, C3], "build_command": ["python", "-m", "compileall", "-q", "."],
                 "timeout_s": 60, "security_relevant": True, "max_mutants": 8},
        "candidates": out, "protected_tests": tests}, indent=1))
    return root


@pytest.fixture(scope="module")
def dev_result(tmp_path_factory):
    root = write_suite(tmp_path_factory.mktemp("suite") / "calc-dev")
    out = tmp_path_factory.mktemp("out") / "q.json"
    code = Q._main(["run", "--suite", str(root), "--out", str(out)])
    return root, code, json.loads(out.read_text())


@needs_grader
def test_the_real_verifier_is_valid_on_the_dev_suite_and_the_result_names_suite_and_version(dev_result):
    root, code, res = dev_result
    assert code == 0 and res["report"]["status"] == "VALID", res["detail"]
    ex = Q.DockerExecutor()
    assert res["verifier_version"] == res["report"]["verifier_version"] == Q.verifier_version(ex)
    assert res["suite"] == {"id": "calc-dev-1", "kind": "PUBLIC_DEV", "digest": Q.suite_digest(root)}
    assert res["isolation"] == "CONTAINER_NOT_MICROVM"
    rows = {r["level"]: r for r in res["report"]["per_level"]}
    assert rows[1]["detected"] == 1 and rows[2]["detected"] == 4
    assert all(r["missed"] == 0 and r["false_alarms"] == 0 for r in rows.values())


@needs_grader
def test_a_public_dev_suite_never_qualifies_a_release_and_a_held_out_one_must_be_approved(dev_result, signer,  # noqa: F811
                                                                                         verifier):  # noqa: F811
    """Review N07: only the controller-signed result counts (an unsigned dict never qualifies)."""
    root, _code, res = dev_result
    ex, iso = Q.DockerExecutor(), {"required_isolation": "CONTAINER_NOT_MICROVM"}
    probs = Q.qualification_problems(Q.sign_result(res, signer), ex, [res["suite"]["digest"]], verifier, **iso)
    assert probs == ["suite calc-dev-1 is PUBLIC_DEV: only a held-out suite (Z6) qualifies a release"]
    held = Q.sign_result(dict(res, suite=dict(res["suite"], kind="HELD_OUT")), signer)
    assert Q.qualification_problems(held, ex, [res["suite"]["digest"]], verifier, **iso) == []
    assert any("not an owner-approved" in p for p in Q.qualification_problems(held, ex, [], verifier, **iso))
    unsigned = dict(res, suite=dict(res["suite"], kind="HELD_OUT"))
    assert any("not authenticated" in p for p in Q.qualification_problems(unsigned, ex, [res["suite"]["digest"]],
                                                                         verifier, **iso))
    assert any("isolation" in p for p in Q.qualification_problems(held, ex, [res["suite"]["digest"]], verifier))


@needs_grader
def test_a_changed_verifier_needs_a_new_qualification(dev_result, monkeypatch, tmp_path, signer,  # noqa: F811
                                                       verifier):  # noqa: F811
    _root, _code, res = dev_result
    ex, iso = Q.DockerExecutor(), {"required_isolation": "CONTAINER_NOT_MICROVM"}
    raw = dict(res, suite=dict(res["suite"], kind="HELD_OUT"))
    held = Q.sign_result(raw, signer)
    invalid = Q.sign_result(dict(raw, report=dict(raw["report"], status="INVALID")), signer)
    assert any("not VALID" in p for p in Q.qualification_problems(invalid, ex, [res["suite"]["digest"]], verifier,
                                                                   **iso))
    fake = tmp_path / "verify"
    shutil.copytree(Q.VERIFY_ROOT, fake, ignore=shutil.ignore_patterns("__pycache__", "images"))
    (fake / "service.py").write_text((fake / "service.py").read_text() + "\n# one changed line\n")
    monkeypatch.setattr(Q, "VERIFY_ROOT", fake)                   # the verifier's code changed
    assert any("another verifier version" in p
               for p in Q.qualification_problems(held, ex, [res["suite"]["digest"]], verifier, **iso))


def test_suite_digest_covers_every_file_and_malformed_suites_are_refused(tmp_path):
    root = write_suite(tmp_path / "s")
    d = Q.suite_digest(root)
    (root / "protected" / "test_0.py").write_text("def test():\n    pass\n")
    assert Q.suite_digest(root) != d
    m = json.loads((root / "suite.json").read_text())
    for bad in (dict(m, format="x"), dict(m, kind="SEALED"), dict(m, plan={}),
                dict(m, candidates=[dict(m["candidates"][3], method="TYPO")]),
                dict(m, candidates=[dict(m["candidates"][0], tree="candidates/missing")]),
                dict(m, protected_tests=[dict(m["protected_tests"][0], criterion="req_x.AC9")])):
        (root / "suite.json").write_text(json.dumps(bad))
        with pytest.raises(ValidationError):
            Q.load_manifest(root)


@needs_grader
def test_sandbox_written_files_are_released_and_the_work_tree_removed(tmp_path):
    """CI runs as a non-root uid: what the sandbox uid (10001) writes into a bind-mounted folder (e.g. a build's
    __pycache__) must be handed back before removal, never ignored (PR 48 CI, run 49142015108)."""
    import os
    import subprocess
    from asmh.core.handback import RUNNER_IMAGE
    ex = Q.DockerExecutor()
    ws = tmp_path / "work" / "build"
    (ws / "pkg").mkdir(parents=True)
    (ws / "pkg" / "__init__.py").write_text("X = 1\n")
    os.chmod(ws, 0o777)
    os.chmod(ws / "pkg", 0o777)
    # owner decision 8 (FR-VR-14): the build's tree is read-only; what it writes lands only in its output folder
    out = tmp_path / "work" / "build-out"
    before = sorted(p.relative_to(ws) for p in ws.rglob("*"))
    r = ex.build(ws, ["python", "-m", "compileall", "-q", "."], 60, out=out)
    assert r.exit_code == 0, r.log_tail
    assert list(out.rglob("*.pyc")), "the build wrote nothing"
    assert all(p.stat().st_uid == os.geteuid() for p in out.rglob("*"))      # V-YDD-01: the build hands its output back itself
    assert sorted(p.relative_to(ws) for p in ws.rglob("*")) == before        # nothing written into the tree
    left = tmp_path / "work" / "left"                                        # and what another sandbox run leaves there
    left.mkdir()
    os.chmod(left, 0o777)
    subprocess.run(["docker", "run", "--rm", "--network", "none", "--user", "10001:10001", "-v", f"{left}:/w", RUNNER_IMAGE,
                    "sh", "-c", "mkdir /w/d && echo x > /w/d/f && chmod 700 /w/d"], check=True, capture_output=True, timeout=60)
    made = [left / "d", left / "d" / "f"]
    assert made[0].stat().st_uid == 10001
    os.chmod(tmp_path / "work", 0o700)
    ex.release(tmp_path / "work")
    assert all(p.stat().st_uid == os.geteuid() for p in made)     # the controller's uid can now remove them
    Q.remove_tree(tmp_path / "work", ex)
    assert not (tmp_path / "work").exists()


def test_the_verifier_version_covers_every_code_that_decides_a_verdict(tmp_path, monkeypatch):
    """VER-08: a change of the core (tree archive), the schemas, the design facts or the evidence code, not only of
    asmh/verify, is another verifier version, so an old qualification no longer counts."""
    import shutil
    from asmh.verify import qualification as Q
    src = Q.VERIFY_ROOT.parent
    for d in ("verify", *Q.VERDICT_ROOTS):
        shutil.copytree(src / d, tmp_path / d, ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(Q, "VERIFY_ROOT", tmp_path / "verify")

    class Ex:
        def identity(self):
            return {"image": "x"}
    base = Q.verifier_version(Ex())
    for f in ("verify/service.py", "core/api.py", "thread/evidence.py", "arch/api.py", "security/dsse.py", "security/agent_vm.py",
              "gates/api.py", "policy/risk.py", "req/api.py", "release/api.py", "ops/api.py", "research/api.py"):
        old = (tmp_path / f).read_bytes()
        (tmp_path / f).write_bytes(old + b"\n# changed")
        assert Q.verifier_version(Ex()) != base, f
        (tmp_path / f).write_bytes(old)
    schema = next((tmp_path / "schemas").rglob("*.schema.json"))
    schema.write_bytes(schema.read_bytes() + b" ")
    assert Q.verifier_version(Ex()) != base


def test_every_package_the_verifier_imports_is_part_of_its_version():
    """VER-08: the list of packages is the imports of asmh/verify, at any depth, not somebody's memory of them."""
    import ast

    from asmh.verify import qualification as Q
    got = set()
    for f in Q.VERIFY_ROOT.rglob("*.py"):
        for n in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            names = [n.module or ""] if isinstance(n, ast.ImportFrom) else [a.name for a in n.names] if isinstance(n, ast.Import) else []
            if isinstance(n, ast.ImportFrom) and n.module == "asmh":
                names = [f"asmh.{a.name}" for a in n.names]
            got |= {x.split(".")[1] for x in names if x.startswith("asmh.")}
    assert got - {"verify"} == set(Q.VERDICT_ROOTS)


def test_release_time_functions_are_listed_as_not_running():
    """VER-08: these work on their own and have no caller on a running path yet (those of the product validation run since the release gates of phase 4): they are listed, so nobody counts
    them as working in a plane. Once one is called, this test asks for the list to be corrected."""
    import ast

    from asmh.verify import qualification as Q
    from asmh.verify.registers import RELEASE_TIME_ONLY
    called = set()
    for f in Q.VERIFY_ROOT.parent.rglob("*.py"):
        for n in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            if isinstance(n, ast.Call):
                called.add(getattr(n.func, "attr", None) or getattr(n.func, "id", None))
    names = {x.rsplit(".", 1)[-1].split(":")[-1] for x in RELEASE_TIME_ONLY}
    assert names == {"level_usable", "promotable", "assurance_report"}
    assert not names & called
