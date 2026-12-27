"""Review CP16-04 (build environment, with B's dependency controller): a candidate's declared dependencies
(``asmh.deps.json``) reach the verifier's isolated steps only as installs B's controller made outside the candidate
(``DependencyController.install(admission_id, target, subject=, purpose="product")``). No installer, a refused
install, an unreadable declaration, or a candidate that ships its own ``.asmh-deps`` fails the build step. The
installer here is a stand-in that records its calls and writes one admitted module (B's own install path is tested in
B's suite); the verifier, Docker executor and protected store are real."""
from __future__ import annotations

import json
import threading

import pytest

from asmh.core.api import PolicyDenied
from asmh.verify import product_deps as PD
from asmh.verify.service import DockerExecutor, VerifierService
from tests.dev.test_verify_service import BUILDER, make_repo, needs_grader, plan, store

USES_DEP = ("from admitted_pkg import plus\n\n\ndef add(a, b):\n    return plus(a, b)\n\n\n"
            "def mul(a, b):\n    return a * b\n")
AID = "dad_01J00000000000000000000001"
DECL = json.dumps({"format": "asmh-deps/1", "dependencies": [
    {"name": "admitted-pkg", "version": "1.0.0", "sha256": "sha256:" + "a" * 64, "admission_id": AID}]}) + "\n"


class Installer:
    """Records install calls; installs the admitted module, or refuses like B's controller."""
    def __init__(self, refuse=None):
        self.calls, self.refuse = [], refuse

    def __call__(self, admission_id, target, *, subject, purpose, declared):
        assert declared == (("admitted-pkg", "1.0.0", "sha256:" + "a" * 64),)
        self.calls.append((admission_id, str(target), dict(subject), purpose))
        if self.refuse:
            raise PolicyDenied(self.refuse)
        (target / "admitted_pkg").mkdir(parents=True)
        (target / "admitted_pkg" / "__init__.py").write_text("def plus(a, b):\n    return a + b\n")
        return {"admission_id": admission_id}


def verify(tmp_path, *, calc=USES_DEP, extra=None, installer=None):
    repo, sha = make_repo(tmp_path, calc, {PD.DEPS_FILE: DECL, **(extra or {})} if extra is not False else None)
    (tmp_path / "work").mkdir()
    svc = VerifierService(DockerExecutor(), store(), tmp_path / "work", dependencies=installer)
    return svc.verify(repo=repo, commit=sha, plan=plan(), builder=BUILDER, candidate_run="run_a",
                      verifying_run="run_v")


def build(r):
    return next(x for x in r.results if x.check == "build")


@needs_grader
def test_admitted_dependencies_are_installed_by_the_controller_and_used_by_every_step(tmp_path):
    ins = Installer()
    r = verify(tmp_path, installer=ins)
    assert r.outcome == "PASS", r.results
    assert {x.obligation_id: x.outcome for x in r.results if x.level == 2} == {"TO-ADD": "PASS", "TO-MUL": "PASS"}
    assert [(c[0], c[3]) for c in ins.calls] == [(AID, "product")]
    assert ins.calls[0][2] == dict(PD.INSTALL_SUBJECT, task_id=plan().task_id)
    assert not ins.calls[0][1].startswith(str(r.candidate.root))          # installed outside the candidate


@needs_grader
@pytest.mark.parametrize("case", ["no installer", "refused", "malformed", "ships deps dir"])
def test_dependencies_that_are_not_admitted_fail_the_build_and_nothing_passes(tmp_path, case):
    ins = Installer(refuse="admission revoked") if case == "refused" else Installer()
    extra = {"malformed": {PD.DEPS_FILE: "{not json"},
             "ships deps dir": {".asmh-deps/0/admitted_pkg/__init__.py": "def plus(a, b):\n    return a + b\n"}
             }.get(case, {})
    r = verify(tmp_path, extra=extra, installer=None if case == "no installer" else ins)
    b = build(r)
    assert (b.outcome, b.failure_class) == ("FAIL", PD.FAILURE), b
    assert r.outcome == "FAIL" and not any(x.outcome == "PASS" for x in r.results)
    if case in ("malformed", "ships deps dir"):
        assert ins.calls == []


@needs_grader
def test_a_candidate_without_a_declaration_never_calls_the_installer(tmp_path):
    ins = Installer()
    r = verify(tmp_path, calc="def add(a, b):\n    return a + b\n\n\ndef mul(a, b):\n    return a * b\n",
               extra=False, installer=ins)
    assert r.outcome == "PASS" and ins.calls == []


@needs_grader
def test_a_shared_service_keeps_each_verifications_installs_apart(tmp_path):
    """Two verifications on one service: each places only its own installs (no run state on the service)."""
    ins = Installer()
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    repo_a, sha_a = make_repo(tmp_path / "a", USES_DEP, {PD.DEPS_FILE: DECL})
    repo_b, sha_b = make_repo(tmp_path / "b", "def add(a, b):\n    return a + b\n\n\ndef mul(a, b):\n    return a * b\n")
    (tmp_path / "work").mkdir()
    svc = VerifierService(DockerExecutor(), store(), tmp_path / "work", dependencies=ins)
    out = {}

    def go(k, repo, sha):
        out[k] = svc.verify(repo=repo, commit=sha, plan=plan(), builder=BUILDER, candidate_run="run_a",
                            verifying_run="run_v")
    ts = [threading.Thread(target=go, args=a, daemon=True) for a in (("a", repo_a, sha_a), ("b", repo_b, sha_b))]
    for t in ts:
        t.start()
    for t in ts:
        t.join(600)
    assert out["a"].outcome == "PASS" and out["b"].outcome == "PASS" and len(ins.calls) == 1
    assert svc._deps is None


def test_the_closures_a_candidate_lists_are_read_from_the_deps_file_only(tmp_path):
    assert PD.declared_closures(tmp_path) == {}
    (tmp_path / PD.DEPS_FILE).write_text(DECL.replace("admitted-pkg", "Admitted_pkg"))
    assert PD.declared_closures(tmp_path) == {AID: (("admitted-pkg", "1.0.0", "sha256:" + "a" * 64),)}
    for wrong in (json.dumps({"format": "other", "dependencies": []}), DECL.replace('"version": "1.0.0", ', ""), DECL.replace('"1.0.0"', "1")):
        (tmp_path / PD.DEPS_FILE).write_text(wrong)
        with pytest.raises(Exception, match="not a asmh-deps/1"):
            PD.declared_closures(tmp_path)
