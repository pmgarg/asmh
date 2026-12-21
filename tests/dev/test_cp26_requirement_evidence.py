"""Checkpoint 25 re-review CP25-03: unreachable code earned COMPOSED and identified assertions.

Before (6747713, unchanged tools): tools/requirement_map.py counted `if False: from <root> import ControlPlane` as
composition (effective_level -> COMPOSED) and a marked assertion under `if False:`, after a `return`, or in a nested
def that is called only from dead code as an identified positive/negative case (assertions_of found the marker,
evidence_errors returned []). Nothing recorded whether a marked assertion ever executed: a CI-passed node whose marked
line never ran made the row BUILDER_VALIDATED.

Now:
* static (requirement_map): only REACHABLE statements count. A constant-false / TYPE_CHECKING condition, code after
  return / raise / continue / break / pytest.fail|skip|xfail|exit / sys.exit / `assert False` in the same block, a
  nested def that no reachable statement calls by name, and a nested class body identify nothing and compose nothing.
* runtime (tests/dev/scenario_hits.py, a pytest plugin tools/run_tests.py loads; test code, not production): per test
  node it records, with sys.monitoring LINE events limited to the code objects of test files that carry markers, which
  marked assertion statements executed, and with PY_START events on the map's composition-root methods which roots the
  test's thread called. The record is a property of the node's JUnit testcase, so it is inside the CI artifact GitHub
  digests (and a copy goes to test-results-N.scenario-hits.json next to the report).
* requirement_checklist: a positive / negative case counts only when EVERY CI record of its node (its exact case)
  carries a record of that node whose hit list holds the case's assertion statement with its marker, made on the
  current bytes of the test file; a COMPOSED / REAL level counts only when a CI record shows the test called a
  composition root. Without that the row stays at EXECUTED.

The GitHub API is tests/dev/cp24_ci_fake.FakeGitHub; the synthetic repository is tests/dev/test_cp24_requirement_map's.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import requirement_checklist as RC  # noqa: E402
import requirement_execution as RE  # noqa: E402
import requirement_map as M  # noqa: E402
from tests.dev.cp24_ci_fake import FakeGitHub, zip_of  # noqa: E402
from tests.dev.test_cp24_requirement_map import BOTH, TEST_FILE, Repo, _git, _not_done  # noqa: E402

PROP = "asmh.scenario_hits"
HFMT = "asmh-scenario-hits/1"
X = "tests/dev/test_x.py::"
P, N = X + "test_at_fr_xx_01_valid_proposal_is_committed", X + "test_at_fr_xx_01_direct_write_is_refused"
EXEC = "candidates/integration/phase1-requirement-execution.json"
EVD = "candidates/integration/phase1-execution"
ROOTS = ["asmh.sched.composition:ControlPlane"]
# Synthetic AT ids for the static probes, spelled apart so that no function of this file names a real AT (the real map
# must not see these tests as references); `{A}` / `{B}` in a probe body stand for them.
ZA, ZB = "AT-FR-" + "ZZ-90", "AT-FR-" + "ZZ-91"


# ------------------------------------------------------------------------------------------------ static: helpers

def _tree(body: str):
    td = TemporaryDirectory()
    r = Path(td.name)
    p = r / "tests/dev/test_synthetic.py"
    p.parent.mkdir(parents=True)
    p.write_text(body.replace("{A}", ZA).replace("{B}", ZB))
    funcs = M.test_functions(r)
    return td, r, funcs


def _entry(n: str, pos: str = "positive-case", neg: str = "negative-case") -> dict:
    return {"id": ZA, "nodes": [{"id": n, "level": "COMPOSED"}],
            "positive": [dict(node=n, scenario=pos, case=None)], "negative": [dict(node=n, scenario=neg, case=None)]}


def _static(body: str, fn: str):
    td, r, funcs = _tree(body)
    with td:
        n = f"tests/dev/test_synthetic.py::{fn}"
        lvl = M.effective_level(n, "COMPOSED", funcs, r, ROOTS, False)
        marks, probs = M.assertions_of(n, funcs, r)
        errs = M.evidence_errors(_entry(n), funcs, r)
        return lvl, marks, probs, errs


# ------------------------------------------------------------------------------------------------ static probes

def test_reviewer_probe_import_and_markers_under_if_false_count_for_nothing():
    """The reviewer's synthetic test verbatim: before -> ('COMPOSED', None), both markers, no errors."""
    body = ('def test_only_unreachable_root():\n'
            '    if False:\n'
            '        from asmh.sched.composition import ControlPlane\n'
            '        assert 1 == 2  # {A}: POSITIVE positive-case\n'
            '        assert 1 == 2  # {A}: NEGATIVE negative-case\n'
            '    assert 1 == 1\n')
    lvl, marks, probs, errs = _static(body, "test_only_unreachable_root")
    assert lvl[0] == "COMPONENT" and "composition root" in lvl[1], lvl
    assert marks == {}, marks
    assert any("unreachable" in p for p in probs), probs
    assert any("positive case" in e and "no assertion marked" in e for e in errs), errs
    assert any("negative case" in e and "no assertion marked" in e for e in errs), errs


@pytest.mark.parametrize("guard", ["if False:", "if 0:", "if None:", "if TYPE_CHECKING:", "if typing.TYPE_CHECKING:",
                                   "if not True:", "if False and x:", "while False:"])
def test_import_under_a_constant_false_condition_is_not_composition(guard):
    body = ("import typing\nfrom typing import TYPE_CHECKING\nx = 1\n\n\n"
            "def test_guarded():\n"
            f"    {guard}\n"
            "        from asmh.sched.composition import ControlPlane\n"
            "        ControlPlane()\n"
            "    assert x == 1\n")
    lvl, *_ = _static(body, "test_guarded")
    assert lvl[0] == "COMPONENT", (guard, lvl)


@pytest.mark.parametrize("stop", ["return", "raise RuntimeError('stop')", "pytest.fail('stop')", "pytest.skip('x')",
                                  "sys.exit(0)", "assert False, 'stop'"])
def test_import_after_a_terminating_statement_is_not_composition(stop):
    body = ("import sys\nimport pytest\n\n\n"
            "def test_stopped():\n"
            "    assert sys.maxsize > 0\n"
            f"    {stop}\n"
            "    from asmh.sched.composition import ControlPlane\n"
            "    ControlPlane()\n")
    lvl, *_ = _static(body, "test_stopped")
    assert lvl[0] == "COMPONENT", (stop, lvl)


def test_import_in_an_uncalled_nested_def_or_class_is_not_composition():
    body = ("def test_nested():\n"
            "    def never():\n"
            "        from asmh.sched.composition import ControlPlane\n"
            "        return ControlPlane()\n"
            "    class Holder:\n"
            "        from asmh.sched.composition import ControlPlane\n"
            "    assert Holder is not None\n")
    lvl, *_ = _static(body, "test_nested")
    assert lvl[0] == "COMPONENT", lvl


def test_module_level_type_checking_import_and_dead_helper_compose_nothing():
    body = ("from typing import TYPE_CHECKING\n"
            "if TYPE_CHECKING:\n"
            "    from asmh.sched.composition import ControlPlane\n\n\n"
            "def helper():\n"
            "    return 1\n"
            "    from asmh.sched.composition import ControlPlane as CP\n"
            "    return CP()\n\n\n"
            "def test_uses_names():\n"
            "    assert helper() == 1 and ControlPlane is not None\n")
    lvl, *_ = _static(body, "test_uses_names")
    assert lvl[0] == "COMPONENT", lvl


@pytest.mark.parametrize("before", ["    return\n", "    raise AssertionError('x')\n", "    pytest.fail('x')\n"])
def test_marker_after_return_or_raise_is_not_an_identified_assertion(before):
    body = ("import pytest\n\n\n"
            "def test_dead_markers():\n"
            "    assert 1 == 1\n"
            f"{before}"
            "    assert 1 == 2  # {A}: POSITIVE positive-case\n"
            "    assert 1 == 2  # {A}: NEGATIVE negative-case\n")
    _lvl, marks, probs, errs = _static(body, "test_dead_markers")
    assert marks == {} and any("unreachable" in p for p in probs), (marks, probs)
    assert len([e for e in errs if "no assertion marked" in e]) == 2, errs


@pytest.mark.parametrize("stop", ["continue", "break"])
def test_marker_after_continue_or_break_in_the_same_block_is_not_identified(stop):
    body = ("from asmh.sched.composition import ControlPlane\n\n\n"
            "def test_loop():\n"
            "    cp = ControlPlane()\n"
            "    for i in cp.items():\n"
            f"        {stop}\n"
            "        assert i == 9  # {A}: POSITIVE positive-case\n"
            "    assert cp.ok == 2  # {A}: NEGATIVE negative-case\n")      # CP26-06: a production value
    _lvl, marks, probs, errs = _static(body, "test_loop")
    assert (ZA, "POSITIVE", "positive-case") not in marks, marks
    assert (ZA, "NEGATIVE", "negative-case") in marks, marks       # after the loop: reachable
    assert any("positive case" in e and "no assertion marked" in e for e in errs), errs


def test_marker_in_a_nested_def_called_only_from_dead_code_is_not_identified():
    body = ("def test_nested_dead_call():\n"
            "    def check():\n"
            "        assert 1 == 2  # {A}: POSITIVE positive-case\n"
            "    def check_neg():\n"
            "        assert 1 == 2  # {A}: NEGATIVE negative-case\n"
            "        check_neg()\n"
            "    if False:\n"
            "        check()\n"
            "    assert 1 == 1\n")
    _lvl, marks, probs, errs = _static(body, "test_nested_dead_call")
    assert marks == {}, marks
    assert len([p for p in probs if "unreachable" in p]) == 2, probs
    assert len([e for e in errs if "no assertion marked" in e]) == 2, errs


def test_marker_in_an_uncalled_nested_def_or_nested_class_is_not_identified():
    body = ("def test_nested_uncalled():\n"
            "    def check():\n"
            "        assert 1 == 2  # {A}: POSITIVE positive-case\n"
            "    class T:\n"
            "        def m(self):\n"
            "            assert 1 == 2  # {A}: NEGATIVE negative-case\n"
            "    assert T and check\n")
    _lvl, marks, probs, _errs = _static(body, "test_nested_uncalled")
    assert marks == {} and len(probs) == 2, (marks, probs)


def test_positive_control_reachable_markers_and_composition_still_count():
    """Conditional exits, the live branch of a constant condition, a called nested def, statements after a
    pytest.raises block and a composing import all stay reachable."""
    body = ("import os\nimport pytest\n\n\n"
            "def test_reachable(tmp_path):\n"
            "    from asmh.sched.composition import ControlPlane\n"
            "    plane = ControlPlane(tmp_path)\n"
            "    if os.environ.get('NEVER_SET_X'):\n"
            "        return\n"
            "    if False:\n"
            "        pass\n"
            "    else:\n"
            "        assert plane.state() is not None  # {A}: POSITIVE positive-case\n"
            "    def check():\n"
            "        with pytest.raises(ValueError):  # {A}: NEGATIVE negative-case\n"
            "            plane.submit('x')\n"
            "        assert (tmp_path / 'state.db').exists()  # {B}: POSITIVE after-raises\n"
            "    check()\n")      # CP26-06: every marked assertion acts on a production value
    lvl, marks, probs, errs = _static(body, "test_reachable")
    assert lvl == ("COMPOSED", None), lvl
    assert probs == [] and errs == [], (probs, errs)
    assert set(marks) == {(ZA, "POSITIVE", "positive-case"), (ZA, "NEGATIVE", "negative-case"),
                          (ZB, "POSITIVE", "after-raises")}, marks


# ------------------------------------------------------------------------------------------------ runtime: helpers

@pytest.fixture
def repo(tmp_path, monkeypatch):
    return Repo(tmp_path / "r", monkeypatch)


def genuine_record(repo: Repo, node: str, roots=("asmh.plane:ControlPlane",), file_bytes: bytes | None = None) -> dict:
    """What the recorder writes for a node whose marked assertions all executed and which called the plane."""
    funcs = M.test_functions(repo.root)
    marks, _ = M.assertions_of(node, funcs, repo.root)
    f = node.split("::", 1)[0]
    lines = sorted([f, ln, [f"{a}: {w} {s}"]] for (a, w, s), lns in marks.items() for ln in lns)
    data = file_bytes if file_bytes is not None else (repo.root / f).read_bytes()
    return {"format": HFMT, "node": node, "tracer": "sys.monitoring", "lines": lines, "roots": sorted(roots),
            "files": {f: hashlib.sha256(data).hexdigest()}}


def set_hits(p: Path, per_fn: dict) -> Path:
    """Replace the scenario-hit property of each named testcase (None: no property at all)."""
    tree = ET.parse(p)
    for tc in tree.getroot().iter("testcase"):
        for props in list(tc.findall("properties")):
            for q in list(props):
                if q.get("name") == PROP:
                    props.remove(q)
            if not len(props):
                tc.remove(props)
        if tc.get("name") in per_fn and per_fn[tc.get("name")] is not None:
            v = per_fn[tc.get("name")]
            props = ET.Element("properties")
            ET.SubElement(props, "property", name=PROP, value=v if isinstance(v, str) else json.dumps(v))
            tc.insert(0, props)
    tree.write(p, encoding="utf-8", xml_declaration=True)
    return p


def fn(node: str) -> str:
    return node.split("::")[-1]


def junit_with(repo: Repo, per_fn: dict, **kw) -> Path:
    return set_hits(repo.junit(BOTH, **kw), per_fn)


def row(repo: Repo) -> dict:
    return repo.rows()["FR-XX-01"]


def assert_refused(r: dict, *words: str) -> None:
    _not_done(r)
    assert r["reached"] == "EXECUTED", (r["reached"], r["reasons"])
    assert any(all(w in x for w in words) for x in r["reasons"]), r["reasons"]


# ------------------------------------------------------------------------------------------------ runtime probes

def test_positive_control_genuine_hit_records_validate(repo):
    repo.ingest(junit_with(repo, {fn(P): genuine_record(repo, P), fn(N): genuine_record(repo, N)}))
    r = row(repo)
    assert r["status"] == "BUILDER_VALIDATED" and r["blocked_on"] == "REVIEW", r["reasons"]


def test_absent_hit_record_keeps_the_row_at_executed(repo):
    """ABSENT: a CI-passed node with no scenario-hit record (before: BUILDER_VALIDATED)."""
    repo.ingest(junit_with(repo, {fn(P): None, fn(N): genuine_record(repo, N)}))
    assert_refused(row(repo), "positive case", "valid-proposal-committed", "no scenario-hit record")


def test_empty_hit_record_marker_line_not_executed_is_refused(repo):
    """EMPTY: the node ran and passed but its marked assertion never executed (e.g. a branch not taken)."""
    rec = {**genuine_record(repo, N), "lines": []}
    repo.ingest(junit_with(repo, {fn(P): genuine_record(repo, P), fn(N): rec}))
    assert_refused(row(repo), "negative case", "direct-write-denied", "not executed")
    for bad in ("", "{}", "not json", json.dumps([1, 2])):
        repo.ingest(junit_with(repo, {fn(P): genuine_record(repo, P), fn(N): bad}))
        assert_refused(row(repo), "negative case", "direct-write-denied")


def test_hit_record_of_another_node_is_refused(repo):
    """The positive node's testcase carries the record the negative node made (and vice versa)."""
    repo.ingest(junit_with(repo, {fn(P): genuine_record(repo, N), fn(N): genuine_record(repo, P)}))
    assert_refused(row(repo), "another node")
    (repo.root / EXEC).unlink()
    other = {**genuine_record(repo, N), "node": P}                      # node relabelled, lines of the other test
    repo.ingest(junit_with(repo, {fn(P): other, fn(N): genuine_record(repo, N)}))
    assert_refused(row(repo), "positive case", "not executed")


def test_hit_record_made_on_an_older_copy_of_the_test_file_is_refused(repo):
    """OLDER COPY: the record's file digest is of another revision of the test file than the candidate's."""
    old = TEST_FILE.replace("valid", "valid ").encode()
    repo.ingest(junit_with(repo, {fn(P): genuine_record(repo, P, file_bytes=old), fn(N): genuine_record(repo, N)}))
    assert_refused(row(repo), "positive case", "older copy")


def test_hit_record_from_an_older_candidate_commit_is_refused(repo):
    """OLDER CANDIDATE: a genuine report of the previous commit, after the test file changed, is stale."""
    p = junit_with(repo, {fn(P): genuine_record(repo, P), fn(N): genuine_record(repo, N)})
    xml = p.read_bytes()
    p.unlink()
    tf = repo.root / "tests/dev/test_x.py"
    tf.write_text(tf.read_text() + "\n\ndef test_more():\n    assert 3 == 3\n")
    repo.commit("test change")
    q = repo.root / EVD / "ci-77001-0.xml"
    q.write_bytes(xml)
    repo.ingest(q)                                                      # ingested for the commit it names
    r = row(repo)
    _not_done(r)
    assert r["reached"] == "TEST_MAPPED" and any("stale" in x for x in r["reasons"]), r["reasons"]


def test_hit_record_altered_with_its_own_digests_is_caught_offline_or_by_verify_ci(repo):
    """ALTERED TOGETHER WITH ITS METADATA: adding the missing hit to the stored report is refused offline unless the
    zip and the recorded digests are forged too; that consistent forgery is GitHub's to catch (verify-ci)."""
    head = _git(repo.root, "rev-parse", "HEAD")
    p = junit_with(repo, {fn(P): {**genuine_record(repo, P), "lines": []}, fn(N): genuine_record(repo, N)})
    prov = RE.read_embedded(p)
    run = 88001
    RE.embed(p, {**prov, "asmh.github_run_id": str(run), "asmh.github_run_attempt": "1", "asmh.github_sha": head,
                 "asmh.github_repository": "pmgarg/asmh", "asmh.github_workflow": "ci"})
    gh = FakeGitHub()
    gh.add_run(run, head)
    gh.add_shard(run, 0, p.read_bytes())
    p.unlink()
    out = RE.ingest_ci(run, root=repo.root, record_path=repo.root / EXEC, fetch=gh, candidate=head)
    assert out["refused"] == [], out
    assert_refused(row(repo), "positive case", "not executed")
    xml_p = repo.root / EVD / f"ci-{run}-0.xml"
    set_hits(xml_p, {fn(P): genuine_record(repo, P), fn(N): genuine_record(repo, N)})
    d = json.loads((repo.root / EXEC).read_text())
    rec = next(x for x in d["records"] if x["junit"].endswith(f"ci-{run}-0.xml"))
    rec["sha256"] = rec["ci"]["xml_sha256"] = RE.sha256(xml_p)
    (repo.root / EXEC).write_text(json.dumps(d))
    r = row(repo)                                                       # report + record, zip untouched
    _not_done(r)
    assert any("differs from the zip member" in x for x in r["reasons"]), r["reasons"]
    z = zip_of("test-results-0.xml", xml_p.read_bytes())               # forge the zip and its recorded digest too
    (repo.root / rec["ci"]["zip"]).write_bytes(z)
    rec["ci"]["artifact_digest"] = "sha256:" + hashlib.sha256(z).hexdigest()
    (repo.root / EXEC).write_text(json.dumps(d))
    res = RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)
    assert res["checked"] == 1 and any("digest" in x for x in res["problems"]), res


def test_alternate_path_sidecar_outside_the_artifact_or_disagreeing_is_not_evidence(repo):
    """ALTERNATE PATH: a hit file planted in the evidence directory is ignored (only the record inside the digested
    report counts); a sidecar member in the artifact must agree with the report's records or the shard is refused; a
    record naming the test file by another path (absolute, another root) does not prove the mapped file's line."""
    repo.ingest(junit_with(repo, {fn(P): None, fn(N): genuine_record(repo, N)}))
    side = {"format": "asmh-scenario-hits-file/1", "nodes": {P: genuine_record(repo, P), N: genuine_record(repo, N)}}
    for x in (repo.root / EVD).glob("ci-*-0.xml"):
        x.with_suffix(".scenario-hits.json").write_text(json.dumps(side))
    assert_refused(row(repo), "positive case", "no scenario-hit record")

    head = _git(repo.root, "rev-parse", "HEAD")
    p = junit_with(repo, {fn(P): None, fn(N): genuine_record(repo, N)})
    prov = RE.read_embedded(p)
    run = 88002
    RE.embed(p, {**prov, "asmh.github_run_id": str(run), "asmh.github_run_attempt": "1", "asmh.github_sha": head,
                 "asmh.github_repository": "pmgarg/asmh", "asmh.github_workflow": "ci"})
    xml = p.read_bytes()
    p.unlink()
    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("test-results-0.xml", xml)
        zf.writestr("test-results-0.scenario-hits.json", json.dumps(side))
    gh = FakeGitHub()
    gh.add_run(run, head)
    gh.add_shard(run, 0, xml, zip_bytes=buf.getvalue())
    out = RE.ingest_ci(run, root=repo.root, record_path=repo.root / EXEC, fetch=gh, candidate=head)
    assert out["recorded"] == [] and "scenario-hits" in out["refused"][0]["reason"], out

    for alt in (str(repo.root / "tests/dev/test_x.py"), "../r/tests/dev/test_x.py", "tests/dev/./test_x.py"):
        rec = genuine_record(repo, P)
        rec["lines"] = [[alt, ln, mk] for _f, ln, mk in rec["lines"]]
        rec["files"] = {alt: v for v in rec["files"].values()}
        repo.ingest(junit_with(repo, {fn(P): rec, fn(N): genuine_record(repo, N)}))
        assert_refused(row(repo), "positive case")


def test_hit_record_without_a_working_tracer_is_refused(repo):
    rec = {**genuine_record(repo, P), "tracer": None}
    repo.ingest(junit_with(repo, {fn(P): rec, fn(N): genuine_record(repo, N)}))
    assert_refused(row(repo), "positive case", "tracer")


def test_composed_level_needs_a_runtime_record_that_the_test_called_a_composition_root(repo):
    """The static check sees ControlPlane in the test; the runtime record shows no root was called (a stand-in, a
    monkeypatched method, a subprocess): the level is capped at COMPONENT (before: COMPOSED, BUILDER_VALIDATED)."""
    repo.ingest(junit_with(repo, {fn(P): genuine_record(repo, P, roots=()),
                                  fn(N): genuine_record(repo, N, roots=("asmh.other:Thing",))}))
    r = row(repo)
    assert_refused(r, "composition root", "runtime")
    assert r["acceptance_tests"][0]["provided_level"] == "COMPONENT", r["acceptance_tests"][0]


# ------------------------------------------------------------------------------------------------ the real recorder

LIVE_FILE = TEST_FILE.replace(
    '''def test_at_fr_xx_01_direct_write_is_refused():
    """Proves AT-FR-XX-01 (composed): a direct write is denied and logged."""
    plane = ControlPlane()
    assert plane.write("direct") == "denied"  # AT-FR-XX-01: NEGATIVE direct-write-denied''',
    '''def test_at_fr_xx_01_direct_write_is_refused():
    """Proves AT-FR-XX-01 (composed): a direct write is denied and logged."""
    plane = ControlPlane()
    if os.environ.get("ASMH_CP26_NEVER_SET"):
        assert plane.write("direct") == "denied"  # AT-FR-XX-01: NEGATIVE direct-write-denied
    assert plane.write("direct") == (
        "denied")''').replace("from asmh.plane import ControlPlane", "import os\n\nfrom asmh.plane import ControlPlane")


def run_recorded(repo: Repo, run_id: int) -> tuple[bytes, dict]:
    """Run the synthetic tests for real under the recorder, as tools/run_tests.py does in a CI shard."""
    out = repo.root / EVD / "_live.xml"
    out.parent.mkdir(parents=True, exist_ok=True)
    side = out.with_suffix(".scenario-hits.json")
    head = _git(repo.root, "rev-parse", "HEAD")
    prov = RE.provenance(repo.root)
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    env.pop("PYTEST_ADDOPTS", None)
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--rootdir", str(repo.root),
                        "-p", "tests.dev.scenario_hits", f"--asmh-scenario-hits={side}", f"--junitxml={out}",
                        "tests/dev/test_x.py"], cwd=repo.root, env=env, capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stdout + r.stderr
    RE.embed(out, {**prov, "asmh.github_run_id": str(run_id), "asmh.github_run_attempt": "1", "asmh.github_sha": head,
                   "asmh.github_repository": "pmgarg/asmh", "asmh.github_workflow": "ci"})
    xml, sidecar = out.read_bytes(), json.loads(side.read_text())
    out.unlink()
    side.unlink()
    return xml, sidecar


def test_real_recorder_positive_control_and_runtime_only_dead_branch(repo):
    """Positive control: the plugin records the executed marked assertions and the plane's calls for real, the CI
    artifact (report + sidecar) is ingested, the row is BUILDER_VALIDATED. Then the negative assertion is moved into a
    branch that is statically reachable but never taken: the node still passes, the static check accepts it, and the
    runtime record refuses it."""
    (repo.root / "asmh/__init__.py").write_text("")                    # the synthetic package, not the real asmh
    head = repo.commit("synthetic asmh package")
    xml, side = run_recorded(repo, 99001)
    assert set(side["nodes"]) >= {P, N} and side["problems"] == [], side
    recP = side["nodes"][P]
    assert recP["tracer"] == "sys.monitoring" and recP["roots"] == ["asmh.plane:ControlPlane"], recP
    assert [x[2] for x in recP["lines"]] == [["AT-FR-XX-01: POSITIVE valid-proposal-committed"]], recP
    assert side["nodes"][X + "test_unrelated_helper_behaviour"]["lines"] == []
    assert side["nodes"][X + "test_unrelated_helper_behaviour"]["roots"] == []
    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("test-results-0.xml", xml)
        zf.writestr("test-results-0.scenario-hits.json", json.dumps(side))
    gh = FakeGitHub()
    gh.add_run(99001, head)
    gh.add_shard(99001, 0, xml, zip_bytes=buf.getvalue())
    out = RE.ingest_ci(99001, root=repo.root, record_path=repo.root / EXEC, fetch=gh, candidate=head)
    assert out["refused"] == [], out
    r = row(repo)
    assert r["status"] == "BUILDER_VALIDATED", r["reasons"]

    (repo.root / EXEC).unlink()
    for x in (repo.root / EVD).glob("ci-*"):
        x.unlink()
    (repo.root / "tests/dev/test_x.py").write_text(LIVE_FILE)
    head = repo.commit("negative assertion behind a branch never taken")
    funcs = M.test_functions(repo.root)
    assert ("AT-FR-XX-01", "NEGATIVE", "direct-write-denied") in M.assertions_of(N, funcs, repo.root)[0]
    xml, side = run_recorded(repo, 99002)
    assert side["nodes"][N]["lines"] == [] and side["nodes"][N]["roots"] == ["asmh.plane:ControlPlane"], side
    gh = FakeGitHub()
    gh.add_run(99002, head)
    gh.add_shard(99002, 0, xml)
    out = RE.ingest_ci(99002, root=repo.root, record_path=repo.root / EXEC, fetch=gh, candidate=head)
    assert out["refused"] == [], out
    assert_refused(row(repo), "negative case", "direct-write-denied", "not executed")


def test_run_tests_loads_the_recorder_next_to_the_junit_report():
    src = (ROOT / "tools/run_tests.py").read_text()
    assert "tests.dev.scenario_hits" in src and "--asmh-scenario-hits=" in src


def test_the_verdict_request_binds_the_recorder_code():
    """The recorder is builder-writable test code: an independent verdict binds its digest (and run_tests.py's), so
    a changed recorder makes every stored verdict stale."""
    import requirement_verdict as V
    m = M.load(M.MAP)
    cat = M.frozen_acceptance_tests()
    frozen = {r["req_id"]: r for r in M.frozen_requirements()}
    row0 = m["rows"][0]
    a = row0["acceptance_tests"][0]
    req = V.request(ROOT, row0["requirement"], a, frozen[row0["requirement"]], cat[a["id"]], m.get("composition_roots"),
                    {}, "0" * 40)
    rec = req["evidence_recorder"]
    assert set(rec) == {"tests/dev/scenario_hits.py", "tools/run_tests.py", "tools/requirement_map.py",
                        "tools/requirement_execution.py", "tools/requirement_checklist.py"}, rec      # CP26-06
    assert rec["tests/dev/scenario_hits.py"] == "sha256:" + RE.sha256(ROOT / "tests/dev/scenario_hits.py")
    assert rec["tools/run_tests.py"] == "sha256:" + RE.sha256(ROOT / "tools/run_tests.py")


def test_scenario_hits_path_is_next_to_the_report():
    import run_tests
    assert run_tests.scenario_hits_path("test-results-2.xml") == "test-results-2.scenario-hits.json"
    assert run_tests.scenario_hits_path("out/r.xml") == str(Path("out/r.scenario-hits.json"))
