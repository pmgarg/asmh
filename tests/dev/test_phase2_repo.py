"""Phase 2 C08 on the composed plane (S2.1.1, S2.1.2; FR-RU-01, FR-RU-02): ControlPlane + verification_plane at phase 2.

Trust anchors: the current verified baseline record names the commit and tree; the index record is trusted only when
every version was committed by the repository indexer, it names this project, that commit and that tree, and the stored
body has the recorded digest. Probed: absent, empty (no baseline), older copy (baseline moved), altered (body, record),
foreign project. The whole-loop proof is tests/dev/test_phase2_design.py (the trial at phase 2)."""
from __future__ import annotations

import gzip
import subprocess

import pytest

from asmh.core.api import InMemoryStateStore, ReadView, new_id, thaw
from asmh.repo.api import RepoIndex
from asmh.sched.integration.plane import verification_plane
from asmh.sched.phase2_repo import (IMPACT_RECORD, INDEX_RECORD, ExecutorCommandRunner, RepositoryUnderstanding,
                                    brownfield_index_verified)
from asmh.schemas.registry import k5
from asmh.verify.service import DockerExecutor
from tests.dev import test_integration_flow as IF
from tests.dev.discovery_world import python_image
from tests.dev.repo_fixture import git, make_repo
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_verification_plane import _ports

ICTL = {"id": "asmh-integration-controller", "kind": "service"}
FILES = {"app/__init__.py": "", "app/calc.py": "def add(a, b):\n    return a + b\n",
         "app/other.py": "def neg(a):\n    return -a\n",
         "Makefile": "build:\n\ttrue\ntest:\n\tpytest -k nothing_has_this_name\n",
         "tests/test_calc.py": "from app.calc import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
         "tests/test_other.py": "from app.other import neg\n\ndef test_neg():\n    assert neg(1) == -1\n"}


class VM(DockerExecutor):
    """The plane's container executor under a microVM's label (no KVM here): the discovered commands really run."""
    label = "MICROVM"

    def __init__(self):
        super().__init__(image=python_image())
        self.argv = []

    def identity(self):
        return {**super().identity(), "isolation": self.label}

    def build(self, workspace, command, timeout_s, out=None):
        assert not (workspace / ".git").exists()
        self.argv.append(list(command))
        return super().build(workspace, command, timeout_s, out)


class Container(VM):
    label = "CONTAINER_NOT_MICROVM"


@pytest.fixture
def world(tmp_path, producer, verifier):  # noqa: F811
    store = InMemoryStateStore()
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    p = IF.Platform(store, evidence=ev, deployed_phase=2)
    IF.to_requirements(p)
    repo = tmp_path / "product"
    c1 = make_repo(repo, FILES)

    def plane(executor, n="a", **kw):
        return verification_plane(p.cp, p.prj, **_ports(p, ev, tmp_path / n, executor=executor, merges=False, host=None,
                                                        repository_toolchains={"python": executor}, system_repo_of=lambda pid: repo, **kw))
    for n in ("a", "b"):
        (tmp_path / n).mkdir()
    yield p, repo, c1, plane
    ev.close()
    store.close()


def baseline(p, repo, commit, seq):
    return p.eng.put_record("verified_baseline", new_id("art"),
                            {"commit": commit, "tree": git(repo, "rev-parse", f"{commit}^{{tree}}"), "sequence": seq,
                             "verified_commit": commit, "target_branch": "main", "evidence": []},
                            project_id=p.prj, actor=ICTL, idempotency_key=f"b{seq}")


def test_phase_1_composes_no_repository_job(world):
    p, _repo, _c, plane = world
    pl = plane(VM(), phase=1)
    assert pl.repository is None and "phase2" not in pl.build_job.__module__


def test_the_index_job_binds_the_baseline_and_runs_the_discovered_commands_in_the_vm(world):
    p, repo, c1, plane = world
    vm = VM()
    pl = plane(vm)
    ru = pl.repository
    assert ru.step(p.prj) == [] and ru.current()[2] == "the project has no verified baseline"       # EMPTY
    baseline(p, repo, c1, 1)
    assert "no index" in ru.current()[2]                                                             # ABSENT
    assert [a["action"] for a in pl.workers()["verification"](p.prj)] == ["REPOSITORY_INDEXED"]       # the plane's worker
    (rec,) = p.listing(f"record:{INDEX_RECORD}")
    d = thaw(rec.data)
    assert (d["commit"], d["tree"]) == (c1, git(repo, "rev-parse", f"{c1}^{{tree}}")) and d["coverage"]["ratio"] == 1.0
    cmds = {" ".join(c["argv"]): c["status"] for c in d["discovery"]["commands"]}
    assert cmds == {"make -C . build": "VALIDATED", "make -C . test": "FAILED"}
    assert len(vm.argv) == 1                                   # one session: a test finds what the build made
    assert ru.step(p.prj) == [] and p.cp.repositories[p.prj] is ru
    with p.store.read() as u:
        v = ReadView(u)
        assert brownfield_index_verified(v, p.prj, {"repo_commit": c1})
        assert not brownfield_index_verified(v, p.prj, {"repo_commit": "0" * 40})
        assert not brownfield_index_verified(v, new_id("prj"), {"repo_commit": c1})                # FOREIGN
        assert not brownfield_index_verified(v, p.prj, {})


def test_an_image_moved_under_its_tag_is_a_visible_new_discovery_and_never_a_mix(world):
    """FR-RU-01: the content id is read when the plane is composed. The tag then names another image: the composed plane goes on with the one it
    read; the next composition (a restarted plane: a control plane composes one per project) records a new version that says what changed, every outcome under the new id."""
    p, repo, c1, plane = world
    tag, first = f"asmh-disc-pin-{new_id('art')[4:].lower()}:t", python_image()

    def docker(*a, **kw):
        return subprocess.run(["docker", *a], check=True, capture_output=True, text=True, **kw).stdout.strip()

    vm = VM()
    vm.image = tag

    def record():
        (rec,) = p.listing(f"record:{INDEX_RECORD}")
        d = thaw(rec.data)
        ids = {c["evidence"].get("toolchain") for c in d["discovery"]["commands"]}
        assert ids == {d["toolchain"]["image_id"]} and d["toolchain"]["image"] == tag
        return rec.version, d
    docker("tag", first, tag)
    try:
        baseline(p, repo, c1, 1)
        ru = plane(vm).repository
        assert [a["action"] for a in ru.step(p.prj)] == ["REPOSITORY_INDEXED"]
        v, one = record()
        docker("build", "-q", "-t", tag, "-", input=f"FROM {first}\nLABEL moved=1\n")
        moved = docker("image", "inspect", "-f", "{{.Id}}", tag)
        assert moved != one["toolchain"]["image_id"]
        assert ru.step(p.prj) == [] and record() == (v, one)                             # the composed plane: no second reading of the tag
        argv = [c["argv"] for c in one["discovery"]["commands"]]
        assert {o.toolchain for o in ru.runner.run_all(argv, cwd=str(ru._root(c1)), commit=c1, timeout_s=60)} == {one["toolchain"]["image_id"]}
        ru = RepositoryUnderstanding(p.eng, p.prj, repo_of=ru.repo_of, workdir=ru.workdir, clock=ru.clock,      # as the plane composes it
                                     runner=ExecutorCommandRunner(vm, {"python": vm}))
        (act,) = ru.step(p.prj)
        v2, two = record()
        assert v2 == v + 1 and two["toolchain"]["image_id"] == moved
        assert act["rediscovered"] == two["rediscovered"] and one["toolchain"]["image_id"] in act["rediscovered"] and moved in act["rediscovered"]
        assert ru.step(p.prj) == [] and "rediscovered" not in one
    finally:
        docker("image", "rm", "-f", tag)


def test_a_container_runs_no_discovered_command(world):
    p, repo, c1, plane = world
    vm = Container()
    ru = plane(vm).repository
    baseline(p, repo, c1, 1)
    ru.step(p.prj)
    d = thaw(p.listing(f"record:{INDEX_RECORD}")[0].data)
    assert vm.argv == [] and {c["status"] for c in d["discovery"]["commands"]} == {"REFUSED"}


def test_an_impact_report_expands_verification_and_a_stale_or_altered_index_is_refused(world, tmp_path):
    p, repo, c1, plane = world
    pl = plane(VM())
    ru = pl.repository
    baseline(p, repo, c1, 1)
    ru.step(p.prj)
    (repo / "app/calc.py").write_text("def add(a, b):\n    return b + a\n")
    git(repo, "commit", "-qam", "candidate")
    c2 = git(repo, "rev-parse", "HEAD")
    rep, comps, why = ru.impact_of("tsk_1", c2, repo)
    assert why is None and k5().validate("artifacts/impact-analysis-report.schema.json", rep) is None
    assert rep["completeness"] == "APPROXIMATE" and rep["verification_scope"] == "EXPANDED"      # no coverage map
    assert rep["project_id"] == p.prj and comps["tests/test_other.py"] == "tests"
    risk = p.proj("project", p.prj).data["risk_class"]
    assert (ru.safety_critical_of(p.prj) == ()) == (risk in ("LOW", "MEDIUM"))
    assert ru.safety_critical_of("prj_unknown") == ("*",)                          # no class is never read as low
    ru.safety_critical_of = lambda pid: ("*",)                                     # C08.6: a safety-critical project
    assert ru.impact_of("tsk_critical", c2, repo)[0]["verification_scope"] == "FULL_SUITE"
    ru.safety_critical_of = ru._critical
    from asmh.verify.api import select_regression
    sel = select_regression(rep, [f for f in FILES if f.startswith("tests/")], comps, candidate_commit=c2)
    assert sel.scope == "EXPANDED" and set(sel.tests) == {"tests/test_calc.py", "tests/test_other.py"}
    wrapped = ru.build_job(lambda r: {"candidate": c2, "repo": repo})({"subject": {"id": "tsk_1"}})
    assert wrapped["impact_report"]["change"]["head_commit"] == c2 and wrapped["test_components"] == comps
    assert ru.build_job(lambda r: None)({"subject": {"id": "tsk_1"}}) is None
    assert ru.impact_of("tsk_1", "f" * 40, repo)[0] is None                                        # unknown candidate
    # ALTERED body: refused, and the worker re-indexes
    body = ru._body_path(c1)
    good = body.read_bytes()
    other = RepoIndex(c1)
    import json
    body.write_bytes(gzip.compress(json.dumps(other.to_record()).encode()))
    ru._loaded = None
    assert ru.impact_of("tsk_2", c2, repo)[0] is None and "altered" in ru.current()[2]
    body.unlink()
    assert "missing or altered" in ru.current()[2]
    assert [a["action"] for a in ru.step(p.prj)] == ["REPOSITORY_INDEXED"] and body.read_bytes() == good
    # OLDER COPY: the baseline moved; the old index is stale until the job runs again, and the job keeps the raw kwargs
    baseline(p, repo, c2, 2)
    out = ru.build_job(lambda r: {"candidate": c2, "repo": repo})({"subject": {"id": "tsk_3"}})
    assert "impact_report" not in out
    refused = [thaw(r.data) for r in p.listing(f"record:{IMPACT_RECORD}") if r.data["status"] == "REFUSED"]
    assert any("no index of the current baseline" in r["reason"] for r in refused)
    ru.step(p.prj)
    assert ru.current()[0].commit == c2
    # ALTERED record: another writer's version of the index record is never used
    rec = next(r for r in p.listing(f"record:{INDEX_RECORD}") if r.data["commit"] == c2)
    p.eng.put_record(INDEX_RECORD, rec.entity_id, {k: v for k, v in thaw(rec.data).items() if k != "project_id"},
                     project_id=p.prj, actor=ICTL, idempotency_key="forge", expected_version=rec.version)
    assert "was not written by" in ru.current()[2]


def test_a_baseline_record_whose_tree_is_not_the_commits_is_not_indexed(world):
    p, repo, c1, plane = world
    ru = plane(VM()).repository
    p.eng.put_record("verified_baseline", new_id("art"), {"commit": c1, "tree": "0" * 40, "sequence": 1}, project_id=p.prj,
                     actor=ICTL, idempotency_key="x")
    assert ru.step(p.prj)[0]["action"] == "REPOSITORY_INDEX_FAILED" and ru.current()[0] is None
    assert ru.step(p.prj) == []                                              # recorded once, visible, no busy loop




def test_an_existing_repository_is_indexed_before_discovery_and_its_report_must_name_that_index(tmp_path, producer, verifier):  # noqa: F811
    """FR-RU-01, CR-0010 (found by SLICE-2's whole run): discovery waits for the index, a report that names another commit or index is
    refused, and the commit the owner accepts is baseline 0. TRUST: the indexer's record; absent, made up and foreign are probed."""
    from asmh.core.api import ValidationError
    from asmh.sched.phase2_repo import intake_index
    store = InMemoryStateStore()
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    try:
        p = IF.Platform(store, evidence=ev, deployed_phase=2)
        p.prj = p.prj or new_id("prj")
        repo = tmp_path / "product"
        c1 = make_repo(repo, FILES)
        p.eng.create("project", p.prj, project_id=p.prj, actor=IF.SVC, idempotency_key="c", data=IF.k5_project(
            project_id=p.prj, request_accepted=True, owner="olivia", risk_class="LOW", kind="BROWNFIELD", repository="https://example.invalid/r",
            request_ref=IF.accept_request(p.eng, p.prj), budget=IF.PROJECT_BUDGET))
        ru = RepositoryUnderstanding(p.eng, p.prj, repo_of=lambda _p: repo, workdir=tmp_path / "w", clock=p.clock.iso)
        p.cp.register_repository(ru)
        view = lambda f: _read(store, f)                                                           # noqa: E731
        assert "not indexed yet" in view(ru.waits) and p.cp.baseline_index(p.prj) is None
        assert "not indexed" in p.cp._baseline_index_problem(p.prj, {"repo_commit": c1})
        assert [a["action"] for a in ru.step(p.prj)] == ["REPOSITORY_INDEXED"] and ru.step(p.prj) == [] and view(ru.waits) is None
        at = p.cp.baseline_index(p.prj)
        assert at["repo_commit"] == c1 and p.cp._baseline_index_problem(p.prj, {**at, "existing_capabilities": ["x"]}) is None
        for bad in (None, {}, {"repo_commit": c1}, {**at, "repo_commit": "0" * 40},
                    {**at, "index_ref": {**at["index_ref"], "digest": "sha256:" + "0" * 64}}):
            assert "must name the indexed repository" in p.cp._baseline_index_problem(p.prj, bad), bad
        git(repo, "commit", "-q", "--allow-empty", "-m", "later")                                  # the first one indexed stays
        assert ru.step(p.prj) == [] and p.cp.baseline_index(p.prj) == at
        assert view(lambda v: intake_index(v, new_id("prj"))) is None                              # FOREIGN
        rep = IF.discovery_report(p.prj)
        with pytest.raises(ValidationError, match="must name the indexed repository"):
            p.req.submit_discovery({"project_id": p.prj, "id": new_id("tsk"), "kind": "DISCOVERY", "role": "planner"}, rep, brownfield=True)
    finally:
        ev.close()
        store.close()


def _read(store, f):
    with store.read() as u:
        return f(ReadView(u))
