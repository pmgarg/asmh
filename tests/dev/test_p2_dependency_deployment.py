"""FR-RL-01 and owner decision 6 (S2.7.4) through the deployment's own composition root: asmh.evals.deployment.production_verification_plane_of
composes the dependency and source archive controllers of a trial project from the deployment's file, without a caller building either.

TRUST: the approved-policy register of the package (with version 5, the owner's answer A1 of 2026-12-25), the signed
bundle in force (synthetic keys) and the owner's approval of the exact archive. The deployment's file is the runner's; it grants nothing.
Probes: ABSENT (no file, no bundle, no owner decision), EMPTY, OLDER (policy version 4, the bundle before CR-0057), ALTERED (a policy document
that is not the registered one, a register entry nobody approved, a wrong pin), ALTERNATE PATH (a file in the checkout, phase 1, another project).

Doubles: the scripted agents and the network boundary (a local server holds the archive)."""
from __future__ import annotations

import json

import pytest

from asmh.core.api import InMemoryStateStore, new_id, thaw
from asmh.evals import deployment as D
from asmh.evals import deployment_dependencies as DD
from asmh.security import admission
from asmh.security.api import GuardedFetcher
from asmh.security.source_archives import GITHUB
from asmh.sched.integration import plane as PLANE
from asmh.sched.integration.githost import GitHost
from tests.dev import test_integration_flow as IF
from tests.dev import test_p2_native_trial as T
from tests.dev.discovery_world import ROOT
from tests.dev.repo_fixture import git, make_repo
from tests.dev.test_at_production_root import _register
from tests.dev.test_dep_controller import SOURCE, Registry as Pypi
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_intake_baseline import checks
from tests.dev.test_integration_flow import evidence, store  # noqa: F401 (fixtures)
from tests.dev.test_native_verify import NATIVE, needs_native
from tests.dev.test_p2_mutation_scope import _intake
from tests.dev.test_p2_native_trial import library  # noqa: F401 (fixture)
from tests.dev.test_p2_source_archives import REPO, host  # noqa: F401 (fixtures)
from tests.dev.test_p2_source_archives_composed import FILES

V5 = ROOT / "governance/policies/asmh-dependency-admission-v5.json"
V4 = ROOT / "governance/policies/asmh-dependency-admission-v4.json"


@pytest.fixture
def approve(monkeypatch):
    """Another register: ``**edit`` changes its ACTIVE entry; ``older`` is the one before version 5 was approved."""
    real = json.loads(admission.resources.files("asmh.core").joinpath("contracts/approved-policies.json").read_text())

    def make(older=False, **edit):
        rows = [p for p in real["policies"] if not (older and p["policy_id"] == "asmh-dependency-admission-v5")]
        rows = [{**p, "status": "ACTIVE"} if older and p["policy_id"] == "asmh-dependency-admission-v4" else p for p in rows]
        reg = {"policies": [{**p, **edit} if p["key"] == admission.POLICY_KEY and p["status"] == "ACTIVE" else p for p in rows]}

        class Files:
            files = staticmethod(lambda _pkg: Files)
            joinpath = staticmethod(lambda _name: Files)
            read_text = staticmethod(lambda: json.dumps(reg))
        monkeypatch.setattr(admission, "resources", Files)
    return make


@pytest.fixture
def world(tmp_path, host, monkeypatch):  # noqa: F811
    """config(**changes) -> path of the deployment's file; root(config) -> production_verification_plane_of's keyword arguments"""
    monkeypatch.delenv(DD.DEPENDENCY_ENV, raising=False)
    pypi = Pypi(tmp_path / "pypi")
    (lock,), sha = host.pin(host.commit({"a": "archive-data"}))
    commit, _, tree = lock["version"].partition(".")
    pin = {"repository": REPO, "commit": commit, "tree": tree, "sha256": sha[REPO]}

    def config(name="dep.json", **changes):
        endpoints = lambda s: {s.registry: {"api": s.api, "artefact_hosts": list(s.artefact_hosts), "provenance": s.provenance}}   # noqa: E731
        doc = {"format": DD.FORMAT, "admission_policy": str(V5), "wheelhouse": str(tmp_path / "wheels"),
               "registries": {"pypi": endpoints(SOURCE), "other": endpoints(GITHUB)}, "source_archives": [pin]} | changes
        (tmp_path / name).write_text(json.dumps(doc))
        return tmp_path / name
    fetchers = {"pypi": pypi.fetcher(SOURCE), "other": GuardedFetcher(GITHUB, resolve=host.resolve, connect=host.connect, tls=lambda s, h: s)}
    yield config, fetchers, pin
    pypi.close()


def _platform(registry, phase=2):
    s = InMemoryStateStore()
    p = IF.Platform(s, policy_engine=IF._policy_engine(registry, s) if registry is not None else None, deployed_phase=phase)
    IF.to_implementation(p)
    return p


def _compose(p, path, fetchers, checkout=ROOT):
    return DD.compose_dependencies(p.cp, p.prj, path, checkout=checkout, fetchers=fetchers)


NEEDS_DATA = {"build_command": ["sh", "build.sh"], "native": {**NATIVE, "test_command": ["sh", "run-tests.sh"]}}


def test_each_missing_piece_is_named_and_opens_nothing(world, approve, base_registry, old_registry, tmp_path):  # noqa: F811
    config, fetchers, pin = world
    altered = tmp_path / "v5.json"
    altered.write_text(V5.read_text().replace("test_only", "product"))
    empty = tmp_path / "empty.json"
    empty.write_text("")
    good = config()
    approve(older=True)                                     # version 5 is not approved, version 4 opens packages but no archive
    p = _platform(base_registry)
    st = _compose(p, good, fetchers)
    assert st.controller is st.archives is None and "must be the ACTIVE asmh-dependency-admission-v4" in st.problems[0]
    st = _compose(p, config("v4.json", admission_policy=str(V4)), fetchers)
    assert st.controller is not None and st.archives is None and "does not approve source archives (CR-0057)" in st.archive_problems[0]
    assert p.cp.source_archive_place(p.prj) is None and p.cp.dependency_check_of(p.prj) is not None
    (ref,) = st.product_of(lambda pid: NEEDS_DATA)(p.prj)["native"]["test_archives"]
    assert REPO in ref and "CR-0057" in ref                                                          # the test command says why it does not run

    for path, why in ((None, "no dependency deployment file"), (tmp_path / "none.json", "not readable JSON"), (empty, "not readable JSON"),
                      (config("a.json", format="x"), "is not asmh-dependency-deployment/1"), (config("b.json", extra=1), "only the keys"),
                      (config("c.json", wheelhouse="wheels"), "wheelhouse: an absolute path"),
                      (config("d.json", wheelhouse=str(ROOT / "wheels")), "inside the dispatched checkout"),
                      (config("e.json", registries={}), "registries:"),
                      (config("f.json", source_archives=[{**pin, "branch": "main"}]), "source_archives:"),
                      (config("g.json", source_archives=[pin, pin]), "source_archives:")):
        q = _platform(base_registry)
        st = _compose(q, path, fetchers)
        assert why in st.problems[0] and st.controller is st.archives is None, (path, st)
        assert q.cp.dependency_check_of(q.prj) is None
    st = _compose(_platform(base_registry), good, fetchers, checkout=tmp_path)
    assert "inside the dispatched checkout" in st.problems[0]
    st = _compose(_platform(None), good, fetchers)
    assert any("no signed policy bundle is in force" in x for x in st.problems) and st.controller is None

    approve(approved_by=None)
    st = _compose(_platform(base_registry), good, fetchers)
    assert "names no owner decision" in st.problems[0] and st.controller is None
    approve()
    st = _compose(_platform(base_registry), config("h.json", admission_policy=str(altered)), fetchers)
    assert "does not match its approved digest" in st.problems[0] and st.controller is None
    q = _platform(old_registry)                                                                      # the bundle before CR-0057
    st = _compose(q, good, fetchers)
    assert st.archives is not None and st.approvals == {} and st.archive_problems[0].startswith(f"{REPO}: not admitted"), st
    for n, wrong in enumerate(({"sha256": "sha256:" + "0" * 64}, {"tree": "0" * 40}, {"commit": "0" * 40})):
        q = _platform(base_registry)
        st = _compose(q, config(f"p{n}.json", source_archives=[{**pin, **wrong}]), fetchers)
        assert st.approvals == {} and st.archive_problems[0].startswith(f"{REPO}: not admitted"), st
        assert q.listing("record:dependency_admission") == []


def test_the_age_of_a_package_or_commit_counts_in_real_time(world, approve, base_registry):  # noqa: F811
    """Both took the plane's clock: a trial whose plane starts at an earlier date saw every new package as not yet published, one that is
    ahead saw it as old enough."""
    import time

    from tests.dev.test_clock_register import clocks_of
    config, fetchers, _ = world
    approve()
    p = _platform(base_registry)
    st = _compose(p, config(), fetchers)
    at = {k.split(":")[1]: v for (k, _), v in clocks_of(st.controller, st.archives).items() if k.split(".")[-2].endswith(("PypiRegistry", "GithubArchives"))}
    assert sorted(at) == ["GithubArchives.clock", "PypiRegistry.clock"] and abs(p.cp.clock.ts() - time.time()) > 3600
    assert all(abs(v - time.time()) < 60 for v in at.values())


def test_the_archive_waits_for_the_owner_and_a_refusal_is_final(world, approve, base_registry):  # noqa: F811
    config, fetchers, _ = world
    approve()
    bare = {k: v for k, v in NATIVE.items() if k != "test_command"}
    for grant in (True, False):
        p = _platform(base_registry)
        st = _compose(p, config(), fetchers)
        rid = st.approvals[REPO]
        of = st.product_of(lambda pid: NEEDS_DATA)
        assert rid in of(p.prj)["native"]["test_archives"][0] and p.cp.approvals.record(rid)["required_role"] == "owner"
        assert of("prj_other") is NEEDS_DATA and st.product_of(lambda pid: {"service_port": 1})(p.prj) == {"service_port": 1}
        assert st.product_of(lambda pid: {"native": bare})(p.prj) == {"native": bare}               # no test command: no archive
        assert st.work("prj_other") == st.work(p.prj) == []                                            # nobody decided: nothing changes
        if grant:
            p.grant(rid)
            assert "not decided" in of(p.prj)["native"]["test_archives"][0]                            # reading admits nothing
            assert [a["action"] for a in st.work(p.prj)] == ["SOURCE_ARCHIVE_ADMITTED"] and st.work(p.prj) == []
            (aid,) = of(p.prj)["native"]["test_archives"]
            assert [x.entity_id for x in p.listing("record:dependency_admission")] == [aid] and st.as_report()["archive_problems"] == []
        else:
            p.cp.approvals.deny(rid, dict(IF.OWNER))
            assert st.work(p.prj) == []
            (ref,) = of(p.prj)["native"]["test_archives"]
            assert "denied" in ref and p.listing("record:dependency_admission") == []
            assert len([a for a in p.listing("approval") if a.data["scope"]["action"] == p.cp.approvals.record(rid)["scope"]["action"]]) == 1


def _trial(store, evidence, registry, world, tmp_path, monkeypatch, owner, rounds):  # noqa: F811
    """The C++ library's scripted trial whose plane comes from the production root."""
    config, fetchers, _ = world
    reg = IF.qa_register()
    qa = D.ProtectedQaSigners(_register(tmp_path / "qa.json", [dict(e) for e in reg.entries]), checkout=ROOT, require_use=None)
    planes = []

    def root(cp, project_id, *, qa_signers, merges, merge_ports=None, **ports):
        planes.append(D.production_verification_plane_of(cp, qa_signers=qa, dependency_config=config(), dependency_fetchers=fetchers,
                                                         merge_ports=merge_ports, **ports)(project_id))
        return planes[-1]
    real = PLANE.verification_plane                      # the trial asks PLANE for its plane, the production root asks asmh.sched.api
    monkeypatch.setattr("asmh.sched.api.verification_plane", lambda cp, pid, **kw: real(cp, pid, **kw))
    monkeypatch.setattr(PLANE, "verification_plane", root)
    monkeypatch.setattr(IF, "TRIAL_PRODUCT", {**T.PRODUCT, "native": NATIVE})
    out = IF.trial(store, evidence=evidence, rounds=rounds, work=tmp_path / "w", merges=True, policy_registry=registry,
                   script=T._script(IMPLEMENTATION=T._builder(lambda p, t: FILES)),
                   extra_workers=lambda p: {"owner": lambda pid: owner(p, planes[0].dependencies),
                                             # the harness lists its own workers; this one is the production plane's
                                             "dependencies": lambda pid: [a["action"] for a in planes[0].workers()["dependencies"](pid)]})
    return *out, planes[0]


@needs_native
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_a_trial_of_the_deployment_reads_the_archive_its_owner_approved(  # noqa: F811
        store, evidence, base_registry, world, approve, tmp_path, monkeypatch, library):
    approve()

    def owner(p, st):
        rid = st.approvals[REPO]
        if p.cp.approvals.record(rid)["state"] == "REQUESTED":
            p.grant(rid)
        return []
    p, rec, _op, _agents, plane = _trial(store, evidence, base_registry, world, tmp_path, monkeypatch, owner, 60)
    assert rec.outcome == "DONE", (rec.outcome, rec.blockers, rec.errors, rec.actions[-12:])
    assert plane.dependencies.as_report()["admitted"][REPO] == p.listing("record:dependency_admission")[0].entity_id
    last = [thaw(r.data) for r in p.listing("record:system_verification")][-1]
    assert last["outcome"] == "PASS" and all(r["facts"].get("own_tests", 2) == 2 for r in last["test_plan"]["results"].values()), last


@needs_native
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_a_trial_without_the_owners_decision_never_runs_the_test_command(  # noqa: F811
        store, evidence, base_registry, world, approve, tmp_path, monkeypatch, library):
    approve()
    p, rec, _op, _agents, plane = _trial(store, evidence, base_registry, world, tmp_path, monkeypatch, lambda p, st: [], 12)
    assert rec.outcome != "DONE" and not [t for t in p.tasks("IMPLEMENTATION") if t.state == "SUCCEEDED"]
    assert "the owner has not decided" in plane.dependencies.archive_problems[0]


def test_phase_1_composes_no_dependency_path(world, approve, base_registry, monkeypatch):  # noqa: F811
    config, fetchers, _ = world
    approve()
    p = _platform(base_registry, phase=1)
    seen = {}
    monkeypatch.setattr("asmh.sched.api.verification_plane", lambda cp, pid, **kw: seen.update(kw) or "plane")

    class Qa(D.ProtectedQaSigners):
        def problems(self):
            return []
    ports = {"product_of": lambda pid: NEEDS_DATA}
    assert D.production_verification_plane_of(p.cp, qa_signers=Qa(None, checkout=ROOT), dependency_config=config(), dependency_fetchers=fetchers,
                                              **ports)(p.prj) == "plane"
    assert seen["product_of"] is ports["product_of"] and "dependencies" not in seen and "merge_ports" not in seen
    assert p.cp.dependency_check_of(p.prj) is None


def test_what_the_owner_accepted_with_an_existing_repository_is_no_new_dependency(world, base_registry, tmp_path):  # noqa: F811
    """FR-RL-01 is about every new or changed dependency. simdjson carries scripts/javascript/package.json: unchanged since the accepted
    intake it is neither. Probes: no intake, another writer's intake, changed, moved, added, a link, asmh.deps.json, phase 1."""
    config, fetchers, _ = world
    repo = make_repo(tmp_path / "r", {"lib.c": "int f;\n", "scripts/javascript/package.json": '{"dependencies": {"a": "1"}}\n',
                                      "scripts/javascript/yarn.lock": "a@1:\n",
                                      "asmh.deps.json": "{}\n", "tools/requirements.txt": "b==1\n"}) and tmp_path / "r"
    accepted = git(repo, "rev-parse", "HEAD")
    p = _platform(base_registry)
    assert _compose(p, config(admission_policy=str(V5), source_archives=[]), fetchers).controller is not None
    p.cp.integration_controller(GitHost(repo), checks(), project_id=p.prj)
    subject = {"principal": "asmh-integration-controller", "kind": "service", "role": "controller"}

    def problems():
        host, out = GitHost(repo), tmp_path / new_id("art")
        git(repo, "add", "-A")
        return sorted(x.split(":")[0] for x in p.cp.dependency_check_of(p.prj)(host.export_tree(git(repo, "write-tree"), out), subject=subject))
    every = ["asmh.deps.json", "scripts/javascript/package.json", "scripts/javascript/yarn.lock", "tools/requirements.txt"]
    assert problems() == every                                                                       # no accepted repository
    _intake(p, repo, accepted, "BROWNFIELD_BASELINE_INDEX", actor=IF.SVC, key="other")
    assert problems() == every                                                                       # not the controller's record
    _intake(p, repo, accepted, "BROWNFIELD_BASELINE_INDEX")
    assert problems() == ["asmh.deps.json", "tools/requirements.txt"]            # always checked; a requirements file can include any file
    for f in ("asmh.deps.json", "tools/requirements.txt"):
        (repo / f).unlink()
    (repo / "lib.c").write_text("int g;\n")
    assert problems() == []
    js, name = repo / "scripts/javascript/package.json", "scripts/javascript/package.json"
    text, lock = js.read_text(), repo / "scripts/javascript/yarn.lock"
    # review 4, D-1: the manifest is the accepted one, and something else changes what it resolves to
    for other in (".npmrc", "scripts/.yarnrc.yml", "bun.lock", "scripts/javascript/.pnpmfile.cjs", ".yarn/plugins/x.cjs", "scripts/javascript/.NPMRC"):
        (repo / other).parent.mkdir(parents=True, exist_ok=True)
        (repo / other).write_text("registry=https://other.example\n")
        assert problems() == [name, "scripts/javascript/yarn.lock"], other
        (repo / other).unlink()
    kept = lock.read_text()
    lock.unlink()
    assert problems() == [name]                                                                      # the lock file is gone
    lock.write_text(kept + "\n")
    assert problems() == [name, "scripts/javascript/yarn.lock"]
    lock.write_text(kept)
    assert problems() == []
    js.write_text(text.replace('"1"', '"2"'))
    assert name in problems()
    js.rename(repo / "package.json")
    (repo / "package.json").write_text(text)
    assert "package.json" in problems()                                                              # the same bytes at a new path
    (repo / "package.json").unlink()
    (repo / "copy").write_text(text)
    js.symlink_to("../../copy")
    assert name in problems()
    js.unlink()
    js.write_text(text)
    assert problems() == []
    p.cp.deployed_phase = 1
    assert problems() == [name, "scripts/javascript/yarn.lock"]
