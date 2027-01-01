"""Review 4, D-5 (FR-POL-04, FR-RL-01): the one start of a deployment (asmh.evals.deployment_start) puts the REAL signed bundle of the package
in force, refuses its rollback after a restart, and hands the deployment's dependency file to the plane of each project.

TRUST: the two registers and the deployment's file, outside the checkout and writable by this account alone. Probes: ABSENT, EMPTY, OLDER (a
bundle below the recorded serial), ALTERED (the signed bytes, a register of other people, a register others can write), ALTERNATE PATH (the
checkout's own copies, a link, a plane whose registry was loaded before)."""
from __future__ import annotations

import json
import shutil

import pytest

from asmh.core.api import AsmhError, InMemoryStateStore, PolicyDenied, SqliteStateStore
from asmh.evals import deployment as D
from asmh.evals.deployment_start import FORMAT, PLANE_ENV, main, start_control_plane
from asmh.policy.api import BASE_BUNDLE, EngineBundleHighWater, PolicyBundleRegistry
from asmh.sched.composition import ControlPlane
from tests.dev import test_integration_flow as IF
from tests.dev.discovery_world import ROOT
from tests.dev.policy_fixtures import action_input, copy_base, set_meta, sign, trust_for
from tests.dev.test_at_production_root import _register
from tests.dev.test_p2_dependency_deployment import V5, approve, host, world  # noqa: F401 (fixtures)
from tests.dev.test_p2_owner_channel import DIRECTORY, register  # noqa: F401 (fixture)

OPS = "prj_01J00000000000000000000000"


@pytest.fixture
def start(register, tmp_path, monkeypatch):  # noqa: F811
    """start(store, **changes of the deployment's file) -> Deployment; closed after the test"""
    monkeypatch.delenv(PLANE_ENV, raising=False)
    monkeypatch.delenv("ASMH_DEPENDENCY_CONFIG", raising=False)
    signers = register.parent / "policy-signers.json"
    signers.write_bytes((ROOT / "governance/policies/policy-signers.json").read_bytes())
    open_ones = []

    def go(store=None, *, phase=2, deps=None, drop=(), path=None, **changes):
        doc = {"format": FORMAT, "operations_project": OPS, "policy_signers": str(signers), "reviewer_register": str(register),
               "decision_directory": str(tmp_path / "decisions")} | changes
        conf = tmp_path / "plane.json"
        conf.write_text(json.dumps({k: v for k, v in doc.items() if k not in drop}))
        d = start_control_plane(store or InMemoryStateStore(), DIRECTORY, IF.Clock(), checkout=ROOT, config_path=path or conf,
                                dependencies=deps, deployed_phase=phase)
        open_ones.append(d.registry)
        return d
    go.signers = signers
    yield go
    for r in open_ones:
        r.close()


def test_the_real_bundle_decides_and_survives_a_restart_of_the_plane(start, tmp_path):
    db = tmp_path / "state.db"
    d = start(SqliteStateStore(db))
    meta = json.loads((BASE_BUNDLE / "bundle.json").read_text())
    assert d.cp.policy_bundle_in_force() == {"version": meta["version"], "digest": (BASE_BUNDLE.parent / "base.digest").read_text().strip()}
    assert d.registry is d.cp.policy_engine.registry and d.registry.high_water.read()["serial"] == meta["serial"]
    assert d.cp.policy_engine.decide(action_input("tool.call", "read_file", {"path": "a"}))["bundle"] == d.registry.active()[0].ref()
    assert d.cp.policy_registry(d.registry.trust, project_id=OPS) is d.registry                                # asked again: the same one
    again = start(SqliteStateStore(db))                                                                        # another process, the same log
    assert again.cp.policy_bundle_in_force() == d.cp.policy_bundle_in_force() and again.cp.policy_bundle_problems() == []


def test_an_older_bundle_is_refused_after_a_restart(start, policy_keys, tmp_path):
    """Synthetic keys: nobody can sign an older bundle with the owners' keys. The serial that was in force is in the event log."""
    trust = tmp_path / "governance" / "synthetic.json"
    trust.write_text(json.dumps({"signers": [{"keyid": e.keyid, "public_key_pem": e.public_key_pem, "principal": e.principal, "kind": e.kind,
                                              "roles": sorted(e.roles)} for e in trust_for(policy_keys).entries.values()]}))
    bundles = {}
    for serial in (7, 8):
        bundles[serial] = copy_base(tmp_path / f"b{serial}")
        set_meta(bundles[serial], serial=serial, version=f"1.1.0-t{serial}")
        sign(bundles[serial], policy_keys)
    db = tmp_path / "state.db"
    start(SqliteStateStore(db), policy_signers=str(trust), policy_bundle=str(bundles[8]))
    for older in ({"policy_signers": str(trust), "policy_bundle": str(bundles[7])}, {}):                       # and the shipped one, serial 2
        with pytest.raises(PolicyDenied, match="does not start: its policy bundle is refused: rollback refused"):
            start(SqliteStateStore(db), **older)


def test_what_is_missing_or_wrong_refuses_the_start_and_is_named(start, register, tmp_path, monkeypatch):  # noqa: F811
    empty, link = register.parent / "empty.json", register.parent / "link.json"
    empty.write_text("")
    link.symlink_to(start.signers)
    nobody = register.parent / "nobody.json"
    nobody.write_text(json.dumps({"signers": []}))
    changed = tmp_path / "changed"
    shutil.copytree(BASE_BUNDLE, changed)
    set_meta(changed, serial=9)
    for kw, why in (({"path": tmp_path / "none.json"}, "not readable JSON"), ({"path": empty}, "not readable JSON"), ({"path": " "}, "no control plane"),
                    ({"path": ROOT / "tools/control_plane_deployment.example.json"}, "inside the dispatched checkout"),
                    ({"format": "x"}, "is not asmh-control-plane-deployment/1"), ({"extra": 1}, "only the keys"),
                    ({"operations_project": ""}, "operations_project"), ({"drop": ("policy_signers", "reviewer_register")}, "policy_signers.*reviewer_register"),
                    ({"policy_signers": str(ROOT / "governance/policies/policy-signers.json")}, "never the trust anchor"),
                    ({"reviewer_register": str(ROOT / "governance/reviewers/register.json")}, "never the trust anchor"),
                    ({"policy_signers": str(link)}, "is not a file"), ({"policy_signers": str(empty)}, "is not valid"),
                    ({"policy_signers": str(nobody)}, "policy bundle is refused"), ({"policy_bundle": str(changed)}, "policy bundle is refused"),
                    ({"policy_bundle": "base"}, "policy_bundle"), ({"register_owners": ["root"]}, "register_owners")):
        with pytest.raises(AsmhError, match=why):
            start(**kw)
    start.signers.chmod(0o666)
    with pytest.raises(PolicyDenied, match="written by another account"):
        start()
    with pytest.raises(PolicyDenied, match="policy_engine: the start composes"):
        start_control_plane(InMemoryStateStore(), DIRECTORY, IF.Clock(), checkout=ROOT, policy_engine=None)
    with pytest.raises(PolicyDenied, match=PLANE_ENV):
        start_control_plane(InMemoryStateStore(), DIRECTORY, IF.Clock(), checkout=ROOT)


def test_the_owners_check_of_the_files_says_what_a_real_start_would(start, tmp_path, monkeypatch, capsys):
    start()                                                                       # writes the deployment's file
    monkeypatch.setenv(PLANE_ENV, str(tmp_path / "plane.json"))
    assert main() == 0
    out = capsys.readouterr().out
    assert json.loads((BASE_BUNDLE / "bundle.json").read_text())["version"] in out and "missing: OWNER" in out and "dependency" in out
    assert all(w in out for w in ("event-log anchor", "data protection is not composed", "no model gateway"))     # FV6: a qualified trial's
    start.signers.chmod(0o666)
    assert main() == 1 and "REFUSED" in capsys.readouterr().out
    monkeypatch.delenv(PLANE_ENV)
    assert main() == 1 and PLANE_ENV in capsys.readouterr().out


def test_the_plane_says_that_no_policy_server_decides(start, monkeypatch):
    """FR-12-1. BEFORE: the check of the bundle in force was empty while its server was dead and every decision a DENY."""
    d = start()
    reg = d.registry

    def die():
        reg._active[1]._proc.kill()
        reg._active[1]._proc.wait()
    die()
    assert d.cp.policy_bundle_problems() == [] and reg._active[1].alive()                       # asked for, it is started again
    die()
    monkeypatch.setattr(reg, "_start_again", lambda _loaded: None)                              # it cannot be
    assert "no policy server runs" in d.cp.policy_bundle_problems()[0]


def test_a_registry_that_was_loaded_before_or_belongs_elsewhere_gets_no_rollback_state(policy_trust, signed_base, base_registry, policy_keys):
    s = InMemoryStateStore()
    cp = ControlPlane(s, DIRECTORY, IF.Clock(), policy_engine=IF._policy_engine(base_registry, s))
    assert "keeps no rollback state" in cp.policy_bundle_problems()[0]
    with pytest.raises(PolicyDenied, match="loaded before"):
        cp.policy_registry(policy_trust, project_id=OPS)
    with pytest.raises(PolicyDenied, match="another signer register"):
        cp.policy_registry(trust_for(policy_keys), project_id=OPS)
    with pytest.raises(PolicyDenied, match="no policy engine"):
        ControlPlane(InMemoryStateStore(), DIRECTORY, IF.Clock()).policy_registry(policy_trust, project_id=OPS)
    reg = PolicyBundleRegistry(policy_trust, high_water=EngineBundleHighWater(cp.engine, project_id=OPS))
    t = InMemoryStateStore()
    other = ControlPlane(t, DIRECTORY, IF.Clock(), policy_engine=IF._policy_engine(reg, t))
    with pytest.raises(PolicyDenied, match="another plane or project"):
        other.policy_registry(policy_trust, project_id=OPS)
    assert "no signed policy bundle" in other.policy_bundle_problems()[0]


def test_the_deployments_dependency_file_reaches_the_plane_of_a_project(start, world, tmp_path, monkeypatch, caplog):  # noqa: F811
    """The path of the real bundle: a package request of the project is decided by it. Without the file the start names the gap."""
    config, fetchers, _ = world
    d = start()
    assert "no dependency deployment file" in d.problems[0] and "no dependency deployment file" in caplog.text
    assert start(phase=1).problems == []
    monkeypatch.setattr("asmh.sched.composition.ControlPlane", lambda s, *a, **kw: made.append(p := IF.Platform(s, **kw)) or p.cp)
    made: list = []
    d = start(deps=config(admission_policy=str(V5), source_archives=[]))                                       # a plane with a project
    IF.to_implementation(made[0])
    assert d.problems == []
    monkeypatch.setattr("asmh.sched.api.verification_plane", lambda cp, pid, **kw: type("Plane", (), {"controller": None, **kw})())
    qa = D.ProtectedQaSigners(_register(tmp_path / "qa.json", [dict(e) for e in IF.qa_register().entries]), checkout=ROOT, require_use=None)
    pid = made[0].prj
    plane = d.verification_plane_of(qa_signers=qa, dependency_fetchers=fetchers)(pid)
    assert plane.dependencies.problems == [] and plane.dependencies.controller is not None and d.cp.dependency_check_of(pid) is not None
    with pytest.raises(PolicyDenied, match="another checkout"):
        d.verification_plane_of(qa_signers=D.ProtectedQaSigners(None, checkout=tmp_path))
