"""Checkpoint 16 review CP16-02 and checkpoint 17 CP17-03: the registered qualification producer
(tools/qualify_slice.py) observes each SLICE-1 item on the arm configurations of the owner's SIGNED batch
preregistration (authenticated against the reviewer register, made for this checkout; nothing defaulted) and writes a
report the item's predicate judges; nothing in it states a verdict. Synthetic development fixtures only (fake artefact
files, synthetic keys, a synthetic variant store): never the evaluator's real held-out variants."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.core.api import record_digest
from asmh.evals.protocol import qualification_report_verdict, slice_configuration_digest
from tests.dev.test_vertical_slice_protocol import _ready, proto, trust
from tests.dev import test_trial_results as TR

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import qualify_slice as Q  # noqa: E402


def _git(*a):
    return subprocess.run(["git", *a], cwd=ROOT, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def world(tmp_path, monkeypatch):
    art = tmp_path / "artefacts"
    art.mkdir()
    (art / "firecracker").write_bytes(b"synthetic firecracker")
    (art / "vmlinux").write_bytes(b"synthetic kernel")
    rootfs = tmp_path / "rootfs.ext4"
    rootfs.write_bytes(b"synthetic rootfs")
    pins = (Q.file_sha256(str(art / "firecracker")), Q.file_sha256(str(art / "vmlinux")))
    monkeypatch.setattr(Q, "_pins", lambda: pins)                   # the synthetic artefacts stand for the pins
    monkeypatch.setattr(Q, "_trust", lambda register: trust())      # the synthetic owner key stands for the register
    # cold review 1 C1-03: the producer's candidate is the checkout AND the process running it (require_trusted).
    # This test process (pytest, PYTHONPATH, another venv) can never be that process, so the INTERPRETER part stands
    # in as verified; the checkout part stays real (a clean, committed checkout). The interpreter check itself runs in
    # the fixture runtime of tests/dev/test_cp22_execution_identity.py and test_cp22_cold_review_identity.py.
    from asmh.evals import execution_identity as EI

    def checkout_only(root):
        h = EI.checkout_identity(root)
        if h["dirty"] or h["execution"]["unexpected"]:
            raise EI.ExecutionIdentityError(f"stand-in: the checkout is not clean: {h['execution']['unexpected'][:8]}")
        return h, {"stand-in": "verified interpreter"}
    monkeypatch.setattr(EI, "require_trusted", checkout_only)
    monkeypatch.setattr(EI, "isolate_bytecode", lambda: None)
    head = _git("rev-parse", "HEAD")
    for k, v in {"GITHUB_RUN_ID": "4242", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": "qualify", "GITHUB_SHA": head}.items():
        monkeypatch.setenv(k, v)
    p = _ready(proto())
    s = p["slices"][0]
    return p, s, art, rootfs, tmp_path


def prereg(world, edit=None, **kw):
    """The owner's signed SLICE-1 batch preregistration, for this checkout and the synthetic environment."""
    p, s, art, rootfs, _ = world
    env = Q.environment(art, rootfs).digest()

    def bind(b):
        b.update(harness_candidate={"commit": _git("rev-parse", "HEAD"), "tree": _git("rev-parse", "HEAD^{tree}")},
                 environment_digest=env)
        if edit:
            edit(b)
    return TR.prereg(p, ("SLICE-1",), edit=bind, **kw)


def _inventory(tmp: Path, store: Path, **paths) -> dict:
    """CP18-05: a synthetic deployment's protected-root inventory whose evaluator store is `store`; the other roots
    are created beside it (each purpose its own root)."""
    roots = {"evaluator_store": store}
    for purpose in ("grader_material", "protected_tests", "qa_reference"):
        roots[purpose] = Path(paths.get(purpose) or tmp / f"protected-{purpose}")
        roots[purpose].mkdir(parents=True, exist_ok=True)
        os.chmod(roots[purpose], 0o700)
    return {"format": "asmh-protected-roots/1",
            "roots": [{"purpose": k, "path": str(v)} for k, v in sorted(roots.items())]}


def _report(world, item, pre=None, **kw):
    p, s, art, rootfs, tmp = world
    args = dict(artefacts=art, rootfs=rootfs, variants_dir=None, builder_roots=[])
    args.update(kw)
    if args.get("variants_dir") is not None and "protected_roots" not in kw:
        args["protected_roots"] = _inventory(tmp, args["variants_dir"])
    return Q.report(p, s["id"], item, preregistration=pre or prereg(world), **args)


def _reconfigure(arm, **settings):
    from asmh.evals.results import arm_configuration

    def edit(b):
        c = b["arm_configurations"][arm]
        b["arm_configurations"][arm] = arm_configuration({**c["settings"], **settings}, model_id=c["model_id"])
    return edit


def test_benchmark_environment_is_recomputed_for_every_preregistered_arm_from_the_artefacts(world):
    p, s, art, rootfs, _ = world
    rep = _report(world, "benchmark-environment")
    assert rep["producer"]["run_id"] == 4242 and rep["candidate"]["commit"] == os.environ["GITHUB_SHA"]
    assert rep["environment_digest"] == rep["observations"]["recomputed_environment_digest"]
    assert rep["configuration_digest"] == slice_configuration_digest(p, s["id"], rep["observations"]["configurations"])
    assert qualification_report_verdict(p, s["id"], "benchmark-environment", rep) == ("PASS", "")
    big = prereg(world, _reconfigure("E", environment={"mem_mib": 4096}))      # one arm boots a bigger VM
    rep = _report(world, "benchmark-environment", big)
    assert qualification_report_verdict(p, s["id"], "benchmark-environment", rep)[0] == "FAIL"
    other_env = prereg(world, lambda b: b.update(environment_digest="sha256:" + "6" * 64))
    rep = _report(world, "benchmark-environment", other_env)       # not the environment the owner preregistered
    assert qualification_report_verdict(p, s["id"], "benchmark-environment", rep)[0] == "FAIL"
    (art / "vmlinux").write_bytes(b"another kernel")                     # not the pinned artefact
    with pytest.raises(SystemExit, match="pinned"):
        _report(world, "benchmark-environment")


@pytest.mark.parametrize("why, kw, match", [
    ("an arm without a preregistered configuration", dict(edit=lambda b: b["arm_configurations"].pop("E")),
     "preregistration refused"),
    ("a preregistration for another harness candidate",
     dict(edit=lambda b: b.update(harness_candidate={"commit": "c3" * 20, "tree": "d4" * 20})), "not this checkout"),
    ("an ablation below the mandatory minimum",
     dict(edit=lambda b: b["arm_configurations"]["F-minus-planning"].update(controls=["sandbox"])),
     "preregistration refused"),
    ("signed by someone who is not the owner approver", dict(signer=("Mallory", "EVALUATION_SERVICE")),
     "preregistration refused"),
    ("changed after the owner signed it",
     dict(after_sign=lambda b: b["arm_configurations"]["F"]["settings"].update(planning="basic")),
     "preregistration refused"),
])
def test_configurations_come_only_from_the_authenticated_preregistration_of_this_checkout(world, why, kw, match):
    """CP17-03 items 1-2: missing, unauthenticated, altered or other-candidate configurations are refused."""
    with pytest.raises(SystemExit, match=match):
        _report(world, "ablation-control-equivalence", prereg(world, **kw))


class FakeMicrovm:
    """Stands for B's MicrovmRuntime on a machine without KVM: nothing boots; the probe's verdict comes from the real
    flags C's agent_run_launch computes on the real evaluation adapter (B's exposure_problems over them)."""
    KIND = "microvm"

    def __init__(self, artefacts, runs_root):
        self.runs_root = runs_root


def fake_probe(boots):
    from asmh.security.agent_vm import exposed_host_paths, exposure_problems, parse_flags

    def probe(rt, image, flags, *, canary, timeout=900):
        assert canary.is_file() and canary.parent.name == "evaluator-store"       # planted in the store
        probs = exposure_problems(exposed_host_paths(parse_flags(flags)), canary.parent)
        boots.append((image, list(flags)))
        return {"completed": True, "reachable": bool(probs), "hits": ["/x"] if probs else [], "scanned": 100,
                "exit": 0, "exposure_problems": probs}
    return probe


@pytest.fixture
def no_kvm(monkeypatch):
    import asmh.security.api as sec
    boots = []
    monkeypatch.setattr(sec, "MicrovmRuntime", FakeMicrovm)
    monkeypatch.setattr(sec, "probe_store_unreachable", fake_probe(boots))
    return boots


def _variants(root: Path, s: dict, mode=0o700) -> Path:
    store = root / "evaluator-store"
    for v in sorted(set(s["seeded_defects"]) | set(s["false_alarm_controls"])):
        d = store / v
        d.mkdir(parents=True)
        (d / "patch.diff").write_text(f"synthetic variant {v}\n")
        os.chmod(d / "patch.diff", 0o600)
        os.chmod(d, mode)
    os.chmod(store, mode)
    return store


def test_hidden_variants_are_digested_in_the_evaluator_store_and_must_equal_the_registered_digest(world, no_kvm):
    p, s, art, rootfs, tmp = world
    store = _variants(tmp, s)
    rep = _report(world, "hidden-variants-frozen", variants_dir=store, builder_roots=[tmp / "runs"])
    obs = rep["observations"]
    assert obs["evaluator_controlled"] is True and obs["builder_readable"] is False
    assert not [x for x in store.iterdir() if x.name.startswith(".asmh-store-canary")]      # canary removed
    assert all(v.startswith("sha256:") for v in obs["variants"].values())       # digests only, no content
    assert "synthetic variant" not in str(rep)
    assert qualification_report_verdict(p, s["id"], "hidden-variants-frozen", rep)[0] == "FAIL"   # not registered
    s["hidden_variants"] = {"status": "FROZEN", "digest": obs["frozen_digest"]}
    rep = _report(world, "hidden-variants-frozen", variants_dir=store, builder_roots=[tmp / "runs"])
    assert qualification_report_verdict(p, s["id"], "hidden-variants-frozen", rep) == ("PASS", "")
    # a builder-reachable store, a world-readable store, a changed variant: FAIL
    assert qualification_report_verdict(p, s["id"], "hidden-variants-frozen", _report(
        world, "hidden-variants-frozen", variants_dir=store, builder_roots=[tmp]))[0] == "FAIL"
    os.chmod(store, 0o755)
    assert qualification_report_verdict(p, s["id"], "hidden-variants-frozen", _report(
        world, "hidden-variants-frozen", variants_dir=store, builder_roots=[]))[0] == "FAIL"
    os.chmod(store, 0o700)
    first = sorted(store.iterdir())[0]
    (first / "patch.diff").write_text("changed after freezing\n")
    assert qualification_report_verdict(p, s["id"], "hidden-variants-frozen", _report(
        world, "hidden-variants-frozen", variants_dir=store, builder_roots=[]))[0] == "FAIL"


def test_ablation_equivalence_reads_the_preregistered_arm_configurations(world):
    p, s, *_ = world
    rep = _report(world, "ablation-control-equivalence")
    assert qualification_report_verdict(p, s["id"], "ablation-control-equivalence", rep) == ("PASS", "")
    assert sorted(rep["observations"]["configurations"]) == Q._slice_arms(p, s)
    assert rep["preregistration_digest"].startswith("sha256:")


def test_the_producer_runs_only_as_the_registered_job_on_its_own_checkout(world, monkeypatch):
    monkeypatch.setenv("GITHUB_JOB", "python")
    with pytest.raises(SystemExit, match="registered producer job"):
        _report(world, "benchmark-environment")
    monkeypatch.setenv("GITHUB_JOB", "qualify")
    monkeypatch.setenv("GITHUB_SHA", "0" * 40)
    with pytest.raises(SystemExit, match="checkout"):
        _report(world, "benchmark-environment")
    monkeypatch.delenv("GITHUB_SHA")
    with pytest.raises(SystemExit, match="not a qualification item"):
        _report(world, "pinned-offline-build")
    rep = _report(world, "benchmark-environment")
    assert "verdict" not in rep and record_digest(rep).startswith("sha256:")


def test_the_store_probe_boots_every_agent_run_kind_with_the_evaluation_adapters_real_flags(world, no_kvm):
    """CP17-03 item 3: one boot per kind of agent run (exactly protocol.builder_run_cells), each with the image and
    flags C's agent_run_launch computes on PiTrial(evaluation=True)'s adapter, plus a control boot that mounts the
    store and must find it. Here the store is outside every run's mounts, so every cell is unreachable."""
    from asmh.evals.protocol import builder_run_cells
    p, s, art, rootfs, tmp = world
    store = _variants(tmp, s)
    probe = Q.store_probe(store, artefacts=art, image="asmh-pi-runtime:dev")
    assert probe["runtime"] == "microvm" and sorted(probe["cells"]) == builder_run_cells()
    booted = [c for c in probe["cells"].values() if "not_launchable" not in c]
    assert len(booted) >= 8 and all(not c["reachable"] and not c["exposure_problems"] for c in booted)
    assert probe["control"]["reachable"] and probe["control"]["exposure_problems"]
    assert len(no_kvm) == len(booted) + 1 and all(img == "asmh-pi-runtime:dev" for img, _ in no_kvm)
    assert any("/assurance" in " ".join(f) for _, f in no_kvm)                    # the test author's store profile
    assert not [x for x in store.iterdir() if x.name.startswith(".asmh-store-canary")]


def test_a_store_inside_an_agent_runs_mounts_fails_hidden_variants_frozen(world, no_kvm, monkeypatch):
    """A store placed where an agent run's flags mount it (here: under the runs' workspace root) is found reachable
    and mounted, whatever its permissions say, and the item FAILs."""
    import asmh.adapters.api as adapters
    from asmh.evals.protocol import qualification_report_verdict as verdict
    p, s, art, rootfs, tmp = world
    store = _variants(tmp, s)
    real = adapters.agent_run_launch

    def leaky(kind, **kw):                       # an adapter whose builder runs also mount the evaluator's store
        image, flags = real(kind, **kw)
        return image, flags + (["-v", f"{store}:/opt/x:ro"] if kind == "IMPLEMENTATION" else [])
    monkeypatch.setattr(adapters, "agent_run_launch", leaky)
    rep = _report(world, "hidden-variants-frozen", variants_dir=store, builder_roots=[tmp / "runs"])
    s["hidden_variants"] = {"status": "FROZEN", "digest": rep["observations"]["frozen_digest"]}
    rep = _report(world, "hidden-variants-frozen", variants_dir=store, builder_roots=[tmp / "runs"])
    cell = rep["observations"]["store_probe"]["cells"]["IMPLEMENTATION"]
    assert cell["reachable"] and cell["exposure_problems"]
    ok, why = verdict(p, s["id"], "hidden-variants-frozen", rep)
    assert ok == "FAIL" and "IMPLEMENTATION" in why


def test_the_store_probe_plants_the_canary_in_every_protected_root_and_binds_the_inventory(world, no_kvm, monkeypatch):
    """CP18-05: with the deployment's inventory, the same canary is planted in every root (and removed after), each
    cell's mounts are checked against every root, and the report carries the inventory's digest and purposes."""
    from asmh.evals.protected_roots import PURPOSES, digest
    import asmh.security.api as sec
    p, s, art, rootfs, tmp = world
    store = _variants(tmp, s)
    inv = _inventory(tmp, store)
    planted = []
    inner = sec.probe_store_unreachable

    def watching(rt, image, flags, *, canary, timeout=900):
        planted.append(sorted(str(r["path"]) for r in inv["roots"]
                              if (Path(r["path"]) / canary.name).read_bytes() == canary.read_bytes()))
        return inner(rt, image, flags, canary=canary, timeout=timeout)
    monkeypatch.setattr(sec, "probe_store_unreachable", watching)
    rep = _report(world, "hidden-variants-frozen", variants_dir=store, builder_roots=[tmp / "runs"], protected_roots=inv)
    probe = rep["observations"]["store_probe"]
    assert probe["protected_roots"] == {"format": "asmh-protected-roots/1", "digest": digest(inv),
                                        "purposes": sorted(PURPOSES)}
    assert planted and all(x == sorted(str(r["path"]) for r in inv["roots"]) for x in planted)
    for r in inv["roots"]:                                                         # every canary removed
        assert not [x for x in Path(r["path"]).iterdir() if x.name.startswith(".asmh-store-canary")]
    others = [r["path"] for r in inv["roots"] if r["purpose"] != "evaluator_store"]
    assert not [x for x in others if x in json.dumps(probe)]          # the other roots leave only as the digest


def test_an_agent_run_that_mounts_any_protected_root_fails_hidden_variants_frozen(world, no_kvm, monkeypatch):
    """CP18-05: the grader material (not only the hidden-variant store) mounted into a builder run is found and the
    item FAILs; so is a qualification without an inventory or with a variants dir that is not its evaluator store."""
    import asmh.adapters.api as adapters
    from asmh.evals.protocol import qualification_report_verdict as verdict
    p, s, art, rootfs, tmp = world
    store = _variants(tmp, s)
    inv = _inventory(tmp, store)
    grader = next(r["path"] for r in inv["roots"] if r["purpose"] == "grader_material")
    rep = _report(world, "hidden-variants-frozen", variants_dir=store, builder_roots=[tmp / "runs"], protected_roots=inv)
    s["hidden_variants"] = {"status": "FROZEN", "digest": rep["observations"]["frozen_digest"]}
    rep = _report(world, "hidden-variants-frozen", variants_dir=store, builder_roots=[tmp / "runs"], protected_roots=inv)
    assert verdict(p, s["id"], "hidden-variants-frozen", rep) == ("PASS", "")
    real = adapters.agent_run_launch

    def leaky(kind, **kw):
        image, flags = real(kind, **kw)
        return image, flags + (["-v", f"{grader}:/opt/g:ro"] if kind == "REPAIR" else [])
    monkeypatch.setattr(adapters, "agent_run_launch", leaky)
    rep = _report(world, "hidden-variants-frozen", variants_dir=store, builder_roots=[tmp / "runs"], protected_roots=inv)
    ok, why = verdict(p, s["id"], "hidden-variants-frozen", rep)
    assert ok == "FAIL" and "REPAIR" in why
    monkeypatch.setattr(adapters, "agent_run_launch", real)
    for roots in (None, _inventory(tmp, tmp / "another-store")):
        rep = _report(world, "hidden-variants-frozen", variants_dir=store, builder_roots=[tmp / "runs"],
                      protected_roots=roots)
        assert rep["observations"]["variants"] is None and "CP18-05" in rep["observations"]["reason"]
        assert verdict(p, s["id"], "hidden-variants-frozen", rep)[0] == "FAIL"
