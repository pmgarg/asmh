#!/usr/bin/env python3
"""Qualification producer (checkpoint 16 review CP16-02, checkpoint 17 CP17-03): observe ONE registered
qualification item of a vertical slice on the harness candidate and write its report, asmh-qualification-report/3, as
qualification-report.json.

  ASMH_REVIEWER_REGISTER=<governance ref's register, outside the checkout> \
  qualify_slice.py --protocol YAML --slice S --item I --artefacts DIR --rootfs FILE --out DIR
                   --preregistration FILE [--register FILE] [--variants-dir DIR --builder-root DIR ... --image IMG
                   --protected-roots FILE]

Cold review 3 N3-04 (equivalent-defect search CP21): the reviewer register the preregistration's signature is verified
against is the copy of governance/reviewers/register.json the workflow fetched from the PROTECTED governance ref
(governance/phase1-controls) to the runner's temp directory, given explicitly (--register, or $ASMH_REVIEWER_REGISTER).
The dispatched checkout's register is never the trust anchor (a key added there by whoever pushed the dispatched
branch would otherwise sign its own preregistration): with no register given, a register inside the checkout, or a
missing or malformed one, the producer refuses (asmh.evals.trial_resume.governance_register).

CP17-03: the arm configurations are read ONLY from the owner's signed batch preregistration (--preregistration,
verified against the reviewer register: OWNER_APPROVER signature, the protocol's inventory, the M01 minimum), whose
harness candidate must be this checkout; a slice arm without a complete preregistered configuration is refused (no
defaults). Every report binds the preregistration digest and the digest of exactly the slice's arm configurations;
the evaluation service's evidence and the slice qualification carry both, and a trial is eligible only when the
qualification's configuration digest is its batch's (asmh.evals.results.authorize_qualified_trial).

It is the registered producer of the protocol's `qualification_producers` (workflow .github/workflows/qualify-slice.yml,
job `qualify`); the workflow uploads the report as the run's artifact and the evaluation service turns it into signed
evidence with `reviewer_cli.py qualification-evidence` (the verdict is the item's predicate over these observations,
never written here). Candidate and producer run come from the checkout and the Actions environment (GITHUB_SHA,
GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT, GITHUB_WORKFLOW_REF, GITHUB_JOB); the environment digest is recomputed from the
artefact files themselves. Items:

* benchmark-environment: the S0.3.7 environment of every arm of the slice, built from the artefact files (the
  Firecracker binary and guest kernel must match the pins) and each arm's preregistered configuration (an arm may
  only differ by the `environment` overrides in its settings); it must be the environment the preregistration names;
* hidden-variants-frozen: the digest of every evaluator-held variant under --variants-dir (one directory per variant
  id); whether that store lies outside the checkout and every --builder-root and is unreadable by others. Only digests
  are written: no variant content leaves the evaluator. CP17-03 item 3, actual enforcement: a random canary is planted
  in the store and, for every kind of agent run (protocol.builder_run_cells), one Firecracker microVM is booted with
  exactly the image and flags the evaluation adapter (PiTrial(evaluation=True) over B's MicrovmRuntime) boots for that
  kind (C's agent_run_launch) and searches its whole filesystem for the canary (B's probe_store_unreachable); a
  control boot with the store mounted must find it. The canary is removed afterwards. CP18-05: the deployment's
  protected-root inventory (--protected-roots, asmh-protected-roots/1: evaluator store, grader material, protected
  tests, QA reference) is probed as a whole: the same canary is planted in EVERY root, every cell's mounts are checked
  against every root, the variants dir must be the evaluator_store root, and the report carries the inventory's
  digest, which the slice qualification binds and every qualified trial must run on;
* ablation-control-equivalence: the preregistered arm configurations of every arm of the slice.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.core.api import PolicyDenied, record_digest, thaw  # noqa: E402
from asmh.evals.protocol import (QUALIFICATION_REPORT_FORMAT, _slice, _slice_arms, builder_run_cells,  # noqa: E402
                                 load_protocol, protocol_digest, qualification_items, slice_configuration_digest)
from asmh.security.sandbox import BenchmarkEnvironment, file_sha256  # noqa: E402

REPORT_NAME = "qualification-report.json"
REGISTER_ENV = "ASMH_REVIEWER_REGISTER"      # = asmh.evals.trial_resume.REVIEWER_REGISTER_ENV (N3-04)
WORKFLOW = ".github/workflows/qualify-slice.yml"
ENV_FIELDS = ("vcpu", "mem_mib", "workspace_gib", "wall_clock_s")      # the only per-arm environment overrides


def _pins() -> tuple[str, str]:
    from asmh.security.api import FIRECRACKER_SHA256, KERNEL_SHA256
    return FIRECRACKER_SHA256, KERNEL_SHA256


def environment(artefacts: Path, rootfs: Path, overrides: dict | None = None) -> BenchmarkEnvironment:
    """The benchmark environment the agent VMs of an arm boot, from the artefact files (pinned) and the read-only root
    image; the session defaults are bench_env.session_environment's."""
    fc, kernel = file_sha256(str(artefacts / "firecracker")), file_sha256(str(artefacts / "vmlinux"))
    pin_fc, pin_k = _pins()
    if (fc, kernel) != (pin_fc, pin_k):
        raise SystemExit(f"the artefacts are not the pinned Firecracker {pin_fc} and kernel {pin_k}")
    base = {"vcpu": 2, "mem_mib": 2048, "workspace_gib": 2, "wall_clock_s": 3600}
    extra = {k: v for k, v in (overrides or {}).items()}
    unknown = sorted(set(extra) - set(ENV_FIELDS))
    if unknown:
        raise SystemExit(f"an arm's environment may only override {ENV_FIELDS}, not {unknown}")
    return BenchmarkEnvironment(firecracker_sha256=fc, kernel_sha256=kernel, rootfs_sha256=file_sha256(str(rootfs)),
                                **{**base, **extra})


def tree_digest(d: Path) -> str:
    h = hashlib.sha256()
    for f in sorted(p for p in d.rglob("*") if p.is_file()):
        h.update(f.relative_to(d).as_posix().encode() + b"\0" + file_sha256(str(f)).encode() + b"\n")
    return "sha256:" + h.hexdigest()


def _inside(path: Path, roots: list[Path]) -> bool:
    p = path.resolve()
    return any(p == r.resolve() or r.resolve() in p.parents for r in roots)


def _others_can_read(d: Path) -> bool:
    return any(os.stat(x).st_mode & 0o004 for x in [d, *d.rglob("*")])


def governance_register(register: Path | str | None = None):
    """N3-04: the protected governance ref's reviewer register: `register` (--register) or $ASMH_REVIEWER_REGISTER,
    a file outside this checkout. SystemExit (fail closed) when none is given, when it lies inside the checkout, or
    when it is missing or not a reviewer register; never ROOT/governance/reviewers/register.json."""
    from asmh.evals.trial_resume import TrialStateError, governance_register as load
    path = register if register is not None and str(register).strip() else os.environ.get(REGISTER_ENV)
    try:
        return load(path, checkout=ROOT)
    except TrialStateError as e:
        raise SystemExit(f"reviewer register refused (N3-04): {e} (give --register or ${REGISTER_ENV}: the "
                         "governance ref's governance/reviewers/register.json, outside the checkout)") from None


def _trust(register: Path | None):
    """The reviewer register's public keys (the owner's preregistration key is SSH-ED25519: verifiable from the
    register alone; the producer holds no credential), from the protected governance ref (governance_register)."""
    from asmh.evals.reviewers import ReviewerTrust
    return ReviewerTrust(governance_register(register), [])


def preregistered(record: dict, p: dict, slice_id: str, register: Path | None) -> tuple:
    """CP17-03: the owner's signed batch preregistration, authenticated against the reviewer register, made for this
    protocol and this checkout (its harness candidate), and the slice's arm configurations from it (all of them, or
    refused). Returns (preregistration, the slice's configurations)."""
    from asmh.evals.results import verify_preregistration
    pre = verify_preregistration(record, _trust(register), p)
    head = candidate()
    if thaw(pre.harness_candidate) != head:
        raise SystemExit(f"the preregistered harness candidate {thaw(pre.harness_candidate)} is not this checkout {head}")
    s = _slice(p, slice_id)
    confs = {a: thaw(c) for a, c in pre.arm_configurations.items() if a in _slice_arms(p, s)}
    slice_configuration_digest(p, slice_id, confs)            # every slice arm completely configured, else refused
    return pre, confs


def _materialise(flags: list[str]) -> None:
    """The host paths a run's flags mount exist before its first boot (the adapter's _prepare_run makes the run's
    socket directory and config file, the workspace layer its workspace): create the missing ones, empty, so the
    probe boots on exactly the flags. Creating them exposes nothing new: the paths are the flags' own."""
    for i, f in enumerate(flags):
        if i and flags[i - 1] == "-v":
            host = Path(f.split(":", 1)[0])
            if not host.exists():
                if host.suffix:
                    host.parent.mkdir(parents=True, exist_ok=True)
                    host.write_text("{}")
                else:
                    host.mkdir(parents=True, exist_ok=True)


def store_probe(store: Path, *, artefacts: Path, image: str, roots: dict | None = None) -> dict:
    """CP17-03 item 3: boot one agent microVM per kind of agent run with the evaluation adapter's real (image, flags)
    and search it for a canary planted in `store`; plus a control boot with the store mounted (must find it).
    CP18-05: with `roots` (a protected-root inventory) the same canary is planted in every root, each cell's static
    mount exposure is checked against every root, and the observation carries the inventory's summary."""
    import shutil
    import tempfile
    from asmh.adapters.api import PiTrial, agent_run_launch
    from asmh.evals.protected_roots import paths as root_paths, summary as roots_summary
    from asmh.security.api import MicrovmRuntime, MicrovmSandboxBackend, probe_store_unreachable
    from asmh.security.agent_vm import exposed_host_paths, exposure_problems, parse_flags
    work = Path(tempfile.mkdtemp(prefix="asmh-qp-"))       # short: the VMs' AF_UNIX relay paths are <= 107 bytes
    name = f".asmh-store-canary-{os.urandom(8).hex()}"
    others = [Path(x) for x in (root_paths(roots).values() if roots else ()) if Path(x) != Path(store)]
    canary, copies = store / name, [Path(r) / name for r in others]
    trial = None

    def cell_probe(img: str, flags: list) -> dict:
        c = probe_store_unreachable(rt, img, flags, canary=canary)
        exposed = exposed_host_paths(parse_flags(flags))
        extra = [x for r in others for x in exposure_problems(exposed, r)]
        return {**c, "exposure_problems": list(c.get("exposure_problems") or []) + extra}

    try:
        rt = MicrovmRuntime(artefacts, work / "vms")
        trial = PiTrial(root=work / "pi", model_profiles=["art_01QPRBQPRBQPRBQPRBQPRBQPRB"], image=image, probe=False,
                        runtime=rt, sandbox_backend=MicrovmSandboxBackend, evaluation=True)
        data = os.urandom(64).hex().encode()
        for c in [canary, *copies]:
            c.write_bytes(data)
            c.chmod(0o600)
        cells, last = {}, None
        for cell in builder_run_cells():
            kind, _, assurance = cell.partition("/")
            try:
                img, flags = agent_run_launch(kind, adapter=trial.adapter, assurance_type=assurance or None)
            except PolicyDenied as e:                   # the start path refuses this kind the same way: no run boots
                cells[cell] = {"not_launchable": e.detail}
                continue
            _materialise(flags)
            cells[cell] = cell_probe(img, flags)
            last = (img, flags)
        control = None
        if last is not None:
            control = probe_store_unreachable(rt, last[0], last[1] + ["-v", f"{store}:/asmh/leak:ro"], canary=canary)
        return {"runtime": getattr(rt, "KIND", None), "image": image, "cells": cells, "control": control,
                **({"protected_roots": roots_summary(roots)} if roots else {})}
    finally:
        for c in [canary, *copies]:
            c.unlink(missing_ok=True)
        for d in [work] + ([getattr(trial.adapter, a, None) for a in ("_bundles", "_runs_root", "_stores")]
                           if trial is not None else []):
            if d is not None:
                shutil.rmtree(d, ignore_errors=True)


def observe(p: dict, s: dict, item: str, *, artefacts: Path, rootfs: Path, configurations: dict, pre_env: str,
            variants_dir: Path | None, builder_roots: list[Path], image: str = "asmh-pi-runtime:dev",
            protected_roots: dict | None = None) -> dict:
    pred = p["qualification_producers"][item]["predicate"]
    if pred == "environment_equivalence":
        return {"recomputed_environment_digest": environment(artefacts, rootfs).digest(),
                "preregistered_environment_digest": pre_env, "configurations": configurations,
                "arm_environments": {a: environment(artefacts, rootfs,
                                                    (configurations[a].get("settings") or {}).get("environment")).digest()
                                     for a in _slice_arms(p, s)}}
    if pred == "frozen_hidden_variants":
        if variants_dir is None or not variants_dir.is_dir():
            return {"variants": None, "reason": "no evaluator variant store given"}
        from asmh.evals.protected_roots import paths as root_paths
        if not protected_roots:
            return {"variants": None, "reason": "no protected-root inventory given (--protected-roots, CP18-05)"}
        if Path(root_paths(protected_roots)["evaluator_store"]).resolve() != variants_dir.resolve():
            return {"variants": None, "reason": "the variants dir is not the inventory's evaluator_store root (CP18-05)"}
        v = {d.name: tree_digest(d) for d in sorted(variants_dir.iterdir()) if d.is_dir()}
        return {"variants": v, "frozen_digest": record_digest(v),
                "evaluator_controlled": not _inside(variants_dir, [ROOT, *builder_roots]),
                "builder_readable": _others_can_read(variants_dir) or _inside(variants_dir, builder_roots),
                "store_probe": store_probe(variants_dir, artefacts=artefacts, image=image, roots=protected_roots)}
    if pred == "ablation_control_equivalence":
        return {"configurations": configurations}
    raise SystemExit(f"no producer for predicate {pred}")


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()


def candidate() -> dict:
    """Checkpoint 21 re-review CP21-04: this checkout's {commit, tree}, only when it is a CLEAN IMMUTABLE checkout
    (content hashed to the commit's tree; no untracked or ignored input, planted bytecode or code in an output
    location: asmh.evals.production.harness_candidate). Before, the producer bound HEAD whatever the work tree held."""
    from asmh.evals.production import harness_candidate
    try:
        return harness_candidate(ROOT)
    except PolicyDenied as exc:
        raise SystemExit(f"refused: {exc}") from None


def report(p: dict, slice_id: str, item: str, *, preregistration: dict, register: Path | None = None,
           **kw) -> dict:
    s = _slice(p, slice_id)
    if s is None or item not in qualification_items(s):
        raise SystemExit(f"{item} is not a qualification item of {slice_id}")
    try:
        pre, confs = preregistered(preregistration, p, slice_id, register)
    except PolicyDenied as e:
        raise SystemExit(f"preregistration refused (CP17-03): {e.detail} {(e.extensions or {}).get('issues', '')}")
    reg = (p.get("qualification_producers") or {}).get(item) or {}
    if reg.get("producer") != WORKFLOW:
        raise SystemExit(f"{item} is not produced by {WORKFLOW}")
    run_id = int(os.environ.get("GITHUB_RUN_ID") or 0)
    if os.environ.get("GITHUB_JOB") != reg["job"] or run_id <= 0:
        raise SystemExit(f"run inside the registered producer job {reg['job']} of {WORKFLOW}")
    cand = candidate()
    commit = os.environ.get("GITHUB_SHA") or cand["commit"]
    if commit != cand["commit"]:
        raise SystemExit("the checkout is not the run's commit")
    return {"format": QUALIFICATION_REPORT_FORMAT, "protocol_digest": protocol_digest(p), "slice_id": slice_id,
            "item": item, "candidate": cand,
            "environment_digest": environment(kw["artefacts"], kw["rootfs"]).digest(),
            "preregistration_digest": pre.digest, "configuration_digest": slice_configuration_digest(p, slice_id, confs),
            "producer": {"workflow": WORKFLOW, "job": reg["job"], "run_id": run_id,
                         "run_attempt": int(os.environ.get("GITHUB_RUN_ATTEMPT") or 1)},
            "observations": observe(p, s, item, configurations=confs, pre_env=pre.environment_digest, **kw)}


def _roots(path: Path | None) -> dict | None:
    if path is None:
        return None
    from asmh.evals.protected_roots import load
    try:
        return load(path)
    except PolicyDenied as e:
        raise SystemExit(e.detail)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--protocol")
    ap.add_argument("--slice", required=True)
    ap.add_argument("--item", required=True)
    ap.add_argument("--artefacts", required=True, type=Path)
    ap.add_argument("--rootfs", required=True, type=Path)
    ap.add_argument("--preregistration", required=True, type=Path,
                    help="the owner's signed batch preregistration record (JSON)")
    ap.add_argument("--register", type=Path,
                    help=f"the reviewer register (public keys) from the protected governance ref, outside the checkout "
                         f"(default ${REGISTER_ENV}; required, N3-04)")
    ap.add_argument("--variants-dir", type=Path)
    ap.add_argument("--builder-root", action="append", type=Path, default=[])
    ap.add_argument("--image", default="asmh-pi-runtime:dev", help="the agent runtime image evaluation runs boot")
    ap.add_argument("--protected-roots", type=Path,
                    help="the deployment's protected-root inventory (asmh-protected-roots/1, CP18-05)")
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args(argv)
    # cold review 1 C1-03 (CP21-04): the producer binds the candidate only when this process runs nothing outside
    # it (checkout, interpreter, environment, sys.path, loader variables), checked first, before anything is read or
    # observed; then no __pycache__ file is read again
    from asmh.evals.execution_identity import ExecutionIdentityError, isolate_bytecode, require_trusted
    try:
        require_trusted(ROOT)
    except ExecutionIdentityError as exc:
        raise SystemExit(f"refused: {exc}") from None
    isolate_bytecode()
    governance_register(a.register)     # N3-04: refused before anything is observed
    # checkpoint 22 FEVALS-05 (owner 2026-12-18): every paid workflow runs only after a fresh passing $0 replay of the
    # current checks of this commit in this dispatch (tools/replay_checks.py)
    from asmh.evals.replay_gate import ReplayGateError, require_gate_pass
    try:
        require_gate_pass(repo=ROOT)
    except ReplayGateError as exc:
        raise SystemExit(str(exc)) from None
    import yaml
    p = thaw(yaml.safe_load(a.protocol and Path(a.protocol).read_text(encoding="utf-8")) if a.protocol
             else load_protocol())
    rep = report(p, a.slice, a.item, artefacts=a.artefacts, rootfs=a.rootfs,
                 preregistration=json.loads(a.preregistration.read_text(encoding="utf-8")), register=a.register,
                 variants_dir=a.variants_dir, builder_roots=a.builder_root, image=a.image,
                 protected_roots=_roots(a.protected_roots))
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / REPORT_NAME).write_text(json.dumps(rep, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{a.slice}/{a.item}: report {record_digest(rep)} written to {a.out / REPORT_NAME}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
