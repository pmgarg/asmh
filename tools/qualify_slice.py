#!/usr/bin/env python3
"""Qualification producer (checkpoint 16 review CP16-02): observe ONE registered qualification item of a vertical
slice on the harness candidate and write its report, asmh-qualification-report/2, as qualification-report.json.

  qualify_slice.py --protocol YAML --slice S --item I --artefacts DIR --rootfs FILE --out DIR
                   [--configurations FILE] [--variants-dir DIR --builder-root DIR ...]

It is the registered producer of the protocol's `qualification_producers` (workflow .github/workflows/qualify-slice.yml,
job `qualify`); the workflow uploads the report as the run's artifact and the evaluation service turns it into signed
evidence with `reviewer_cli.py qualification-evidence` (the verdict is the item's predicate over these observations,
never written here). Candidate and producer run come from the checkout and the Actions environment (GITHUB_SHA,
GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT, GITHUB_WORKFLOW_REF, GITHUB_JOB); the environment digest is recomputed from the
artefact files themselves. Items:

* benchmark-environment: the S0.3.7 environment of every arm of the slice, built from the artefact files (the
  Firecracker binary and guest kernel must match the pins) and each arm's configuration (`--configurations`, the arm
  configurations of the batch preregistration: an arm may only differ by its `environment` overrides);
* hidden-variants-frozen: the digest of every evaluator-held variant under --variants-dir (one directory per variant
  id); whether that store lies outside the checkout and every --builder-root and is unreadable by others. Only digests
  are written: no variant content leaves the evaluator;
* ablation-control-equivalence: the arm configurations of F and the slice's ablations, as read from --configurations.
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
from asmh.core.api import record_digest, thaw  # noqa: E402
from asmh.evals.protocol import (QUALIFICATION_REPORT_FORMAT, _slice, _slice_arms, load_protocol,  # noqa: E402
                                 protocol_digest, qualification_items)
from asmh.security.sandbox import BenchmarkEnvironment, file_sha256  # noqa: E402

REPORT_NAME = "qualification-report.json"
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


def observe(p: dict, s: dict, item: str, *, artefacts: Path, rootfs: Path, configurations: dict | None,
            variants_dir: Path | None, builder_roots: list[Path]) -> dict:
    pred = p["qualification_producers"][item]["predicate"]
    if pred == "environment_equivalence":
        confs = configurations or {}
        return {"recomputed_environment_digest": environment(artefacts, rootfs).digest(),
                "arm_environments": {a: environment(artefacts, rootfs, (confs.get(a) or {}).get("environment")).digest()
                                     for a in _slice_arms(p, s) if a in confs or not confs}}
    if pred == "frozen_hidden_variants":
        if variants_dir is None or not variants_dir.is_dir():
            return {"variants": None, "reason": "no evaluator variant store given"}
        v = {d.name: tree_digest(d) for d in sorted(variants_dir.iterdir()) if d.is_dir()}
        return {"variants": v, "frozen_digest": record_digest(v),
                "evaluator_controlled": not _inside(variants_dir, [ROOT, *builder_roots]),
                "builder_readable": _others_can_read(variants_dir) or _inside(variants_dir, builder_roots)}
    if pred == "ablation_control_equivalence":
        return {"configurations": configurations}
    raise SystemExit(f"no producer for predicate {pred}")


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()


def report(p: dict, slice_id: str, item: str, **kw) -> dict:
    s = _slice(p, slice_id)
    if s is None or item not in qualification_items(s):
        raise SystemExit(f"{item} is not a qualification item of {slice_id}")
    reg = (p.get("qualification_producers") or {}).get(item) or {}
    if reg.get("producer") != WORKFLOW:
        raise SystemExit(f"{item} is not produced by {WORKFLOW}")
    run_id = int(os.environ.get("GITHUB_RUN_ID") or 0)
    if os.environ.get("GITHUB_JOB") != reg["job"] or run_id <= 0:
        raise SystemExit(f"run inside the registered producer job {reg['job']} of {WORKFLOW}")
    commit = os.environ.get("GITHUB_SHA") or _git("rev-parse", "HEAD")
    if commit != _git("rev-parse", "HEAD"):
        raise SystemExit("the checkout is not the run's commit")
    return {"format": QUALIFICATION_REPORT_FORMAT, "protocol_digest": protocol_digest(p), "slice_id": slice_id,
            "item": item, "candidate": {"commit": commit, "tree": _git("rev-parse", "HEAD^{tree}")},
            "environment_digest": environment(kw["artefacts"], kw["rootfs"]).digest(),
            "producer": {"workflow": WORKFLOW, "job": reg["job"], "run_id": run_id,
                         "run_attempt": int(os.environ.get("GITHUB_RUN_ATTEMPT") or 1)},
            "observations": observe(p, s, item, **kw)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--protocol")
    ap.add_argument("--slice", required=True)
    ap.add_argument("--item", required=True)
    ap.add_argument("--artefacts", required=True, type=Path)
    ap.add_argument("--rootfs", required=True, type=Path)
    ap.add_argument("--configurations", type=Path)
    ap.add_argument("--variants-dir", type=Path)
    ap.add_argument("--builder-root", action="append", type=Path, default=[])
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args(argv)
    import yaml
    p = thaw(yaml.safe_load(a.protocol and Path(a.protocol).read_text(encoding="utf-8")) if a.protocol
             else load_protocol())
    confs = json.loads(a.configurations.read_text(encoding="utf-8")) if a.configurations else None
    rep = report(p, a.slice, a.item, artefacts=a.artefacts, rootfs=a.rootfs, configurations=confs,
                 variants_dir=a.variants_dir, builder_roots=a.builder_root)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / REPORT_NAME).write_text(json.dumps(rep, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{a.slice}/{a.item}: report {record_digest(rep)} written to {a.out / REPORT_NAME}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
