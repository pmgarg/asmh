#!/usr/bin/env python3
"""Calibrate one performance check on the benchmark machine (owner decision 9 of 2026-12-24; CR-0022).

Run it on the machine the verifier runs on, with nothing else running there, on the BASELINE revision, before any candidate exists:

  calibrate_performance.py measure --machine-name NAME --repo REPO --commit SHA --native native.json --test body.json --check ID \\
      --ratio 0.8 --runs 5 --samples 30 --qa-identity ID --qa-public-key K.pub --use QUALIFIED --out calibration-body.json
  calibrate_performance.py sign --body calibration-body.json --key ~/.ssh/asmh_qa_ed25519 --out calibration.json

``native.json``: {"build_command": [..], "native": {"artifact": .., "install_script": ..}}, the trusted product configuration.
``body.json``: the protected test (asmh.verify.testhost_tests) whose check ID has the PERFORMANCE oracle. In place of ``--native``
and ``--test``, ``--product-session MANIFEST.json`` calibrates the PERFORMANCE check ID of a library's runtime manifest, in the sandbox of the product sessions (CR-0105); it counts there and nowhere else. ``--artefacts DIR --rootfs FILE``: where those are microVMs.
``--obligation``: {"obligation": .., "criteria_texts": ..}, a design
obligation with a timing contract this call answers for, as the design is routed with. ``--ratio``: the candidate's
median must be at most this share of the baseline's; it is an argument, so it is fixed before the first sample. Every run builds and
installs the baseline anew. The tool refuses a bound that this machine's noise hides. It signs nothing by itself and registers nothing:
the QA human signs on their own machine (``sign``); the signed file goes to ``<review directory>/<project>/performance/``, where the control
plane's ``performance_calibrations`` job checks and registers it once (asmh.sched.performance_calibrations)."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.core.api import AsmhError, ValidationError  # noqa: E402
from asmh.verify import performance_calibration as PC  # noqa: E402
from asmh.verify import product_timing as PT  # noqa: E402
from asmh.verify import testhost_tests as TT  # noqa: E402
from asmh.verify.api import CXX_IMAGE, PRODUCT_SESSION_IMAGES  # noqa: E402
from asmh.verify.microvm import verification_executor  # noqa: E402
from asmh.verify.native_verify import NativeToolchain, native_plan  # noqa: E402
from asmh.verify.product_vm import engine_for  # noqa: E402
from asmh.verify.qa_signers import parse_public_key  # noqa: E402
from asmh.verify.service import freeze  # noqa: E402
from asmh.verify.testhost_runtime import TestHostSandbox  # noqa: E402


def performance_call(body: bytes, check: str) -> tuple[dict, dict]:
    """(library declaration, call) of the named PERFORMANCE check."""
    spec, probs = TT.parse(body, uncalibrated=lambda _library, _call: None)
    found = [c for c in (spec or {}).get("checks") or [] if c["id"] == check and c["oracle"] == TT.PERFORMANCE]
    if not found:
        raise ValidationError("; ".join(probs) or f"the test has no PERFORMANCE check {check!r}")
    return spec["library"], found[0]["actions"][0]


def measure_run(fc, plan: dict, image_id: str, library: dict, call: dict, samples: int) -> list[float]:
    """One run: a fresh build and installation, one unrecorded call, then ``samples`` measured calls."""
    with TestHostSandbox(fc, TT.manifest_of({"library": library}, plan), image=image_id, members=True) as sb:
        for op in ("build", "install", "start"):
            o = sb.act({"op": op})
            if o["status"] != "PASS":
                raise ValidationError(f"baseline {op} failed: {o.get('error') or ''} {o.get('tail') or ''}"[:500])
        out = []
        for _ in range(samples + 1):
            o = sb.act(dict(call))
            if o.get("outcome") != "RETURNED":
                raise ValidationError(f"the baseline call ended {o.get('outcome')}: {o.get('error') or o.get('exception')}")
            out.append(o["process_ms"])
        return out[1:]


def measure(a) -> dict:
    if a.runs < PC.MIN_RUNS or not PC.MIN_SAMPLES <= a.samples <= PC.MAX_SAMPLES:
        raise ValidationError(f"at least {PC.MIN_RUNS} runs of {PC.MIN_SAMPLES} to {PC.MAX_SAMPLES} samples")
    own: dict = {}
    if a.product_session is not None:
        if a.test is not None or a.native is not None or a.obligation is not None:
            raise ValidationError("--product-session is for a check of a runtime manifest: without --test, --native and --obligation")
        manifest = json.loads(a.product_session.read_text())
        engine = engine_for(verification_executor(artefacts=a.artefacts, rootfs=a.rootfs), PRODUCT_SESSION_IMAGES)
        image_id, own = PT.sandbox_digest(engine, CXX_IMAGE), {"runs_in": PC.PRODUCT_SESSION}

        def run(fc) -> tuple[str, list[float]]:
            return PT.measure_calls(engine, fc, manifest, a.check, a.samples)
    else:
        if a.test is None or a.native is None:
            raise ValidationError("--test and --native name the protected test and the product configuration")
        library, call = performance_call(a.test.read_bytes(), a.check)
        plan = native_plan(json.loads(a.native.read_text()), 2)
        if plan is None:
            raise ValidationError("the product configuration declares no native build")
        image_id = NativeToolchain().identity()["native_image_id"]

        def run(fc) -> tuple[str, list[float]]:
            return PC.workload_digest(library, call), measure_run(fc, plan, image_id, library, call, a.samples)
    machine = {"name": a.machine_name, **PC.machine_identity()}
    _, key_id = parse_public_key(a.qa_public_key.read_text())
    commit = subprocess.run(["git", "-C", str(a.repo), "rev-parse", "--verify", f"{a.commit}^{{commit}}"], check=True, capture_output=True,
                            text=True).stdout.strip()
    with tempfile.TemporaryDirectory(prefix="asmh-calibrate-") as d:
        fc = freeze(a.repo, commit, Path(d) / "baseline")
        got = [run(fc) for _ in range(a.runs)]
    return PC.calibration_body(machine=machine, image_id=image_id, workload=got[0][0], baseline_commit=commit, **own,
                               runs=[xs for _, xs in got], ratio=a.ratio, now=datetime.now(timezone.utc), qa_identity=a.qa_identity, key_id=key_id,
                               use=a.use, obligation=None if a.obligation is None else PC.obligation_digest(
                                   *(json.loads(a.obligation.read_text())[k] for k in ("obligation", "criteria_texts"))))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("measure")
    for flag in ("--machine-name", "--commit", "--check", "--qa-identity"):
        m.add_argument(flag, required=True)
    for flag in ("--repo", "--qa-public-key", "--out"):
        m.add_argument(flag, type=Path, required=True)
    for flag in ("--native", "--test", "--product-session", "--artefacts", "--rootfs"):
        m.add_argument(flag, type=Path)
    m.add_argument("--ratio", type=float, required=True)
    m.add_argument("--runs", type=int, default=5)
    m.add_argument("--samples", type=int, default=30)
    m.add_argument("--use", choices=("QUALIFIED", "DEVELOPMENT"), required=True)
    m.add_argument("--obligation", type=Path)
    s = sub.add_parser("sign")
    for flag in ("--body", "--key", "--out"):
        s.add_argument(flag, type=Path, required=True)
    a = ap.parse_args(argv)
    try:
        out = measure(a) if a.cmd == "measure" else PC.sign_calibration(json.loads(a.body.read_text()), a.key)
    except (AsmhError, subprocess.CalledProcessError, OSError, ValueError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    a.out.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    b = out if a.cmd == "measure" else out["body"]
    print(f"{a.out}: baseline median {b['median_ms']} ms, spread {b['spread_ms']} ms, bound {b['bound']['max_ms']} ms, "
          f"{b['sample_count']} samples on {b['machine']['name']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
