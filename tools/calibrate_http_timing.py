#!/usr/bin/env python3
"""Calibrate the time the verifier's black-box harness measures for an HTTP answer (asmh.verify.http_timing; CR-0022).

Run it on the machine the verifier runs on, with nothing else running there. It needs no product: it drives the controller's own reference
service through the harness that drives a candidate.

  calibrate_http_timing.py measure --machine-name NAME --runs 5 --samples 30 --qa-identity ID --qa-public-key K.pub --use QUALIFIED \\
      --out calibration-body.json
  calibrate_http_timing.py sign --body calibration-body.json --key ~/.ssh/asmh_qa_ed25519 --out calibration.json

A plane whose verifier runs in microVMs needs a calibration made there: ``--artefacts DIR --rootfs FILE``, the plane's own (needs KVM). The
tool prints the smallest limit this machine can judge. It signs nothing by itself and registers nothing: the QA human signs on their own
machine (``sign``); the signed file goes to ``<review directory>/<project>/performance/``, where the control plane's
``performance_calibrations`` job checks and registers it once."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.core.api import AsmhError, ValidationError  # noqa: E402
from asmh.verify import http_timing as HT  # noqa: E402
from asmh.verify import performance_calibration as PC  # noqa: E402
from asmh.verify.microvm import verification_executor  # noqa: E402
from asmh.verify.qa_signers import parse_public_key  # noqa: E402


def measure(a) -> dict:
    if a.runs < PC.MIN_RUNS or not PC.MIN_SAMPLES <= a.samples <= PC.MAX_SAMPLES:
        raise ValidationError(f"at least {PC.MIN_RUNS} runs of {PC.MIN_SAMPLES} to {PC.MAX_SAMPLES} samples")
    _, key_id = parse_public_key(a.qa_public_key.read_text())
    executor = verification_executor(artefacts=a.artefacts, rootfs=a.rootfs)
    machine, before = {"name": a.machine_name, **PC.machine_identity()}, HT.executor_digest(executor)
    runs = [HT.measure_run(executor, a.samples) for _ in range(a.runs)]
    if HT.executor_digest(executor) != before:
        raise ValidationError("the executor changed while it was measured")
    return HT.calibration_body(machine=machine, executor=before, runs=runs, now=datetime.now(timezone.utc), qa_identity=a.qa_identity,
                               key_id=key_id, use=a.use)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("measure")
    for flag in ("--machine-name", "--qa-identity"):
        m.add_argument(flag, required=True)
    for flag in ("--qa-public-key", "--out"):
        m.add_argument(flag, type=Path, required=True)
    m.add_argument("--runs", type=int, default=5)
    m.add_argument("--samples", type=int, default=30)
    m.add_argument("--use", choices=("QUALIFIED", "DEVELOPMENT"), required=True)
    for flag in ("--artefacts", "--rootfs"):
        m.add_argument(flag, type=Path)
    s = sub.add_parser("sign")
    for flag in ("--body", "--key", "--out"):
        s.add_argument(flag, type=Path, required=True)
    a = ap.parse_args(argv)
    try:
        out = measure(a) if a.cmd == "measure" else HT.sign_calibration(json.loads(a.body.read_text()), a.key)
    except (AsmhError, OSError, ValueError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    a.out.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    b = out if a.cmd == "measure" else out["body"]
    print(f"{a.out}: the harness adds up to {b['worst_ms']} ms; the smallest limit it can judge is {b['min_limit_ms']} ms "
          f"({b['sample_count']} samples on {b['machine']['name']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
