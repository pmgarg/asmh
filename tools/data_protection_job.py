#!/usr/bin/env python3
"""The deployment's standing data-protection job and the operator's restore (asmh.evals.standing_maintenance; NFR-PR-07).
Runs on the runner machine as the runner user. How to set the timer and how to restore: tools/restore.md.

  data_protection_job.py run     [--config FILE] [--state-root DIR] [--signer DIR]
      every trial store that no process holds: daily backup, monthly restore drill, retention, key backup, the owner's
      signed operations. Prints one JSON document; exit 1 when a store was refused or a job failed.
  data_protection_job.py backups [--config FILE]
      the backups on the volume, oldest first, with the number of events shipped after them.
  data_protection_job.py restore [--config FILE] --backup NAME --to DIR
      the backup and the events shipped after it, verified, into the empty directory DIR. Nothing else is written."""
from __future__ import annotations

import argparse
import json
import os
import sys
from functools import partial
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.core.api import AsmhError  # noqa: E402
from asmh.evals import standing_maintenance as SM  # noqa: E402
from asmh.evals.deployment import DATA_PROTECTION_ENV  # noqa: E402
from asmh.evals.trial_resume import DEFAULT_STATE_ROOT, STATE_ROOT_ENV  # noqa: E402


def _signer(client: str | None):
    """The deployed signing service of the lifecycle manager: DIR holds ca.pem, cert.pem, key.pem and signer.json
    ({"address": [host, port], "server_name": ..., "project_id": ...})."""
    if client is None:
        return None
    from asmh.security.api import LIFECYCLE
    from asmh.security.project_signer import RemoteSigner
    doc = json.loads((Path(client) / "signer.json").read_text())
    return RemoteSigner(tuple(doc["address"]), client_dir=Path(client), server_name=doc["server_name"], identity=LIFECYCLE,
                        project_id=doc["project_id"])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("run", "backups", "restore"):
        s = sub.add_parser(name)
        s.add_argument("--config", default=os.environ.get(DATA_PROTECTION_ENV))
        if name == "run":
            s.add_argument("--state-root", default=os.environ.get(STATE_ROOT_ENV) or DEFAULT_STATE_ROOT)
            s.add_argument("--signer")
        if name == "restore":
            s.add_argument("--backup", required=True)
            s.add_argument("--to", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "run":
            from tests.dev.kvm_real_model_trial import owner_trust     # the register on the protected governance ref
            out = SM.maintain(a.state_root, a.config, signer=_signer(a.signer), owner_trust_of=partial(owner_trust, patient=True), checkout=ROOT)
            bad = SM.problems(out)
        elif a.cmd == "backups":
            out, bad = SM.backups(a.config, checkout=ROOT), []
        else:
            out, bad = SM.restore(a.config, a.backup, a.to, checkout=ROOT), []
    except (AsmhError, OSError, ValueError) as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=1, sort_keys=True))
    for p in bad:
        print(f"PROBLEM: {p}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
