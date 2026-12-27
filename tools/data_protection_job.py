#!/usr/bin/env python3
"""The deployment's standing data-protection job and the operator's restore (asmh.evals.standing_maintenance; NFR-PR-07).
Runs on the runner machine as the runner user. How to set the timer and how to restore: tools/restore.md.

  data_protection_job.py run     [--config FILE] [--state-root DIR] [--signer-zone DIR | --signer DIR]
      every trial store that no process holds: daily backup, monthly restore drill, retention, key backup, the owner's
      signed operations. Prints one JSON document; exit 1 when a store was refused or a job failed. --signer-zone: the signing
      service of the proofs of deletion runs beside the job and ends with it; its keys are in DIR, on the custody volume.
      --signer: the client directory of a signing service that runs already. Neither: nothing is ever deleted.
  data_protection_job.py backups [--config FILE]
      the backups on the volume, oldest first, with the number of events shipped after them.
  data_protection_job.py restore [--config FILE] --backup NAME --to DIR
      the backup and the events shipped after it, verified, into the empty directory DIR. Nothing else is written.

The recovery copy of the two wrapping keys (tools/restore.md). The passphrase is asked on the terminal, never an argument:
  data_protection_job.py recovery-copy [--config FILE] --to FILE
      both keys under your passphrase in the new file FILE, which lies on none of the deployment's volumes.
  data_protection_job.py recovery-demo [--config FILE] --copy FILE
      restores the newest backup with the keys of the copy alone and writes key-recovery.json for you to sign.
  data_protection_job.py recover-keys  [--config FILE] --copy FILE
      after the loss of the custody volume: writes the missing key files."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sqlite3
import sys
from contextlib import contextmanager
from functools import partial
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.core.api import AsmhError  # noqa: E402
from asmh.evals import key_recovery as KR  # noqa: E402
from asmh.evals import standing_maintenance as SM  # noqa: E402
from asmh.evals.deployment import DATA_PROTECTION_ENV, OPERATIONS_PROJECT  # noqa: E402
from asmh.evals.trial_resume import DEFAULT_STATE_ROOT, STATE_ROOT_ENV  # noqa: E402


@contextmanager
def _signer(a):
    """The signing service of the lifecycle manager for the projects of the deployment, or None."""
    from asmh.security.api import LIFECYCLE, logged_projects, unencrypted_paths
    from asmh.security.project_signer import RemoteSigner
    from asmh.security.signer_deploy import LocalZone
    from asmh.security import zones
    if (a.signer is None and a.signer_zone is None and not zones.DEPLOYMENT.exists()) or SM.deployment_problems(a.state_root, a.config, checkout=ROOT):
        yield None                                     # no service named, or a volume is closed: the job says that and touches nothing
        return
    projects = {json.loads(Path(a.config).expanduser().read_text())[OPERATIONS_PROJECT]}
    for db in sorted(Path(a.state_root).expanduser().glob(f"*/{SM.STORE_FILE}")):
        try:
            projects |= set(logged_projects(db))
        except (sqlite3.Error, AsmhError, OSError, ValueError):
            pass                                       # the job names the store and why it is refused
    if a.signer is not None:                           # clients/<identity>/ of asmh.security.signer_deploy
        doc = json.loads((Path(a.signer) / "client.json").read_text())
        if doc["identity"] != LIFECYCLE or not projects <= set(doc["projects"]):
            raise ValueError(f"{a.signer} is the client of {doc['identity']}, and it is not certified for "
                             f"{sorted(projects - set(doc['projects']))}: the job needs {LIFECYCLE} for every project")
        yield RemoteSigner(tuple(doc["address"]), client_dir=Path(a.signer), server_name=doc["server_name"], identity=LIFECYCLE,
                           project_id=None)
        return
    if a.signer_zone is None:                          # the signer service of this host (tools/setup_zones.md), as long as this job runs
        session = _session(zones, projects)
        try:
            yield session and _session_client(zones, session)
        finally:
            if session is not None:
                session.close()
        return
    bad = unencrypted_paths({"the signing service": Path(a.signer_zone).expanduser()})
    if bad:
        raise ValueError("; ".join(bad))
    zone = LocalZone(Path(a.signer_zone).expanduser(), {LIFECYCLE: sorted(projects)})
    try:
        yield zone.client(LIFECYCLE)
    finally:
        zone.close()


def _session(zones, projects: set[str]):
    try:
        return zones.ServiceSession("signer", {"project": None, "lifecycle": sorted(projects)}, doc=zones.deployment(zones.DEPLOYMENT))
    except AsmhError as e:              # the backups do not wait for it; a deletion that is due fails, and nothing is deleted
        print(f"PROBLEM: no signature for a deletion proof: {e}", file=sys.stderr)
        return None


def _session_client(zones, session):
    from asmh.security.api import LIFECYCLE
    from asmh.security.project_signer import RemoteSigner
    a, mine = session.answer, session.answer["clients"][LIFECYCLE]
    return RemoteSigner(tuple(a["address"]), credential=zones.Credential(a["ca_pem"], mine["cert"], mine["key"]),
                        server_name=a["server_name"], identity=LIFECYCLE, project_id=None)


def _passphrase(new: bool) -> str:
    if not sys.stdin.isatty():
        raise ValueError("the passphrase is typed on a terminal; it is never read from a pipe, a file or an argument")
    first = getpass.getpass("Passphrase of the recovery copy: ")
    if new and getpass.getpass("The same again: ") != first:
        raise ValueError("the two passphrases differ: nothing was written")
    return first


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("run", "backups", "restore", "recovery-copy", "recovery-demo", "recover-keys"):
        s = sub.add_parser(name)
        s.add_argument("--config", default=os.environ.get(DATA_PROTECTION_ENV))
        if name == "run":
            s.add_argument("--state-root", default=os.environ.get(STATE_ROOT_ENV) or DEFAULT_STATE_ROOT)
            g = s.add_mutually_exclusive_group()
            g.add_argument("--signer")
            g.add_argument("--signer-zone")
        if name == "restore":
            s.add_argument("--backup", required=True)
        if name in ("restore", "recovery-copy"):
            s.add_argument("--to", required=True)
        if name in ("recovery-demo", "recover-keys"):
            s.add_argument("--copy", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "run":
            from tests.dev.kvm_real_model_trial import owner_trust     # the register on the protected governance ref
            with _signer(a) as signer:
                out = SM.maintain(a.state_root, a.config, signer=signer, owner_trust_of=partial(owner_trust, patient=True), checkout=ROOT)
            bad = SM.problems(out)
        elif a.cmd == "backups":
            out, bad = SM.backups(a.config, checkout=ROOT), []
        elif a.cmd == "recovery-copy":
            out, bad = KR.make_copy(a.config, a.to, _passphrase(new=True), checkout=ROOT), []
        elif a.cmd == "recovery-demo":
            out, bad = KR.demonstrate(a.config, a.copy, _passphrase(new=False), checkout=ROOT), []
        elif a.cmd == "recover-keys":
            out, bad = KR.recover_keys(a.config, a.copy, _passphrase(new=False), checkout=ROOT), []
        else:
            out = SM.restore(a.config, a.backup, a.to, checkout=ROOT)
            bad = out["content_problems"]
    except (AsmhError, OSError, ValueError) as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=1, sort_keys=True))
    for p in bad:
        print(f"PROBLEM: {p}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
