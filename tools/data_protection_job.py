#!/usr/bin/env python3
"""The deployment's standing data-protection job and the operator's restore (asmh.evals.standing_maintenance; NFR-PR-07).
Runs on the runner machine as the runner user. How to set the timer and how to restore: tools/restore.md.

  data_protection_job.py run     [--config FILE] [--state-root DIR] [--signer-zone DIR | --signer DIR]
      every trial store that no process holds: daily backup, monthly restore drill, retention, key backup, the owner's
      signed operations. Prints one JSON document; exit 1 when a store was refused or a job failed. --signer-zone: the signing
      service of the proofs of deletion runs beside the job and ends with it; its keys are in DIR, on the custody volume.
      --signer: the client directory of a signing service that runs already. Neither: nothing is ever deleted. A service that
      does not start: the backups, drills and checks still run, nothing is deleted, exit 1.
  data_protection_job.py backups [--config FILE]
      the backups on the volume, oldest first, with the number of events shipped after them.
  data_protection_job.py restore [--config FILE] --backup NAME --to DIR [--reconciliation FILE]
      the backup and the events shipped after it, verified, into the empty directory DIR. Nothing else is written. What was deleted, or is
      past its retention period without a legal hold in that log, does not come back. Which that is, the records of the verification controller's service say; where they do not cover this backup, nothing is
      restored without FILE, your signed statement (tools/restore.md, "The statement that you sign").

The recovery copy of the two wrapping keys and the backup away from the computer (tools/restore.md). The passphrase is asked on the
terminal, never an argument; where the three services are set up only in root's own terminal (`wsl -d Ubuntu -u root`), which no program of the
runner's user can read. Once the keys belong to the signer's user (tools/setup_zones.md), run these and `restore` with sudo, from
root's own copy: cd / && sudo /opt/asmh-zones/venv/bin/python -I -B /opt/asmh-zones/src/tools/data_protection_job.py COMMAND --config FILE ...
As root it refuses a copy that is not root's, reads the two keys, and then goes on as the user of the data-protection file:
  data_protection_job.py recovery-copy [--config FILE] --to FILE
      both keys under your passphrase in the new file FILE, which lies on none of the deployment's volumes.
  data_protection_job.py away-backup [--config FILE] --to DIR
      the newest backup of every trial with its keys, and what the signer, the broker and the verification controller keep, sealed, as
      one new file in DIR, a directory on a drive that you take away. The older ones of this deployment in DIR are removed.
  data_protection_job.py recovery-demo [--config FILE] --copy FILE --away FILE [--reconciliation FILE]
      restores a trial, and what the three services keep, from these two files alone and writes key-recovery.json for you to sign.
  data_protection_job.py recover-keys  [--config FILE] --copy FILE
      after the loss of the custody volume: writes the missing key files, as files of the signer's user where that service is set up.
      Stays root to its end; what the runner's user could have prepared is read as that user.
  data_protection_job.py unpack-away   [--config FILE] --copy FILE --away FILE --to DIR [--reconciliation FILE]
      after the loss of the disk: the backups and the KMS copies from the drive, into the new directory DIR on an encrypted volume.
      FILE: your signed statement of what you ordered, because then nothing on this computer knows it. Without it nothing is restored.
  data_protection_job.py restore-services [--config FILE] --copy FILE --away FILE [--spent-since USD] [--reconciliation FILE]
      after a loss: what the three services keep, from the drive, for each of them that has nothing. They are stopped meanwhile.
      USD: what the provider's console shows as spent since the backup. Stays root to its end: each file is written by its service's user.
  data_protection_job.py renew-keys    [--config FILE]
      a step of `setup_zones.py wrapping-keys`, not one of its own: puts what is under the runner's old keys under the signer's new ones."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sqlite3
import sys
from contextlib import contextmanager
from functools import cache, partial
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.core.api import AsmhError, Unavailable, listing  # noqa: E402
from asmh.evals import current_deletions as CD  # noqa: E402
from asmh.evals import key_recovery as KR  # noqa: E402
from asmh.evals import standing_maintenance as SM  # noqa: E402
from asmh.evals.deployment import DATA_PROTECTION_ENV, OPERATIONS_PROJECT, leave_root  # noqa: E402
from asmh.evals.trial_resume import DEFAULT_STATE_ROOT, STATE_ROOT_ENV  # noqa: E402
from asmh.security.api import DEPLOYMENT, ServiceSession, refuse_foreign_code_as_root, refuse_watched_terminal  # noqa: E402


@contextmanager
def _signer(a):
    """(the signing service of the lifecycle manager for the projects of the deployment or None, the port to the wrapping keys it holds or
    None, what is wrong with it). V-WB-02: only a deletion needs the signature, so a service that does not start keeps no store from its
    backup and its checks, unless it holds the wrapping keys: then nothing can be opened without it, and each store says so."""
    zone, signer, bad = None, None, []
    try:
        signer, zone = _start(a)
    except Exception as e:  # noqa: BLE001 - whatever is wrong with the service is said, and fails the job at its end
        bad = [f"the signing service does not start, so nothing past its retention period is deleted: {type(e).__name__}: {e}"[:600]]
    try:
        yield signer, _keys(zone if isinstance(zone, ServiceSession) else None), bad
    finally:
        if zone is not None:
            zone.close()


@contextmanager
def _controller(a):
    """(project) -> the verification controller's service of this host for it, or None where no services are set up. A service that does not
    answer keeps no store from its backup: each store's deletion says so and fails."""
    from asmh.security import zones
    if a.signer is not None or a.signer_zone is not None or not zones.DEPLOYMENT.exists():
        yield None
        return
    from asmh.security.api import CallClient
    from asmh.verify.api import VerificationService
    session, why = None, ""
    try:
        session = ServiceSession("controller", {"project": None, "harness_version": "data-protection-job"}, doc=zones.deployment(zones.DEPLOYMENT))
        call = CallClient(session)
    except Exception as e:  # noqa: BLE001 - whatever is wrong with the service is said by every store it matters to
        why = f"the verification controller's service: {type(e).__name__}: {e}"[:600]

        def call(_name, _body):
            raise Unavailable(why)
    try:
        yield lambda project: VerificationService(call, project)
    finally:
        if session is not None:
            session.close()


def _start(a):
    """(client of the service, the zone this process runs for it or None)."""
    from asmh.security.api import LIFECYCLE, logged_projects, unencrypted_paths
    from asmh.security.project_signer import RemoteSigner
    from asmh.security.signer_deploy import LocalZone
    from asmh.security import zones
    deployed = a.signer is None and a.signer_zone is None      # the signer service of this host (tools/setup_zones.md), as long as this job runs
    if deployed and not zones.DEPLOYMENT.exists():
        return None, None                              # no service named
    projects = {json.loads(Path(a.config).expanduser().read_text())[OPERATIONS_PROJECT]} if deployed else set()

    def service():
        return ServiceSession("signer", {"project": None, "lifecycle": sorted(projects)}, doc=zones.deployment(zones.DEPLOYMENT))
    first = service() if deployed else None
    if SM.deployment_problems(a.state_root, a.config, checkout=ROOT, keys=_keys(first)):
        return None, first                             # a volume is closed: the job says that and touches nothing
    projects |= {json.loads(Path(a.config).expanduser().read_text())[OPERATIONS_PROJECT]}
    for db in listing.entries(Path(a.state_root).expanduser(), "*"):
        try:
            if (db / SM.STORE_FILE).is_file():
                projects |= set(logged_projects(db / SM.STORE_FILE))
        except (sqlite3.Error, AsmhError, OSError, ValueError):
            pass                                       # the job names the store and why it is refused
    if a.signer is not None:                           # clients/<identity>/ of asmh.security.signer_deploy
        doc = json.loads((Path(a.signer) / "client.json").read_text())
        if doc["identity"] != LIFECYCLE or not projects <= set(doc["projects"]):
            raise ValueError(f"{a.signer} is the client of {doc['identity']}, and it is not certified for "
                             f"{sorted(projects - set(doc['projects']))}: the job needs {LIFECYCLE} for every project")
        return RemoteSigner(tuple(doc["address"]), client_dir=Path(a.signer), server_name=doc["server_name"], identity=LIFECYCLE,
                            project_id=None), None
    if deployed:
        first.close()
        session = service()
        _name_keyless(session.answer["without_active_key"])
        try:
            return _session_client(zones, session), session
        except BaseException:
            session.close()
            raise
    bad = unencrypted_paths({"the signing service": Path(a.signer_zone).expanduser()})
    if bad:
        raise ValueError("; ".join(bad))
    zone = LocalZone(Path(a.signer_zone).expanduser(), {LIFECYCLE: sorted(projects)})
    _name_keyless(zone.ready["without_active_key"])
    try:
        return zone.client(LIFECYCLE), zone
    except BaseException:
        zone.close()
        raise


def _name_keyless(who):
    """FR-11-6: a retired project is no reason to sign for no other. When something of it is due, its store's deletion says that it failed."""
    if who:
        print(f"no active signing key (retired or revoked), so no deletion is signed for: {', '.join(who)}", file=sys.stderr)


def _keys(session):
    """The port to the two wrapping keys (owner choice A), when the signer service of this host holds them; None: this user reads the files."""
    from asmh.security.api import session_keys
    return session_keys(session) if session is not None and session.answer.get("keys") else None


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


def _owners():
    from tests.dev.kvm_real_model_trial import owner_trust             # the register on the protected governance ref
    return owner_trust()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("run", "backups", "restore", "recovery-copy", "away-backup", "recovery-demo", "recover-keys", "unpack-away", "renew-keys",
                 "restore-services"):
        s = sub.add_parser(name)
        s.add_argument("--config", default=os.environ.get(DATA_PROTECTION_ENV))
        if name == "run":
            s.add_argument("--state-root", default=os.environ.get(STATE_ROOT_ENV) or DEFAULT_STATE_ROOT)
            g = s.add_mutually_exclusive_group()
            g.add_argument("--signer")
            g.add_argument("--signer-zone")
        if name == "restore":
            s.add_argument("--backup", required=True)
        if name in ("restore", "recovery-copy", "away-backup", "unpack-away"):
            s.add_argument("--to", required=True)
        if name in ("recovery-demo", "recover-keys", "unpack-away", "restore-services"):
            s.add_argument("--copy", required=True)
        if name in ("recovery-demo", "unpack-away", "restore-services"):
            s.add_argument("--away", required=True)
        if name == "restore-services":
            s.add_argument("--spent-since", type=float)
        if name in ("restore", "unpack-away", "restore-services", "recovery-demo"):
            s.add_argument("--reconciliation", metavar="FILE")
    a, ask = ap.parse_args(argv), cache(_passphrase)                        # typed once, also where two steps need it
    try:
        if DEPLOYMENT.exists() and a.cmd in ("recovery-copy", "recovery-demo", "recover-keys", "unpack-away", "restore-services"):
            refuse_watched_terminal()                                 # the keys are out of the runner's reach here, so their passphrase is too
        signed = CD.statement_file(getattr(a, "reconciliation", None))
        if a.cmd == "restore-services":                                # stays root: every file is written by its service's own user
            refuse_foreign_code_as_root()
            print(json.dumps(KR.restore_services(a.config, a.copy, ask(new=False), a.away, spent_since=a.spent_since, statement=signed, checkout=ROOT),
                             indent=1, sort_keys=True))
            return 0
        if a.cmd == "recover-keys":
            refuse_foreign_code_as_root()
            print(json.dumps(KR.recover_keys(a.config, a.copy, ask(new=False), checkout=ROOT), indent=1, sort_keys=True))
            return 0
        def demo():
            there = CD.independent()
            return there, KR.try_services(a.config, a.copy, ask(new=False), a.away, there=there, statement=signed, checkout=ROOT)
        services = leave_root(a.config, {"renew-keys": KR.staged_keys, "away-backup": partial(KR.services_part, a.config, checkout=ROOT), "recovery-demo": demo,
                                          "restore": CD.independent, "unpack-away": CD.independent}.get(a.cmd, lambda: None))
        if a.cmd == "run":
            from tests.dev.kvm_real_model_trial import owner_trust     # the register on the protected governance ref
            with _signer(a) as (signer, keys, unsigned), _controller(a) as controller:
                out = SM.maintain(a.state_root, a.config, controller=controller, signer=signer, keys=keys, owner_trust_of=partial(owner_trust, patient=True), checkout=ROOT)
            bad = unsigned + SM.problems(out)
        elif a.cmd == "backups":
            out, bad = SM.backups(a.config, checkout=ROOT), []
        elif a.cmd == "recovery-copy":
            out, bad = KR.make_copy(a.config, a.to, ask(new=True), checkout=ROOT), []
        elif a.cmd == "recovery-demo":
            out, bad = KR.demonstrate(a.config, a.copy, ask(new=False), a.away, checkout=ROOT, services=services[1], there=services[0], statement=signed,
                                          trust_of=_owners), []
        elif a.cmd == "away-backup":
            out, bad = KR.make_away_backup(a.config, a.to, checkout=ROOT, services=services), []
        elif a.cmd == "unpack-away":
            out, bad = KR.unpack_away(a.config, a.copy, ask(new=False), a.away, a.to, there=services, statement=signed, trust_of=_owners, checkout=ROOT), []
        elif a.cmd == "renew-keys":
            out, bad = KR.renew_keys(a.config, services, checkout=ROOT), []
        else:
            out = SM.restore(a.config, a.backup, a.to, there=services, statement=signed, trust_of=_owners, checkout=ROOT)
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
