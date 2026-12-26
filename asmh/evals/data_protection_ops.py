"""The owner's standing data-protection command (SEC-07; NFR-PR-02, NFR-PR-07; S1.13.1, S1.13.4). No daemon: one call does what is due and
ends, so a systemd timer or cron runs it (tools/setup_data_protection.md, "Standing maintenance"); it works whether a trial runs or not.

``run``      the operations project's data-protection jobs (backup and KMS key backup daily, retention daily, restore drill monthly, the
             protection check hourly) on a plane of its own (``<data_root>/operations.db``), over the deployment's evidence and artifacts
             AND the state store and evidence of every kept trial under ``--states`` ($ASMH_RUN_STATE_ROOT). It also ships whatever a
             process that ended left unshipped of a trial's event log. One JSON report; exit 1 when a job failed or anything is wrong.
``list``     the backups on disk, newest last.
``restore``  restores one backup (default: the newest), brought up to the last shipped event of every state store in it, into a NEW
             directory, proves it (digests, hash chains, projections, every sealed row and object opened with the keys of the newest KMS
             custodian backup), and prints where each part belongs. It never writes over a live file: the owner moves the parts.

Reads the deployment's data-protection file ($ASMH_DATA_PROTECTION_CONFIG) and, for the KMS key backup, the custodian key file it names:
run it as the runner's user on the runner. Deletion proofs need the lifecycle manager's signing service; this command composes none
(``NoSigner``), so a deletion that falls due makes ``data_lifecycle`` FAIL by name instead of deleting without proof."""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import EventLogShipper, PolicyDenied, SqliteStateStore, ValidationError, thaw
from asmh.evals import deployment as D
from asmh.evals import trial_resume as TR
from asmh.security.api import EVENT_LOG_DIR

REPO = Path(__file__).resolve().parents[2]


class NoSigner:
    def sign(self, identity: str, *_a: Any, **_k: Any) -> Any:
        raise PolicyDenied(f"OWNER: no signing service of {identity} is composed here: a due deletion waits (its proof cannot be signed)")


class WallClock:
    """The plane clock of a command run by a timer."""
    def dt(self) -> datetime:
        return datetime.now(timezone.utc)

    def ts(self) -> float:
        return time.time()

    def iso(self) -> str:
        return self.dt().strftime("%Y-%m-%dT%H:%M:%SZ")


def _config(config: str | os.PathLike | None, checkout: Path | None) -> tuple[Path, dict[str, Any]]:
    path = config or os.environ.get(D.DATA_PROTECTION_ENV)
    doc, problems = D.data_protection_config_problems(path, checkout=checkout)
    if problems or doc is None:
        raise PolicyDenied("; ".join(problems), issues=problems)
    return Path(path), doc


def kept_trials(states: str | os.PathLike | None) -> dict[str, Path]:
    """name -> directory of every kept trial (asmh.evals.trial_resume.state_dir_of) that has a state store."""
    root = Path(states or os.environ.get(TR.STATE_ROOT_ENV) or TR.DEFAULT_STATE_ROOT)
    return {f"trial-{d.name}": d for d in sorted(root.iterdir()) if (d / "trial.db").is_file()} if root.is_dir() else {}


def run(config: str | os.PathLike | None = None, *, states: str | os.PathLike | None = None, checkout: Path | None = REPO,
        clock: Any = None, signer: Any = None, encryption_status: Any = None) -> dict[str, Any]:
    """The report of one maintenance round (module doc). `clock`, `signer`, `encryption_status`: for tests."""
    from asmh.policy.api import Directory
    from asmh.sched.api import operations_plane
    path, doc = _config(config, checkout)
    data = Path(doc["data_root"])
    data.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(data / ".maintenance.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"status": "BUSY", "problems": [], "note": "another maintenance round is running"}
        trials, problems = kept_trials(states), []
        shipped: dict[str, Any] = {}
        for name, d in trials.items():
            s = EventLogShipper(d / "trial.db", Path(doc["backups_root"]) / EVENT_LOG_DIR)
            try:
                shipped[name] = s.ship()
            except Exception:  # noqa: BLE001 - reported below, the other stores and the jobs go on
                problems.append(f"{name}: {s.problem}")
        store = SqliteStateStore(data / "operations.db")
        try:
            cp = operations_plane(store, Directory({}), clock or WallClock())
            store._clock = cp.clock.dt
            status = D.compose_data_protection(cp, path, signer=signer or NoSigner(), qualified=False, checkout=checkout,
                                               encryption_status=encryption_status,
                                               other_stores={n: d / "trial.db" for n, d in trials.items()})
            if not status.composed:
                raise PolicyDenied("; ".join(status.problems), issues=status.problems)
            dp = cp.data_protection
            dp.backups.trees.update({f"{n}-evidence": os.fspath(d / "evidence") for n, d in trials.items() if (d / "evidence").is_dir()})
            before = _latest(store, "backup")
            gone = sorted(set((before or {}).get("stores") or ()) - set(dp.backups.stores))
            if gone:
                problems.append(f"in the last backup and no longer under the trial states: {', '.join(gone)} (deleted or lost; the backup "
                                f"{before['dir']} holds them until it rotates out)")
            jobs = cp.maintenance(dp.project)
            jobs.jobs = {k: v for k, v in jobs.jobs.items() if k in D.DATA_PROTECTION_JOBS}
            ran = jobs.run_due()
            failed = {j: s[1].get("last_error") for j in jobs.jobs if (s := jobs.state(j))[1].get("status") == "FAILED"}
            problems += [f"{j}: {e}" for j, e in sorted(failed.items())] + cp.data_protection_problems()
            drill = _latest(store, "restore_drill")
            if drill is not None and not drill.get("separate_volume", True):
                shipped["warning"] = ("the backups and the live state are on one volume: they survive a damaged or deleted store, not the "
                                      "loss of the volume (OWNER: put backups_root on another volume)")
            return {"status": "OK" if not problems else "PROBLEMS", "problems": problems, "ran": ran, "trials": sorted(trials),
                    "shipped": shipped, "last_backup": _latest(store, "backup"), "last_drill": drill}
        finally:
            store.close()


def _latest(store: Any, kind: str) -> dict[str, Any] | None:
    with store.read() as u:
        rows = sorted((p.last_seq, thaw(p.data)) for p in u.projections.list(f"record:{kind}"))
    return rows[-1][1] if rows else None


def backups(doc: Mapping[str, Any]) -> list[dict[str, Any]]:
    out = []
    for m in Path(doc["backups_root"]).glob("backup-*/manifest.json"):
        d = json.loads(m.read_text())
        out.append({"backup": m.parent.name, "taken_at": d["taken_at"], "taken": datetime.fromtimestamp(d["taken_at"], timezone.utc)
                    .strftime("%Y-%m-%dT%H:%M:%SZ"), "stores": {n: s["counts"].get("events") for n, s in d["stores"].items()},
                    "files": {n: len(f) for n, f in (d.get("trees") or {}).items()}, "of": (d.get("sources") or {}).get("state")})
    return sorted(out, key=lambda b: (b["taken_at"], b["backup"]))


def restore(dest: str | os.PathLike, config: str | os.PathLike | None = None, *, backup: str | None = None,
            checkout: Path | None = REPO) -> dict[str, Any]:
    from asmh.security.api import KmsCustody, ProjectCipher, restore_backup, restored_sample_problems
    from asmh.sched.api import restored_content_problems
    _path, doc = _config(config, checkout)
    have = backups(doc)
    if backup is not None:
        have = [b for b in have if b["backup"] == backup]
    if not have:
        raise ValidationError(f"no such backup below {doc['backups_root']}")
    b, dest = Path(doc["backups_root"]) / have[-1]["backup"], Path(dest)
    custody = KmsCustody(doc["kms_custody_root"], Path(doc[D.KEY_FILE]).read_bytes())
    keys = custody.newest("")
    if not keys:
        raise PolicyDenied("no KMS custodian backup opens with the custodian key: the content cannot be opened")
    kms: list[Any] = []

    def restored_kms() -> Any:
        if not kms:
            kms.append(custody.restore(keys, dest / "kms.db"))
        return kms[0]

    done = restore_backup(b, dest, shipped_root=Path(doc["backups_root"]) / EVENT_LOG_DIR,
                          restored_cipher=lambda _d, _m: ProjectCipher(restored_kms()),
                          verify_restored=lambda d, m: (restored_sample_problems(restored_kms(), d / m["stores"]["data"]["file"])
                                                        if "data" in m["stores"] else [])
                          + restored_content_problems(d, m, ProjectCipher(restored_kms())))
    m = done["manifest"]
    where = {**{s["file"]: (m.get("sources") or {}).get(n) for n, s in m["stores"].items()},
             **{n: (m.get("sources") or {}).get(n) for n in m.get("trees") or {}},
             "kms.db": os.fspath(Path(doc["data_root"]) / "kms.sqlite")}
    out = {"status": "RESTORED" if not done["problems"] else "PROBLEMS", "problems": done["problems"], "backup": b.name,
           "kms_custody": keys, "states": done["states"], "files_restored": done["files_restored"], "restored_to": os.fspath(dest),
           "put_back": {k: v for k, v in where.items() if v and (dest / k).exists()}}
    (dest / "restore-report.json").write_text(json.dumps(out, indent=1, sort_keys=True))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m asmh.evals.data_protection_ops", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", help=f"the data-protection file (default ${D.DATA_PROTECTION_ENV})")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="do what is due and end")
    r.add_argument("--states", help=f"the root of the kept trials (default ${TR.STATE_ROOT_ENV})")
    sub.add_parser("list", help="the backups on disk")
    s = sub.add_parser("restore", help="restore a backup into a new directory and prove it")
    s.add_argument("--to", required=True, help="a new or empty directory on an encrypted volume")
    s.add_argument("--backup", help="the backup's directory name (default: the newest)")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "run":
            out = run(a.config, states=a.states)
        elif a.cmd == "list":
            out = {"status": "OK", "backups": backups(_config(a.config, REPO)[1])}
        else:
            out = restore(a.to, a.config, backup=a.backup)
    except (PolicyDenied, ValidationError, OSError, ValueError) as e:
        out = {"status": "REFUSED", "problems": [str(e)]}
    print(json.dumps(out, indent=1, sort_keys=True, default=str))
    return 0 if out["status"] in ("OK", "RESTORED", "BUSY") else 1


__all__ = ["NoSigner", "backups", "kept_trials", "restore", "run"]
if __name__ == "__main__":
    sys.exit(main())
