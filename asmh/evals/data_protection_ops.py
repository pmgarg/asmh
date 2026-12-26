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
``owner-request``  what the owner has to sign for a legal hold, its release, or a project key's revocation, reinstatement or shred: the
             exact operation and the state of the plane it applies to (``--state``: the operations plane, or a kept trial).
``owner-apply``    does it, on the owner's signed authorization (``tools/policy_sign.py authorize-data``, on the owner's own machine):
             verified against the register the deployment file names (``policy_signer_register``), single use, kept in the plane's log.

Reads the deployment's data-protection file ($ASMH_DATA_PROTECTION_CONFIG) and, for the KMS key backup, the custodian key file it names:
run it as the runner's user on the runner. Deletion proofs need the lifecycle manager's signing service; this command composes none
(``NoSigner``), so a deletion that falls due makes ``data_lifecycle`` FAIL by name instead of deleting without proof."""
from __future__ import annotations

import argparse
import base64
import fcntl
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import AsmhError, EventLogShipper, PolicyDenied, SqliteStateStore, ValidationError, thaw
from asmh.evals import deployment as D
from asmh.evals import trial_resume as TR
from asmh.security.api import EVENT_LOG_DIR

REPO = Path(__file__).resolve().parents[2]
OWNER_REQUEST_FORMAT = "asmh-owner-data-request/1"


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


def _plane(path: Path, doc: Mapping[str, Any], trial: Path | None, *, clock: Any = None, signer: Any = None, checkout: Path | None = REPO,
           encryption_status: Any = None, other_stores: Mapping[str, Path] | None = None) -> tuple[SqliteStateStore, Any]:
    """The operations plane, or the plane of a kept trial, with the deployment's data protection. The caller closes the store."""
    from asmh.policy.api import Directory
    from asmh.sched.api import operations_plane
    store = SqliteStateStore(Path(doc["data_root"]) / "operations.db" if trial is None else trial / "trial.db")
    try:
        cp = operations_plane(store, Directory({}), clock or WallClock())
        store._clock = cp.clock.dt
        status = D.compose_data_protection(cp, path, signer=signer or NoSigner(), qualified=False, checkout=checkout,
                                           encryption_status=encryption_status, other_stores=other_stores)
        if not status.composed:
            raise PolicyDenied("; ".join(status.problems), issues=status.problems)
    except BaseException:
        store.close()
        raise
    return store, cp


def owner_operation(project: str, operation: str | None = None, *, scope: str | None = None, reason: str | None = None,
                    authorization: Mapping[str, Any] | None = None, state: str | None = None, states: str | os.PathLike | None = None,
                    config: str | os.PathLike | None = None, checkout: Path | None = REPO, clock: Any = None, signer: Any = None,
                    encryption_status: Any = None) -> dict[str, Any]:
    """SEC-04. Without `authorization`: the request the owner signs. With it: the operation, decided by the plane's own verifier."""
    from asmh.policy.api import DATA_OPERATIONS
    if operation not in DATA_OPERATIONS:
        raise ValidationError(f"operation {operation!r} is not one of {', '.join(DATA_OPERATIONS)}")
    hold = operation in ("hold", "release_hold")
    if not reason or hold != bool(scope):
        raise ValidationError("a reason is needed, and a scope (a record id or class:<DATA_CLASS>) for a legal hold operation only")
    path, doc = _config(config, checkout)
    trials = kept_trials(states)
    if state is not None and state not in trials:
        raise ValidationError(f"no kept trial {state!r} (kept: {', '.join(sorted(trials)) or 'none'})")
    lock = TR.lock_state(trials[state]) if state is not None else None           # refused while the trial runs
    try:
        store, cp = _plane(path, doc, trials.get(state) if state else None, clock=clock, signer=signer, checkout=checkout,
                           encryption_status=encryption_status)
        try:
            dp = cp.data_protection
            if authorization is None:
                bound = cp.legal_hold_binding(project) if hold else cp.project_key_binding(project)
                return {"status": "OK", "format": OWNER_REQUEST_FORMAT, "capability": DATA_OPERATIONS[operation], "operation": operation,
                        "project": project, "reason": reason, "scope": scope, "state": state, **bound,
                        "holds_now": dp.store.holds(project), "key_status_now": dp.kms.project_status(project)}
            if hold:
                act = cp.place_legal_hold if operation == "hold" else cp.release_legal_hold
                done: Any = act(project, scope=scope, reason=reason, authorization=authorization)
            else:
                if operation == "shred" and isinstance(dp.lifecycle.signer, NoSigner):
                    raise PolicyDenied("OWNER: a shred ends with a deletion proof signed by the lifecycle manager; no signing service of it "
                                       "is composed here, so nothing was destroyed")
                done = {"revoke": cp.revoke_project_key, "reinstate": cp.reinstate_project_key, "shred": cp.shred_project}[operation](
                    project, reason=reason, authorization=authorization)
            return {"status": "OK", "done": operation, "project": project, "result": done, "holds_now": dp.store.holds(project),
                    "key_status_now": dp.kms.project_status(project)}
        finally:
            store.close()
    finally:
        if lock is not None:
            lock.release()


def run(config: str | os.PathLike | None = None, *, states: str | os.PathLike | None = None, checkout: Path | None = REPO,
        clock: Any = None, signer: Any = None, encryption_status: Any = None) -> dict[str, Any]:
    """The report of one maintenance round (module doc). `clock`, `signer`, `encryption_status`: for tests."""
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
        store, cp = _plane(path, doc, None, clock=clock, signer=signer, checkout=checkout, encryption_status=encryption_status,
                           other_stores={n: d / "trial.db" for n, d in trials.items()})
        try:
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
                    "retention_not_enforced": list(D.NO_RETENTION), "shipped": shipped, "last_backup": _latest(store, "backup"), "last_drill": drill}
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
    for name, text in (("owner-request", "what the owner signs for a hold, release, revoke, reinstate or shred"),
                       ("owner-apply", "do it, on the owner's signed authorization")):
        o = sub.add_parser(name, help=text)
        o.add_argument("--state", help="a kept trial (trial-<name>) whose plane the operation applies to (default: the operations plane)")
        o.add_argument("--states", help=f"the root of the kept trials (default ${TR.STATE_ROOT_ENV})")
        if name == "owner-request":
            o.add_argument("--operation", required=True, choices=("hold", "release_hold", "revoke", "reinstate", "shred"))
            o.add_argument("--project", required=True)
            o.add_argument("--scope", help="hold and release_hold: a protected record's id or class:<DATA_CLASS>")
            o.add_argument("--reason", required=True)
        else:
            o.add_argument("--authorization", required=True, help="the file tools/policy_sign.py authorize-data wrote")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "run":
            out = run(a.config, states=a.states)
        elif a.cmd == "list":
            out = {"status": "OK", "backups": backups(_config(a.config, REPO)[1])}
        elif a.cmd == "owner-request":
            out = owner_operation(a.project, a.operation, scope=a.scope, reason=a.reason, state=a.state, states=a.states, config=a.config)
        elif a.cmd == "owner-apply":
            signed = json.loads(Path(a.authorization).read_text(encoding="utf-8"))
            want = json.loads(base64.b64decode(signed["payload"]))["predicate"]      # what to do; whether, the plane's verifier decides
            out = owner_operation(want["projects"][0], want["operation"], scope=want.get("scope"), reason=want.get("reason"),
                                  authorization=signed, state=a.state, states=a.states, config=a.config)
        else:
            out = restore(a.to, a.config, backup=a.backup)
    except (AsmhError, OSError, ValueError, KeyError, TypeError) as e:
        out = {"status": "REFUSED", "problems": [str(e)]}
    print(json.dumps(out, indent=1, sort_keys=True, default=str))
    return 0 if out["status"] in ("OK", "RESTORED", "BUSY") else 1


__all__ = ["NoSigner", "backups", "kept_trials", "owner_operation", "restore", "run"]
if __name__ == "__main__":
    sys.exit(main())
