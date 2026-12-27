"""Data protection of a deployment while no trial runs (NFR-PR-02/07; SEC-07).

A trial's conductor runs the plane's data-protection jobs (asmh.evals.deployment.trial_maintenance), so a finished or idle
trial had no daily backup, no retention and no monthly restore drill. `maintain(state_root, ...)` is the standing entry
(tools/data_protection_job.py run, from a timer): for every trial store under the deployment's state root that no
process holds (the trial's own lock), it composes the plane's data protection from the owner's file and runs the
operations project's due jobs. Each job keeps its own schedule in the store, so the timer may fire as often as it likes.

It is not a control plane: it starts no recovery, dispatches nothing and serves no command. It verifies the store's event
chain against the trial's signed log anchor before it writes, and refuses a store that does not verify.

A trial that may still be resumed gets a full copy of its stores and nothing is written to it (V-SA-02): its events carry the
trial's own clock, which a resume takes from the newest event, and its resume compares the log anchor with the owner's
archive checkpoint (CR-0070). Its drill, retention and the owner's files wait for its resume; what waits is said.

`restore(...)` and `backups(...)` are the operator's side (tools/restore.md): a backup and the events shipped after it,
opened with the custodian's keys, into an empty directory."""
from __future__ import annotations

import json
import os
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, PolicyDenied, SqliteStateStore, Unavailable, ValidationError
from asmh.evals import trial_resume as TR
from asmh.evals.deployment import DATA_PROTECTION_JOBS, PATH_KEYS, compose_data_protection, data_protection_config_problems, key_bytes
from asmh.evals.requirement_review import register_owners
from asmh.verify.api import drop_protected_copies

STORE_FILE = "trial.db"
DEPLOYMENT = "deployment"
WAITS = "WAITS until the trial is resumed:"
JOBS = (*DATA_PROTECTION_JOBS, "owner_operations")


class NoSigner:
    """The lifecycle manager's signing service where none is deployed: a deletion that needs a proof fails, and with it its job;
    backups, drills and checks do not need one."""

    absent = True             # so a deletion is refused before anything is destroyed (asmh.sched.content_expiry)

    def sign(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
        raise Unavailable("no signing service for deletion proofs is given to this maintenance (--signer): nothing was deleted")


def _verified(store: SqliteStateStore, anchor: Any) -> None:
    cps = anchor.open_for_start(store)
    chain = store.verify_or_read_only(checkpoints=cps, checkpoint_key=anchor.key)
    if store.read_only or not chain.ok:
        raise Unavailable(f"the store does not verify against its signed log anchor: {store.read_only_reason}")


def maintain_store(state: Path, config: str | os.PathLike, *, signer: Any, owner_trust_of: Callable[[], Any],
                   checkout: Path | str | None, encryption_status: Callable[..., Any] | None = None,
                   now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> dict[str, str]:
    """One store's due data-protection jobs: job -> RAN / FAILED: why; {"skipped": why} when a trial holds it."""
    from asmh.sched.api import OwnerOperations, data_protection_plane
    try:
        lock = TR.lock_state(state, purpose=TR.STANDING_JOB)
    except TR.TrialStateError as e:
        return {"skipped": str(e)}
    with lock:
        rec = TR.read_record(state)
        anchor = TR.log_anchor_of(state, rec["reservation"])
        drop_protected_copies(state / TR.WORK_DIR / "verify")            # V-SA-06: of a process that was killed
        protected = state / TR.PROTECTED_DIR
        with closing(SqliteStateStore(state / STORE_FILE)) as store:
            _verified(store, anchor)
            owner_trust_of, directory = _owners(owner_trust_of)
            cp = data_protection_plane(store, directory, now, protected if protected.is_dir() else None)
            st = compose_data_protection(cp, config, signer=signer or NoSigner(), qualified=False, checkout=checkout,
                                         encryption_status=encryption_status, owner_trust_of=owner_trust_of)
            if not st.composed:
                raise PolicyDenied("data protection is not composed: " + "; ".join(st.problems), issues=st.problems)
            inbox = state / "owner-operations"
            if rec["status"] != TR.FINISHED:
                return {**_of_waiting(cp, inbox), **_unprotected(cp)}
            cp.owner_operations = OwnerOperations(cp, inbox, trust_of=owner_trust_of)
            jobs = cp.maintenance(cp.data_protection.project)
            for name in set(jobs.jobs) - set(JOBS):              # the project's other jobs belong to its control plane
                del jobs.jobs[name]
            ran = jobs.run_due()                                 # its data_lifecycle takes the signed holds out of the inbox first
            for project in sorted({f.parent.name for f in inbox.glob("prj_*/*.json")} - {cp.data_protection.project}):
                ran[f"owner_operations of {project}"] = _said(cp.owner_operations.step(project))      # V-SB-03
            anchor.anchor(store)
            kept = cp.kept_in_use()
            if kept:                                             # V-UB-01: said on every run, and no failure
                ran["kept_because_in_use"] = "; ".join(f"{r['records']} {r['data_class']} records of {r['project_id']} are older than "
                                                       f"{r['days']} days" for r in kept)
            return {**ran, **_unprotected(cp)}


def _owners(owner_trust_of: Callable[[], Any]) -> tuple[Callable[[], Any], Any]:
    """P0B-01: (how this round reads the owner's protected register, the directory of the plane it runs on, which has the register's
    owners as a trial's has). V-VD-03: a register that cannot be read, now or at a later use in the round, is unavailable, so the
    owner's operations stay in the inbox and wait. When the first read fails, no later one of the round is tried: with a directory that
    names nobody, a good file would be refused and moved aside. The other jobs still run."""
    from asmh.policy.api import Directory

    def read() -> Any:
        try:
            trust = owner_trust_of()
        except (OSError, ValueError, AsmhError) as e:
            raise Unavailable(f"the register of the owner's keys cannot be read ({type(e).__name__}: {e})") from e
        if getattr(trust, "register", None) is None:
            raise Unavailable("the register of the owner's keys cannot be read")
        return trust
    try:
        return read, Directory(register_owners(read()))
    except Unavailable as e:
        why = str(e)

    def failed() -> Any:
        raise Unavailable(why)
    return failed, Directory()


def _unprotected(cp: Any) -> dict[str, str]:
    """V-RB-03: what does not hold for this store after its jobs, e.g. that it lies on no encrypted volume."""
    bad = cp.data_protection_problems()
    return {"data_protection": "FAILED: " + "; ".join(bad)} if bad else {}


def _of_waiting(cp: Any, inbox: Path) -> dict[str, str]:
    """The jobs of a trial that may be resumed, without a write to its store (module doc)."""
    out = {"backup": "RAN" if cp.data_protection.backups.copy_idle() else "nothing new since the last copy"}
    late = cp.overdue_records()
    if late:
        out["data_lifecycle"] = f"{WAITS} {sum(r['records'] for r in late)} records are past their retention period"
    files = sorted(f"{f.parent.name}/{f.name}" for f in inbox.glob("prj_*/*.json"))
    if files:
        out["owner_operations"] = f"{WAITS} {', '.join(files)}"
    return out


def _said(lines: list[str]) -> str:
    text = "; ".join(lines)
    return f"FAILED: {text}" if ": waits: " in text else text


def deployment_problems(state_root: str | os.PathLike, config: str | os.PathLike, *, checkout: Path | str | None = None,
                        encryption_status: Callable[..., Any] | None = None) -> list[str]:
    from asmh.security.api import unencrypted_paths
    doc, bad = data_protection_config_problems(config, checkout=checkout)
    if doc is not None and not bad:
        from asmh.evals import key_recovery
        bad = unencrypted_paths({k: doc[k] for k in PATH_KEYS}, status=encryption_status)
        bad += key_recovery.custody_problems(doc, encryption_status=encryption_status)
    root = Path(state_root).expanduser()
    if not root.is_dir():
        bad.append(f"the state root {root} does not exist: is the data volume open?")
    return bad


def maintain(state_root: str | os.PathLike, config: str | os.PathLike, **kw: Any) -> dict[str, dict[str, str]]:
    """Every trial store under `state_root`: directory name -> maintain_store's answer, or {"refused": why}. One store that is
    refused never keeps the others from their backup. Nothing is touched, and DEPLOYMENT is refused, while the configuration or
    the state root is absent or a directory of the configuration is on no encrypted volume (V-RB-03): a closed volume looks like
    that, and what is written under its mount point is lost from sight when it opens."""
    bad = deployment_problems(state_root, config, checkout=kw.get("checkout"), encryption_status=kw.get("encryption_status"))
    if bad:
        return {DEPLOYMENT: {"refused": "; ".join(bad)}}
    out: dict[str, dict[str, str]] = {}
    for db in sorted(Path(state_root).glob(f"*/{STORE_FILE}")):
        try:
            out[db.parent.name] = maintain_store(db.parent, config, **kw)
        except Exception as e:  # noqa: BLE001 - whatever is wrong with this store (V-SA-07: a damaged file) is its own problem
            out[db.parent.name] = {"refused": f"{type(e).__name__}: {e}"[:500]}
    return out


def problems(report: Mapping[str, Mapping[str, str]]) -> list[str]:
    """What an operator must look at (the timer unit fails on it)."""
    return [f"{state}: {job}: {said}" for state, jobs in report.items() for job, said in jobs.items()
            if job == "refused" or str(said).startswith(("FAILED", WAITS))]


# ------------------------------------------------------------------------------------------------ the operator's restore
def _config(config: str | os.PathLike, checkout: Path | str | None) -> dict[str, Any]:
    doc, bad = data_protection_config_problems(config, checkout=checkout)
    if doc is None or bad:
        raise PolicyDenied("the data-protection file is not usable: " + "; ".join(bad), issues=bad)
    return doc


def backups(config: str | os.PathLike, *, checkout: Path | str | None = None) -> list[dict[str, Any]]:
    """Every backup of the deployment, by log and oldest first: its name, when it was taken, the log it is of (`log`: the first event; trials
    share the volume), its events and the events shipped for that log."""
    from asmh.security.api import shipped_events, shipped_path
    root = Path(_config(config, checkout)["backups_root"])
    out = []
    for d in root.glob("backup-*"):
        if not (d / "manifest.json").is_file():
            continue                                          # interrupted while it was taken: not a backup
        m = json.loads((d / "manifest.json").read_text())
        path = shipped_path(root, d / "state.db")
        out.append({"backup": d.name, "taken_at": m["taken_at"], "events": m["events"],
                    "log": path.stem if path else None, "shipped_events": shipped_events(path)})
    return sorted(out, key=lambda b: (str(b["log"]), b["events"], b["taken_at"]))


def restore(config: str | os.PathLike, backup: str, dest: str | os.PathLike, *, checkout: Path | str | None = None,
            keys: tuple[bytes, bytes] | None = None) -> dict[str, Any]:
    """Restore `backup` (a name from `backups`) and everything shipped after it into the empty directory `dest`, laid out as the
    deployment's own directories. The keys come from the custodian copy that holds this log's projects. Nothing outside `dest` is written.
    `keys`: (custodian key, wrapping key) to use instead of the deployment's files (asmh.evals.key_recovery.demonstrate)."""
    from asmh.sched.api import restored_tree_problems
    from asmh.security.api import Kms, KmsCustody, ProjectCipher, logged_projects, make_private, restore_backup, shipped_path
    doc = _config(config, checkout)
    b = Path(doc["backups_root"]) / backup
    if "/" in backup or not (b / "manifest.json").is_file():
        raise ValidationError(f"{backup!r} is no backup of this deployment")
    custodian, master = keys or key_bytes(doc)
    custody = KmsCustody(doc["kms_custody_root"], custodian, master=master)
    bad = custody.unreadable()
    if len(bad) == len(custody.backups()):
        raise PolicyDenied("no KMS custodian copy opens with the custodian key: the backup stays sealed")
    held: list[str] = []

    def cipher(clean: Path, _manifest: Mapping[str, Any]) -> Any:
        held.append(str(custody.holding(logged_projects(clean / "state.db"))))
        return ProjectCipher(custody.restore(held[0], clean / "kms.sqlite"), trust_destroyed=True)
    shipped = shipped_path(doc["backups_root"], b / "state.db")
    out = restore_backup(b, dest, shipped=shipped if shipped is not None and shipped.is_file() else None, cipher=cipher)
    out["keys"], out["keys_unreadable"] = held[0], bad
    dest = Path(dest)
    (dest / "data").mkdir(mode=0o700)
    (dest / "data.db").rename(dest / "data" / "protected.sqlite")
    for f in dest.glob("kms.sqlite*"):
        f.rename(dest / "data" / f.name)
    # V-UB-06: the evidence and the artifacts, which lie under other keys than the state, open too; what does not is said
    out["content_problems"] = restored_tree_problems(dest, ProjectCipher(Kms(dest / "data" / "kms.sqlite", master=master), trust_destroyed=True))
    (dest / "restore.json").write_text(json.dumps(out, indent=1, sort_keys=True))
    make_private(dest)
    return out


__all__ = ["JOBS", "NoSigner", "backups", "maintain", "maintain_store", "problems", "restore"]
