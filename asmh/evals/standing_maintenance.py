"""Data protection of a deployment while no trial runs (NFR-PR-02/07; SEC-07).

A trial's conductor runs the plane's data-protection jobs (asmh.evals.deployment.trial_maintenance), so a finished or idle
trial had no daily backup, no retention and no monthly restore drill. `maintain(state_root, ...)` is the standing entry
(tools/data_protection_job.py run, from a timer): for every trial store under the deployment's state root that no
process holds (the trial's own lock), it composes the plane's data protection from the owner's file and runs the
operations project's due jobs. Each job keeps its own schedule in the store, so the timer may fire as often as it likes.

It is not a control plane: it starts no recovery, dispatches nothing and serves no command. It verifies the store's event
chain against the trial's signed log anchor before it writes, and refuses a store that does not verify.

A trial that waits for a person, was stopped or was killed gets a full copy of its stores, and nothing is written to it (V-SA-02)
until the retention period of something in it is over. Then that is deleted as anywhere else (owner choice G of 27 December 2026).
A resume still works: it takes the trial's clock from the trial's own events only, and the store's new log anchor gets its entry in
the archive inventory when the one before was there (CR-0070; the owner signs a new checkpoint before that resume). Its drill and
the owner's files wait for its resume, except a legal hold and its release: an owner's signature counts for a day, so the first run that
finds one applies it (V-ZB-01). What waits is said.

`restore(...)` and `backups(...)` are the operator's side (tools/restore.md): a backup and the events shipped after it,
opened with the custodian's keys, into an empty directory."""
from __future__ import annotations

import json
import os
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, PolicyDenied, SqliteStateStore, Unavailable, ValidationError, listing
from asmh.evals import current_deletions
from asmh.evals import trial_resume as TR
from asmh.evals.deployment import DATA_PROTECTION_JOBS, OPERATIONS_PROJECT, PATH_KEYS, RETENTION, _retention, compose_data_protection, data_protection_config_problems, key_bytes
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
                   now: Callable[[], datetime] | None = None, clock_check: Callable[[], str | None] | None = None,
                   keys: Any = None, controller: Callable[[str], Any] | None = None) -> dict[str, str]:
    """One store's due data-protection jobs: job -> RAN / FAILED: why; {"skipped": why} when a trial holds it. `now`: another time
    than the machine's (tests). `clock_check`: why the time may not be believed (V-XE-03); default for the machine's time: the kernel's word.
    `keys`: the port to the service that holds the wrapping keys (owner choice A); None: this user reads the key files.
    `controller`: (project) -> the verification controller's service of this computer, which keeps the protected tests of the trials that ran
    with it (owner decision I); None: there is none."""
    from asmh.evals import key_recovery
    from asmh.security.api import clock_problem
    if now is None:
        now, clock_check = (lambda: datetime.now(timezone.utc)), clock_check or clock_problem
    from asmh.sched.api import OwnerOperations, data_protection_plane
    try:
        lock = TR.lock_state(state, purpose=TR.STANDING_JOB)
    except TR.TrialHeld as e:                                    # DEC28-09: any other reason is a refusal, which `maintain` reports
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
                                         encryption_status=encryption_status, owner_trust_of=owner_trust_of, clock_check=clock_check, keys=keys)
            if not st.composed:
                raise PolicyDenied("data protection is not composed: " + "; ".join(st.problems), issues=st.problems)
            if controller is not None and rec["project_id"]:
                cp.data_protection.expiry.service = controller(rec["project_id"])
                key_recovery.older_backups_destroyed(config, {OPERATIONS_PROJECT: cp.data_protection.project}, cp.data_protection.kms, trust_of=owner_trust_of,
                                                     now=now(), service=cp.data_protection.expiry.service)
            inbox = state / "owner-operations"
            if rec["status"] != TR.FINISHED:
                return {**_retention_of_waiting(cp, state, store, anchor, inbox, owner_trust_of), **_of_waiting(cp, inbox), **_ends_soon(cp), **_proofs_waiting(cp),
                        **_unprotected(cp)}
            cp.owner_operations = OwnerOperations(cp, inbox, trust_of=owner_trust_of)
            jobs = cp.maintenance(cp.data_protection.project)
            for name in set(jobs.jobs) - set(JOBS):              # the project's other jobs belong to its control plane
                del jobs.jobs[name]
            waiting = cp.owner_operations.take_holds()           # V-XBB-03: on every run, in whichever directory; a signature counts for a day only
            ran = jobs.run_due()
            if waiting:
                ran["legal_holds"] = f"FAILED: a signed legal hold or release could not be applied: {'; '.join(waiting)}"[:500]
            files, unread = _files(inbox)
            if unread:
                ran["owner_operations"] = f"FAILED: {unread}"
            for project in sorted({f.parent.name for f in files} - {cp.data_protection.project}):
                ran[f"owner_operations of {project}"] = _said(cp.owner_operations.step(project))      # V-SB-03
            anchor.anchor(store)
            return {**ran, **_ends_soon(cp), **_proofs_waiting(cp), **_unprotected(cp)}


def _ends_soon(cp: Any) -> dict[str, str]:
    """DEC28-05: using a project does not renew a period. So what a project rests on is named before it ends; only the owner's signed legal
    hold keeps it longer. Said on every run, and no failure."""
    soon = cp.data_protection.expiry.ends_soon()
    return {"ends_soon": "; ".join(f"{scope} of {project} " + (f"on {at:%Y-%m-%d}" if at else "on a day that the service that keeps it did not say") for project, scope, at in soon)
            + ". Only a legal hold that you sign keeps it longer (tools/restore.md)"} if soon else {}


def _proofs_waiting(cp: Any) -> dict[str, str]:
    """DEC28-05: deleted here, and which backups away from the computer may still open it. No failure while the backup still counts."""
    waits = cp.data_protection.store.proofs_withheld()
    names = sorted({n for v in waits.values() for n in v})
    return {"proofs_waiting": f"{len(waits)} deletions are done on this computer and not proved yet: {', '.join(names)} may still open what was deleted. "
            "When you make the next backup, destroy the older ones and say so in your signature (older_backups=destroyed)"} if waits else {}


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
    """V-RB-03: what does not hold for this store after its jobs, e.g. that it lies on no encrypted volume; and what it holds that
    was written while the clock could not be believed (V-ZB-03: said on every run, and no failure)."""
    bad, undated = cp.data_protection_problems(), cp.data_protection.expiry.undated()
    out = {"data_protection": "FAILED: " + "; ".join(bad)} if bad else {}
    if undated:
        out["undated_content"] = ("written while the machine's clock could not be believed, so its retention period counts from the first run with a "
                                  "right clock: " + "; ".join(f"{scope} of {project}" for project, scope in undated))[:500]
    return out


def _retention_of_waiting(cp: Any, state: Path, store: Any, anchor: Any, inbox: Path, owner_trust_of: Callable[[], Any]) -> dict[str, str]:
    """Owner choice G: retention does not wait for a trial's resume. The store is written to only when there is something to delete and
    it can be deleted, or a legal hold or its release to apply."""
    from asmh.evals import replay_gate as RG
    from asmh.evals import run_archive as RA
    from asmh.sched.api import OwnerOperations
    unfinished = "upkeep" in TR.read_record(state)
    dp, said = cp.data_protection, None
    cp.owner_operations = OwnerOperations(cp, inbox, trust_of=owner_trust_of)
    if cp.owner_operations.holds():
        TR.begin_upkeep(state, RA.log_anchor_summary(anchor))
        unfinished, said = True, "RAN"
        waiting = cp.owner_operations.take_holds()
        if waiting:
            said = f"FAILED: nothing was deleted: a signed legal hold or release waits in the inbox and could not be applied: {'; '.join(waiting)}"[:500]
    pending = False
    if not (said or "").startswith("FAILED"):
        pending = dp.expiry.pending()
        if dp.expiry.silent is not None:                     # the backups and checks go on, and so does what cannot lie there
            said = f"FAILED: nobody can say what else is past its retention period in the verification controller's service: {dp.expiry.silent}"
    if pending:
        why = dp.kms.clock_check() if dp.kms.clock_check is not None else None
        if why is None and getattr(dp.lifecycle.signer, "absent", False):
            why = "no signing service for the proof of deletion is given (--signer-zone)"
        if why is not None:
            said = f"FAILED: content past its retention period, nothing was deleted: {why}"
        else:
            TR.begin_upkeep(state, RA.log_anchor_summary(anchor))
            unfinished, said = True, "RAN"
            try:
                cp.run_data_lifecycle()
            except Exception as e:  # noqa: BLE001 - said, as a job's failure is; the anchor below covers what was written before it
                said = f"FAILED: {type(e).__name__}: {e}"[:500]
    if not unfinished:
        return {} if said is None else {"data_lifecycle": said}
    try:
        anchor.anchor(store)
        if TR.end_upkeep(state, RA.log_anchor_summary(anchor), recorded=lambda: RA.recorded_log_anchor(anchor.store_id), write=lambda s:
                         RA.write_log_anchor_entry(RG.paid_archive_root(), f"data-protection-{state.name}-{s['generation']}", s)):
            said = f"{said or 'RAN'} (the owner signs a new archive checkpoint before this trial is resumed)"
    except Exception as e:  # noqa: BLE001 - the next run tries again: until then the trial cannot be resumed, and nothing else is lost
        said = f"FAILED: the archive inventory did not take the trial's new log anchor, so it cannot be resumed yet: {type(e).__name__}: {e}"[:500]
    return {"data_lifecycle": said} if said is not None else {}


def _of_waiting(cp: Any, inbox: Path) -> dict[str, str]:
    """The other jobs of a trial that may be resumed, without a write to its store (module doc)."""
    out = {"backup": "RAN" if cp.data_protection.backups.copy_idle() else "nothing new since the last copy"}
    files, unread = _files(inbox)
    if files or unread:
        out["owner_operations"] = f"{WAITS} {'; '.join([*(f'{f.parent.name}/{f.name}' for f in files), *([unread] if unread else [])])}"
    return out


def _files(inbox: Path) -> tuple[list[Path], str]:
    """The operation files in the inbox, and what of it cannot be read (V-XE-02)."""
    files, unread = [], []
    try:
        boxes = listing.entries(inbox, "prj_*")
    except OSError as e:
        return [], f"the inbox cannot be read: {e}"
    for d in boxes:
        try:
            files += listing.entries(d, "*.json")
        except NotADirectoryError:
            continue
        except OSError as e:
            unread.append(f"{d.name} cannot be read: {e}")
    return files, "; ".join(unread)


def _said(lines: list[str]) -> str:
    text = "; ".join(lines)
    return f"FAILED: {text}" if ": waits: " in text else text


def deployment_problems(state_root: str | os.PathLike, config: str | os.PathLike, *, checkout: Path | str | None = None,
                        encryption_status: Callable[..., Any] | None = None, keys: Any = None) -> list[str]:
    from asmh.security.api import unencrypted_paths
    doc, bad = data_protection_config_problems(config, checkout=checkout, key_files="own" if keys is None else "away")
    if doc is not None and not bad:
        from asmh.evals import key_recovery
        bad = unencrypted_paths({k: doc[k] for k in PATH_KEYS}, status=encryption_status)
        bad += key_recovery.custody_problems(doc, encryption_status=encryption_status, keys=keys)
    root = Path(state_root).expanduser()
    if not root.is_dir():
        bad.append(f"the state root {root} does not exist: is the data volume open?")
    return bad


def maintain(state_root: str | os.PathLike, config: str | os.PathLike, **kw: Any) -> dict[str, dict[str, str]]:
    """Every trial store under `state_root`: directory name -> maintain_store's answer, or {"refused": why}. One store that is
    refused never keeps the others from their backup. Nothing is touched, and DEPLOYMENT is refused, while the configuration or
    the state root is absent or a directory of the configuration is on no encrypted volume (V-RB-03): a closed volume looks like
    that, and what is written under its mount point is lost from sight when it opens."""
    bad = deployment_problems(state_root, config, checkout=kw.get("checkout"), encryption_status=kw.get("encryption_status"),
                              keys=kw.get("keys"))
    if bad:
        return {DEPLOYMENT: {"refused": "; ".join(bad)}}
    out: dict[str, dict[str, str]] = {}
    try:
        states = listing.entries(Path(state_root).expanduser(), "*")
    except OSError as e:                                        # V-XE-02: "cannot be read" is never "no trial"
        return {DEPLOYMENT: {"refused": f"the state root cannot be read: {e}"}}
    for state in states:
        try:
            if not _there(state / STORE_FILE):
                continue
            out[state.name] = maintain_store(state, config, **kw)
        except Exception as e:  # noqa: BLE001 - whatever is wrong with this store (V-SA-07: a damaged file) is its own problem
            out[state.name] = {"refused": f"{type(e).__name__}: {e}"[:500]}
    return out


def _there(f: Path) -> bool:
    try:
        os.stat(f)
    except (FileNotFoundError, NotADirectoryError):
        return False
    return True


def problems(report: Mapping[str, Mapping[str, str]]) -> list[str]:
    """What an operator must look at (the timer unit fails on it)."""
    return [f"{state}: {job}: {said}" for state, jobs in report.items() for job, said in jobs.items()
            if job == "refused" or str(said).startswith(("FAILED", WAITS))]


# ------------------------------------------------------------------------------------------------ the operator's restore
def _config(config: str | os.PathLike, checkout: Path | str | None, key_files: str) -> dict[str, Any]:
    doc, bad = data_protection_config_problems(config, checkout=checkout, key_files=key_files)
    if doc is None or bad:
        raise PolicyDenied("the data-protection file is not usable: " + "; ".join(bad), issues=bad)
    return doc


def backups(config: str | os.PathLike, *, checkout: Path | str | None = None) -> list[dict[str, Any]]:
    """Every backup of the deployment, by log and oldest first: its name, when it was taken, the log it is of (`log`: the first event; trials
    share the volume), its events and the events shipped for that log."""
    return backups_in(_config(config, checkout, "away"))


def backups_in(doc: Mapping[str, Any]) -> list[dict[str, Any]]:
    from asmh.security.api import shipped_events, shipped_path
    root = Path(doc["backups_root"])
    if not root.is_dir():                                     # `setup` makes it, so its absence is never "no backup"
        raise ValidationError(f"the backups' directory {root} does not exist: is the volume open?")
    out = []
    for d in listing.entries(root, "backup-*"):
        try:
            if not _there(d / "manifest.json"):
                continue                                      # interrupted while it was taken: not a backup
            m = json.loads((d / "manifest.json").read_text())
            path = shipped_path(root, d / "state.db")
            out.append({"backup": d.name, "taken_at": m["taken_at"], "events": m["events"],
                        "files": {name: len(files) for name, files in (m.get("trees") or {}).items()},
                        "log": path.stem if path else None, "shipped_events": shipped_events(path)})
        except Exception as e:  # noqa: BLE001 - V-XE-04: one damaged backup never hides the others from who needs them now
            if not _there(d / "manifest.json"):
                continue                                      # rotated away by a job meanwhile
            out.append({"backup": d.name, "damaged": f"{type(e).__name__}: {e}"[:300]})
    return sorted(out, key=lambda b: ("damaged" in b, str(b.get("log")), b.get("events", 0), b.get("taken_at", 0)))


def restore(config: str | os.PathLike, backup: str, dest: str | os.PathLike, *, there: Mapping[str, Any] | None = None,
            statement: Mapping[str, Any] | None = None, trust_of: Callable[[], Any] | None = None, checkout: Path | str | None = None) -> dict[str, Any]:
    """Restore `backup` (a name from `backups`) and everything shipped after it into the empty directory `dest`, laid out as the
    deployment's own directories. The keys come from the custodian copy that holds this log's projects. Nothing outside `dest` is written.
    What was deleted or is past its period does not come back: `there` are the records of the verification controller's service, `statement` the owner's
    signed reconciliation, and without one that covers this backup nothing is restored (asmh.evals.current_deletions.established).
    Started by the owner with sudo once the key files are another user's (deployment.leave_root)."""
    doc = _config(config, checkout, "held")
    keys = key_bytes(doc)
    manifest = _manifest(doc, backup)
    of = current_deletions.Of(current_deletions.digest_of(manifest), float(json.loads(manifest.read_text())["taken_at"]))
    records = current_deletions.established(doc, current_deletions.known(doc, keys), of, there=there, statement=statement, trust_of=trust_of)
    return {**restore_in(doc, backup, dest, keys=keys, records=records), "deleted_since_by": records.source}


def _manifest(doc: Mapping[str, Any], backup: str) -> Path:
    path = Path(doc["backups_root"]) / backup / "manifest.json"
    if "/" in backup or not path.is_file():
        raise ValidationError(f"{backup!r} is no backup of this deployment")
    return path


def restore_in(doc: Mapping[str, Any], backup: str, dest: str | os.PathLike, *, keys: tuple[bytes, bytes],
               records: current_deletions.Records = current_deletions.Records()) -> dict[str, Any]:
    """`restore` for the directories `doc` names, with `keys`: (custodian key, wrapping key). `records`: what must not come back although the
    custodian's copies there still know it."""
    from asmh.sched.api import restored_tree_problems
    from asmh.security.api import Kms, KmsCustody, ProjectCipher, logged_projects, make_private, restore_backup, shipped_path
    b = _manifest(doc, backup).parent
    custodian, master = keys
    custody = KmsCustody(doc["kms_custody_root"], custodian, master=master)
    bad = custody.unreadable()
    if len(bad) == len(custody.backups()):
        raise PolicyDenied("no KMS custodian copy opens with the custodian key: the backup stays sealed")
    held, now = [], current_deletions.now()
    left_out: list[str] = []

    def cipher(clean: Path, _manifest: Mapping[str, Any]) -> Any:
        held.append(str(custody.holding(logged_projects(clean / "state.db"))))
        kms = custody.restore(held[0], clean / "kms.sqlite")
        left_out[:] = sorted({*left_out, *kms.leave_out(records.destroyed, records.shredded, records.revoked)})
        return ProjectCipher(kms, trust_destroyed=True)
    shipped = shipped_path(doc["backups_root"], b / "state.db")
    out = restore_backup(b, dest, shipped=shipped if shipped is not None and shipped.is_file() else None, cipher=cipher)
    out["keys"], out["keys_unreadable"] = held[0], bad
    dest = Path(dest)
    (dest / "data").mkdir(mode=0o700)
    (dest / "data.db").rename(dest / "data" / "protected.sqlite")
    for f in dest.glob("kms.sqlite*"):
        f.rename(dest / "data" / f.name)
    # V-UB-06: the evidence and the artifacts, which lie under other keys than the state, open too; what does not is said
    opened = ProjectCipher(Kms(dest / "data" / "kms.sqlite", master=master, clock=lambda: now), trust_destroyed=True)
    out.update(left_out=left_out, **current_deletions.end_periods(dest, opened, days=_retention(doc.get(RETENTION))[0], now=now, records=records))
    out["content_problems"] = restored_tree_problems(dest, opened)
    (dest / "restore.json").write_text(json.dumps(out, indent=1, sort_keys=True))
    make_private(dest)
    return out


__all__ = ["JOBS", "NoSigner", "backups", "maintain", "maintain_store", "problems", "restore"]
