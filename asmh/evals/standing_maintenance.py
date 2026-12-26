"""Data protection of a deployment while no trial runs (NFR-PR-02/07; SEC-07).

A trial's conductor runs the plane's data-protection jobs (asmh.evals.deployment.trial_maintenance), so a finished or idle
trial had no daily backup, no retention and no monthly restore drill. `maintain(state_root, ...)` is the standing entry
(tools/data_protection_job.py run, from a timer): for every trial store under the deployment's state root that no
process holds (the trial's own lock), it composes the plane's data protection from the owner's file and runs the
operations project's due jobs. Each job keeps its own schedule in the store, so the timer may fire as often as it likes.

It is not a control plane: it starts no recovery, dispatches nothing and serves no command. It verifies the store's event
chain against the trial's signed log anchor before it writes, and refuses a store that does not verify. The anchor of a trial
that may still be resumed is not moved: its resume compares the anchor with the owner's archive checkpoint (CR-0070).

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
from asmh.evals.deployment import DATA_PROTECTION_JOBS, compose_data_protection, data_protection_config_problems, key_bytes

STORE_FILE = "trial.db"
JOBS = (*DATA_PROTECTION_JOBS, "owner_operations")


class NoSigner:
    """The lifecycle manager's signing service where none is deployed: a deletion that needs a proof fails, and with it its job;
    backups, drills and checks do not need one."""

    def sign(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
        raise Unavailable("no signing service for deletion proofs is given to this maintenance (--signer): nothing was deleted")


def _verified(store: SqliteStateStore, anchor: Any) -> None:
    cps = anchor.open_for_start(store)
    chain = store.verify_or_read_only(checkpoints=cps, checkpoint_key=anchor.key)
    if store.read_only or not chain.ok:
        raise Unavailable(f"the store does not verify against its signed log anchor: {store.read_only_reason}")


def maintain_store(state: Path, config: str | os.PathLike, *, signer: Any, owner_trust_of: Callable[[], Any],
                   checkout: Path | str | None, encryption_status: Callable[..., Any] | None = None,
                   clock: Any = None) -> dict[str, str]:
    """One store's due data-protection jobs: job -> RAN / FAILED: why; {"skipped": why} when a trial holds it."""
    from asmh.sched.api import OwnerOperations
    from asmh.sched.composition import Clock, ControlPlane
    from asmh.policy.api import Directory
    try:
        lock = TR.lock_state(state)
    except TR.TrialStateError as e:
        return {"skipped": str(e)}
    with lock:
        rec = TR.read_record(state)
        anchor = TR.log_anchor_of(state, rec["reservation"])
        with closing(SqliteStateStore(state / STORE_FILE)) as store:
            _verified(store, anchor)
            cp = ControlPlane(store, Directory(), clock or Clock(lambda: datetime.now(timezone.utc)))
            st = compose_data_protection(cp, config, signer=signer or NoSigner(), qualified=False, checkout=checkout,
                                         encryption_status=encryption_status, owner_trust_of=owner_trust_of)
            if not st.composed:
                raise PolicyDenied("data protection is not composed: " + "; ".join(st.problems), issues=st.problems)
            cp.owner_operations = OwnerOperations(cp, state / "owner-operations", trust_of=owner_trust_of)
            jobs = cp.maintenance(cp.data_protection.project)
            for name in set(jobs.jobs) - set(JOBS):              # the project's other jobs belong to its control plane
                del jobs.jobs[name]
            ran = jobs.run_due()
            if rec["status"] == TR.FINISHED:                     # any other status may still be resumed
                anchor.anchor(store)
            return ran


def maintain(state_root: str | os.PathLike, config: str | os.PathLike, **kw: Any) -> dict[str, dict[str, str]]:
    """Every trial store under `state_root`: directory name -> maintain_store's answer, or {"refused": why}. One store that is
    refused never keeps the others from their backup."""
    out: dict[str, dict[str, str]] = {}
    for db in sorted(Path(state_root).glob(f"*/{STORE_FILE}")):
        try:
            out[db.parent.name] = maintain_store(db.parent, config, **kw)
        except (AsmhError, TR.TrialStateError, OSError, ValueError) as e:
            out[db.parent.name] = {"refused": f"{type(e).__name__}: {e}"[:500]}
    return out


def problems(report: Mapping[str, Mapping[str, str]]) -> list[str]:
    """What an operator must look at (the timer unit fails on it)."""
    return [f"{state}: {job}: {said}" for state, jobs in report.items() for job, said in jobs.items()
            if job == "refused" or str(said).startswith("FAILED")]


# ------------------------------------------------------------------------------------------------ the operator's restore
def _config(config: str | os.PathLike, checkout: Path | str | None) -> dict[str, Any]:
    doc, bad = data_protection_config_problems(config, checkout=checkout)
    if doc is None or bad:
        raise PolicyDenied("the data-protection file is not usable: " + "; ".join(bad), issues=bad)
    return doc


def backups(config: str | os.PathLike, *, checkout: Path | str | None = None) -> list[dict[str, Any]]:
    """Every backup of the deployment, oldest first: its name, when it was taken, the log it is of (`log`: the first event; trials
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
    return sorted(out, key=lambda b: (b["taken_at"], b["events"]))


def restore(config: str | os.PathLike, backup: str, dest: str | os.PathLike, *, checkout: Path | str | None = None
            ) -> dict[str, Any]:
    """Restore `backup` (a name from `backups`) and everything shipped after it into the empty directory `dest`, laid out as the
    deployment's own directories. The keys come from the newest custodian copy that opens. Nothing outside `dest` is written."""
    from asmh.security.api import KmsCustody, ProjectCipher, restore_backup, shipped_path
    doc = _config(config, checkout)
    b = Path(doc["backups_root"]) / backup
    if "/" in backup or not (b / "manifest.json").is_file():
        raise ValidationError(f"{backup!r} is no backup of this deployment")
    custodian, master = key_bytes(doc)
    custody = KmsCustody(doc["kms_custody_root"], custodian, master=master)
    bad = custody.unreadable()
    good = [n for n in custody.backups() if n not in bad]
    if not good:
        raise PolicyDenied("no KMS custodian copy opens with the custodian key: the backup stays sealed")
    kms: list[Any] = []

    def cipher(clean: Path, _manifest: Mapping[str, Any]) -> Any:
        kms.append(custody.restore(good[-1], clean / "kms.sqlite"))
        return ProjectCipher(kms[0])
    shipped = shipped_path(doc["backups_root"], b / "state.db")
    out = restore_backup(b, dest, shipped=shipped if shipped is not None and shipped.is_file() else None, cipher=cipher)
    out["keys"], out["keys_unreadable"] = good[-1], bad
    dest = Path(dest)
    (dest / "data").mkdir(mode=0o700)
    (dest / "data.db").rename(dest / "data" / "protected.sqlite")
    for f in dest.glob("kms.sqlite*"):
        f.rename(dest / "data" / f.name)
    (dest / "restore.json").write_text(json.dumps(out, indent=1, sort_keys=True))
    return out


__all__ = ["JOBS", "NoSigner", "backups", "maintain", "maintain_store", "problems", "restore"]
