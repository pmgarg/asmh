"""Recovery of a paid generation that was killed before its archive was written (CR-0094 clause 5, owner decision 20, amends CR-0070
clause 4). USD 0: no model, no plane, no change of the kept state.

The driver writes a generation's archive last, so a killed one leaves a trial store that is ahead of every archive the owner checkpointed,
and a resume is refused (``ANCHOR_UNARCHIVED``, ``NO_CHECKPOINTED_ANCHOR``). Here the runner states what it holds, the owner signs exactly
that, and one ``late_anchor`` entry, marked LATE, goes into the archive inventory. In order:

1. `state_late(state, root)` reads the kept record, anchor and a COPY of the store, and answers the statement and the request to sign:
   trial, store id, the lost reservation and what it may have spent, the anchor's generation and digest, the store's last event, the last
   recorded anchor, the reason. It refuses anything but a lost process, and a store that does not verify against its own anchor.
2. The owner signs the request (``tools/reviewer_cli.py archive-op``): one operation, this runner and root, the inventory as it is now, 24 h.
3. `record_late(..., authorization, trust)` states it all again, and writes the entry only for the very same statement.
4. The owner's normal archive checkpoint must cover the entry before a resume (CR-0070), and the resume needs the kept store to be the
   stated one: `kept_head` is compared with the signed one (`trial_resume.anchor_rollback_problems`).

The entry states no spend: the lost process stays charged its whole allowance until the owner's signed reconciliation says otherwise
(``trial_resume``, ``reviewer_cli.py reconcile``), and never less than the store itself has counted. It is no archive either: nothing of the
generation can become replay or acceptance evidence.

Off until accepted (clause 1): the protected governance ref's checkpoint list must say so (`replay_gate.late_recovery_problems`)."""
from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Any, Mapping

from asmh.evals import run_archive as RA
from asmh.evals import trial_resume as TR

STORE_FILE = "trial.db"
REASON = "the process was lost before its archive was written"


class LateRefused(RuntimeError):
    """The generation cannot be stated or recorded late; nothing was written."""


def _with_store(state: Path, read: Any) -> Any:
    """`read(store)` on a copy of the kept store (with its write-ahead log), so that looking at it changes nothing."""
    from asmh.core.api import SqliteStateStore
    if not (state / STORE_FILE).is_file():
        raise LateRefused("no kept trial store")
    with tempfile.TemporaryDirectory(prefix="asmh-late-") as d:
        for name in (STORE_FILE, STORE_FILE + "-wal"):
            if (state / name).is_file():
                shutil.copyfile(state / name, Path(d) / name)
        store = SqliteStateStore(Path(d) / STORE_FILE)
        try:
            return read(store)
        finally:
            store.close()


def kept_head(state: Path | str) -> dict[str, Any]:
    """{events, seq, hash} of the kept store's last event."""
    from asmh.core.api import store_head
    return _with_store(Path(state), store_head)


def _stated(state: Path) -> dict[str, Any]:
    from asmh.core.api import store_head
    rec = TR.read_record(state)
    if rec["status"] != TR.RUNNING:
        raise LateRefused(f"the trial's last process ended in order ({rec['status']}): only a lost one is recovered this way")
    anchor = TR.log_anchor_of(state, rec["reservation"])
    local = RA.log_anchor_summary(anchor)
    if local is None:
        raise LateRefused("ANCHOR_INVALID: the trial store's log anchor is absent or does not verify")
    recorded = RA.recorded_log_anchor(anchor.store_id)
    if recorded is not None and (local["generation"], local["digest"]) == (recorded["generation"], recorded["digest"]):
        raise LateRefused("the store's anchor is recorded already; the owner checkpoints the chain head")
    if recorded is not None and local["generation"] <= recorded["generation"]:
        raise LateRefused(f"ANCHOR_ROLLBACK: the store's anchor is at generation {local['generation']}, not after the recorded "
                          f"{recorded['generation']}")

    def read(store: Any) -> tuple[dict, float]:
        held = anchor.checkpoints()
        report = store.verify_or_read_only(checkpoints=held, checkpoint_key=anchor.key)
        problems = [] if report.ok else [str(p.reason) for p in report.problems[:3]] or ["the event chain does not verify"]
        problems += anchor.identity_problems(store) + anchor.mark_problems(store)
        if problems:
            raise LateRefused("the kept store does not verify against its own anchor: " + "; ".join(problems))
        return store_head(store), TR.store_spend_of(store)(str(rec["project_id"])) if rec["project_id"] else 0.0
    head, counted = _with_store(state, read)
    p = rec["process"]
    return {"run": f"{p.get('reservation_id') or rec['reservation']}-late", "reservation": rec["reservation"],
            "lost_reservation": str(p.get("reservation_id") or rec["reservation"]), "trial_generation": rec["generation"],
            "log_anchor": local, "store_head": head, "last_recorded_anchor": recorded and dict(recorded),
            "charged_usd": rec["charged_usd"], "lost_allowance_usd": p.get("allowance_usd"), "store_counted_usd": counted, "reason": REASON}


def state_late(state: Path | str, root: Path | str) -> dict[str, Any]:
    """{statement, request}: what the runner holds of the lost generation, and what the owner signs. Writes nothing."""
    state = Path(state)
    try:
        TR.check_state_dirs(state)
        with TR.lock_state(state, purpose="late statement"):
            said = _stated(state)
    except TR.TrialStateError as e:
        raise LateRefused(str(e)) from e
    return {"statement": said, "request": RA.owner_op_request("late_anchor", Path(root), **said)}


def record_late(state: Path | str, root: Path | str, *, authorization: Any, trust: Any, accepted: list[str]) -> dict[str, Any]:
    """Write the ``late_anchor`` entry the owner signed. `accepted`: replay_gate.late_recovery_problems (empty: the owner accepted this
    recovery on the governance ref). Refused when anything the owner signed is no longer so."""
    if accepted:
        raise LateRefused("; ".join(accepted))
    state = Path(state)
    try:
        TR.check_state_dirs(state)
        with TR.lock_state(state, purpose="late entry"):
            said = _stated(state)
            seq = RA.write_late_anchor(Path(root), said, authorization=authorization, trust=trust)
    except (TR.TrialStateError, RA.InventoryError, RA.SealKeyError) as e:
        raise LateRefused(str(e)) from e
    return {"statement": said, "inventory_seq": seq}


def local_anchor(state: Path | str, reservation: str, checkpointed: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """The kept store's anchor summary now; with the store's last event when the owner's checkpoint covers a late entry, which binds it."""
    local = RA.log_anchor_summary(TR.log_anchor_of(state, reservation))
    if local is None or not (checkpointed or {}).get("store_head"):
        return local
    return {**local, "store_head": kept_head(state)}


__all__ = ["LateRefused", "REASON", "kept_head", "local_anchor", "record_late", "state_late"]
