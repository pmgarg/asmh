"""Replay the CURRENT deterministic checks over every archived real-model run, at no model cost (owner 2026-12-17:
validate the checks on real agent output before spending credit). The real-model workflow runs this before the paid
trial and stops on a REGRESSION (a check that passed a bound positive case then refuses it now, run 44's class) or an
INCOMPLETE / ARCHIVE_INCOMPLETE archive (checkpoint 19 review CP19-04, checkpoint 20 review CP20-04). A case is a bound
positive (evidence_authority PASS) only when its signed evidence, current (not revoked or invalidated, the run's
revocation list archived) and bound to the test's obligation, requirement version, candidate and build attempt, is
bound by D's archived per-test binding (asmh.verify.api.evidence_tests) to this handle with the digest of the archived
body and outcome PASS; any binding problem is UNCONFIRMED, a differing digest EXCLUDED, never a regression. Prints
handles, obligations, classifications and check names only, never a test body or an analysis detail (this
repository's job logs are public); the full report goes to a 0600 file under the private archive root.

Checkpoint 21 cold review P2-5: archives are sealed with the runner's key and verified before replay (a seal that does
not match is ARCHIVE_INCOMPLETE and fails; a recorded pre-seal, foreign-key or key-less archive is replayed all
UNCONFIRMED);
interrupted writes are recovered or quarantined (listed, not failing). The command always states how many cases are
bound positives (PASS authority), the only ones that can be a regression; with none it prints
"REPLAY GATE VACUOUS: 0 bound positives": the gate stays non-blocking then (exit 0 when nothing else fails) but says
loudly that it could not have detected a false refusal.

Checkpoint 21 cold review 2 N2-07: a removed or downgraded seal never hides a regression. A format 4 archive without
its seal, or (once the runner holds a seal key) an unsealed archive the sealed legacy manifest does not record with
its present digest, is ARCHIVE_INCOMPLETE and fails; only a staging directory (and the earlier writer's recorded torn
directories) is quarantined. The legacy manifest is written once: automatically when the first sealed archive creates
the runner's key, or by the owner's one-time step on a runner that already held a key:

  python tools/replay_checks.py --record-legacy [ARCHIVE_ROOT]          (lists what it would record; writes nothing)
  python tools/replay_checks.py --record-legacy --yes [ARCHIVE_ROOT]    (seals that list; refused if one exists)

Checkpoint 21 cold review 3 N3-03: an edited seal key_id or a deleted / unusable seal key never hides a regression.
The MAC is verified before the key_id is acted on (an edited key_id is ARCHIVE_INCOMPLETE). Once the runner has sealed
anything, a seal under another key is FOREIGN_KEY (ARCHIVE_INCOMPLETE, fails) unless the owner retired it, and a
missing or unusable key is KEY_LOST (fails; the command prints what the owner must do). The owner's retire step lists
the archives this runner cannot verify (sealed with another key, or with the lost key: then a new key is created) with
the key_id each claims and its digest, and records them, MACed with the runner's key; they are replayed UNCONFIRMED,
never PASS, and only while unchanged:

  python tools/replay_checks.py --retire-key [ARCHIVE_ROOT]             (lists what it would retire; writes nothing)
  python tools/replay_checks.py --retire-key --yes [ARCHIVE_ROOT]       (records that list)

Checkpoint 21 review CP21-03: per-archive seals detected partial corruption, but deleting a whole committed run-*
directory, or the whole archive root, left a replay that passed (vacuously). The runner now keeps an authenticated,
append-only inventory of every committed format 4 archive (run, root, digest) beside its seal key, outside the archive
tree: MACed with the seal key, hash-chained with a monotonic sequence, written atomically, and mirrored by a MACed head
copy in the archive root (a rolled-back inventory is behind it). A committed archive that is missing (or its whole
root), renamed, replaced by an older copy, or a sealed archive the inventory does not name, a lost / altered / rolled
back inventory, or a key without its inventory FAILS. Checkpoint 22 cold review C1-05: a runner with no key, no
inventory, no archive authority witness and no sealed history is BOOTSTRAP_UNCONFIRMED and FAILS too (a runner whose
config directory and archive root were lost looks the same): a first bootstrap is never inferred from absence. The
owner confirms a genuinely new runner explicitly (the real-model workflow's first_bootstrap dispatch input):

  python tools/replay_checks.py --first-bootstrap [ARCHIVE_ROOT]
      (only while BOOTSTRAP_UNCONFIRMED: creates the seal key, the inventory genesis by the owner, its witness
       outside the config directory, and the legacy manifest of unsealed runs already there; then replays, VACUOUS;
       refused, writing nothing, on a runner with any prior or lost authority)

The witness of the inventory head kept outside the config directory and the archive root survives a loss of both:
such a runner is KEY_LOST (refused as a bootstrap); the owner restores the key and inventory, or, only if they are
lost for good, recreates the empty root and runs the lost-key retirement (--retire-key, then --yes), whose rekey entry
names the lost witness. The owner's other traceable steps (dry run first, then --yes):

  python tools/replay_checks.py --record-inventory [--yes] [ARCHIVE_ROOT]
      (a runner that held a key before the inventory, or whose inventory is lost for good: records the archives
       sealed with its key; never an unsealed legacy archive such as runs 45/46, which stay UNCONFIRMED)
  python tools/replay_checks.py --retire-archive RUN [--yes] [--reason TEXT] [ARCHIVE_ROOT]
      (retires one committed archive: recorded in the inventory, its directory moved under retired/)

  python tools/replay_checks.py [ARCHIVE_ROOT] [--invalidations PATH]
      (defaults: ~/asmh-run-archive, evals/replay/invalidated.json)

Checkpoint 22 FEVALS-05 (owner decision 2026-12-18 10:24 UTC, Option A with safeguards): the gate also FAILS on a
NEW_CHECK_REFUSES_BOUND_POSITIVE (a check the archived analysis did not have refuses verified, bound PASS evidence:
run 44's class); STRENGTHENED (the same for unconfirmed legacy evidence) is listed, not blocking. Only an owner
invalidation signed with an OWNER_APPROVER key of the reviewer register of the PROTECTED governance ref (the copy the
workflow fetches to the runner's temp directory and names in $ASMH_REVIEWER_REGISTER; never the checkout's), bound to
the exact case, its evidence, reason and every refusing check (asmh.evals.replay_gate; tools/reviewer_cli.py
replay-invalidation), releases a blocking case; an unsigned entry of the list releases nothing. Without the register,
or with no OWNER_APPROVER key on it, nothing is released (fail closed). If the test is valid and the check is wrong,
fix the check. On PASS the command records a gate pass (MACed with the runner's seal key, bound to this commit, the
Actions run and the time, beside the seal key); a failing replay removes it. Every paid entry point refuses without a
fresh one (asmh.evals.replay_gate.require_gate_pass).

Checkpoint 22 review CP22-04: the ARCHIVE_ROOT given is only where the replay starts: it replays every archive root
the runner's inventory names, with per-root counts (REPLAY ROOT lines), so selecting, initializing, renaming, linking
or moving to another root never drops a committed archive's regression; a root the inventory never named is
ROOT_UNKNOWN and FAILS. A gate pass also requires the inventory to descend from an OWNER-SIGNED root of trust (first
bootstrap, adoption, baseline or key retirement) with every owner operation after it signed, verified against the
governance register ($ASMH_REVIEWER_REGISTER). Every owner step that writes (--first-bootstrap, --adopt-inventory,
--record-inventory, --retire-archive, --retire-key, --migrate-root) is an authenticated owner act: its dry run prints
the REQUEST (digests and names only) for the owner to sign with `tools/reviewer_cli.py archive-op --request FILE`; the
step is then run with `--yes --authorization SIGNED.json` (--first-bootstrap: `--authorization SIGNED.json`), bound
to this runner, root, its current inventory and witness bytes and the listed items (applies once, valid 24 h at most).
A first bootstrap is reported as NO_HISTORY, never as regression coverage:

  python tools/replay_checks.py --adopt-inventory [--yes --authorization F] [ARCHIVE_ROOT]
      (an inventory written before CP22-04: the owner vouches for the chain as it is)
  python tools/replay_checks.py --migrate-root DEST [--yes --authorization F] [ARCHIVE_ROOT]
      (every committed archive moved to DEST; a copy left or restored in the old root is never committed again)

  python tools/replay_checks.py --late-anchor STATE_DIR [--yes --authorization F] [ARCHIVE_ROOT]
      (CR-0094: a paid generation killed before its archive was written: states what the runner holds of it, USD 0, and
       with the owner's signed record writes one LATE entry; the normal checkpoint follows. Off until the owner accepts
       it on the governance ref)

Checkpoint 23 fix wave 2 (F-EVALS-01 R1/R2/R3): the runner's seal key authenticates nothing against a process of the
runner's own OS account (it can roll the chain back, cut entries and re-MAC it, or rebuild it). A gate pass therefore
also needs the OWNER-SIGNED ARCHIVE CHAIN CHECKPOINT of this runner and root from the protected governance ref
(governance/archive-chain-checkpoints.json on governance/phase1-controls, fetched by the workflow to the runner's temp
directory and named by $ASMH_ARCHIVE_CHECKPOINTS): the latest generation, inside its window, with the current chain
extending its signed head by at most its max_tail entries, and (cp23 pass 3 P3-ER-01) extending EVERY earlier
checkpoint of this runner and root since the owner's last signed re-root. Without one the gate FAILS (fail closed):

  python tools/replay_checks.py --checkpoint-request [--out FILE] [ARCHIVE_ROOT]
      (prints the chain head REQUEST, with the chain; the owner signs it with `tools/reviewer_cli.py archive-checkpoint
       --request FILE --generation N [--max-tail K] --checkpoints LIST --register REGISTER`, which checks the extension
       itself, and adds the record to the governance ref's list; --out also writes the request alone to a NEW file)
"""
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _record_legacy(root: Path, yes: bool) -> int:
    """The owner's one-time legacy manifest (names and digests only, never a key, a path to it or a body)."""
    from asmh.evals.run_archive import LegacyManifestError, record_legacy
    if not root.is_dir():
        print(f"LEGACY: NO_ARCHIVE: no run archive at {root.name}")
        return 2
    try:
        r = record_legacy(root, write=yes)
    except LegacyManifestError as e:
        print(f"LEGACY: REFUSED: {e}")
        return 2
    for name, digest in r["archives"].items():
        print(f"LEGACY: {name} {digest}")
    n = len(r["archives"])
    if yes:
        print(f"LEGACY: RECORDED {n} unsealed pre-seal archive(s) in the sealed legacy manifest (written once); they "
              "are replayed UNCONFIRMED, never PASS")
    else:
        print(f"LEGACY: DRY RUN: {n} unsealed archive(s) would be recorded as pre-seal; read the list, then run again "
              "with --yes (the manifest is written once and never replaced)")
    return 0


KEY_LOST_STEPS = ("the owner restores the runner's seal key file from the runner's own backup "
                  "($ASMH_RUN_ARCHIVE_SEAL_KEY or the runner config directory; the runner's own file, mode 0600, "
                  "32 bytes). Only if it is lost "
                  "for good: move any unusable key file aside, run `python tools/replay_checks.py --retire-key "
                  "[ARCHIVE_ROOT]`, inspect every listed archive, then run it again with --yes (a new key is created; "
                  "the listed archives are replayed UNCONFIRMED, never PASS)")


def _retire_key(root: Path, yes: bool, authorization: Any = None, trust: Any = None) -> int:
    """The owner's retirement of archives this runner cannot verify (names, claimed key ids and digests only)."""
    from asmh.evals.run_archive import InventoryError, SealKeyError, retire_key
    if not root.is_dir():
        print(f"RETIRE: NO_ARCHIVE: no run archive at {root.name}")
        return 2
    try:
        r = retire_key(root, write=yes, authorization=authorization, trust=trust)
    except (SealKeyError, InventoryError) as e:
        print(f"RETIRE: REFUSED: {e}")
        return 2
    for name, a in r["archives"].items():
        print(f"RETIRE: {name} {a['kind']} key_id {a['key_id']} {a['digest']}")
    for name in r.get("refused") or ():
        print(f"RETIRE: NOT RETIRABLE {name}: committed under this runner's key in its archive inventory; its seal "
              "was replaced or removed (blocking; inspect it as tampering)")
    for name in r.get("lost") or ():
        print(f"RETIRE: LOST {name}: committed in the lost key's archive inventory and missing; recorded as lost "
              "with the new key, never authority again")
    n = len(r["archives"])
    if r["new_key"]:
        print("RETIRE: the runner's seal key is missing: "
              + ("a new seal key was created and the record MACed with it" if r["written"]
                 else "--yes creates a new seal key and MACs the record with it"))
    if yes:
        print(f"RETIRE: RETIRED {n} archive(s) this runner cannot verify; they are replayed UNCONFIRMED, never PASS, "
              "and only while unchanged" if n or r["written"] else "RETIRE: 0 archive(s) to retire (nothing written)")
    else:
        print(f"RETIRE: {n} archive(s) would be retired. DRY RUN: inspect each listed archive, then run again with "
              "--yes")
        _request(r, "RETIRE")
    return 0


def _adopt_inventory(root: Path, yes: bool, authorization: Any = None, trust: Any = None) -> int:
    """CP22-04: the owner vouches for an inventory chain written before the signed root of trust."""
    from asmh.evals.run_archive import InventoryError, adopt_inventory
    try:
        r = adopt_inventory(root, write=yes, authorization=authorization, trust=trust)
    except InventoryError as e:
        print(f"ADOPT: REFUSED: {e}")
        return 2
    if yes:
        print(f"ADOPT: ADOPTED by the owner's signed act at inventory entry {r['head']['seq']}")
    else:
        _request(r, "ADOPT")
        print("ADOPT: DRY RUN: the owner signs the request, then run again with --yes --authorization SIGNED.json")
    return 0


def _migrate_root(root: Path, dest: Path, yes: bool, authorization: Any = None, trust: Any = None) -> int:
    """CP22-04: the owner's migration of every committed archive of ``root`` to ``dest`` (names and digests only)."""
    from asmh.evals.run_archive import InventoryError, migrate_root
    try:
        r = migrate_root(root, dest, write=yes, authorization=authorization, trust=trust)
    except InventoryError as e:
        print(f"MIGRATE: REFUSED: {e}")
        return 2
    for name, digest in r["archives"].items():
        print(f"MIGRATE: {name} {digest} -> {dest.name}")
    if yes:
        print(f"MIGRATE: MIGRATED {len(r['archives'])} archive(s) at inventory entry {r['head']['seq']}")
    else:
        _request(r, "MIGRATE")
        print("MIGRATE: DRY RUN: the owner signs the request, then run again with --yes --authorization SIGNED.json")
    return 0


def _request(r: dict, what: str) -> None:
    """CP22-04: the request the owner signs (digests and names only: no path, key or body)."""
    print(f"{what}: REQUEST (the owner signs it: tools/reviewer_cli.py archive-op --request FILE): "
          + json.dumps(r["request"], sort_keys=True))


def _record_inventory(root: Path, yes: bool, authorization: Any = None, trust: Any = None) -> int:
    """The owner's baseline of a runner's archive inventory (names and digests only)."""
    from asmh.evals.run_archive import InventoryError, record_inventory
    try:
        r = record_inventory(root, write=yes, authorization=authorization, trust=trust)
    except InventoryError as e:
        print(f"INVENTORY: REFUSED: {e}")
        return 2
    for name, digest in r["archives"].items():
        print(f"INVENTORY: {name} {digest}")
    for name, status in r["skipped"].items():
        print(f"INVENTORY: NOT RECORDED {name} ({status}: never a committed archive; replayed UNCONFIRMED or blocked)")
    if r["replaces_lost_inventory"]:
        print(f"INVENTORY: WARNING: this archive root carries the head of a lost inventory (entry "
              f"{r['replaces_lost_inventory'].get('seq')}): any archive it committed that is not listed above is "
              "forgotten by this baseline; restore the inventory from the runner's backup if you can")
    n = len(r["archives"])
    if not yes:
        _request(r, "INVENTORY")
    print(f"INVENTORY: RECORDED {n} sealed archive(s) as the baseline (traceable, owner)" if yes
          else f"INVENTORY: DRY RUN: {n} sealed archive(s) would be recorded; inspect them, then run again with --yes")
    return 0


def _retire_archive(root: Path, run: str, yes: bool, reason: str, authorization: Any = None,
                    trust: Any = None) -> int:
    """The owner's retirement of one committed archive (name, digest, inventory entry only)."""
    from asmh.evals.run_archive import InventoryError, retire_archive
    try:
        r = retire_archive(root, run, reason=reason, write=yes, authorization=authorization, trust=trust)
    except (InventoryError, ValueError) as e:
        print(f"RETIRE-ARCHIVE: REFUSED: {e}")
        return 2
    state = "present" if r["present"] else "MISSING"
    print(f"RETIRE-ARCHIVE: {r['archive']} {r['digest']} committed at inventory entry {r['seq']} ({state}"
          + (", digest matches" if r["matches"] else ", digest differs" if r["present"] else "") + ")")
    if not yes:
        _request(r, "RETIRE-ARCHIVE")
    print(f"RETIRE-ARCHIVE: RETIRED at inventory entry {r['inventory_seq']}; moved to {r['moved_to'] or 'nothing'}"
          if yes else "RETIRE-ARCHIVE: DRY RUN: run again with --yes to retire it (recorded, never authority again)")
    return 0


def _late_anchor(state: Path, root: Path, yes: bool, authorization: Any = None, trust: Any = None) -> int:
    """CR-0094 clause 5: the statement of a killed, unarchived generation (dry run), or its owner-signed LATE entry."""
    from asmh.evals import late_recovery as LR
    from asmh.evals import replay_gate as RG
    off = RG.late_recovery_problems(os.environ.get(RG.CHECKPOINTS_ENV), checkout=ROOT)
    try:
        r = LR.record_late(state, root, authorization=authorization, trust=trust, accepted=off) if yes else LR.state_late(state, root)
    except LR.LateRefused as e:
        print(f"LATE: REFUSED: {e}")
        return 2
    s = r["statement"]
    print(f"LATE: {s['reservation']} generation {s['trial_generation']} ({s['lost_reservation']}): {s['reason']}; store "
          f"{s['log_anchor']['store_id']}, anchor generation {s['log_anchor']['generation']}, last event {s['store_head']['seq']}; last "
          f"recorded anchor generation {(s['last_recorded_anchor'] or {}).get('generation', 'none')}")
    print(f"LATE: charged before it USD {s['charged_usd']}; the lost process counts USD {s['lost_allowance_usd']} (its whole allowance) until "
          f"the owner's signed reconciliation; the store itself counted USD {s['store_counted_usd']}")
    if yes:
        print(f"LATE: RECORDED at inventory entry {r['inventory_seq']}; the owner's archive checkpoint must cover it before a resume")
        return 0
    _request(r, "LATE")
    for x in off:
        print(f"LATE: {x}")
    print("LATE: DRY RUN: the owner signs the request, then run again with --yes --authorization SIGNED.json")
    return 0


def _first_bootstrap(root: Path, authorization: Any = None, trust: Any = None) -> int | None:
    """C1-05: the owner's explicit first bootstrap; None when recorded (the replay follows), 2 when refused. CP22-04:
    only with the owner's signed authorization of exactly this runner and root (without one, the request is printed
    for the owner to sign)."""
    from asmh.evals.run_archive import InventoryError, SealKeyError, first_bootstrap, owner_op_request
    if authorization is None:
        _request({"request": owner_op_request("first_bootstrap", root)}, "REPLAY: FIRST_BOOTSTRAP")
        print("REPLAY: FIRST_BOOTSTRAP REFUSED: no --authorization (an owner-signed record of this request): a first "
              "bootstrap is an authenticated owner act; nothing was written")
        return 2
    try:
        r = first_bootstrap(root, authorization=authorization, trust=trust)
    except (InventoryError, SealKeyError) as e:
        print(f"REPLAY: FIRST_BOOTSTRAP REFUSED: {e}")
        return 2
    print(f"REPLAY: FIRST_BOOTSTRAP recorded by the owner's signed step (--first-bootstrap): inventory genesis entry "
          f"{r['head']['seq']} head {str(r['head']['hash'])[:23]}; {len(r['legacy'])} unsealed pre-seal archive(s) "
          f"recorded as legacy (UNCONFIRMED, never PASS); {NO_HISTORY_LINE}")
    return None


def _bootstrap_unconfirmed(root: Path, inv: dict) -> int:
    print(f"REPLAY: {BOOTSTRAP_UNCONFIRMED_LINE} (blocking): " + "; ".join(inv["problems"]))
    print(f"REPLAY: FAIL (archive inventory {BOOTSTRAP_UNCONFIRMED_LINE}: a first bootstrap is never inferred from "
          f"absence; nothing was written at {root.name})")
    return 1


BOOTSTRAP_UNCONFIRMED_LINE = "BOOTSTRAP_UNCONFIRMED"
NO_HISTORY_LINE = ("REPLAY HISTORY: NO_HISTORY (an owner-signed first bootstrap; nothing was ever committed: this is "
                   "NOT regression coverage)")


def _roots_lines(r: dict) -> None:
    """CP22-04: every archive root the replay covered, with its counts (root names only, never a path)."""
    for x in r.get("roots") or ():
        print(f"REPLAY ROOT: {x['root']} ({x['id']}){' [given]' if x['requested'] else ''}: inventory "
              f"{x['inventory']}, {x['committed']} committed, {x['archives']} replayed archive(s), {x['tests']} "
              f"case(s), {x['bound_positives']} bound positive(s), {x['blocking']} blocking, {x['missing']} lost, "
              f"{x['incomplete']} incomplete")
    for x in r.get("root_problems") or ():
        print(f"REPLAY: {x['classification']} (blocking): {x['root']}: {'; '.join(x['problems'])}")
    if r.get("history") == "NO_HISTORY":
        print(NO_HISTORY_LINE)
    inv = r.get("inventory") or {}
    if not inv.get("bootstrap"):
        print("REPLAY AUTHORITY CHAIN: " + ("owner-signed root of trust at inventory entry "
                                           f"{inv.get('root_of_trust')}" if inv.get("owner_authorized") else
                                           "NOT owner-authorized: " + "; ".join(inv.get("authorization_problems")
                                                                                or ())))
    _checkpoint_line(inv)


def _inventory_line(inv: dict) -> str:
    head = inv.get("head") or {}
    return (f"REPLAY INVENTORY: {inv.get('status')} entry {head.get('seq', '-')} head "
            f"{str(head.get('hash') or '-')[:23]}; {inv.get('committed', 0)} committed archive(s) in this root, "
            f"{inv.get('retired', 0)} retired")


def _trust():
    """FEVALS-05: the ReviewerTrust the owner's signed invalidations are verified against: the reviewer register of
    the PROTECTED governance ref ($ASMH_REVIEWER_REGISTER, outside the checkout). None (nothing is released, the block
    holds) without one."""
    from asmh.evals import trial_resume as TR
    from asmh.core.api import key_counts
    from asmh.evals.reviewers import OWNER_APPROVER, ReviewerTrust
    path = os.environ.get(TR.REVIEWER_REGISTER_ENV)
    if not path:
        print("REPLAY: no reviewer register from the protected governance ref ($ASMH_REVIEWER_REGISTER): no owner "
              "invalidation can release a blocking case (fail closed)")
        return None
    try:
        reg = TR.governance_register(path, checkout=ROOT)
    except TR.TrialStateError as e:
        print(f"REPLAY: governance reviewer register refused ({e}); no owner invalidation can release a blocking case "
              "(fail closed)")
        return None
    owners = [e for e in reg.entries if e.get("role") == OWNER_APPROVER and key_counts(e)]
    if not owners:
        print("REPLAY: the governance reviewer register holds no ACTIVE OWNER_APPROVER key: no owner invalidation can "
              "release a blocking case (fail closed)")
    return ReviewerTrust(reg)


def _checkpoints():
    """cp23 fix wave 2 (F-EVALS-01): the owner's signed archive chain-head checkpoints from the PROTECTED governance ref
    ($ASMH_ARCHIVE_CHECKPOINTS, fetched by the workflow to the runner's temp directory; never the dispatched
    checkout's). None (the gate fails closed) without them."""
    from asmh.evals import replay_gate as RG
    recs, probs = RG.governance_checkpoints(os.environ.get(RG.CHECKPOINTS_ENV), checkout=ROOT)
    for p in probs:
        print(f"REPLAY CHECKPOINT: {p}; the paid gate fails closed")
    return recs


def _checkpoint_line(inv: dict) -> None:
    cp = inv.get("checkpoint") or {}
    if inv.get("bootstrap") or not cp:
        return
    if cp.get("ok"):
        print(f"REPLAY CHECKPOINT: the archive chain extends the owner's signed head (generation {cp.get('generation')}"
              f", entry {(cp.get('head') or {}).get('seq')}, {cp.get('tail')} entry(ies) since)")
    else:
        print("REPLAY CHECKPOINT: NOT anchored: " + "; ".join(cp.get("problems") or ()))


def _checkpoint_request(root: Path, out: str | None = None) -> int:
    """cp23 fix wave 2: print the archive chain checkpoint REQUEST for the owner to sign (dry run; writes nothing but
    ``out``: cp23 pass 3 Info 4, the request JSON alone, for the workflow to hand to the owner; a new file only)."""
    from asmh.evals.run_archive import InventoryError, checkpoint_request
    try:
        req = checkpoint_request(root, checkpoints=_checkpoints(), trust=_trust())
    except InventoryError as e:
        print(f"REFUSED: no checkpoint request: {e}")
        return 1
    print("CHECKPOINT REQUEST (the owner signs it with `tools/reviewer_cli.py archive-checkpoint --request FILE "
          "--generation N --checkpoints GOVERNANCE-LIST --register GOVERNANCE-REGISTER`, only after a passing replay "
          "of this chain, and adds the signed record to governance/archive-chain-checkpoints.json on "
          "governance/phase1-controls; the CLI checks the extension itself and ignores this request's \"extends\"):")
    print(json.dumps(req, indent=1, sort_keys=True))
    if out:
        try:
            fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
        except OSError as e:
            print(f"REFUSED: the checkpoint request file {out} was not written ({type(e).__name__}: a new file only)")
            return 1
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(req, indent=1, sort_keys=True) + "\n")
        print(f"checkpoint request written to {out}")
    return 0


def _gate_pass(r: dict) -> int:
    """FEVALS-05: record the passing replay for the paid steps of this dispatch (0), or refuse (1)."""
    from asmh.evals.replay_gate import ReplayGateError, checkout_commit, record_gate_pass
    try:
        rec = record_gate_pass(r, commit=checkout_commit(ROOT), repo=ROOT)
    except ReplayGateError as e:
        print(f"REPLAY: FAIL (gate pass not recorded: {e})")
        return 1
    print(f"REPLAY GATE PASS recorded for commit {rec['commit'][:12]} (run {rec['github_run'] or 'local'}); the paid "
          "steps of this dispatch require it")
    return 0


def main(argv=None) -> int:
    from asmh.evals.replay_gate import clear_gate_pass
    clear_gate_pass()                  # FEVALS-05: a pass is recorded again only by a replay that passes now
    return _main(argv)


def _authorization(args: list) -> tuple[Any, int | None]:
    """CP22-04: the owner-signed record named by --authorization FILE (removed from args)."""
    if "--authorization" not in args:
        return None, None
    i = args.index("--authorization")
    f = args[i + 1] if i + 1 < len(args) else ""
    del args[i:i + 2]
    try:
        return json.loads(Path(f).read_text(encoding="utf-8")), None
    except (OSError, ValueError) as e:
        print(f"REFUSED: the --authorization record is unreadable ({type(e).__name__})")
        return None, 2


def _main(argv=None) -> int:
    from asmh.evals.run_archive import (INVENTORY_OK, KEY_LOST, NEW_CHECK_REFUSES_BOUND_POSITIVE, VACUOUS,
                                        public_summary, replay, write_private_report)
    args = list(sys.argv[1:] if argv is None else argv)
    auth, bad = _authorization(args)
    if bad is not None:
        return bad
    owner_op = any(a in args for a in ("--record-inventory", "--retire-archive", "--retire-key", "--adopt-inventory",
                                       "--migrate-root", "--late-anchor"))
    if owner_op and "--yes" in args:
        trust = _trust()
        if auth is None:
            print("REFUSED: --yes needs --authorization SIGNED.json (CP22-04: an archive-authority operation is an "
                  "authenticated owner act; run the dry run, have the owner sign its REQUEST); nothing was written")
            return 2
    else:
        trust = None
    if "--adopt-inventory" in args:
        args.remove("--adopt-inventory")
        yes = "--yes" in args
        if yes:
            args.remove("--yes")
        return _adopt_inventory(Path(args[0]) if args else Path.home() / "asmh-run-archive", yes, auth, trust)
    if "--late-anchor" in args:
        i = args.index("--late-anchor")
        state = args[i + 1] if i + 1 < len(args) else ""
        del args[i:i + 2]
        yes = "--yes" in args
        if yes:
            args.remove("--yes")
        if not state or state.startswith("--"):
            print("REFUSED: --late-anchor needs the trial's state directory")
            return 2
        return _late_anchor(Path(state), Path(args[0]) if args else Path.home() / "asmh-run-archive", yes, auth, trust)
    if "--migrate-root" in args:
        i = args.index("--migrate-root")
        dest = Path(args[i + 1]) if i + 1 < len(args) else Path("")
        del args[i:i + 2]
        yes = "--yes" in args
        if yes:
            args.remove("--yes")
        return _migrate_root(Path(args[0]) if args else Path.home() / "asmh-run-archive", dest, yes, auth, trust)
    if "--record-inventory" in args:
        args.remove("--record-inventory")
        yes = "--yes" in args
        if yes:
            args.remove("--yes")
        return _record_inventory(Path(args[0]) if args else Path.home() / "asmh-run-archive", yes, auth, trust)
    if "--retire-archive" in args:
        i = args.index("--retire-archive")
        run = args[i + 1] if i + 1 < len(args) else ""
        del args[i:i + 2]
        yes = "--yes" in args
        if yes:
            args.remove("--yes")
        reason = ""
        if "--reason" in args:
            j = args.index("--reason")
            reason = args[j + 1] if j + 1 < len(args) else ""
            del args[j:j + 2]
        return _retire_archive(Path(args[0]) if args else Path.home() / "asmh-run-archive", run, yes, reason, auth,
                               trust)
    if "--record-legacy" in args:
        args.remove("--record-legacy")
        yes = "--yes" in args
        if yes:
            args.remove("--yes")
        return _record_legacy(Path(args[0]) if args else Path.home() / "asmh-run-archive", yes)
    if "--checkpoint-request" in args:
        args.remove("--checkpoint-request")
        out = None
        if "--out" in args:
            j = args.index("--out")
            if j + 1 >= len(args) or not args[j + 1]:
                print("REFUSED: --out needs a file")
                return 2
            out = args[j + 1]
            del args[j:j + 2]
        return _checkpoint_request(Path(args[0]) if args else Path.home() / "asmh-run-archive", out)
    if "--retire-key" in args:
        args.remove("--retire-key")
        yes = "--yes" in args
        if yes:
            args.remove("--yes")
        return _retire_key(Path(args[0]) if args else Path.home() / "asmh-run-archive", yes, auth, trust)
    inv = ROOT / "evals" / "replay" / "invalidated.json"
    if "--invalidations" in args:
        i = args.index("--invalidations")
        inv = Path(args[i + 1])
        del args[i:i + 2]
    bootstrap = "--first-bootstrap" in args
    if bootstrap:
        args.remove("--first-bootstrap")
    root = Path(args[0]) if args else Path.home() / "asmh-run-archive"
    trust = _trust()
    checkpoints = _checkpoints()
    if bootstrap:
        refused = _first_bootstrap(root, auth, trust)   # C1-05 / CP22-04: the owner's signed act, then the replay
        if refused is not None:
            return refused
    if not root.is_dir():
        # CP21-03: a missing root is a first bootstrap only while nothing says this runner committed archives there
        # (or anywhere else it keeps archives): the same replay, over an empty root, decides it. C1-05: and even then
        # only through the owner's explicit --first-bootstrap (BOOTSTRAP_UNCONFIRMED otherwise)
        r = replay(root, invalidations=inv, trust=trust, checkpoints=checkpoints)
        if r["inventory"]["bootstrap"]:
            return _bootstrap_unconfirmed(root, r["inventory"])
        _roots_lines(r)
        if not r["ok"]:
            st = r["inventory"]
            print(f"REPLAY: ROOT_LOST: no run archive at {root.name}, but the archive inventory is {st['status']}"
                  + "".join(f"; {p}" for p in st["problems"])
                  + "".join(f"; {x['root']}/{x['archive']}: {' '.join(x['problems'])}" for x in r["missing"])
                  + "".join(f"; {x.get('root', root.name)}/{x['archive']}: {' '.join(x['problems'])}"
                            for x in r["incomplete"])
                  + "".join(f"; {x.get('root')}: run {x['run']} {x['handle']}: {x['classification']}"
                            for x in r["false_refusals"])
                  + " (prior archive authority is never read as a first bootstrap)")
            print("REPLAY: FAIL (archive root lost)")
            return 1
        print(f"REPLAY: NO_ARCHIVE: no run archive at {root.name} yet (nothing to replay; inventory "
              f"{r['inventory']['status']})")
        print(f"{VACUOUS} (no archive)")
        return _gate_pass(r)
    r = replay(root, invalidations=inv, trust=trust, checkpoints=checkpoints)
    write_private_report(root, r)
    print(json.dumps(public_summary(r), indent=1))
    a = r["authority"]
    print(f"REPLAY AUTHORITY: {r['bound_positives']} bound positive case(s) (PASS authority) of {r['tests']} "
          f"case(s) in {r['archives']} archive(s); UNCONFIRMED {a['UNCONFIRMED']}, EXCLUDED {a['EXCLUDED']}; seals "
          + (", ".join(f"{k} {v}" for k, v in sorted(r["seals"].items())) or "none"))
    if r["quarantined"]:
        print(f"REPLAY: QUARANTINED {len(r['quarantined'])} interrupted archive write(s): "
              + "; ".join(f"{q['archive']}: {q['reason']}" for q in r["quarantined"]))
    if r["restored"]:
        print(f"REPLAY: RESTORED {len(r['restored'])} archive(s) an interrupted replace had moved aside")
    print(_inventory_line(r["inventory"]))
    _roots_lines(r)
    if r["inventory"]["bootstrap"]:                # C1-05: never ok without the owner's explicit first bootstrap
        if r["vacuous"]:
            print(f"{VACUOUS} (no archive authority on this runner)")
        return _bootstrap_unconfirmed(root, r["inventory"])
    for x in r["inventory"]["resolved"]:
        print(f"REPLAY: RECOVERED interrupted write of {x['archive']}: {x['resolution']} (inventory entry {x['seq']})")
    if r["inventory"]["status"] not in INVENTORY_OK:
        print(f"REPLAY: {r['inventory']['status']} (blocking): {'; '.join(r['inventory']['problems'])}")
    for x in r["missing"]:
        print(f"REPLAY: ARCHIVE_LOST (blocking): {x['root']}/{x['archive']}: {'; '.join(x['problems'])}")
    if r["key"]["status"] == KEY_LOST:
        print(f"REPLAY: KEY_LOST (blocking): {'; '.join(r['key']['problems'])}. Never UNCONFIRMED: {KEY_LOST_STEPS}")
    foreign = [x["archive"] for x in r["incomplete"] if "FOREIGN_KEY" in " ".join(x["problems"])]
    if foreign:
        print(f"REPLAY: FOREIGN_KEY (blocking): {', '.join(foreign)} sealed with a key this runner does not hold; the "
              "owner inspects them and, only for archives of a retired runner key, runs `python tools/replay_checks.py "
              "--retire-key [ARCHIVE_ROOT]` (dry run) then --yes")
    if r["vacuous"]:
        print(f"{VACUOUS}: no archived case can be a regression, so this gate cannot detect a false refusal "
              "(non-blocking)")
    cases = [x for run in r["runs"] for x in run["tests"]]
    for x in r["false_refusals"]:
        if x["classification"] == NEW_CHECK_REFUSES_BOUND_POSITIVE:
            print(f"REPLAY: {NEW_CHECK_REFUSES_BOUND_POSITIVE} (blocking): run {x['run']} {x['handle']} "
                  f"{x['obligation']} refused by {', '.join(x['refused_by']) or '(no check named)'}: fix the check, "
                  "or, only if the test is defective, the owner signs an invalidation of exactly this case "
                  "(tools/reviewer_cli.py replay-invalidation)")
    legacy = [x for x in cases if x.get("classification") == "LEGACY_UNROUTABLE"]
    if legacy:
        print(f"REPLAY: LEGACY_UNROUTABLE {len(legacy)} case(s): their archived requirement rows carry no K5 "
              "kind/statement, so the current route check cannot be replayed on them (listed, non-blocking, never a "
              "bound positive)")
    strengthened = [x for x in cases if x.get("classification") == "STRENGTHENED"]
    if strengthened:
        print(f"REPLAY: STRENGTHENED {len(strengthened)} refusal(s) of tests without verified PASS evidence by new "
              "checks (listed, non-blocking)")
    refused = sum(len(x.get("invalidations", {}).get("refused") or ()) for x in cases)
    released = sum(len(x.get("invalidations", {}).get("released") or ()) for x in cases)
    if refused or released:
        print(f"REPLAY INVALIDATIONS: {released} owner-signed release(s) applied; {refused} entry(ies) refused "
              "(unsigned, not the governance register's OWNER_APPROVER, or not bound to the case and its checks: "
              "they release nothing)")
    if r["ok"]:
        if _gate_pass(r):
            return 1
        print("REPLAY: PASS (VACUOUS)" if r["vacuous"] else "REPLAY: PASS")
        return 0
    why = []
    new = [x for x in r["false_refusals"] if x["classification"] == NEW_CHECK_REFUSES_BOUND_POSITIVE]
    if len(r["false_refusals"]) > len(new):
        why.append(f"{len(r['false_refusals']) - len(new)} regression(s)")
    if new:
        why.append(f"{len(new)} new check(s) refusing bound positive(s)")
    if r["incomplete"]:
        why.append(f"{len(r['incomplete'])} incomplete archive(s)")
    if r["key"]["status"] == KEY_LOST:
        why.append("seal key KEY_LOST")
    if r["inventory"]["status"] not in INVENTORY_OK:
        why.append(f"archive inventory {r['inventory']['status']}")
    if r["missing"]:
        why.append(f"{len(r['missing'])} committed archive(s) lost")
    if r.get("root_problems"):
        why.append("archive root ROOT_UNKNOWN")
    print("REPLAY: FAIL (" + ", ".join(why) + ")")
    return 1


if __name__ == "__main__":
    sys.exit(main())
