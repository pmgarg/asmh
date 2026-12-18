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
"""
import json
import os
import sys
from pathlib import Path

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


def _retire_key(root: Path, yes: bool) -> int:
    """The owner's retirement of archives this runner cannot verify (names, claimed key ids and digests only)."""
    from asmh.evals.run_archive import SealKeyError, retire_key
    if not root.is_dir():
        print(f"RETIRE: NO_ARCHIVE: no run archive at {root.name}")
        return 2
    try:
        r = retire_key(root, write=yes)
    except SealKeyError as e:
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
    return 0


def _record_inventory(root: Path, yes: bool) -> int:
    """The owner's baseline of a runner's archive inventory (names and digests only)."""
    from asmh.evals.run_archive import InventoryError, record_inventory
    try:
        r = record_inventory(root, write=yes)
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
    print(f"INVENTORY: RECORDED {n} sealed archive(s) as the baseline (traceable, owner)" if yes
          else f"INVENTORY: DRY RUN: {n} sealed archive(s) would be recorded; inspect them, then run again with --yes")
    return 0


def _retire_archive(root: Path, run: str, yes: bool, reason: str) -> int:
    """The owner's retirement of one committed archive (name, digest, inventory entry only)."""
    from asmh.evals.run_archive import InventoryError, retire_archive
    try:
        r = retire_archive(root, run, reason=reason, write=yes)
    except (InventoryError, ValueError) as e:
        print(f"RETIRE-ARCHIVE: REFUSED: {e}")
        return 2
    state = "present" if r["present"] else "MISSING"
    print(f"RETIRE-ARCHIVE: {r['archive']} {r['digest']} committed at inventory entry {r['seq']} ({state}"
          + (", digest matches" if r["matches"] else ", digest differs" if r["present"] else "") + ")")
    print(f"RETIRE-ARCHIVE: RETIRED at inventory entry {r['inventory_seq']}; moved to {r['moved_to'] or 'nothing'}"
          if yes else "RETIRE-ARCHIVE: DRY RUN: run again with --yes to retire it (recorded, never authority again)")
    return 0


def _first_bootstrap(root: Path) -> int | None:
    """C1-05: the owner's explicit first bootstrap; None when recorded (the replay follows), 2 when refused."""
    from asmh.evals.run_archive import InventoryError, SealKeyError, first_bootstrap
    try:
        r = first_bootstrap(root)
    except (InventoryError, SealKeyError) as e:
        print(f"REPLAY: FIRST_BOOTSTRAP REFUSED: {e}")
        return 2
    print(f"REPLAY: FIRST_BOOTSTRAP recorded by the owner's explicit step (--first-bootstrap): inventory genesis entry "
          f"{r['head']['seq']} head {str(r['head']['hash'])[:23]}; {len(r['legacy'])} unsealed pre-seal archive(s) "
          "recorded as legacy (UNCONFIRMED, never PASS)")
    return None


def _bootstrap_unconfirmed(root: Path, inv: dict) -> int:
    print(f"REPLAY: {BOOTSTRAP_UNCONFIRMED_LINE} (blocking): " + "; ".join(inv["problems"]))
    print(f"REPLAY: FAIL (archive inventory {BOOTSTRAP_UNCONFIRMED_LINE}: a first bootstrap is never inferred from "
          f"absence; nothing was written at {root.name})")
    return 1


BOOTSTRAP_UNCONFIRMED_LINE = "BOOTSTRAP_UNCONFIRMED"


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
    owners = [e for e in reg.entries if e.get("role") == OWNER_APPROVER and e.get("status") == "ACTIVE"]
    if not owners:
        print("REPLAY: the governance reviewer register holds no ACTIVE OWNER_APPROVER key: no owner invalidation can "
              "release a blocking case (fail closed)")
    return ReviewerTrust(reg)


def _gate_pass(r: dict) -> int:
    """FEVALS-05: record the passing replay for the paid steps of this dispatch (0), or refuse (1)."""
    from asmh.evals.replay_gate import ReplayGateError, checkout_commit, record_gate_pass
    try:
        rec = record_gate_pass(r, commit=checkout_commit(ROOT))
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


def _main(argv=None) -> int:
    from asmh.evals.run_archive import (INVENTORY_OK, KEY_LOST, NEW_CHECK_REFUSES_BOUND_POSITIVE, VACUOUS,
                                        public_summary, replay, write_private_report)
    args = list(sys.argv[1:] if argv is None else argv)
    if "--record-inventory" in args:
        args.remove("--record-inventory")
        yes = "--yes" in args
        if yes:
            args.remove("--yes")
        return _record_inventory(Path(args[0]) if args else Path.home() / "asmh-run-archive", yes)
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
        return _retire_archive(Path(args[0]) if args else Path.home() / "asmh-run-archive", run, yes, reason)
    if "--record-legacy" in args:
        args.remove("--record-legacy")
        yes = "--yes" in args
        if yes:
            args.remove("--yes")
        return _record_legacy(Path(args[0]) if args else Path.home() / "asmh-run-archive", yes)
    if "--retire-key" in args:
        args.remove("--retire-key")
        yes = "--yes" in args
        if yes:
            args.remove("--yes")
        return _retire_key(Path(args[0]) if args else Path.home() / "asmh-run-archive", yes)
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
    if bootstrap:
        refused = _first_bootstrap(root)          # C1-05: the owner's explicit act, then the ordinary replay
        if refused is not None:
            return refused
    if not root.is_dir():
        # CP21-03: a missing root is a first bootstrap only while nothing says this runner committed archives there
        # (or anywhere else it keeps archives): the same replay, over an empty root, decides it. C1-05: and even then
        # only through the owner's explicit --first-bootstrap (BOOTSTRAP_UNCONFIRMED otherwise)
        r = replay(root, invalidations=inv, trust=trust)
        if r["inventory"]["bootstrap"]:
            return _bootstrap_unconfirmed(root, r["inventory"])
        if not r["ok"]:
            st = r["inventory"]
            print(f"REPLAY: ROOT_LOST: no run archive at {root.name}, but the archive inventory is {st['status']}"
                  + "".join(f"; {p}" for p in st["problems"])
                  + "".join(f"; {x['root']}/{x['archive']}: {' '.join(x['problems'])}" for x in r["missing"])
                  + " (prior archive authority is never read as a first bootstrap)")
            print("REPLAY: FAIL (archive root lost)")
            return 1
        print(f"REPLAY: NO_ARCHIVE: no run archive at {root.name} yet (nothing to replay; inventory "
              f"{r['inventory']['status']})")
        print(f"{VACUOUS} (no archive)")
        return _gate_pass(r)
    r = replay(root, invalidations=inv, trust=trust)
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
    print("REPLAY: FAIL (" + ", ".join(why) + ")")
    return 1


if __name__ == "__main__":
    sys.exit(main())
