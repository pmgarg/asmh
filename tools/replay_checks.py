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

  python tools/replay_checks.py [ARCHIVE_ROOT] [--invalidations PATH]
      (defaults: ~/asmh-run-archive, evals/replay/invalidated.json)
"""
import json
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


def main(argv=None) -> int:
    from asmh.evals.run_archive import KEY_LOST, VACUOUS, public_summary, replay, write_private_report
    args = list(sys.argv[1:] if argv is None else argv)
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
    root = Path(args[0]) if args else Path.home() / "asmh-run-archive"
    if not root.is_dir():
        print(f"REPLAY: NO_ARCHIVE: no run archive at {root.name} yet (nothing to replay)")
        print(f"{VACUOUS} (no archive)")
        return 0
    r = replay(root, invalidations=inv)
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
    if r["ok"]:
        print("REPLAY: PASS (VACUOUS)" if r["vacuous"] else "REPLAY: PASS")
        return 0
    why = []
    if r["false_refusals"]:
        why.append(f"{len(r['false_refusals'])} regression(s)")
    if r["incomplete"]:
        why.append(f"{len(r['incomplete'])} incomplete archive(s)")
    if r["key"]["status"] == KEY_LOST:
        why.append("seal key KEY_LOST")
    print("REPLAY: FAIL (" + ", ".join(why) + ")")
    return 1


if __name__ == "__main__":
    sys.exit(main())
