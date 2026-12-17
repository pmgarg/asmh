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
not match is ARCHIVE_INCOMPLETE and fails; an unsealed, foreign-key or key-less archive is replayed all UNCONFIRMED);
interrupted writes are recovered or quarantined (listed, not failing). The command always states how many cases are
bound positives (PASS authority), the only ones that can be a regression; with none it prints
"REPLAY GATE VACUOUS: 0 bound positives": the gate stays non-blocking then (exit 0 when nothing else fails) but says
loudly that it could not have detected a false refusal.

  python tools/replay_checks.py [ARCHIVE_ROOT] [--invalidations PATH]
      (defaults: ~/asmh-run-archive, evals/replay/invalidated.json)
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main(argv=None) -> int:
    from asmh.evals.run_archive import VACUOUS, public_summary, replay, write_private_report
    args = list(sys.argv[1:] if argv is None else argv)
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
    print("REPLAY: FAIL (" + ", ".join(why) + ")")
    return 1


if __name__ == "__main__":
    sys.exit(main())
