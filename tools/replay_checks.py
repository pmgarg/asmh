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

  python tools/replay_checks.py [ARCHIVE_ROOT] [--invalidations PATH]
      (defaults: ~/asmh-run-archive, evals/replay/invalidated.json)
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main(argv=None) -> int:
    from asmh.evals.run_archive import public_summary, replay, write_private_report
    args = list(sys.argv[1:] if argv is None else argv)
    inv = ROOT / "evals" / "replay" / "invalidated.json"
    if "--invalidations" in args:
        i = args.index("--invalidations")
        inv = Path(args[i + 1])
        del args[i:i + 2]
    root = Path(args[0]) if args else Path.home() / "asmh-run-archive"
    if not root.is_dir():
        print(f"REPLAY: NO_ARCHIVE: no run archive at {root.name} yet (nothing to replay)")
        return 0
    r = replay(root, invalidations=inv)
    write_private_report(root, r)
    print(json.dumps(public_summary(r), indent=1))
    if r["ok"]:
        print("REPLAY: PASS")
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
