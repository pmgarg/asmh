"""Replay the CURRENT deterministic checks over every archived real-model run, at no model cost (owner 2026-12-17:
validate the checks on real agent output before spending credit). The real-model workflow runs this before the paid
trial and stops when a check refuses a test that passed independent verification in its run (a probable false
refusal, run 44's class). Prints handles, obligations and reasons only: never a test body.

  python tools/replay_checks.py [ARCHIVE_ROOT]      (default ~/asmh-run-archive)
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main(argv=None) -> int:
    from asmh.evals.run_archive import replay
    args = list(sys.argv[1:] if argv is None else argv)
    root = Path(args[0]) if args else Path.home() / "asmh-run-archive"
    if not root.is_dir():
        print(f"REPLAY: no run archive at {root.name} yet (nothing to replay)")
        return 0
    r = replay(root)
    keep = ("run", "handle", "obligation", "criterion", "then", "now", "verified_obligation", "why")
    print(json.dumps({"archives": r["archives"], "tests": r["tests"], "ok": r["ok"],
                      "false_refusals": [{k: x[k] for k in keep} for x in r["false_refusals"]],
                      "other_refusals": [{k: x[k] for k in keep} for x in r["refusals"] if x not in r["false_refusals"]]},
                     indent=1))
    print("REPLAY: " + ("PASS" if r["ok"] else f"FAIL ({len(r['false_refusals'])} probable false refusals)"))
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
