"""Which legs of the phase 2 KVM job really ran, from their own test reports (kvm-phase2.yml).

    python -I -B tools/kvm_phase2_legs.py write RESULTS_DIR --requested all|product   writes RESULTS_DIR/legs.json; ends 1 unless
                                                                                      every requested leg passed
    python -I -B tools/kvm_phase2_legs.py check RESULTS_DIR                           for who uses a downloaded artifact as evidence:
                                                                                      ends 1 unless EVERY leg ran and passed
A leg is its junit report. No report, a report of no test, a failed test or a skipped one is not a pass: a green job that was asked for
the product legs only can never stand for the others."""
from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

LEGS = {                                            # leg (its report is LEG.xml) -> whether "legs=product" asks for it
    "product-vm": True,
    "product-tests-in-vm": True,
    "arm-session": False,
    "research-experiment": False,
    "repo-discovery": False,
    "cxx-discovery": False,
    "slice2-dry-run": False,
}


def leg(results: Path, name: str) -> dict:
    """What the report of one leg says."""
    try:
        cases = ET.parse(results / f"{name}.xml").getroot().findall(".//testcase")
    except FileNotFoundError:
        return {"ran": False, "passed": False, "why": "no report: the leg did not run"}
    except ET.ParseError as e:
        return {"ran": True, "passed": False, "why": f"unreadable report: {e}"}
    names = {k: sorted(c.get("name", "?") for c in cases if any(c.find(t) is not None for t in tags))
             for k, tags in (("failed", ("failure", "error")), ("skipped", ("skipped",)))}
    why = "no test ran" if not cases else "; ".join(f"{k}: {', '.join(v)}" for k, v in names.items() if v)
    return {"ran": True, "passed": not why, "tests": len(cases), **names, **({"why": why} if why else {})}


def legs(results: Path) -> dict[str, dict]:
    return {name: leg(results, name) for name in LEGS}


def problems(rows: dict[str, dict], requested: str) -> list[str]:
    """Why these legs do not answer the request; ``all``: every leg."""
    return [f"{name}: {row['why']}" for name, row in rows.items() if not row["passed"] and (requested == "all" or LEGS[name])]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    sub = p.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("write", allow_abbrev=False)
    w.add_argument("results", type=Path)
    w.add_argument("--requested", choices=("all", "product"), required=True)
    c = sub.add_parser("check", allow_abbrev=False)
    c.add_argument("results", type=Path)
    a = p.parse_args(argv)
    if not a.results.is_dir():
        p.error(f"no such folder: {a.results}")
    rows, requested = legs(a.results), a.requested if a.cmd == "write" else "all"
    if a.cmd == "write":
        doc = {"schema": "asmh-kvm-phase2-legs/1", "requested": requested, "complete": not problems(rows, "all"), "legs": rows}
        (a.results / "legs.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    for name, row in rows.items():
        print(f"{name}: {'passed' if row['passed'] else 'NOT PASSED'} ({row.get('tests', 0)} tests){'; ' + row['why'] if row.get('why') else ''}")
    bad = problems(rows, requested)
    print(f"{'all legs' if requested == 'all' else 'the product legs only'}: {'passed' if not bad else 'NOT PASSED'}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
