"""Phase obligations and exit-report templates (S0.3.6; IR02).

Derives, from the frozen baseline inventory (implementation/baseline-inventory.json, protected), the expected
obligation set of every phase: mandatory items = the phase's MC requirements, functional items = its Must non-MC
requirements. Writes asmh/evals/contracts/phase-obligations.json (with the inventory digest) and the templates in
governance/exit-reports/templates/. Approved changes and applicability decisions are applied at check time from
asmh/evals/contracts/obligation-decisions.json.
Usage: gen_exit_templates.py [--check]"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
INV = ROOT / "implementation/baseline-inventory.json"
OBL = ROOT / "asmh/evals/contracts/phase-obligations.json"
OUT = ROOT / "governance/exit-reports/templates"


def obligations() -> str:
    raw = INV.read_bytes()
    inv = json.loads(raw)
    phases = {}
    for pe in inv["phase_exit_checks"]:
        ph = int(pe["phase"])
        reqs = [r for r in inv["requirements"] if int(r["phase"]) == ph]
        phases[str(ph)] = {
            "name": pe["name"],
            "criteria": {k: pe[k] for k in ("mandatory_acceptance", "functional_acceptance", "optimisation_target")},
            "mandatory": sorted(r["req_id"] for r in reqs if r["mc"] == "Yes"),
            "functional": sorted(r["req_id"] for r in reqs if r["mc"] != "Yes" and r["priority"] == "Must")}
    doc = {"source": "implementation/baseline-inventory.json", "inventory_sha256": hashlib.sha256(raw).hexdigest(),
           "baseline_version": inv["baseline"]["version"], "phases": phases}
    return json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + "\n"


def templates() -> dict[str, str]:
    from asmh.evals.exit_report import template
    return {f"phase-{ph}.json": json.dumps(template(ph), indent=1, ensure_ascii=False) + "\n" for ph in range(9)}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description='Write (or --check) the phase obligations and exit templates')
    ap.add_argument("--check", action="store_true", help="change nothing; fail if the stored output differs")
    check = ap.parse_args().check                          # P0EV-10: an unknown argument is refused, never a rewrite
    obl = obligations()
    if check:
        bad = [] if OBL.exists() and OBL.read_text() == obl else [str(OBL)]
        if not bad:
            bad = [n for n, t in templates().items() if not (OUT / n).exists() or (OUT / n).read_text() != t]
        sys.exit(f"phase obligations or exit templates out of date: {bad}" if bad else 0)
    OBL.write_text(obl)
    OUT.mkdir(parents=True, exist_ok=True)
    for n, t in templates().items():
        (OUT / n).write_text(t)
    print("wrote phase obligations and 9 templates")
