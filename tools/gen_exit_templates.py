"""Generate phase exit-report templates (S0.3.6) from the baseline inventory: governance/exit-reports/templates/.
Mandatory items = MC requirements of the phase; functional items = Must requirements of the phase that are not MC.
Usage: gen_exit_templates.py [--check]"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.evals.api import check_exit_report, template  # noqa: E402

OUT = ROOT / "governance/exit-reports/templates"


def build() -> dict[str, str]:
    inv = json.loads((ROOT / "implementation/baseline-inventory.json").read_text())
    out = {}
    for pe in inv["phase_exit_checks"]:
        ph = int(pe["phase"])
        reqs = [r for r in inv["requirements"] if int(r["phase"]) == ph]
        mand = sorted(r["req_id"] for r in reqs if r["mc"] == "Yes")
        func = sorted(r["req_id"] for r in reqs if r["mc"] != "Yes" and r["priority"] == "Must")
        t = template(ph, pe["name"], inv["baseline"]["version"], pe, mand, func)
        check_exit_report(t)
        out[f"phase-{ph}.json"] = json.dumps(t, indent=1, ensure_ascii=False) + "\n"
    return out


if __name__ == "__main__":
    files = build()
    if "--check" in sys.argv:
        bad = [n for n, t in files.items() if not (OUT / n).exists() or (OUT / n).read_text() != t]
        sys.exit(f"exit templates out of date: {bad}" if bad else 0)
    OUT.mkdir(parents=True, exist_ok=True)
    for n, t in files.items():
        (OUT / n).write_text(t)
    print(f"wrote {len(files)} templates")
