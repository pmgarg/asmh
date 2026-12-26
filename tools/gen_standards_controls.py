#!/usr/bin/env python3
"""S0.5.1 (FR-AD-04), S0.5.4 (FR-AD-06): derive standards control records from the frozen baseline document 16
(matrices A and B) into asmh/gates/contracts/standards-controls.json. The baseline is the single source; --check
fails if the stored file differs. No clause numbers: the licensed normative texts were not read (risk R08)."""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "design/baseline/16-standards-applicability.md"
OUT = ROOT / "asmh/gates/contracts/standards-controls.json"
COLS = ["standard_edition", "practice", "applicability", "owner", "enforcement_point", "evidence", "acceptance_test",
        "status", "exception_class_text"]
CLASS = {"NON-WAIVABLE": "NON_WAIVABLE", "WAIVABLE (scoped, expiring)": "WAIVABLE",
         "LEGAL (authority-permitted only)": "LEGAL", "LEGAL where an authority applies, else WAIVABLE": "LEGAL_ELSE_WAIVABLE"}


def rows(text, heading):
    sec = text.split(heading, 1)[1].split("\n## ", 1)[0]
    out = []
    for line in sec.splitlines():
        if line.startswith("| ") and not line.startswith("| Standard") and not line.startswith("|---"):
            cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
            if len(cells) != len(COLS):
                raise SystemExit(f"unexpected row shape: {line[:80]}")
            out.append(dict(zip(COLS, cells)))
    return out


def applicability(a):
    m = re.match(r"^(M|C|N)\b", a)
    if not m:
        raise SystemExit(f"applicability not M/C/N: {a}")
    return m.group(1)


def build():
    text = SRC.read_text(encoding="utf-8")
    recs = []
    for system, heading, prefix in (("PLATFORM", "## 1. Matrix A", "A"), ("PRODUCT", "## 2. Matrix B", "B")):
        for i, r in enumerate(rows(text, heading), 1):
            cls = CLASS.get(r.pop("exception_class_text"))
            if cls is None:
                raise SystemExit(f"unknown exception class in {prefix}-{i:02d}")
            recs.append({"id": f"{prefix}-{i:02d}", "system": system, **r,
                         "applicability_class": applicability(r["applicability"]), "exception_class": cls,
                         "clause": None, "compliance_claim": "NONE"})
    return {"source": "design/baseline/16-standards-applicability.md",
            "source_sha256": hashlib.sha256(SRC.read_bytes()).hexdigest(),
            "note": "scope-level records; clause level needs the licensed texts (R08); no compliance claim",
            "records": recs}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description='Write (or --check) the standards control records')
    ap.add_argument("--check", action="store_true", help="change nothing; fail if the stored output differs")
    check = ap.parse_args().check                          # P0EV-10: an unknown argument is refused, never a rewrite
    text = json.dumps(build(), indent=1, ensure_ascii=False) + "\n"
    if check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            sys.exit("standards-controls.json is out of date: run tools/gen_standards_controls.py")
        print("standards controls in sync")
    else:
        OUT.write_text(text, encoding="utf-8")
        print(f"wrote {len(json.loads(text)['records'])} control records")
