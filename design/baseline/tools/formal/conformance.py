"""Model-to-kernel conformance map (J08, FR-VR-30): each seeded fault in check.py must be reproduced by at least one kernel regression
test that REJECTS it. This script reads the simulation report of the exact build (13-simulation-report.json) and checks that every mapped
test exists and passed. Faults with no kernel counterpart are listed as GAPS, not hidden: they are model-only results.
Run: python3 tools/formal/conformance.py 13-simulation-report.json [--json out.json]"""
import json, sys

MAP = {
 ("M1", "no_expiry"): ["AU7-H09n", "AU7-H09n2", "AU7-H09n3", "AU7-H09n4"],
 ("M1", "stale_token"): ["RV7-H09-e", "RV10-H09-b", "RV8-H09-c"],
 ("M1", "renew_after_expiry"): ["RV7-H09-a", "RV7-H09-b", "RV10-H09-a"],
 ("M2", "stale_approval"): ["STR-09-d", "RX4-12c", "CX-3", "RV10-H11-a"],
 ("M2", "any_pass"): ["RV7-H01-b", "RX3-09", "RX4-09"],
 ("M2", "missing_obligation"): ["RV7-H08-b", "RV8-H01-d", "RV9-H08-a2"],
 ("M3", "branch_only"): ["FA-J03-a", "FA-J03-b", "FA-J03-e"],
 ("M3", "no_recheck"): ["FA-J03-c", "FA-J03-d", "RV7-H08-c", "RV7-H08-d"],
 ("M4", "blind_retry"): ["RX3-02", "RX2-A2", "RX4-02"],
 ("M4", "no_persist"): ["AU7-H08n3", "RX3-02"],
 ("M5", "irrelevant_counts"): ["FA-J05-a", "FA-J05-b", "FA-J05-c", "FA-J05-d"],
 ("M5", "waive_non_waivable"): [],      # GAP: the kernel tests unauthorised waivers (RV8-H07-a, RV9-H07-a, STR-09-a) but has no non-waivable unknown class
 ("M6", "cross_project"): [],           # GAP: the kernel models one project per run; cross-project isolation is not executable in it
 ("M6", "drop_mandatory"): [],          # GAP: harness evolution (C17/C18 promotion of variants) is not in the reference kernel
}
GAP_NOTE = {("M5", "waive_non_waivable"): "related kernel tests cover unauthorised waivers only: RV8-H07-a, RV9-H07-a, STR-09-a",
            ("M6", "cross_project"): "reference kernel is single-project; obligation stays with S0.5.3 and phase 1 isolation tests",
            ("M6", "drop_mandatory"): "harness evolution is not modelled in the reference kernel; obligation stays with phase 7/8 stories"}


def walk(o):
    if isinstance(o, dict):
        if "id" in o and any(k in o for k in ("case", "title", "name")): yield o
        for v in o.values(): yield from walk(v)
    elif isinstance(o, list):
        for v in o: yield from walk(v)


def check(report):
    R = report if isinstance(report, dict) else json.load(open(report)); idx = {}
    for c in walk(R): idx.setdefault(c["id"], c)
    if "final_audit_cases" in R:
        for c in R["final_audit_cases"]: idx.setdefault(c["id"], c)
    rows = []
    for (m, b), ids in MAP.items():
        found = [{"id": i, "present": i in idx, "pass": bool(idx.get(i, {}).get("pass", idx.get(i, {}).get("closed", False)))} for i in ids]
        st = "GAP" if not ids else ("MAPPED" if all(f["present"] and f["pass"] for f in found) else "BROKEN")
        rows.append({"model": m, "fault": b, "status": st, "tests": found, "note": GAP_NOTE.get((m, b), "")})
    return rows


if __name__ == "__main__":
    rows = check(sys.argv[1])
    for r in rows: print(f"{r['model']} {r['fault']:20} {r['status']:10} {' '.join(t['id'] + ('' if t['present'] and t['pass'] else '(!)') for t in r['tests'])} {r['note']}")
    if "--json" in sys.argv: json.dump(rows, open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=1)
    sys.exit(1 if any(r["status"] == "BROKEN" for r in rows) else 0)
