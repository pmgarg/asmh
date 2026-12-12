#!/usr/bin/env python3
"""S0.5.3 (FR-VR-30): run TLC on the independent TLA+ models in asmh/verify/formal.

For every model: the correct configuration (Fault = "none") must satisfy every invariant, and every injected fault must
make TLC report an invariant violation (the model checker finds it). Writes a JSON report with state counts and the
violated invariant per fault.

  run_formal.py --jar tla2tools.jar [--json out.json]
The jar is verified against TLA2TOOLS_SHA256 (TLA+ tools v1.7.4 stable release; v1.8.0 is a rolling nightly whose jar changes) before use.
"""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORMAL = ROOT / "asmh/verify/formal"
TLA2TOOLS_URL = "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
TLA2TOOLS_SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"

MODELS = {
    "Lease": {"constants": "Workers = {w1, w2}\nTTL = 2\nMaxClock = 4\nMaxToken = 3\nMaxSends = 3",
              "invariants": ["NoEffectAfterAuthorityEnds", "TokensNeverGoBack"],
              "faults": ["check_at_send", "no_expiry", "renew_after_expiry"]},
    "Approval": {"constants": "People = {p1, p2}\nAuthor = p1\nMaxVersion = 3",
                 "invariants": ["ShippedContentIndependentlyApproved"],
                 "faults": ["id_binding", "self_approval", "no_recheck", "ignore_revocation"]},
    "Merge": {"constants": "Cands = {c1, c2}\nMaxHead = 3",
              "invariants": ["OnlyTestedTreesMerged"], "faults": ["branch_only", "no_recheck"]},
    "Intent": {"constants": "MaxCrashes = 2", "invariants": ["AtMostOnce", "NoEffectWithoutIntent"],
               "faults": ["blind_retry", "no_persist"]},
    "Release": {"constants": "Releases = {r1, r2}", "invariants": ["NeverServeUnverifiedOrFlagged"],
                "faults": ["no_recheck", "unverified", "rollback_unchecked"]},
}


def tlc(jar, model, fault, work):
    m = MODELS[model]
    cfg = work / f"{model}_{fault}.cfg"
    cfg.write_text(f"CONSTANTS\n{m['constants']}\nFault = \"{fault}\"\nSPECIFICATION Spec\n"
                   + "".join(f"INVARIANT {i}\n" for i in m["invariants"]))
    r = subprocess.run(["java", "-XX:+UseParallelGC", "-cp", str(jar), "tlc2.TLC", "-deadlock", "-workers", "1",
                        "-metadir", str(work / f"states_{model}_{fault}"), "-config", cfg.name, model],
                       cwd=work, capture_output=True, text=True, timeout=600)
    out = r.stdout + r.stderr
    viol = re.search(r"Invariant (\w+) is violated", out)
    states = re.search(r"(\d+) distinct states found", out)
    ok = "Model checking completed. No error has been found." in out
    if not ok and not viol:
        raise SystemExit(f"TLC failed on {model}/{fault}:\n{out[-2000:]}")
    return {"model": model, "fault": fault, "no_error": ok, "violated": viol.group(1) if viol else None,
            "distinct_states": int(states.group(1)) if states else None,
            "trace_tail": [l for l in out.splitlines() if l.startswith(("/\\", "State "))][-12:] if viol else []}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jar", required=True)
    ap.add_argument("--json")
    a = ap.parse_args()
    jar = Path(a.jar).resolve()
    if hashlib.sha256(jar.read_bytes()).hexdigest() != TLA2TOOLS_SHA256:
        sys.exit("tla2tools.jar digest mismatch")
    results, problems = [], []
    with tempfile.TemporaryDirectory(prefix="asmh-tlc-") as tmp:
        work = Path(tmp)
        for f in FORMAL.glob("*.tla"):
            shutil.copy(f, work / f.name)
        for model, m in MODELS.items():
            base = tlc(jar, model, "none", work)
            results.append(base)
            if not base["no_error"]:
                problems.append(f"{model}: correct model violates {base['violated']}")
            for fault in m["faults"]:
                r = tlc(jar, model, fault, work)
                results.append(r)
                if r["no_error"]:
                    problems.append(f"{model}: injected fault {fault} NOT found by the model checker")
        # R05: the baseline's own TLA+ models (draft.5, never run with TLC before) with their own configurations
        bdir = ROOT / "design/baseline/tools/formal"
        for name in ("Fencing", "Intent"):
            sub = work / f"baseline_{name}"
            sub.mkdir()
            for ext in (".tla", ".cfg"):
                shutil.copy(bdir / (name + ext), sub / (name + ext))
            r = subprocess.run(["java", "-cp", str(jar), "tlc2.TLC", "-deadlock", "-workers", "1", name], cwd=sub,
                               capture_output=True, text=True, timeout=600)
            ok = "Model checking completed. No error has been found." in r.stdout
            st = re.search(r"(\d+) distinct states found", r.stdout)
            results.append({"model": f"baseline/{name}", "fault": "none", "no_error": ok, "violated": None,
                            "distinct_states": int(st.group(1)) if st else None, "trace_tail": []})
            if not ok:
                problems.append(f"baseline model {name} fails under TLC")
    for r in results:
        print(f"{r['model']:16} {r['fault']:20} {'holds' if r['no_error'] else 'VIOLATES ' + r['violated']:45} "
              f"{r['distinct_states']} states")
    if a.json:
        Path(a.json).write_text(json.dumps({"tla2tools_sha256": TLA2TOOLS_SHA256, "results": results}, indent=1) + "\n")
    if problems:
        sys.exit("\n".join(problems))


if __name__ == "__main__":
    main()
