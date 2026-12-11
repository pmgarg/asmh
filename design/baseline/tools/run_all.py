"""Build runner for the assurance runs on the exact deliverable (draft.5). Writes logs/*.log and logs/runs.json (read by make_manifest.py).
Schemas, OpenAPI and formal models run first; then the simulation and the validator run CONCURRENTLY (the validator does not read the
simulation report: its CHK-17 to CHK-19 run their own suites), and conformance runs after the simulation. The validator spreads its checks
and negative tests over ASMH_WORKERS processes (default: CPU count minus one while the simulation runs).
Usage: python3 tools/run_all.py [step ...]"""
import subprocess, json, time, os, sys, datetime, threading
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); LOG = f"{ROOT}/logs"; runs_p = f"{LOG}/runs.json"
os.makedirs(LOG, exist_ok=True)
STEPS = {"schemas": ("python3 tools/gen_schemas.py 05-contracts/schemas", "gen_schemas.log"),
         "openapi": ("python3 tools/gen_openapi.py 05-contracts", "gen_openapi.log"),
         "formal models": ("python3 tools/formal/check.py --json logs/formal.json", "formal.log"),
         "simulation": ("python3 tools/run_simulation.py", "simulation.log"),
         "conformance": ("python3 tools/formal/conformance.py 13-simulation-report.json --json logs/conformance.json", "conformance.log"),
         "validator": ("python3 tools/validate_contracts.py --json 12-validation-report.json --md 12-validation-report.md", "validator.log")}
only = sys.argv[1:]
runs = json.load(open(runs_p)) if os.path.exists(runs_p) and only else []
lock = threading.Lock()


def step(name, env=None):
    if only and name not in only: return
    cmd, log = STEPS[name]; t = time.time(); st = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    with open(f"{LOG}/{log}", "w") as f:
        p = subprocess.run(cmd, shell=True, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT, env=dict(os.environ, PYTHONUNBUFFERED="1", **(env or {})))
    lines = [l for l in open(f"{LOG}/{log}").read().strip().split("\n") if l.strip()]
    with lock:
        global runs
        runs = [r for r in runs if r["step"] != name] + [{"step": name, "command": cmd, "started": st, "seconds": round(time.time() - t), "exit": p.returncode,
                                                          "summary": lines[-1] if lines else "", "log": f"logs/{log}"}]
        json.dump(runs, open(runs_p, "w"), indent=1)
    print(name, p.returncode, flush=True)


for n in ("schemas", "openapi", "formal models"): step(n)
w = str(max(1, (os.cpu_count() or 2) - 1))
tv = threading.Thread(target=step, args=("validator", {"ASMH_WORKERS": os.environ.get("ASMH_WORKERS", w)}))
tv.start(); step("simulation"); step("conformance"); tv.join()
print("RUNALL DONE", flush=True)
