"""Starts tests/dev/look_pf01.py on a throwaway branch: no measurement of NFR-PF-01, no verdict."""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

out, root, base = Path(sys.argv[sys.argv.index("--out") + 1]), Path(__file__).resolve().parents[1], tempfile.mkdtemp(prefix="pf01-look-")
out.mkdir(parents=True, exist_ok=True)
print("columns: median, p95, p99, largest, in ms", flush=True)
try:
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--basetemp={base}/t", "tests/dev/look_pf01.py"], cwd=root,
                       env=dict(os.environ, PYTHONPATH=str(root)), timeout=420)
finally:
    shutil.rmtree(base, ignore_errors=True)
(out / "pf01-reference.json").write_text('{"what": "LOOK ONLY, no measurement of NFR-PF-01"}\n')
sys.exit(r.returncode)
