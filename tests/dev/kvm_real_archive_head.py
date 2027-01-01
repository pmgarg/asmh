"""A look beside the frozen candidate, USD 0: the archive's present end as the request the owner signs (tools/replay_checks.py --checkpoint-request), also
when the replay gate itself passes (the workflow prints the request only when that gate refused). No trial, no model, nothing is changed."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_the_archives_present_end(capfd):
    r = subprocess.run([sys.executable, "-B", "tools/replay_checks.py", "--checkpoint-request", str(Path.home() / "asmh-run-archive")],
                       cwd=ROOT, capture_output=True, text=True, timeout=300, check=False)
    with capfd.disabled():
        print("ARCHIVE HEAD BEGIN\n" + r.stdout + "\nARCHIVE HEAD END " + r.stderr[-500:], flush=True)
    assert r.returncode == 0
