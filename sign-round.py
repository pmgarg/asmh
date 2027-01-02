"""Runs tools/owner_round.py of the signing version. A QA manifest that is signed with it also holds the three start commands of
package-start-checks.py (the frozen version's tests/dev/package_start_checks.py, byte for byte): the installed service, server.py alone, and the
standard library alone. usage: in the folder of the signing version: python3 sign-round.py <arguments of owner_round.py>"""
import importlib.util
import json
import runpy
import sys
from pathlib import Path

sys.path.insert(0, str(Path.cwd()))
spec = importlib.util.spec_from_file_location("package_start_checks", Path(__file__).resolve().with_name("package-start-checks.py"))
starts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(starts)
from asmh.evals import qa_review  # noqa: E402

starts.extend(qa_review)
sys.argv = ["tools/owner_round.py", *sys.argv[1:]]
code = 0
try:
    runpy.run_path("tools/owner_round.py", run_name="__main__")
except SystemExit as done:
    code = done.code
out = Path(sys.argv[sys.argv.index("--out") + 1]) if "--out" in sys.argv else None
if out is not None and out.is_file():                         # what was signed is read again: all three commands must be in it
    for name, one in json.loads(out.read_text())["answers"].items():
        if name.startswith("qa-manifest/"):
            lost = starts.missing(one.get("manifest") or {})
            if lost:
                out.unlink()
                sys.exit(f"STOP: the signed QA manifest does not hold {', '.join(lost)}. Nothing is sent. Tell me")
            print("The signed QA manifest holds the three start commands: " + ", ".join(n for n, _how in starts.COMMANDS), flush=True)
sys.exit(code)
