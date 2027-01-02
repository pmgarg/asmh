"""Runs tools/owner_round.py of the signing version. A QA manifest that is signed with it also holds the three start commands of
package-start-checks.py (the frozen version's tests/dev/package_start_checks.py, byte for byte): the installed service, server.py alone, and the
standard library alone. usage: in the folder of the signing version: python3 sign-round.py <arguments of owner_round.py>"""
import importlib.util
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
runpy.run_path("tools/owner_round.py", run_name="__main__")
