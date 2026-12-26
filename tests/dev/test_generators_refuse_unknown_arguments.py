"""P0EV-10: a tool that writes files refuses an argument it does not know (`--help` or a typing error started a rebuild)."""
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
TOOLS = ("build_eval_registry", "gen_exit_templates", "gen_policy_data", "gen_standards_controls", "make_profile_bundle")


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("arg,code", [("--chek", 2), ("--help", 0)])
def test_nothing_is_built_or_written(tool, arg, code):
    r = subprocess.run([sys.executable, "-B", str(ROOT / "tools" / f"{tool}.py"), arg], cwd=ROOT, capture_output=True,
                       text=True, timeout=60)
    assert r.returncode == code and "usage:" in (r.stderr if code else r.stdout)


def test_no_tool_looks_for_an_option_by_searching_the_arguments():
    assert [p.name for p in sorted((ROOT / "tools").glob("*.py")) if '"--check" in sys.argv' in p.read_text()] == []
