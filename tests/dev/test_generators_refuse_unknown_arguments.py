"""P0EV-10: a tool that writes files refuses an argument it does not know (`--help` or a typing error started a rebuild)."""
import pathlib
import re
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
TOOLS = ("build_eval_registry", "gen_exit_templates", "gen_policy_data", "gen_standards_controls", "make_profile_bundle",
         "gen_k2_tables", "gen_models", "gen_k5_examples", "fetch_policy_tools")                                    # V-IA-03
# tools of positional arguments only, which refuse a call without them; and tools that write nothing
POSITIONAL = {"asmh_ref_cr0009", "asmh_ref_cr0011", "check_protected_paths", "gen_phase_plan", "reconcile_inventory", "verify_baseline"}


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("arg,code", [("--chek", 2), ("--help", 0)])
def test_nothing_is_built_or_written(tool, arg, code):
    r = subprocess.run([sys.executable, "-B", str(ROOT / "tools" / f"{tool}.py"), arg], cwd=ROOT, capture_output=True,
                       text=True, timeout=60)
    assert r.returncode == code and "usage:" in (r.stderr if code else r.stdout)


def test_no_tool_looks_for_an_option_by_searching_the_arguments_or_ignores_them():
    searched = re.compile(r'"--[a-z-]+" in (sys\.argv|argv)')
    assert [p.name for p in sorted((ROOT / "tools").glob("*.py")) if searched.search(p.read_text())] == []
    assert [p.stem for p in sorted((ROOT / "tools").glob("gen_*.py")) if "argparse" not in p.read_text()] == ["gen_phase_plan"]
