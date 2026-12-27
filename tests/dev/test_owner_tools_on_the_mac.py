"""The owner signs on a computer of their own with its plain ``python3`` and the packages that signed there on 26 December 2026. A tool that
imports one more package (the source parsers, through asmh.repo.api) ends with ModuleNotFoundError in the middle of a paid run, where a
signature is waited for. So each signing tool is started here with every other package missing. What a signature itself loads:
tests/dev/test_p2_attended_round.py signs every kind of round with the source parsers refused."""
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ON_THE_MAC = {"attr", "attrs", "cryptography", "jsonschema", "jsonschema_specifications", "referencing", "rfc3339_validator", "rfc3986_validator", "rfc8785",
              "rpds", "six", "typing_extensions", "yaml"}
STARTER = """
import importlib.machinery, runpy, sys
have, tool, *args = sys.argv[1:]
class Missing:
    def find_spec(self, name, path=None, target=None):
        if path is None and name not in have.split(",") and not name.startswith("_"):
            spec = importlib.machinery.PathFinder.find_spec(name)
            if spec and "site-packages" in str(spec.origin or spec.submodule_search_locations):
                raise ModuleNotFoundError(f"No module named {name!r} on the owner's computer", name=name)
sys.meta_path.insert(0, Missing())
sys.argv = [tool, *args]
runpy.run_path(tool, run_name="__main__")
"""


def _start(have, *command):
    return subprocess.run([sys.executable, "-c", STARTER, ",".join(sorted(have)), *command], cwd=ROOT, capture_output=True, text=True, timeout=120)


@pytest.mark.parametrize("command", [
    ("tools/owner_round.py", "sign"), ("tools/reviewer_cli.py", "protocol-review"), ("tools/reviewer_cli.py", "archive-checkpoint"),
    ("tools/policy_sign.py",)], ids=" ".join)
def test_a_signing_tool_starts_with_the_packages_of_the_owners_computer(command):
    got = _start(ON_THE_MAC, *command, "--help")
    assert got.returncode == 0 and "usage:" in got.stdout, got.stderr[-1500:]


def test_the_check_sees_a_missing_package():
    got = _start(ON_THE_MAC - {"yaml", "jsonschema"}, "tools/owner_round.py", "sign", "--help")
    assert got.returncode != 0 and "on the owner's computer" in got.stderr
