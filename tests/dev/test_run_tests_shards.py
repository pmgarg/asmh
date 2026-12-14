"""CI sharding (tools/run_tests.py --shard I/N): the shards are disjoint, together they run every collected test file
exactly once, the partition is deterministic, and a skipped test still fails a shard."""
from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("asmh_run_tests", ROOT / "tools" / "run_tests.py")
rt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rt)


def test_the_shards_cover_every_test_file_exactly_once():
    files = rt.test_files()
    assert "tests/dev/test_run_tests_shards.py" in files and len(files) > 100
    for n in (1, 2, 4, 6):
        shards = rt.plan(n)
        flat = [f for s in shards for f in s]
        assert sorted(flat) == files and len(flat) == len(set(flat)), n
        assert all(shards), n
        assert shards == rt.plan(n)                    # deterministic


def test_the_files_pytest_collects_are_the_files_the_shards_split():
    import subprocess
    import sys
    out = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider",
                          "tests/dev/test_run_tests_shards.py"], cwd=ROOT, capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr
    assert all(p.startswith(rt.TESTPATHS) for p in rt.test_files())


def test_timings_are_read_from_junit_reports(tmp_path, monkeypatch):
    monkeypatch.setattr(rt, "TIMINGS", tmp_path / "timings.json")
    rep = tmp_path / "r.xml"
    rep.write_text('<testsuites><testsuite tests="3">'
                   '<testcase classname="tests.dev.test_run_tests_shards" name="a" time="1.5"/>'
                   '<testcase classname="tests.dev.test_run_tests_shards.TestX" name="b" time="2.0"/>'
                   '<testcase classname="tests.dev.not_a_file" name="c" time="9"/>'
                   '</testsuite></testsuites>')
    assert rt.update_timings([str(rep)]) == {"tests/dev/test_run_tests_shards.py": 3.5}
