"""tests/dev/as_root.py: a test that only root can run has shown something only when it ran and passed as root."""
import os
from types import SimpleNamespace

import pytest

from tests.dev import as_root as A


@pytest.mark.skipif(not A.may_be_root(), reason="needs sudo without a password")
@pytest.mark.parametrize("body, want", [
    ("import os\n\ndef test_x(tmp_path):\n    assert os.geteuid() == 0 and tmp_path.stat().st_uid == tmp_path.parents[2].stat().st_uid == 0\n", "passed"),
    ("def test_x():\n    assert False, 'said by root'\n", "failed"), ("import pytest\n\ndef test_x():\n    pytest.skip('no')\n", "failed"),
    ("def test_y():\n    pass\n", "failed"), ("raise SystemExit(0)\n", "failed")])
def test_the_outcome_as_root_is_the_outcome(tmp_path, body, want):
    f = tmp_path / "test_child.py"
    f.write_text(body)
    outcome, said = A.run_as_root(f"{f}::test_x")
    assert outcome == want, said
    assert want == "passed" or "said by root" not in body or "said by root" in said


def _item(marked):
    seen = []
    hook = SimpleNamespace(pytest_runtest_logstart=lambda **k: None, pytest_runtest_logfinish=lambda **k: None,
                           pytest_runtest_logreport=lambda report: seen.append((report.when, report.outcome, report.longrepr)))
    return SimpleNamespace(get_closest_marker=lambda name: marked or None, ihook=hook, nodeid="f::t", location=("f", 1, "t"), keywords={}, user_properties=[],
                           session=SimpleNamespace(_setupstate=SimpleNamespace(teardown_exact=lambda nextitem: None)),
                           add_marker=lambda m: seen.append(m.name)), seen


@pytest.mark.parametrize("uid, marked, sudo, want", [
    (1001, False, True, []), (0, True, True, []), (1001, True, False, ["skip"]),
    (1001, True, True, [("setup", "passed", None), ("call", "failed", "what it said"), ("teardown", "passed", None)])])
def test_who_runs_a_marked_test(monkeypatch, uid, marked, sudo, want):
    monkeypatch.setattr(os, "geteuid", lambda: uid)
    monkeypatch.setattr(A, "may_be_root", lambda: sudo)
    monkeypatch.setattr(A, "run_as_root", lambda nodeid: ("failed", "what it said"))
    item, seen = _item(marked)
    assert (A.protocol(item, None), seen) == (True if len(want) == 3 else None, want)


def test_the_fixtures_of_the_test_before_end_as_pytest_ends_them(tmp_path):
    """A marked test between two modules: the first one's module fixture ends before the second one begins."""
    import subprocess
    import sys
    (tmp_path / "conftest.py").write_text("import os\nimport pytest\nfrom tests.dev import as_root as A\nos.geteuid = lambda: 1001\nA.may_be_root = lambda: True\n"
                                          "A.run_as_root = lambda n: ('passed', '')\n\n\n@pytest.hookimpl(tryfirst=True)\ndef pytest_runtest_protocol(item, nextitem):\n"
                                          "    return A.protocol(item, nextitem)\n")
    (tmp_path / "test_a.py").write_text("import pytest\n\n\n@pytest.fixture(scope='module')\ndef m():\n    yield 1\n    print('ENDED')\n\n\ndef test_1(m):\n    pass\n\n\n"
                                        "@pytest.mark.needs_root\ndef test_2():\n    assert False\n")
    (tmp_path / "test_b.py").write_text("def test_3():\n    print('AFTER')\n")
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-s", "-p", "no:cacheprovider", "--rootdir", str(tmp_path), str(tmp_path)], cwd=tmp_path, capture_output=True,
                       text=True, env={**os.environ, "PYTHONPATH": str(A.ROOT)}, timeout=120)
    assert r.returncode == 0 and "3 passed" in r.stdout and r.stdout.index("ENDED") < r.stdout.index("AFTER"), r.stdout
