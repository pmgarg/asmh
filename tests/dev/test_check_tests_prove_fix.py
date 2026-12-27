"""tools/check_tests_prove_fix.py: a commit whose tests pass without its fix is told, whatever else it holds."""
import subprocess

import pytest

from tools import check_tests_prove_fix as T

OLD = {"m.py": "def f(): return 1\n", "n.py": "def g(): return 1\n",
       "tests/test_m.py": "import m\ndef test_old(): assert m.f()\n"}
GOOD = "import m\ndef test_old(): assert m.f()\ndef test_new(): assert m.f() == 2\n"


def _repo(tmp_path, *states):
    def git(*a):
        subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=a", "-c", "user.email=a@example.org", *a], check=True, capture_output=True)
    git("init", "-q")
    for files in states:
        for name, text in files.items():
            (tmp_path / name).parent.mkdir(exist_ok=True)
            (tmp_path / name).unlink(missing_ok=True)
            if text is not None:
                (tmp_path / name).write_text(text)
        git("add", "-A")
        git("commit", "-qm", "x")
    return tmp_path


@pytest.mark.parametrize("change, code, says", [
    ({"m.py": "def f(): return 2\n", "tests/test_m.py": GOOD}, 0, "fails without the fix tests/test_m.py::test_new"),
    ({"m.py": "def f(): return 2\n", "tests/test_m.py": GOOD.replace("== 2", "> 0")}, 1, "passes both ways      tests/test_m.py::test_new"),
    ({"m.py": "def f(): return 2\n", "tests/test_m.py": GOOD.replace("== 2", "== 3")}, 1, "FAILS WITH THE FIX"),
    ({"m.py": "def f(): return 2\n"}, 1, "changes no test"),
    ({"tests/test_m.py": GOOD.replace("== 2", "== 1")}, 0, "no fix to take out"),
    ({"m.py": "def f(): return 2\ndef h(): return 2\n", "tests/test_m.py": "from m import h\ndef test_h(): assert h() == 2\n"}, 2, "read it"),
    ({"new.py": "X = 1\n", "tests/test_new.py": "def test_x():\n    import new\n    assert new.X == 1\n"}, 0, "no earlier state"),
    # V-YCC-03: the name is new, and nothing is shown of what it does
    ({"m.py": "def f(): return 2\ndef h(): return 0\n", "tests/test_m.py": "def test_h():\n    from m import h\n    assert True\n"}, 2, "read it"),
    ({"m.py": "def f(): return 2\ndef h(): return 0\n", "tests/test_m.py": "import m\ndef test_h(): assert m.h() == 0\n"}, 2, "read it"),
    ({"m.py": "def f(): return 2\ndef h(): return 0\n", "tests/test_m.py": "import m\ndef test_h(): m.h()\ndef test_f(): assert m.f() == 2\n"}, 0, "shown"),
    ({"m.py": "def f(): return 'a'\n", "tests/test_m.py": "import m\ndef test_f(): m.f().upper()\n"}, 0, "shown"),
    ({"new.py": "X = 1\n", "tests/test_new.py": "import new\ndef test_x(): assert new.X == 1\n"}, 0, "no earlier state"),
    # V-WCC-04: just as new, in the other ordinary spellings; or it was the fault itself
    ({"m.py": "def f(): return 1\ndef h(): return 0\n", "tests/test_m.py": "import m\ndef test_h(monkeypatch): monkeypatch.setattr(m, 'h', 1)\n"}, 2, "read it"),
    ({"m.py": "def f(): return 1\ndef h(): return 0\n", "tests/test_m.py": "def test_h(monkeypatch): monkeypatch.setattr('m.h', 1)\n"}, 2, "read it"),
    ({"m.py": "def f(n=0): return 1\n", "tests/test_m.py": "import m\ndef test_h(): m.f(n=1)\n"}, 2, "read it"),
    ({"m.py": "def f(n=0): return 1\n", "tests/test_m.py": "import m\ndef test_h(): m.f(1)\n"}, 2, "read it"),
    ({"m.py": "def f(): return 1\nh = 1\n", "tests/test_m.py": "import m, pytest\n@pytest.fixture\ndef x():\n    yield\n    m.h\ndef test_h(x): pass\n"}, 2, "read it"),
    ({"n.py": None, "tests/test_n.py": "import os\nclass TestN:\n    def test_gone(self): assert not os.path.exists('n.py')\n"}, 0,
     "fails without the fix tests/test_n.py::TestN::test_gone"),
    ({"m.py": "def f(): return 2\n", "tests/test_m.py": "import m, pytest\n@pytest.mark.parametrize('n', [0, 2])\ndef test_p(n): assert m.f() != 1 or not n\n"},
     0, "fails without the fix tests/test_m.py::test_p"),
    ({"m.py": "def f(): return 2\n", "tests/test_m.py": "import pytest\ndef test_s(): pytest.skip('x')\n"}, 1, "skipped here"),
])
def test_what_the_tests_of_a_commit_show(tmp_path, capsys, change, code, says):
    repo = _repo(tmp_path, OLD, change)
    before = subprocess.run(["git", "-C", str(repo), "status", "--porcelain"], capture_output=True).stdout
    assert T.main(["HEAD", "--repo", str(repo)]) == code
    assert says in capsys.readouterr().out
    assert subprocess.run(["git", "-C", str(repo), "status", "--porcelain"], capture_output=True).stdout == before


def test_a_part_of_the_fix_that_no_test_notices_is_named(tmp_path, capsys):
    repo = _repo(tmp_path, OLD, {"m.py": "def f(): return 2\n", "n.py": "def g(): return 2\n", "tests/test_m.py": GOOD})
    assert T.main(["HEAD", "--repo", str(repo)]) == 0
    assert T.main(["HEAD", "--repo", str(repo), "--each-file"]) == 1
    out = capsys.readouterr().out
    assert "NO TEST NOTICES the loss of the change in n.py" in out and "change in m.py" not in out


def test_a_first_commit_has_no_fix_of_its_own(tmp_path):
    with pytest.raises(SystemExit, match="one parent"):
        T.main(["HEAD", "--repo", str(_repo(tmp_path, OLD))])
