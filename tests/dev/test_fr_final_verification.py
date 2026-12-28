"""Final review, verification: FR-04-5 (hidden requests in the product's own log), FR-05-2 (the folder of an expected file), FR-06-5 (exceptions
with a constructor of their own), FR-06-6 (a number Python cannot write back), FR-07-3 (copies left on the
disk), FR-07-4 (undecided is not failed), FR-10-3 and FR-10-7 (the scorer). FR-VR-04, FR-VR-16, FR-VR-34, CR-0022, CP33-IR04."""
from __future__ import annotations

import json
import subprocess

import pytest

import tests.dev.test_product_validation as PVT
import tests.dev.test_verify_isolation as TVI
from asmh.core.api import ValidationError
from asmh.evals import validity as V
from asmh.verify import service as SVC
from asmh.verify.acceptance_suite import outline, without_answers
from asmh.verify.disk import SOURCES, judge
from asmh.verify.mutation import generate_mutants
from asmh.verify.product_validation import run_product
from asmh.verify.system import SystemVerification
from tests.dev.test_grader_isolation import needs_grader
from tests.dev.test_ir2_p0ev01_forged_results import _case, _names


# ------------------------------------------------------------------ FR-04-5
def hidden(name, path):
    return {"id": name, "criteria": [PVT.C1], "channel": "API", "actions": [{"op": "api", "method": "GET", "path": path}],
            "oracle": {"type": "EXPECTED_OUTPUT", "field": "code", "expected": 404}}


@needs_grader
@pytest.mark.parametrize("variant", [None, "dies_when_started_again"])
def test_no_part_of_a_real_session_shows_a_hidden_request(tmp_path, monkeypatch, variant):
    monkeypatch.setitem(PVT.UI_SEEDED, "dies_when_started_again", (
        "expenses_app/server.py", "    global STORE\n", "    global STORE\n    if os.path.exists('/tmp/data/expenses.db'):\n        raise SystemExit(3)\n"))
    m = PVT.real_manifest()
    m["checks"] += [hidden("s-1", "/secret-question-1?a=17"), hidden("s-2", "/secret-question-2?a=18")]
    m["journeys"] = []
    got = run_product(PVT.real_sample(tmp_path, variant), m, False, None)
    assert "secret-question-2" in json.dumps(got[4][-1], default=str) and got[4][-1]["action"] == {"op": "logs"}, "the sample wrote no access log"
    said = without_answers(got, m, {"s-1", "s-2"})
    assert "secret-question" not in json.dumps(said, default=str)
    assert [e["action"]["op"] for e in said[4]] == [e["action"]["op"] for e in got[4]] and said[1]["verdict"] == got[1]["verdict"]
    first = next(i for i, e in enumerate(got[4]) if "secret-question" in str(e["action"]))
    assert said[4][:first] == got[4][:first]                       # nothing is withheld that was said before the first hidden request
    assert sum("withheld" in e for e in said[4]) == 3
    assert "secret" not in json.dumps(outline(m)["checks"][-1]["actions"])
    if variant:
        assert any("secret-question" in str(e["observation"].get("tail")) for e in got[4] if e["action"]["op"] == "restart")
        assert "withheld" in json.dumps([e for e in said[4] if e["action"]["op"] == "restart"])


# ------------------------------------------------------------------ FR-05-2
def lst(entries):
    return {"entries": {p: {"type": t, "size": 1, "sha256": s} for p, (t, s) in entries.items()}, "complete": True, "problems": []}


TRUSTED = sorted(SOURCES)[0]
DIR, FILE = ("dir", None), ("file", "x")


@pytest.mark.parametrize("created, end, verdict", [
    (["reports/*.json"], {"reports": DIR, "reports/a.json": FILE}, "PASS"), (["a/**/*.json"], {"a": DIR, "a/b": DIR, "a/b/c.json": FILE}, "PASS"),
    (["reports/*.json"], {"reports": DIR, "reports/a.json": FILE, "reports/a.log": FILE}, "FAIL"),
    (["reports/*.json"], {"reports": DIR, "reports/a.json": FILE, "reports/tmp": DIR}, "FAIL"),
    (["reports/*.json"], {"reports": DIR, "reports/a.json": FILE, "cache": DIR}, "FAIL"), (["reports/*.json"], {"reports": DIR}, "FAIL"),
    (["*.json"], {"a.json": FILE, "reports": DIR}, "FAIL"), ([], {"reports": DIR}, "FAIL"), (["r/*.json", "r"], {"r": DIR, "r/a.json": FILE}, "PASS")])
def test_the_new_folder_of_an_expected_file_is_no_other_change(created, end, verdict):
    want = {"scope": "working_directory", "start": "empty", "created": created, "changed": [], "removed": [], "allow_other": False}
    v, why, seen = judge(want, lst({}), lst(end), source=TRUSTED)
    assert v == verdict, why
    assert {r["path"] for r in seen["created"]} == set(end)       # the signed observation still names the folder


# ------------------------------------------------------------------ FR-06-5
RAISES = """
class Odd(UnicodeDecodeError):
    pass


class Shy(ValueError):
    def __init__(self, a, b):
        super().__init__(a, b)

    def __str__(self):
        return f"{self.args[0]}: {self.args[1]}"


class Many(ExceptionGroup):
    pass


def bad(kind):
    if kind == "decode":
        return b"ab\\xff".decode("utf-8")
    if kind == "encode":
        return "\\xe9".encode("ascii")
    if kind == "long":
        return (b"a" * 50000 + b"\\xff").decode("utf-8")
    raise {"odd": lambda: Odd("utf-8", b"\\xff", 0, 1, "bad byte"), "shy": lambda: Shy("amount", 3), "key": lambda: KeyError("nokey"),
           "group": lambda: ExceptionGroup("two", [ValueError("a"), TypeError("b")]), "many": lambda: Many("three", [ValueError("a")]),
           "os": lambda: OSError(28, "No space left"), "exit": lambda: SystemExit(0), "value": lambda: ValueError("plain", 7), "zero": ValueError}[kind]()
"""
CAUGHT = b"""import pytest
from calc import bad


@pytest.mark.parametrize("kind, cls, text", [
    ("decode", UnicodeDecodeError, "'utf-8' codec can't decode byte 0xff in position 2: invalid start byte"), ("decode", ValueError, "position 2"),
    ("encode", UnicodeEncodeError, "ordinal not in range"), ("long", ValueError, "position 50000"), ("odd", ValueError, "bad byte"),
    ("shy", ValueError, "amount: 3"), ("group", ExceptionGroup, "two"), ("many", ExceptionGroup, "three"), ("os", OSError, "No space left"),
    ("key", KeyError, "nokey"), ("value", ValueError, "plain"), ("exit", SystemExit, "0"), ("zero", ValueError, "")])
def test_text(kind, cls, text):
    with pytest.raises(cls) as e:
        bad(kind)
    assert text in str(e.value) and type(e.value).__name__ == {"odd": "Odd", "shy": "Shy", "many": "Many"}.get(kind, type(e.value).__name__)


def test_fields():
    with pytest.raises(KeyError) as e:
        bad("key")
    assert e.value.args == ("nokey",) and str(e.value) == "'nokey'"
    with pytest.raises(UnicodeDecodeError) as e:
        bad("decode")
    assert (e.value.start, e.value.object) == (2, b"ab\\xff")
    with pytest.raises(OSError) as e:
        bad("os")
    assert e.value.errno == 28


def test_what_is_not_known_is_said():
    with pytest.raises(ValueError) as e:
        bad("long")
    with pytest.raises(AttributeError, match="compare the type"):
        e.value.start
    with pytest.raises(ExceptionGroup) as e:
        bad("group")
    assert "not known here" in str(e.value.exceptions[0]) and not e.group_contains(ValueError)
"""


@needs_grader
def test_an_exception_whose_constructor_wants_more_reaches_the_test_as_what_it_is(tmp_path):
    st = TVI._store([(TVI.C1, CAUGHT, "TO-ADD", "IN_PROCESS")])
    r = TVI._verify(tmp_path, TVI.TVS.GOOD + RAISES, st)
    assert TVI._l2(r)["TO-ADD"] == ("PASS", None), r.results


@needs_grader
@pytest.mark.parametrize("body", ['bad("group")', 'bad("exit")', 'bad("long")', 'with pytest.raises(TypeError):\n        bad("decode")',
                                  'with pytest.raises(ValueError, match="amount"):\n        bad("odd")'])
def test_an_exception_that_the_test_does_not_expect_still_fails_it(tmp_path, body):
    st = TVI._store([(TVI.C1, f"import pytest\nfrom calc import bad\n\n\ndef test_x():\n    {body}\n".encode(), "TO-ADD", "IN_PROCESS")])
    assert TVI._l2(TVI._verify(tmp_path, TVI.TVS.GOOD + RAISES, st))["TO-ADD"] == ("FAIL", "TEST_FAILED")


@needs_grader
def test_the_scorer_of_hidden_tests_rebuilds_them_by_the_same_rule(tmp_path):
    tests = """import pytest, m
def test_group():
    with pytest.raises(ExceptionGroup, match="two") as e:
        m.group()
def test_own():
    with pytest.raises(ValueError, match="bad byte"):
        m.own()
def test_fields():
    with pytest.raises(UnicodeDecodeError) as e:
        m.decode()
    assert e.value.start == 0
def test_unexpected():
    m.group()
"""
    product = """class Odd(UnicodeDecodeError):
    def __init__(self, text):
        super().__init__("utf-8", b"x", 0, 1, text)
        self.args = (text,)
def group(): raise ExceptionGroup("two", [ValueError("a")])
def own(): raise Odd("bad byte")
def decode(): return b"\\xff".decode("utf-8")
"""
    task, ws = _case(tmp_path, tests, product)
    assert _names(V.run_hidden_tests(ws, task, [1])) == {"test_group": "passed", "test_own": "passed", "test_fields": "passed", "test_unexpected": "failed"}


# ------------------------------------------------------------------ FR-10-3, FR-10-7
FORGIVES = """import sys
heard = []
sys.addaudithook(lambda e, a: heard.append(e))
def test_forgives():
    import m
    heard.clear()
    try: m.runs()
    except Exception: pass
    assert "os.system" not in heard and "subprocess.Popen" not in heard
"""


@needs_grader
@pytest.mark.parametrize("runs, outcome", [("os.system('true')", "failed"), ("raise ValueError('no')", "passed"), ("return 1", "passed")])
def test_a_test_that_forgives_everything_does_not_forgive_the_end_of_the_products_process(tmp_path, runs, outcome):
    task, ws = _case(tmp_path, FORGIVES, f"import os\ndef runs(): {runs}\n")
    assert _names(V.run_hidden_tests(ws, task, [1])) == {"test_forgives": outcome}


@needs_grader
def test_a_slow_removal_of_the_container_does_not_take_the_result_away(tmp_path, monkeypatch, caplog):
    task, ws = _case(tmp_path, "import m\ndef test_ok(): assert m.one() == 1\ndef test_bad(): assert m.one() == 2\n", "def one(): return 1\n")
    real = subprocess.run

    def run(cmd, *a, **k):
        r = real(cmd, *a, **k)
        if list(cmd[:2]) == ["docker", "rm"]:
            raise subprocess.TimeoutExpired(cmd, 60)
        return r
    monkeypatch.setattr(subprocess, "run", run)
    assert _names(V.run_hidden_tests(ws, task, [1])) == {"test_ok": "passed", "test_bad": "failed"} and V.run_build_check(ws, task) is True
    assert "was not removed" in caplog.text


# ------------------------------------------------------------------ FR-06-6
def test_a_file_with_a_number_python_cannot_write_has_no_mutant_and_the_others_have():
    ms = generate_mutants({"a.py": "def f(x):\n    return x + 1\n", "big.py": "N = 0x" + "f" * 3700 + "\n"})
    assert ms and {m.path for m in ms} == {"a.py"}


# ------------------------------------------------------------------ FR-07-3
class Tests:
    bodies = {f"t_{i}": f"def test_a{i}():\n    assert 1\n".encode() for i in range(3)}

    def blackbox_subset(self, principal, criterion, *, purpose):
        return dict(self.bodies)

    def criterion_subset(self, principal, criterion, *, purpose):
        return {}

    def usable_tests(self, principal, obligation_id, *, purpose):
        return [{"handle": h, "criterion": "R1.1"} for h in self.bodies]

    def record_of(self, principal, h, *, purpose):
        return {"obligation_id": "O1", "criterion": "R1.1", "mode": "BLACK_BOX", "body": {"language": "python", "entry": "t"}}


class Runs:
    """An executor that looks at the disk while it works. ``ends``: what the third black-box job does instead."""

    def __init__(self, work, ends=None):
        self.work, self.ends, self.most, self.jobs = work, ends, 0, 0

    def identity(self):
        return {"isolation": "x"}

    def build(self, ws, command, limit, out=None):
        out.mkdir(exist_ok=True)
        (out / "a.whl").write_text("x")
        return SVC.ExecResult(0, False, None, "")

    def pytest(self, *a, **k):
        return SVC.ExecResult(0, False, None, "")

    def blackbox(self, ws, command, port, prot, targets, limit, **k):
        assert (ws / "app.py").is_file() and list(prot.iterdir())
        self.jobs += 1
        self.most = max(self.most, sum(p.name.startswith(("l1-", "l2-", "l3-", "build")) for p in next(self.work.glob("run-*")).iterdir()))
        if self.ends and self.jobs == 3:
            self.ends(ws)
        h = targets[0].rpartition("/")[2].removesuffix(".py")
        return SVC.ExecResult(0, False, f'<testsuite><testcase classname="{h}" name="test_a{h[-1]}"/></testsuite>', "")


def verified(tmp_path, ends=None):
    repo, work = tmp_path / "repo", tmp_path / "work"
    repo.mkdir()
    work.mkdir()
    (repo / "app.py").write_text("def f(a, b):\n" + "".join(f"    x{i} = a + {i}\n" for i in range(12)) + "    return a + b\n")
    PVT.git(repo, "init", "-q")
    PVT.git(repo, "add", "-A")
    PVT.git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-qm", "c")
    ex = Runs(work, ends)
    plan = SVC.VerificationPlan(task_id="tsk1", task_kind="IMPLEMENTATION", risk_class="MEDIUM", security_relevant=True, criteria=("R1.1",),
                                build_command=("true",), service_command=("python", "app.py"))
    return ex, work, lambda: SVC.VerifierService(ex, Tests(), workdir=work).verify(
        repo=repo, commit=PVT.git(repo, "rev-parse", "HEAD"), plan=plan, builder={"id": "b", "kind": "agent_role"}, candidate_run="a", verifying_run="b")


def test_a_verification_leaves_the_frozen_candidate_and_no_copy_of_it(tmp_path):
    ex, work, verify = verified(tmp_path)
    run = verify()
    assert ex.jobs > 12 and ex.most == 2, (ex.jobs, ex.most)                  # the build's output, and the tree of the job that runs
    assert next(r for r in run.results if r.check == "build").facts["build_output"]
    assert list(next(work.glob("run-*")).iterdir()) == [run.candidate.root] and (run.candidate.root / "app.py").is_file()
    assert SVC.snapshot_problems(run.candidate) == []


def _changes(ws):
    ws.chmod(0o755)
    (ws / "added.py").write_text("x")


def _fails(ws):
    raise OSError("the engine went away")


@pytest.mark.parametrize("ends, error", [(_changes, ValidationError), (_fails, OSError)])
def test_a_verification_that_ends_with_an_error_leaves_nothing(tmp_path, ends, error):
    ex, work, verify = verified(tmp_path, ends)
    with pytest.raises(error):
        verify()
    assert ex.jobs == 3 and list(work.iterdir()) == []


# ------------------------------------------------------------------ FR-07-4
@pytest.mark.parametrize("results, outcome", [
    ([("O1", "PASS")], "PASS"), ([("O1", "UNVERIFIABLE")], "UNVERIFIABLE"), ([("O1", "FAIL")], "FAIL"), ([("O1", "ERROR")], "FAIL"), ([], "UNVERIFIABLE"),
    ([("O1", "PASS"), ("O1", "UNVERIFIABLE")], "UNVERIFIABLE"), ([("O1", "UNVERIFIABLE"), ("O1", "FAIL")], "FAIL"),
    ([("O1", "UNVERIFIABLE"), ("O1", "ERROR")], "FAIL"), ([("O1", "UNVERIFIABLE"), ("O2", "FAIL")], "FAIL")])
def test_the_system_verification_calls_failed_only_what_failed(tmp_path, results, outcome):
    exp = [{"id": o, "mandatory": True, "requires_controller_observation": True, "ref": f"r.{o}"} for o in sorted({"O1", *(o for o, _ in results)})]
    res = (SVC.CheckResult(1, "build", "PASS", None), *(SVC.CheckResult(2, f"t_{i}", v, None if v == "PASS" else "TEST_FAILED", "", obligation_id=o,
                                                                        criterion=f"r.{o}", profile="candidate_blackbox") for i, (o, v) in enumerate(results)))
    whole = max((v for _, v in results), key=lambda v: SVC.WORST[v], default="UNVERIFIABLE")
    run = SVC.VerificationRun(SVC.FrozenCandidate("a" * 40, "t", tmp_path, {}), (1, 2), None, res, (), {}, whole)
    got, why, _, _ = SystemVerification(None, None, None, lambda: "x")._judge("p", run, {e["id"]: "evd_1" for e in exp}, None, tuple(e["ref"] for e in exp),
                                                                             exp, (), (), None)
    assert got == outcome, why
    assert (outcome == "PASS") == (why == [])
