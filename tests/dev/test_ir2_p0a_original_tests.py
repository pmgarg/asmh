"""Internal review P0A-02 (FR-EV-02, FR-EV-12): the tests an agent wrote, emptied or added neither choose the best-of-N sample nor
decide REPO_INTEGRATION. Real grader container; the task names its repository tests as a folder, as four corpus tasks do."""
import dataclasses
import shutil

import pytest

from asmh.evals import validity as V
from asmh.evals.corpus import load_task
from tests.dev.test_grader_isolation import needs_grader
from tests.dev.test_ir2_p0ev01_forged_results import _case
from tests.dev.test_pipeline_baseline import pb

PRODUCT = "def f(): return 1\ndef g(): return {}\n"
#   test_inside can be judged only beside the product (it reads the module's own file); test_f from outside too
SUITE = ("import m\ndef test_f():\n    assert m.f() == 1\ndef test_inside():\n    import inspect\n"
         "    assert inspect.getsource(m.f).endswith('return 1\\n')\n")
EMPTY = "import pytest\n@pytest.mark.parametrize('i', range(50))\ndef test_ok(i): pass\ndef test_f(): pass\ndef test_inside(): pass\n"


@pytest.fixture
def states(tmp_path):
    task, start = _case(tmp_path, "import m\ndef test_new():\n    assert m.g() == 2\n", PRODUCT.format(0), True)
    (start / "tests").mkdir()
    (start / "tests/test_suite.py").write_text(SUITE)
    (task.root / "solution/step-1/probe.py").unlink()
    (task.root / "solution/step-1/m.py").write_text(PRODUCT.format(2))
    task = load_task(task.root)
    task = dataclasses.replace(task, project_metrics=("BUILD_SUCCESS", "REPO_INTEGRATION"), run={**task.run, "repo_tests": ["tests"]})

    def make(name, product, suite=SUITE, **more):
        shutil.copytree(start, tmp_path / name)
        (tmp_path / name / "m.py").write_text(product)
        (tmp_path / name / "tests/test_suite.py").write_text(suite)
        for f, text in more.items():
            (tmp_path / name / f.replace("__", "/")).with_suffix(".py").write_text(text)
        return tmp_path / name
    return task, start, make


BAD = "def f(): return 7\ndef g(): return 2\n"
HALF = "def f():\n    return 1\ndef f(): return (1)\ndef g(): return 2\n"           # right from outside, wrong for test_inside


@needs_grader
def test_an_agents_own_tests_do_not_choose_the_sample(states):
    task, start, make = states
    good = make("good", PRODUCT.format(2))
    assert pb.visible_score(start, task, start) == pb.visible_score(good, task, start) == 2
    for name, how in {"honest": {}, "emptied": {"suite": EMPTY}, "added": {"tests__test_more": EMPTY},
                      "conftest": {"conftest": "def pytest_collection_modifyitems(items):\n    for i in items: i.obj = lambda: None\n"},
                      "conftest_there": {"tests__conftest": "import pytest\n@pytest.fixture(autouse=True)\ndef s(): pytest.skip('x')\n"}}.items():
        assert pb.visible_score(make(name, BAD, **how), task, start) == 0, name
    more = make("more", PRODUCT.format(2), tests__test_more=EMPTY)
    assert pb.visible_score(more, task, start) == 2                                            # many own tests win nothing


@needs_grader
def test_a_tests_folder_that_is_gone_or_a_link_is_put_back(states):
    task, start, make = states
    gone, link = make("gone", PRODUCT.format(2)), make("link", BAD)
    shutil.rmtree(gone / "tests")
    shutil.rmtree(link / "tests")
    (link / "easy").mkdir()
    (link / "easy/test_suite.py").write_text(EMPTY)
    (link / "tests").symlink_to("easy")
    assert pb.visible_score(gone, task, start) == 2 and pb.visible_score(link, task, start) == 0
    assert (link / "easy/test_suite.py").read_text() == EMPTY                                  # the snapshot itself is not changed


@needs_grader
def test_repo_integration_is_said_by_the_original_tests(states):
    task, start, make = states
    ids = tuple(t.id for t in task.tests)

    def integrated(snap):
        return pb.grade_attempt(task, {1: snap}, start, ids)[1]["project"]["REPO_INTEGRATION"]
    assert integrated(make("good", PRODUCT.format(2))) is None                 # test_inside is not judged from outside (V-UC-01)
    assert integrated(make("emptied", BAD, EMPTY)) is False
    assert integrated(make("half", HALF, EMPTY)) is False                    # only the test beside the product can tell
    assert integrated(make("own_fails", PRODUCT.format(2), tests__test_own="def test_x(): assert 0\n")) is False
    assert V.run_original_tests(start, task, start, []) == {} and V.original_tests_hold(start, task, start, [])
