"""R31, RV30-P17-c (FR-RL-01, C11 import resolver; AT-FR-RL-01): a file the edit guard treats as Python is Python for every resolver. Before,
the constraint checks took `*.py` only and nobody compared imports with the admitted dependencies, so a `.wsgi` entry point or a script
with a Python first line could import a package nobody admitted, merge and ship. The checks run on the composed plane's own merge boundary
with a real dependency controller, a real policy engine and a local package index."""
from __future__ import annotations

import json

import pytest

from asmh.adapters.api import edit_language
from asmh.core.api import InMemoryStateStore, new_id
from asmh.repo.api import python_code, source_language
from asmh.req.constraint_graph import CheckEvidence, _ck_import_check
from asmh.sched.tree_imports import import_problems
from tests.dev.k5_fixtures import admit_synthetic, k5_project
from tests.dev.policy_fixtures import AGENT
from tests.dev.test_dep_controller import LOCK, ORG, Registry, publish
from tests.dev.test_dependency_admission import DOC
from tests.dev.test_integration_flow import Clock, Platform, _policy_engine

# the four files of the attack (rev30_attacks.p17), a notebook, a file only its content tells, a launcher
HIDDEN = {
    "src/app/app.wsgi": "import evilpkg\ndef application(e, s): pass\n",
    "src/app/report.cgi": "#!/usr/bin/env python3\nimport evilpkg\n",
    "src/app/nightly.sh": "#!/usr/bin/env python3\nimport evilpkg\n",
    "src/app/fast.pyx": "import evilpkg\ncdef int f(int x):\n    return x\n",
    "src/app/plain.pyx": "import evilpkg\ndef f(): pass\n",
    "src/app/jobs.py3": "import evilpkg\n",
    "src/app/run": "#!/usr/bin/python3\nfrom evilpkg.core import go\n",
    "src/app/look.ipynb": json.dumps({"cells": [{"cell_type": "code", "source": ["%time\n", "import evilpkg\n"]}]}),
}
HONEST = {
    "src/app/__init__.py": "",
    "src/app/main.py": "from __future__ import annotations\nimport json, sqlite3\nfrom app import store\nfrom . import store as s\nimport src.app.store\n",
    "src/app/store.py": "import os.path\n",
    "src/app/start.sh": "#!/bin/sh\nset -e\nexec python3 -m app.main\n",
    "src/app/legacy.sh": "import-assets() { true; }\nimport-assets\n",
    "bin/deploy": "#!/bin/bash\nsource ./common\njq .\n",
    "tests/test_main.py": "import pytest\nfrom app import main\n",
    "README.md": "To use it, import evilpkg first.\n",
    "notes.txt": "import evilpkg\nis what the old version needed.\n",
}


def write(root, files):
    for path, text in files.items():
        f = root / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    return root


@pytest.fixture
def plane(base_registry, tmp_path, phase6_data):
    store = InMemoryStateStore()
    reg = Registry(tmp_path / "registry")

    def make(phase):
        p = Platform(store, Clock(), policy_engine=_policy_engine(base_registry, store), enabled_phase=phase)
        pid = new_id("prj")
        p.eng.create("project", pid, project_id=pid, actor={"id": "asmh-scheduler", "kind": "service"}, idempotency_key="c",
                     data=k5_project(**{"project_id": pid, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                                        "budget": {"tokens": 1000, "cost_usd": 5.0, "wall_seconds": 3600}}))
        admit_synthetic(p.cp, pid)
        ctl = p.cp.dependency_controller(pid, registry=reg.pypi(clock=p.clock.dt), org=ORG, admission_policy=DOC,
                                         wheelhouse=tmp_path / f"wheelhouse-{phase}")
        check = p.cp.dependency_check_of(pid)
        return ctl, lambda tree: check(tree, subject={"kind": "task", "id": new_id("tsk"), "project_id": pid})
    yield make, reg
    reg.close()


@pytest.mark.parametrize("path", sorted(HIDDEN))
def test_an_unadmitted_import_in_any_python_file_is_refused_at_the_merge_boundary(plane, tmp_path, path):
    """RV30-P17-c. NEGATIVE. The same tree passes the boundary of phase 3, which ships nothing (the state before this fix)."""
    make, _reg = plane
    tree = write(tmp_path / "tree", {**HONEST, path: HIDDEN[path]})
    (problem,) = make(4)[1](tree)
    assert path in problem and "'evilpkg'" in problem and "not an admitted dependency" in problem
    assert make(3)[1](tree) == []


def test_an_honest_tree_passes(plane, tmp_path):
    assert plane[0](4)[1](write(tmp_path / "tree", HONEST)) == []


def test_an_admitted_package_may_be_imported_and_only_while_the_tree_declares_it(plane, tmp_path):
    make, reg = plane
    ctl, check = make(4)
    publish(reg)
    out = ctl.request(LOCK, root="asmhdemo", subject=AGENT)
    assert out.status == "ADMITTED", out
    files = {**HONEST, "src/app/app.wsgi": "import asmhdemo\ndef application(e, s): pass\n"}
    assert "'asmhdemo'" in check(write(tmp_path / "bare", files))[0]                           # admitted, but not declared: nothing installs it
    art = ctl.admissions.load(out.admission_id).artifacts
    declared = {"format": "asmh-deps/1", "dependencies": [
        {"name": a.name, "version": a.version, "sha256": a.sha256, "admission_id": out.admission_id} for a in art]}
    tree = write(tmp_path / "declared", {**files, "asmh.deps.json": json.dumps(declared)})
    assert check(tree) == []
    write(tree, {"src/app/more.py": "import evilpkg\n"})
    assert len(check(tree)) == 1


def test_python_that_does_not_parse_is_not_passed_over(tmp_path):
    tree = write(tmp_path / "t", {"a.wsgi": "import evilpkg\ndef (:\n", "b.ipynb": "{", "c.py": "import os\n"})
    got = import_problems(tree, set)
    assert [p.split(":")[0] for p in got] == ["a.wsgi", "b.ipynb"] and all("nobody can say" in p for p in got)


def test_a_test_tool_is_for_tests_only_and_an_intake_file_is_no_new_dependency(tmp_path):
    tree = write(tmp_path / "t", {"src/app.py": "import pytest\n", "tests/conftest.py": "import pytest, hypothesis\n", "old.py": "import legacydep\n"})
    assert [p.split(":")[0] for p in import_problems(tree, set)] == ["old.py", "src/app.py"]
    assert [p.split(":")[0] for p in import_problems(tree, set, unchanged=lambda _p, rel: rel == "old.py")] == ["src/app.py"]


@pytest.mark.parametrize("path", sorted(HIDDEN))
def test_the_edit_guard_the_constraint_check_and_the_resolver_agree_on_what_is_python(path):
    text = HIDDEN[path]
    assert python_code(path, text) is not None
    if edit_language(path, text) is None:
        assert source_language(path, text) == "python" or path.endswith((".pyx", ".py3"))
    ev = CheckEvidence(files={path: text, "src/ok.py": "import json\n"})
    r = _ck_import_check({"module": "evilpkg"}, ev, "SOURCE")
    assert r["verdict"] == ("UNKNOWN" if path.endswith("fast.pyx") else "FAIL"), r          # before: PASS, "1 files, none imports evilpkg"


def test_no_other_language_is_taken_for_python():
    for path, text in HONEST.items():
        if not path.endswith(".py"):
            assert python_code(path, text) is None, path
    assert source_language("a.sh", "#!/bin/bash\nls\n") == "shell" and source_language("a.sh", HIDDEN["src/app/nightly.sh"]) == "python"


def test_a_shell_script_that_starts_python_is_still_linted_as_shell():
    assert edit_language("run.sh", "#!/bin/sh\nexec python3 -m app\n") == ".sh"
    assert edit_language("run.sh", "#!/usr/bin/env python3\nprint(1)\n") == ".py"
