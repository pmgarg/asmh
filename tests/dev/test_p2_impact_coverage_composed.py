"""S2.1.2 (FR-RU-02; LLD C08.2, C08.3; AT-FR-RU-02) on the composed phase 2 plane: the coverage map of the change-impact
analysis is what the project's own tests executed in the full run of the integrated tree.

What it trusts: the verified baseline (integration controller), the index of exactly that commit (repository indexer), and the
attempt the verification controller recorded for exactly the baseline's tree. What the tests executed is the word of the
candidate's process: a false map can narrow the own tests the next candidate's level 1 runs, never what the merge tree runs
(all of them). Probed: no run of the baseline (absent), a test the record lacks and one that starts another process
(partial), a baseline that moved (older copy), an attempt somebody altered. Recall is measured: each seeded change is
committed, the product's suite is run on it, and every test whose outcome changed must be selected."""
from __future__ import annotations

import subprocess

import pytest

from asmh.core.api import new_id, thaw
from asmh.repo.api import CoverageMap, build_index
from asmh.schemas.registry import k5
from asmh.verify.api import select_regression
from tests.dev import test_integration_flow as IF
from tests.dev.repo_fixture import git, make_repo, run_tests
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_lane_b_composed import flow  # noqa: F401
from tests.dev.test_verify_service import needs_grader

PRODUCT = {
    "app/__init__.py": "",
    "app/price.py": "def net(amount):\n    return amount * 2\n\n\ndef gross(amount):\n    return net(amount) + 1\n",
    "app/cart.py": "from app.price import gross\n\n\nclass Cart:\n    def __init__(self):\n        self.items = []\n\n"
                   "    def add(self, amount):\n        self.items.append(amount)\n\n"
                   "    def total(self):\n        return sum(gross(x) for x in self.items)\n",
    "app/stock.py": "def load():\n    return {\"bolt\": 3}\n\n\ndef count(stock, name):\n    return stock.get(name, 0)\n",
    "app/rules.py": "def rebate(limit):\n    return lambda amount: amount - 1 if amount > limit else amount\n",
    "app/verbs.py": "def _up(x):\n    return x + 1\n\n\ndef _down(x):\n    return x - 1\n\n\n"
                    "VERBS = {\"up\": _up, \"down\": _down}\n\n\ndef run(verb, x):\n    return VERBS[verb](x)\n",
    "app/tool.py": "def main():\n    print(\"tool 1\")\n\n\nif __name__ == \"__main__\":\n    main()\n",
    "tests/test_price.py": "from app.price import gross, net\n\n\ndef test_net():\n    assert net(2) == 4\n\n\ndef test_gross():\n    assert gross(2) == 5\n",
    "tests/test_cart.py": "from app.cart import Cart\n\n\nclass TestCart:\n    def test_total(self):\n        c = Cart()\n        c.add(1)\n        assert c.total() == 3\n",
    "tests/test_stock.py": "import pytest\nfrom app import stock\n\n\n@pytest.fixture(scope=\"module\")\ndef shelf():\n    return stock.load()\n\n\n"
                           "def test_shape(shelf):\n    assert isinstance(shelf, dict)\n\n\n@pytest.mark.parametrize(\"n\", [3])\n"
                           "def test_bolts(shelf, n):\n    assert stock.count(shelf, \"bolt\") == n\n",
    "tests/test_rules.py": "from app.rules import rebate\n\nCUT = rebate(5)\n\n\ndef test_cut():\n    assert CUT(9) == 8\n",
    "tests/test_verbs.py": "from app.verbs import run\n\n\ndef test_up():\n    assert run(\"up\", 1) == 2\n",
    "tests/test_tool.py": "import pathlib\nimport subprocess\nimport sys\n\nROOT = pathlib.Path(__file__).resolve().parent.parent\n\n\n"
                          "def test_tool():\n    r = subprocess.run([sys.executable, \"-m\", \"app.tool\"], cwd=ROOT, capture_output=True, text=True)\n"
                          "    assert r.stdout.strip() == \"tool 1\"\n",
}
CHANGES = [  # path, old, new, the scope complete coverage allows (None: only recall is asked)
    ("app/price.py", "amount * 2", "amount * 3", "SELECTED"),
    ("app/price.py", "net(amount) + 1", "net(amount) + 2", "SELECTED"),
    ("app/cart.py", "sum(gross(x) for x in self.items)", "sum(gross(x) for x in self.items[1:])", "SELECTED"),
    ("app/stock.py", "\"bolt\": 3", "\"bolt\": 4", "SELECTED"),                       # runs once, in a shared fixture
    ("app/rules.py", "amount - 1 if", "amount - 2 if", "SELECTED"),                      # runs as a lambda made at import
    ("app/verbs.py", "return x + 1", "return x + 2", None),                                # called through a table
    ("app/tool.py", "tool 1", "tool 2", "EXPANDED"),                                      # runs in another process only
]


def _changed(repo, commit, path, old, new):
    git(repo, "checkout", "-q", "--detach", commit)
    text = (repo / path).read_text()
    assert text.count(old) == 1
    (repo / path).write_text(text.replace(old, new))
    git(repo, "commit", "-qam", f"change {path}")
    return git(repo, "rev-parse", "HEAD")


def _reasons(report):
    return {(u["kind"], u["location"]) for u in report["uncertainty"]}


@needs_grader
def test_the_verified_run_of_the_baseline_selects_the_tests_of_the_next_candidate(flow, tmp_path):  # noqa: F811
    f = flow(extra=PRODUCT)
    f.verify()
    f.merge()
    ru = f.plane.repository
    ru.repo_of = lambda pid: f.host.repo                                       # the integrated product (Flow gives none)
    assert [a["action"] for a in ru.step(f.p.prj)] == ["REPOSITORY_INDEXED"]
    f.worker("phase2")
    (rev,) = [a for a in f.reviews("design_mapping") if a.data["subject"]["id"] == f.design]
    f.p.grant(rev.entity_id, IF.REVIEWER)
    f.worker("phase2")                                                         # the validator reports on the integrated tree: COMPLETE
    base = f.rows("verified_baseline")[-1]
    ix, _meta, why = ru.current()
    assert why is None and ix.commit == base["commit"]
    cov, attempt = ru.coverage(ix)
    assert cov.commit == base["commit"] and cov.complete_run and cov.opaque == {"tests/test_tool.py::test_tool"} and attempt
    assert {"tests/test_stock.py::test_shape", "tests/test_stock.py::test_bolts"} <= cov.tests_covering("app/stock.py", [2])

    work = tmp_path / "next"
    subprocess.run(["git", "clone", "-q", str(f.host.repo), str(work)], check=True)
    git(work, "config", "user.name", "n"), git(work, "config", "user.email", "n@x")
    git(work, "checkout", "-q", "--detach", base["commit"])
    before = run_tests(work)
    assert set(before.values()) == {"passed"}
    everything = sorted({t.partition("::")[0] for t in before})
    found = wanted = 0
    for n, (path, old, new, scope) in enumerate(CHANGES):
        head = _changed(work, base["commit"], path, old, new)
        after = run_tests(work)
        truly = {t.split("[")[0] for t in before if after.get(t) != before[t]}
        assert truly, (path, new)
        rep, comps, why = ru.impact_of(f"tsk_{n}", head, work)
        assert why is None and k5().validate("artifacts/impact-analysis-report.schema.json", rep) is None
        assert truly <= set(rep["affected"]["tests"]), (path, new, truly, rep["affected"]["tests"], rep["uncertainty"])
        found, wanted = found + len(truly & set(rep["affected"]["tests"])), wanted + len(truly)
        assert scope is None or rep["verification_scope"] == scope, (path, new, rep["uncertainty"])
        sel = select_regression(rep, everything, comps, candidate_commit=head)
        assert sel.scope == rep["verification_scope"] and {t.partition("::")[0] for t in truly} <= set(sel.tests)
        if sel.scope == "SELECTED":
            assert set(sel.tests) < set(everything) and "tests/test_tool.py" in sel.tests    # never what a process hides
            (rec,) = [r for r in f.rows("impact_analysis") if r["candidate"] == head]
            assert rec["coverage"] == {"digest": cov.digest(), "attempt": attempt}
    assert found == wanted and wanted >= len(CHANGES)

    head = _changed(work, base["commit"], *CHANGES[0][:3])
    trace = f.p.cp.phase2.trace
    # ---- OLDER COPY: the baseline moved to a commit no merge verified; the old run says nothing about it
    f.p.eng.put_record("verified_baseline", new_id("art"), {
        "commit": head, "tree": git(work, "rev-parse", f"{head}^{{tree}}"), "sequence": base["sequence"] + 1, "verified_commit": head,
        "target_branch": "main", "evidence": [], "merge_request": base["merge_request"]}, project_id=f.p.prj,
        actor={"id": "asmh-integration-controller", "kind": "service"}, idempotency_key="moved")
    ru.repo_of = lambda pid: work
    ru.step(f.p.prj)
    ix2, _m, _w = ru.current()
    assert ix2.commit == head and ru.coverage(ix2) == (None, None) and ru.coverage(ix) == (None, None)
    later = _changed(work, head, "app/price.py", "net(amount) + 1", "net(amount) + 5")
    rep, _c, _w = ru.impact_of("tsk_later", later, work)
    assert rep["verification_scope"] == "EXPANDED" and ("MISSING_COVERAGE", "app/price.py") in _reasons(rep)
    # ---- ALTERED: a further version of the attempt somebody else wrote is no run
    (att,) = [a for a in f.p.listing("record:verification_attempt") if a.data["subject"]["kind"] == "merge_request"]
    f.p.eng.put_record("verification_attempt", att.entity_id, {**thaw(att.data), "coverage": {"tests/test_price.py::test_net": []}},
                       project_id=f.p.prj, actor=IF.SVC, idempotency_key="alter", expected_version=att.version)
    trace._runs.clear()
    assert trace.run_of(f.p.prj, base, f.host)["coverage"] == {}


def test_a_partial_record_never_makes_a_complete_map(tmp_path):
    commit = make_repo(tmp_path / "r", PRODUCT)
    ix = build_index(tmp_path / "r", commit)
    full = {i[4:]: [] for i in ix.tests.values()}
    assert CoverageMap.from_executed(None, ix) is None and CoverageMap.from_executed({}, ix) is None
    assert CoverageMap.from_executed(full, ix).complete_run
    assert not CoverageMap.from_executed({k: v for k, v in full.items() if "test_net" not in k}, ix).complete_run   # it never ran
    assert not CoverageMap.from_executed({**full, "tests/test_price.py::test_net": ["app/price.py::gone"]}, ix).complete_run
    m = CoverageMap.from_executed({**full, "tests/test_price.py::test_net": ["app/price.py::net.inner", "*"]}, ix)
    assert m.complete_run and m.tests_covering("app/price.py", [2]) == m.opaque == {"tests/test_price.py::test_net"}
    assert CoverageMap.from_record(m.to_record()) == m


def test_an_executed_file_the_map_does_not_name_is_missing_coverage(tmp_path):
    from asmh.repo.api import analyse, diff_change
    root = tmp_path / "r"
    commit = make_repo(root, PRODUCT)
    ix = build_index(root, commit)
    full = {i[4:]: [] for i in ix.tests.values()}
    full["tests/test_price.py::test_net"] = ["app/price.py::net"]
    cov = CoverageMap.from_executed(full, ix)
    say = lambda p, a, b: analyse(ix, diff_change(root, commit, _changed(root, commit, p, a, b)), project_id="prj_01J00000000000000000000000",  # noqa: E731
                                  produced_by={"principal": {"id": "asmh-repository-indexer", "kind": "service"}}, coverage=cov, root=root)
    assert ("MISSING_COVERAGE", "app/stock.py") in _reasons(say("app/stock.py", "\"bolt\": 3", "\"bolt\": 4"))   # no test ran the file
    rep = say("app/price.py", "net(amount) + 1", "net(amount) + 2")                                       # nor the function
    assert ("MISSING_COVERAGE", "app/price.py") in _reasons(rep) and rep["verification_scope"] == "EXPANDED"
