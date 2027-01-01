"""S2.8.2: product validation of the exact merge tree before merge promotion, on a real repository (FR-VR-37; AT-FR-VR-37: APV-09,
APV-09n, APV-09p on a real product).

Two feature branches of the real sample product each pass alone (unit tests and a full product validation session). Branch A
renames the store's connection attribute (a refactor, consistent within A); branch B adds a per-payer summary to the home page
that queries the store through the old attribute (consistent with the old code). Git merges them without a textual conflict, the merge tree's unit tests still pass,
and only the running merged product fails: the MERGE_CANDIDATE session of the exact merge tree is FAIL with
REGRESSION_AFTER_INTEGRATION and the integration controller's merge check refuses the merge. A clean second branch merges."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.verify.service import DockerExecutor, freeze, parse_junit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_product_runtime import SAMPLE, git, needs_grader  # noqa: E402
from test_product_validation import ENV, REQV, real_service  # noqa: E402

A_STORE = ("self.db", "self.conn")   # branch A: rename the store's connection attribute (a refactor, consistent within A)
B_REPORT = '''"""Per-payer totals shown on the home page (branch B)."""


def payer_totals(store) -> list:
    return store.db.execute("SELECT payer, SUM(amount) FROM expense GROUP BY payer ORDER BY payer").fetchall()
'''
B_LOGIC = [("def home_page(records=()) -> str:\n", "def home_page(records=(), store=None) -> str:\n"),
           ('    return (Path(__file__).parent / "templates" / "index.html").read_text().replace("{{rows}}", rows)\n',
            '    page = (Path(__file__).parent / "templates" / "index.html").read_text().replace("{{rows}}", rows)\n'
            '    if store is None or not records:\n'
            '        return page\n'
            '    from expenses_app import report\n'
            '    return page + "<p>" + ", ".join(f"{html.escape(p)}: {t}" for p, t in report.payer_totals(store)) + "</p>\\n"\n')]
B_SERVER = ("logic.home_page(STORE.list())", "logic.home_page(STORE.list(), STORE)")
C_LOGIC = ('    return (Path(__file__).parent / "templates" / "index.html").read_text().replace("{{rows}}", rows)\n',
           '    page = (Path(__file__).parent / "templates" / "index.html").read_text().replace("{{rows}}", rows)\n'
           '    return page + f"<p>{len(records)} expenses</p>\\n"\n')


def edit(repo: Path, rel: str, old: str, new: str) -> None:
    p = repo / rel
    text = p.read_text()
    assert old in text, (rel, old)
    p.write_text(text.replace(old, new))


def commit(repo: Path, msg: str) -> str:
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", msg)
    return git(repo, "rev-parse", "HEAD")


def repository(tmp: Path) -> dict:
    """main (correct product), branch a (column rename), branch b (summary using the old column), branch c (clean summary)."""
    repo = tmp / "repo"
    shutil.copytree(SAMPLE / "repo", repo)
    git(repo, "init", "-q", "-b", "main")
    base = commit(repo, "correct product")
    git(repo, "checkout", "-q", "-b", "a")
    p = repo / "expenses_app/store.py"
    assert p.read_text().count(A_STORE[0]) >= 3
    p.write_text(p.read_text().replace(*A_STORE))
    a = commit(repo, "a: rename the store connection attribute")
    git(repo, "checkout", "-q", "main")
    git(repo, "checkout", "-q", "-b", "b", base)
    (repo / "expenses_app/report.py").write_text(B_REPORT)
    for old, new in B_LOGIC:
        edit(repo, "expenses_app/logic.py", old, new)
    edit(repo, "expenses_app/server.py", *B_SERVER)
    b = commit(repo, "b: per-payer summary")
    git(repo, "checkout", "-q", "-b", "c", base)
    edit(repo, "expenses_app/logic.py", *C_LOGIC)
    c = commit(repo, "c: expense count")
    git(repo, "checkout", "-q", "main")
    git(repo, "merge", "-q", "--ff-only", a)                       # a is merged first
    out = {"repo": repo, "base": base, "a": a, "b": b, "c": c}
    for cand in ("b", "c"):
        git(repo, "checkout", "-q", "--detach", "main")
        r = subprocess.run(["git", "-C", str(repo), "-c", "user.name=m", "-c", "user.email=m@x", "merge", "-q", "--no-edit", out[cand]],
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr                         # no textual conflict
        out[f"merge_{cand}"] = git(repo, "rev-parse", "HEAD")
        out[f"tree_{cand}"] = git(repo, "rev-parse", "HEAD^{tree}")
    git(repo, "checkout", "-q", "main")
    return out


def snap(r: dict, tmp: Path, rev: str, name: str):
    return freeze(r["repo"], r[rev], tmp / name)


@needs_grader
def test_unit_tests_pass_on_each_branch_and_on_the_merge_tree(tmp_path):
    r = repository(tmp_path)
    for rev in ("a", "b", "merge_b"):
        fc = snap(r, tmp_path, rev, f"s-{rev}")
        ws = tmp_path / f"ws-{rev}"
        shutil.copytree(fc.root, ws)
        res = DockerExecutor().pytest(ws, ["tests/unit_checks.py"], ["."], 120)
        cases = parse_junit(res.junit)
        assert res.exit_code == 0 and cases and all(c[2] == "PASS" for c in cases), (rev, res.log_tail)


@needs_grader
def test_regression_after_integration_blocks_the_merge_on_a_real_repository(tmp_path):
    r = repository(tmp_path)
    s = real_service()
    for rev in ("a", "b"):                                         # each branch passes alone
        alone = s.validate(snap(r, tmp_path, rev, f"alone-{rev}"), "INCREMENT", REQV, environment=ENV)
        assert alone.verdict == "PASS", (rev, alone.record["reasons"])
    tree = r["tree_b"]
    check = s.merge_check(REQV, ENV)
    ok, why, _ = check("task-b", tree)
    assert not ok and "no CURRENT MERGE_CANDIDATE" in why            # APV-09n: no session of the merge tree, no merge
    sess = s.validate(snap(r, tmp_path, "merge_b", "merge"), "MERGE_CANDIDATE", REQV, environment=ENV, subject=tree,
                      candidate_alone=snap(r, tmp_path, "b", "cand"))
    rec = sess.record
    classes = {s.tickets[t].record["class"] for t in rec["defect_tickets"]}
    assert rec["verdict"] == "FAIL" and "REGRESSION_AFTER_INTEGRATION" in classes, (rec["reasons"], classes)
    assert rec["comparisons"]["candidate_alone"]["verdict"] == "PASS"
    ok, why, ref = check("task-b", tree)
    assert not ok and ref is None and "FAIL" in why                  # APV-09: the merge is refused
    assert s.open_mandatory_defects(tree)


@needs_grader
def test_a_clean_merge_tree_passes_and_the_merge_is_authorised(tmp_path):
    r = repository(tmp_path)
    s = real_service()
    tree = r["tree_c"]
    sess = s.validate(snap(r, tmp_path, "merge_c", "merge"), "MERGE_CANDIDATE", REQV, environment=ENV, subject=tree,
                      candidate_alone=snap(r, tmp_path, "c", "cand"))
    assert sess.verdict == "PASS", sess.record["reasons"]
    ok, why, ref = s.merge_check(REQV, ENV)("task-c", tree)
    assert ok and ref == {"session": sess.id, "evidence_digest": sess.record["evidence_digest"]}, why


def test_the_fixture_has_no_textual_conflict_and_touches_disjoint_files(tmp_path):
    r = repository(tmp_path)
    a_files = git(r["repo"], "diff", "--name-only", r["base"], r["a"]).split()
    b_files = git(r["repo"], "diff", "--name-only", r["base"], r["b"]).split()
    assert not set(a_files) & set(b_files) and r["merge_b"] != r["b"]


pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")
