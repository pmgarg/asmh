"""S3.1.1 at the merge boundary (checkpoint 12 review D6): the second parent of a merge is the verified candidate, or the merge of exactly the
authorised target revision and that candidate with the tested tree, which a pull request shows when the target moved on. Nothing else."""
from __future__ import annotations

import pytest

from asmh.verify.integration import reconcile
from tests.dev.test_integration_controller import A, Repo

TRAILER = "ASMH-Merge-Intent"


@pytest.mark.parametrize("second,status", [("candidate", "MATCH"), ("tested merge", "MATCH"), ("other tree", "MISMATCH"),
                                           ("other candidate", "MISMATCH"), ("other target", "MISMATCH"), ("target", "MISMATCH")])
def test_the_second_parent_is_the_candidate_or_its_tested_merge(tmp_path, second, status):
    repo = Repo(tmp_path)
    host, start = repo.host, repo.main
    cand, other = repo.commit("work", A), repo.commit("other", {**A, "x.txt": "x\n"})
    main = host.commit_tree(host.tree_of(start), [start], "somebody else's merge\n")
    host.update_branch("main", main, start)
    tree = host.merge_tree(main, cand).tree
    p = {"candidate": cand, "target": main, "tested merge": host.commit_tree(tree, [main, cand], "m\n"),
         "other tree": host.commit_tree(host.tree_of(main), [main, cand], "m\n"), "other candidate": host.commit_tree(tree, [main, other], "m\n"),
         "other target": host.commit_tree(tree, [start, cand], "m\n")}[second]
    host.update_branch("main", host.commit_tree(tree, [main, p], f"Merge\n\n{TRAILER}: int_1\n"), main)
    told = []
    got = reconcile(host, target_branch="main", tested_tree=tree, intent_id="int_1", open_incident=told.append, parents=(main, cand))
    assert got.status == status and bool(told) is (status == "MISMATCH")
