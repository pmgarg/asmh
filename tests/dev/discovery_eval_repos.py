"""S2.1.1, AT-FR-RU-01 on the UPSTREAM evaluation repositories, composed plane, real containers. Not collected by default: the six
brownfield projects of evals/corpus are git commits on github.com, fetched into a cache and checked against their pinned tree hash,
and SLICE-2's simdjson v3.9.4 needs its source and its one offline test dependency.

    ASMH_EVAL_REPO_CACHE=<dir> ASMH_SIMDJSON_GIT=<git dir with the pinned commit> ASMH_SIMDJSON_DATA=<simdjson-data checkout> \\
        .venv/bin/python -m pytest -q -p no:cacheprovider tests/dev/discovery_eval_repos.py

A repository whose source is not given fails: a run that covers fewer repositories than the acceptance test names must not be green.
Nobody has admitted simdjson-data (its licence is unknown): this measures discovery only and is no slice evidence."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from asmh.evals.api import load_protocol
from asmh.evals.corpus import load_corpus
from tests.dev.discovery_world import CORPUS, SEEDED_RED, commit_tree, eval_repository, index_and_run
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401

UPSTREAM = sorted(t.id for t in load_corpus(CORPUS) if t.start["kind"] == "git")
SIMDJSON = next(s for s in load_protocol()["slices"] if s["id"] == "SLICE-2")["selection"]["subject"]


def covered(d: dict) -> None:
    assert d["coverage"]["ratio"] == 1.0, d["coverage"]


def check(repo: Path, commit: str, tmp: Path, producer, verifier, red: str | None = None) -> dict:  # noqa: F811
    """`red`: the one test the project's own suite must report as failed; everything else ends with 0."""
    d, got = index_and_run(repo, commit, tmp, producer, verifier)
    print("\n" + "\n".join(f"{k} {' '.join(a)} -> {o.exit_code} in {o.duration_s:.0f} s" for k, a, o in got))
    assert {"BUILD", "TEST"} <= {k for k, _a, _o in got}
    bad = [(k, a, o.exit_code, o.log_tail) for k, a, o in got if o.exit_code or o.timed_out]
    if red:
        assert [(k, code) for k, _a, code, _log in bad] == [("TEST", 1)] and f"{red}\n1 failed," in bad[0][3], bad
    else:
        assert bad == []
    return d


@pytest.mark.parametrize("task", UPSTREAM)
def test_an_upstream_projects_discovered_commands_succeed(task, tmp_path, producer, verifier):  # noqa: F811
    """A start state with a seeded defect the project's own suite finds: its test command reports exactly that defect, and all commands
    succeed on the project with the defect repaired (the task's reference solution)."""
    for solved in (False, True) if task in SEEDED_RED else (False,):
        repo = tmp_path / f"repo{int(solved)}"
        commit = eval_repository(task, repo, cache=Path(os.environ["ASMH_EVAL_REPO_CACHE"]), solved=solved)
        covered(check(repo, commit, tmp_path / f"w{int(solved)}", producer, verifier, None if solved else SEEDED_RED.get(task)))


@pytest.fixture(scope="module")
def simdjson(tmp_path_factory):
    repo, src = tmp_path_factory.mktemp("simdjson") / "repo", os.environ["ASMH_SIMDJSON_GIT"]
    repo.mkdir()
    tar = subprocess.run(["git", "-C", src, "archive", SIMDJSON["commit"]], check=True, capture_output=True).stdout
    subprocess.run(["tar", "-x", "-C", str(repo)], input=tar, check=True)
    return repo


def test_simdjsons_discovered_commands_succeed(simdjson, tmp_path, producer, verifier):  # noqa: F811
    repo = tmp_path / "repo"
    shutil.copytree(simdjson, repo)
    # upstream's own cache folder for its dependencies (dependencies/import.cmake): the sandbox has no network
    shutil.copytree(os.environ["ASMH_SIMDJSON_DATA"], repo / "dependencies/.cache/simdjson-data", ignore=shutil.ignore_patterns(".git"))
    check(repo, commit_tree(repo), tmp_path / "w", producer, verifier)


def test_every_source_file_of_simdjson_is_parsed(simdjson, tmp_path):
    """RED at the time of writing: 437 of 449. Two files are no valid C++ on purpose (compile-failure examples and fuzz fragments), the
    others use compiler vector keywords or template forms the Tree-sitter C++ grammar has no rule for. The index names each."""
    from asmh.repo.api import build_index
    repo = tmp_path / "repo"
    shutil.copytree(simdjson, repo)
    covered({"coverage": build_index(repo, commit_tree(repo)).coverage()})
