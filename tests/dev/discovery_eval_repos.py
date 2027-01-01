"""S2.1.1, AT-FR-RU-01 on the UPSTREAM evaluation repositories, composed plane, real containers. Not collected by default: the six
brownfield projects of evals/corpus are git commits on github.com, fetched into a cache and checked against their pinned tree hash,
and SLICE-2's simdjson v3.9.4 needs its source and its one offline test dependency.

    tools/discovery_eval_repos.sh CACHE_DIR -s        # fetches the pinned commits, then runs this file

A repository whose source is not given fails: a run that covers fewer repositories than the acceptance test names must not be green.
Nobody has admitted simdjson-data (its licence is unknown): this measures discovery only and is no slice evidence."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from asmh.evals.api import load_protocol
from asmh.evals.corpus import load_corpus
from asmh.verify.native_verify import NATIVE_IMAGE
from tests.dev.discovery_world import CORPUS, commit_tree, eval_repository, index_and_run
from tests.dev.simdjson_index import EXAMPLE, NOT_CXX, RESULT, TYPO, measure, recorded
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401

UPSTREAM = sorted(t.id for t in load_corpus(CORPUS) if t.start["kind"] == "git")
SIMDJSON = next(s for s in load_protocol()["slices"] if s["id"] == "SLICE-2")["selection"]["subject"]


def covered(d: dict) -> None:
    assert d["coverage"]["ratio"] == 1.0, d["coverage"]


def check(repo: Path, commit: str, tmp: Path, producer, verifier, defect: str | None = None) -> dict:  # noqa: F811
    """`defect`: the one test that must fail, because the evaluation task planted the incident it finds."""
    d, got = index_and_run(repo, commit, tmp, producer, verifier)
    print("\n" + "\n".join(f"{k} {' '.join(a)} -> {o.exit_code} in {o.duration_s:.0f} s" for k, a, o in got))
    assert {"BUILD", "TEST"} <= {k for k, _a, _o in got}
    bad = [(k, a, o.exit_code, o.log_tail) for k, a, o in got if o.exit_code or o.timed_out]
    if defect:
        assert [b[0] for b in bad] == ["TEST"] and f"FAILED {defect}" in bad[0][3] and "1 failed" in bad[0][3], bad
    else:
        assert bad == []
    return d


# the task whose start state is upstream's commit with a defect put in (evals/corpus/<task>/start); its reference solution takes it out
INCIDENT = {"tenacity-backoff-incident": "tests/test_tenacity.py::TestWaitConditions::test_exponential_skips_power_after_reaching_max"}


@pytest.mark.parametrize("task", UPSTREAM)
def test_an_upstream_projects_discovered_commands_succeed(task, tmp_path, producer, verifier):  # noqa: F811
    cache = Path(os.environ["ASMH_EVAL_REPO_CACHE"])
    commit = eval_repository(task, tmp_path / "repo", cache=cache, solved=task in INCIDENT)
    covered(check(tmp_path / "repo", commit, tmp_path / "w", producer, verifier))
    if task in INCIDENT:                                       # as the task starts: the project's own test names the planted defect
        commit = eval_repository(task, tmp_path / "start", cache=cache)
        covered(check(tmp_path / "start", commit, tmp_path / "s", producer, verifier, INCIDENT[task]))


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


def test_every_source_file_of_simdjson_that_is_cxx_is_parsed(simdjson, tmp_path):
    """AT-FR-RU-01 with the named exception of CR-0060: exactly the two files of NOT_CXX, at these contents, are not parsed. Any other file, or
    another content of one of the two, fails. The next test proves with the compiler that neither is valid C++."""
    from asmh.repo.api import build_index
    repo = tmp_path / "repo"
    shutil.copytree(simdjson, repo)
    ix = build_index(repo, commit_tree(repo))
    print("\n" + "\n".join(f"{p}: {ix.unparsed[p]}" for p in ix.coverage()["unparsed"]))
    assert {p: hashlib.sha256((repo / p).read_bytes()).hexdigest() for p in ix.coverage()["unparsed"]} == NOT_CXX
    assert ix.coverage()["supported_source_files"] == ix.coverage()["parsed"] + len(NOT_CXX) == 449


def test_the_index_of_simdjson_is_the_committed_result(simdjson, tmp_path):
    """The committed file says what this run measures: counts, the files not parsed with digests and reasons, the code that read them."""
    repo = tmp_path / "repo"
    shutil.copytree(simdjson, repo)
    got = measure(repo, SIMDJSON["commit"])
    if os.environ.get("ASMH_WRITE_SIMDJSON_RESULT"):
        RESULT.write_text(json.dumps(got, indent=2) + "\n")
    print("\n" + json.dumps(got, indent=2))
    assert got == recorded() and {p: f["sha256"] for p, f in got["not_parsed"].items()} == NOT_CXX


def compiler(repo: Path, script: str) -> tuple[int, str]:
    r = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{repo}:/s:ro", "-w", "/s", NATIVE_IMAGE, "sh", "-c", script],
                       capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def test_the_two_unparsed_files_of_simdjson_are_no_valid_cxx(simdjson):
    assert {p: hashlib.sha256((simdjson / p).read_bytes()).hexdigest() for p in NOT_CXX} == NOT_CXX
    # the header alone, the names it uses given: a missing parenthesis in line 16 and one closing brace too many in line 65
    given = "printf '#include <string>\\n#include <string_view>\\ntemplate <class T> using simdjson_result = T;\\n' > /tmp/given.h && "
    flags = "-std=c++17 -fsyntax-only -Dsimdjson_inline=inline -DSIMDJSON_CONDITIONAL_INCLUDE -include /tmp/given.h -x c++"
    code, said = compiler(simdjson, f"{given} g++ {flags} {TYPO}")
    print("\n" + said)
    assert code == 1 and "16:82: error: expected" in said and "65:1: error: expected declaration before" in said
    code, said = compiler(simdjson, f"{given} sed \"16s/'\\[') {{/'[')) {{/; 65d\" {TYPO} > /tmp/h.h && g++ {flags} /tmp/h.h")
    assert code == 0, said                                    # with those two characters right it is valid: nothing else is wrong
    includes = subprocess.run(["grep", "-rlE", f"^[[:space:]]*#[[:space:]]*include.*{Path(TYPO).name}", str(simdjson)], capture_output=True, text=True)
    print("included by", includes.stdout.replace(str(simdjson) + "/", "").split())
    # the example: valid in the configuration that must compile, refused on purpose in the other
    assert compiler(simdjson, f"g++ -std=c++17 -fsyntax-only {EXAMPLE}")[0] == 0
    code, said = compiler(simdjson, f"g++ -std=c++17 -fsyntax-only -DCOMPILATION_TEST_USE_FAILING_CODE=1 {EXAMPLE}")
    print(said)
    assert code == 1 and "13:5: error: 'xxx' was not declared" in said
