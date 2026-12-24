"""S2.1.1 (AT-FR-RU-01): what the index says about ALL source files of simdjson v3.9.4 (SLICE-2), and the committed result of that check.

`measure` indexes a whole checkout; RESULT is what it gave, written by the full check (network) and compared with it on every later run:

    ASMH_WRITE_SIMDJSON_RESULT=1 tools/discovery_eval_repos.sh CACHE_DIR -s -k "simdjson and result"      # writes RESULT
    tools/discovery_eval_repos.sh CACHE_DIR -s -k "simdjson and not commands"                             # compares, runs the compiler

RESULT is a measurement and no acceptance: AT-FR-RU-01 asks for 100 % and two files are not parsed. NOT_CXX are those two, the named
exception of CR-0060, with their digests. RESULT holds the digests of the code that reads C
and C++ (cmacros.py, langs.py) and the grammar versions, so a result of an older reader is noticed by test_p2_cxx_index.py. Anybody who
can commit can write RESULT; the full check is what tells."""
from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

from asmh.repo.api import build_index
from asmh.repo.langs import grammar_versions
from tests.dev.discovery_world import commit_tree

ROOT = Path(__file__).resolve().parents[2]
RESULT = ROOT / "tests/dev/data/simdjson-v3.9.4-index-result.json"
COMMAND = 'tools/discovery_eval_repos.sh CACHE_DIR -s -k "simdjson and not commands"'
TYPO = "include/simdjson/generic/ondemand/json_path_to_pointer_conversion-inl.h"
EXAMPLE = "tests/compilation_failure_tests/example_compiletest.cpp"
NOT_CXX = {TYPO: "3a5154a3fefe2cc5b2660035ad0ef9c74da4deae6272903c55935888b80582b0",
           EXAMPLE: "7d0d798b465189a36eeceb01ac69b0e06ad2e4ed80a4598d698d9a8f242ce560"}


def reader() -> dict:
    return {"files": {p: "sha256:" + hashlib.sha256((ROOT / p).read_bytes()).hexdigest() for p in ("asmh/repo/cmacros.py", "asmh/repo/langs.py")},
            "grammars": grammar_versions()}


def measure(repo: Path, commit: str) -> dict:
    """The result of the full check on ``repo``: the files of simdjson at ``commit``, without a history (it is committed here). `git archive`
    leaves out four dot files of the commit's tree, none of them source."""
    ix = build_index(repo, commit_tree(repo))
    cov = ix.coverage()
    tree = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD^{tree}"], check=True, capture_output=True, text=True).stdout.strip()
    return {"what": "the repository index on every source file of simdjson v3.9.4; a measurement, not an acceptance",
            "acceptance": f"AT-FR-RU-01 asks for 100 %: {cov['parsed']} of {cov['supported_source_files']}. The files not "
                          "parsed are no valid C++, the named exception of CR-0060.",
            "repository": "https://github.com/simdjson/simdjson", "commit": commit, "tree_of_git_archive": tree, "command": COMMAND,
            "source_files": cov["supported_source_files"], "parsed": cov["parsed"],
            "parsed_only_with_macros_set_aside": len(cov["repaired"]),
            "not_parsed": {p: {"sha256": hashlib.sha256((repo / p).read_bytes()).hexdigest(), "git_blob": ix.files[p]["blob"],
                               "reason": ix.unparsed[p]} for p in cov["unparsed"]},
            "reader": reader()}


def recorded() -> dict:
    return json.loads(RESULT.read_text())
