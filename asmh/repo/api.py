"""Public interface of C08 Repository understanding (LLD-C08; phase 2 workstream w1).

* S2.1.1 (FR-RU-01, C08.1): `build_index(root, commit)` builds the per-commit index: ripgrep text search
  (`RepoIndex.search`), the Tree-sitter symbol graph (definitions, references, imports, calls, inheritance), the
  configuration-key index, the interface index (HTTP routes, message topics, protocol messages, DB tables, exported
  library symbols) and the list of files it could not parse. `discover` proposes build and test commands from the
  manifests and CI configuration; `validate` runs them once through a sandboxed `CommandRunner` (MICROVM only).
* S2.1.2 (FR-RU-02, C08.2, C08.3): `CoverageMap` holds per-test coverage of one commit; `analyse` computes the
  reverse-dependency closure of a `Change` to a fixpoint and returns a K5 impact-analysis-report with COMPLETE or
  APPROXIMATE results and the conservative verification scope.

Implementation status is tracked per story in governance/implementation-ledger.json.
"""
from asmh.repo.coverage import CoverageMap, changed_since  # noqa: F401
from asmh.repo.discovery import (Command, CommandRunner, Discovery, RunOutcome, SANDBOX_ISOLATION,  # noqa: F401
                                 discover, run_order, validate, validated_commands)
from asmh.repo.impact import COST_LIMIT, WHOLE_REPOSITORY, Change, analyse, component_of, diff_change, mutation_scope  # noqa: F401
from asmh.repo.index import (EDGE_KINDS, HUB_PREFIXES, TEST_FILE, RepoIndex, Symbol, build_index, checkout_state,  # noqa: F401
                             normalise_route)
from asmh.repo.pyimports import python_imports  # noqa: F401
from asmh.repo.script_loads import ADDRESS, FOLDER, OPEN_MODULES, page_loads, script_loads  # noqa: F401
from asmh.repo.signatures import symbols as language_symbols  # noqa: F401
from asmh.repo.sources import UNKNOWN as UNKNOWN_LANGUAGE, git_text, language as source_language, python_code  # noqa: F401

__all__ = ["COST_LIMIT", "EDGE_KINDS", "HUB_PREFIXES", "SANDBOX_ISOLATION", "Change", "Command", "CommandRunner",
           "CoverageMap", "Discovery", "RepoIndex", "RunOutcome", "Symbol", "TEST_FILE", "UNKNOWN_LANGUAGE", "WHOLE_REPOSITORY", "analyse", "build_index", "changed_since",
           "checkout_state", "component_of", "diff_change", "discover", "git_text", "language_symbols", "mutation_scope", "normalise_route", "python_imports", "ADDRESS", "FOLDER", "OPEN_MODULES", "page_loads", "script_loads", "run_order", "source_language", "validate",
           "validated_commands"]
