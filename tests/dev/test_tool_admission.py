"""S1.5.5 on the runtime path (NFR-SE-04, AT-NFR-SE-04): every tool a Pi run is offered is admitted against B's
registry by the digest of the registered definition it is exposed as, before the run starts."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema
import pytest
import yaml

from asmh.adapters.tools import REGISTERED_AS, REGISTERED_DEFINITIONS, TOOLS, admit_tools, definition_digest, \
    permission_requests
from asmh.core.interfaces import PolicyDenied
from asmh.security.tools import ToolRegistry

ROOT = Path(__file__).resolve().parents[2]


def test_every_offered_pi_tool_is_exposed_as_registered_definitions_the_packaged_registry_admits():
    assert set(REGISTERED_AS) == set(TOOLS)
    got = admit_tools(ToolRegistry.packaged(), TOOLS)
    assert got == {n: definition_digest(n) for names in REGISTERED_AS.values() for n in names}
    src = {t["name"]: t for t in yaml.safe_load((ROOT / "asmh/security/contracts/builtin-tools.yaml").read_text())["tools"]}
    for n, d in REGISTERED_DEFINITIONS.items():          # the same definition, not just the same digest by chance
        assert {k: src[n][k] for k in d} == d


@pytest.mark.parametrize("tool,args", [
    ("view", {"path": "app/a.py"}), ("write", {"path": "a.py", "content": "x"}),
    ("edit", {"path": "a.py", "old": "x", "new": "y"}), ("search", {"term": "def", "path": "app"}),
    ("shell", {"command": "ls"})])
def test_each_translated_request_is_valid_for_the_admitted_definition(tool, args):
    reqs = permission_requests(lambda p: "x\n", tool, args)
    assert reqs and all(n in REGISTERED_AS[tool] for n, _ in reqs)
    for n, params in reqs:
        jsonschema.validate(params, REGISTERED_DEFINITIONS[n]["input_schema"])


def _registry(mutate):
    doc = json.loads((ROOT / "asmh/security/contracts/tool-registry.json").read_text())
    doc = copy.deepcopy(doc)
    by_name = {e["name"]: e for e in doc["entries"]}
    mutate(by_name)
    doc["entries"] = list(by_name.values())
    return ToolRegistry.from_records(doc["entries"], doc["version"])


@pytest.mark.parametrize("mutate,why", [
    (lambda es: es["shell"].update(digest="sha256:" + "1" * 64), "does not match its pinned digest"),
    (lambda es: es["edit_file"].update(status="REVOKED"), "is REVOKED"),
    (lambda es: es.pop("search"), "is not registered"),
])
def test_a_missing_revoked_or_digest_mismatched_entry_is_refused(mutate, why):
    with pytest.raises(PolicyDenied, match=why):
        admit_tools(_registry(mutate), TOOLS)


def test_a_tool_with_no_registered_definition_is_refused():
    with pytest.raises(PolicyDenied, match="no registered definition"):
        admit_tools(ToolRegistry.packaged(), ["view", "browser"])


def test_only_the_offered_tools_are_admitted():
    reg = _registry(lambda es: es["shell"].update(digest="sha256:" + "1" * 64))
    assert set(admit_tools(reg, ["view", "edit"])) == {"read_file", "edit_file"}   # shell not offered: not needed
