"""Pi's tool calls ask K6 for the tools of B's registry (asmh/security/contracts/builtin-tools.yaml, S1.5.5; LLD C11,
C19.2): view -> read_file, write -> write_file, edit -> edit_file (one request per replaced span), search -> search,
shell -> shell {argv}. The params fit each registered input_schema, B's real decider on the signed base bundle
allows them, and Pi's own names are unregistered there (so a request naming them would be DENY tool_unregistered).
A write also names `workspace_root` (B's deny floor refuses a write without one; the registry's input_schema does
not list it, so the schema check here is on the registered fields)."""
from __future__ import annotations

from pathlib import Path

import jsonschema
import pytest
import yaml

from asmh.adapters import tools as T
from asmh.core.api import InMemoryStateStore
from asmh.policy.api import PolicyEngine, run_permission_decider
from tests.dev.test_run_permissions import CTX, request, run_view

REGISTRY = yaml.safe_load((Path(__file__).resolve().parents[2] / "asmh/security/contracts/builtin-tools.yaml")
                          .read_text())["tools"]
SCHEMAS = {t["name"]: t["input_schema"] for t in REGISTRY}
APP = "def approve(e):\n    e['s'] = 'A'\n    return e\n"
WS = {"workspace_root": "/workspace"}

CALLS = [
    ("view", {"path": "app.py", "first": 2}, [("read_file", {"path": "app.py"})]),
    ("write", {"path": "app.py", "content": APP}, [("write_file", {"path": "app.py", "content": APP, **WS})]),
    ("edit", {"path": "app.py", "old": "'A'", "new": "'B'"},
     [("edit_file", {"path": "app.py", "old": "'A'", "new": "'B'", **WS})]),
    ("edit", {"path": "app.py", "edits": [[1, 1, "def approve(x):"], [2, 3, "    return x"]]},
     [("edit_file", {"path": "app.py", "old": "def approve(e):", "new": "def approve(x):", **WS}),
      ("edit_file", {"path": "app.py", "old": "    e['s'] = 'A'\n    return e", "new": "    return x", **WS})]),
    ("search", {"term": "approve"}, [("search", {"pattern": "approve"})]),
    ("search", {"term": "approve", "path": "src"}, [("search", {"pattern": "approve", "path": "src"})]),
    ("shell", {"command": "pytest -q"}, [("shell", {"argv": ["bash", "-c", "pytest -q"]})]),
]


def read(path):
    assert path == "app.py"
    return APP


@pytest.mark.parametrize("tool,args,want", CALLS, ids=[f"{c[0]}-{i}" for i, c in enumerate(CALLS)])
def test_each_pi_call_names_registered_tools_with_schema_valid_params(tool, args, want):
    got = T.permission_requests(read, tool, args)
    assert got == want
    for name, params in got:
        jsonschema.validate({k: v for k, v in params.items() if k != "workspace_root"}, SCHEMAS[name])


def test_line_edits_name_the_lines_as_the_earlier_spans_leave_them():
    # the second span is read from the file after the first replaced one line with two
    got = T.permission_requests(read, "edit", {"path": "app.py", "edits": [[1, 1, "# c\ndef approve(e):"],
                                                                         [3, 3, "    e['s'] = 'B'"]]})
    assert [p["old"] for _, p in got] == ["def approve(e):", "    e['s'] = 'A'"]


@pytest.mark.parametrize("tool,args", [
    ("edit", {"path": "app.py", "edits": [[3, 9, "x"]]}),       # out of range
    ("edit", {"path": "app.py", "edits": [["1", 1, "x"]]}),     # not integers
    ("edit", {"path": "app.py", "edits": []}),
    ("edit", {"path": "app.py"}),
    ("write", {"path": "app.py"}),
    ("shell", {}),
    ("unknown", {"path": "app.py"}),
])
def test_a_call_that_cannot_be_described_is_refused_not_guessed(tool, args):
    assert T.permission_requests(read, tool, args) is None


def test_b_s_real_decider_allows_the_registered_requests_and_not_pi_s_own_names(base_registry):
    store = InMemoryStateStore()
    dec = run_permission_decider(PolicyEngine(base_registry, store), context_of=lambda run: CTX)
    for i, (tool, args, _want) in enumerate(CALLS):
        for name, params in T.permission_requests(read, tool, args):
            d = dec.decide(run_view(), request(name, params, idempotency_key=f"k{i}-{name}"))
            assert d["decision"] == "ALLOW", (tool, name, d)
    d = run_permission_decider(PolicyEngine(base_registry, InMemoryStateStore()), context_of=lambda run: CTX) \
        .decide(run_view(), request("write", {"path": "app.py", "content": APP}))
    assert d["decision"] == "DENY" and "tool_unregistered" in d["reasons"], d


def test_the_registry_lists_every_registered_name_the_mapping_uses():
    used = {n for tool, args, _ in CALLS for n, _ in T.permission_requests(read, tool, args)}
    assert used <= set(SCHEMAS)
    assert set(T.TOOLS) & set(SCHEMAS) == {"search", "shell"}       # view, edit, write are Pi's names only


def test_an_output_write_names_its_absolute_path_under_the_outputs_root():
    got = T.permission_requests(read, "write", {"path": "outputs/t.json", "content": "{}"}, workspace_root="/assurance",
                                outputs=("outputs/", "/tmp/asmh-outputs"))
    assert got == [("write_file", {"path": "/tmp/asmh-outputs/t.json", "content": "{}",
                                   "workspace_root": "/tmp/asmh-outputs"})]


def test_b_s_floor_refuses_a_write_that_names_no_workspace_root(base_registry):
    """Why the root is sent: without it the floor answers DENY write_outside_workspace."""
    dec = run_permission_decider(PolicyEngine(base_registry, InMemoryStateStore()), context_of=lambda run: CTX)
    d = dec.decide(run_view(), request("write_file", {"path": "app.py", "content": APP}))
    assert d["decision"] == "DENY" and "write_outside_workspace" in d["reasons"], d
