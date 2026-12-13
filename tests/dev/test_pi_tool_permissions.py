"""Pi's tool calls ask K6 for the tools of B's registry (asmh/security/contracts/builtin-tools.yaml, S1.5.5; LLD C11,
C19.2): view -> read_file, write -> write_file, edit -> edit_file (one request per replaced span), search -> search,
shell -> shell {argv}. The params fit each registered input_schema, B's real decider on the signed base bundle
allows them, and Pi's own names are unregistered there (so a request naming them would be DENY tool_unregistered).
The write roots B's floor checks paths against come from trusted run context (`confinement`, the runtime's
confinement_of port: asmh.adapters.api.container_confinement_of), never from params."""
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
CONFINED = {**CTX, "confinement": {"workspace_root": "/workspace"}}

CALLS = [
    ("view", {"path": "app.py", "first": 2}, [("read_file", {"path": "app.py"})]),
    ("write", {"path": "app.py", "content": APP}, [("write_file", {"path": "app.py", "content": APP})]),
    ("edit", {"path": "app.py", "old": "'A'", "new": "'B'"},
     [("edit_file", {"path": "app.py", "old": "'A'", "new": "'B'"})]),
    ("edit", {"path": "app.py", "edits": [[1, 1, "def approve(x):"], [2, 3, "    return x"]]},
     [("edit_file", {"path": "app.py", "old": "def approve(e):", "new": "def approve(x):"}),
      ("edit_file", {"path": "app.py", "old": "    e['s'] = 'A'\n    return e", "new": "    return x"})]),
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
        jsonschema.validate(params, SCHEMAS[name])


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
    dec = run_permission_decider(PolicyEngine(base_registry, store), context_of=lambda run: CONFINED)
    for i, (tool, args, _want) in enumerate(CALLS):
        for name, params in T.permission_requests(read, tool, args):
            d = dec.decide(run_view(), request(name, params, idempotency_key=f"k{i}-{name}"))
            assert d["decision"] == "ALLOW", (tool, name, d)
    d = run_permission_decider(PolicyEngine(base_registry, InMemoryStateStore()), context_of=lambda run: CONFINED) \
        .decide(run_view(), request("write", {"path": "app.py", "content": APP}))
    assert d["decision"] == "DENY" and "tool_unregistered" in d["reasons"], d


def test_the_registry_lists_every_registered_name_the_mapping_uses():
    used = {n for tool, args, _ in CALLS for n, _ in T.permission_requests(read, tool, args)}
    assert used <= set(SCHEMAS)
    assert set(T.TOOLS) & set(SCHEMAS) == {"search", "shell"}       # view, edit, write are Pi's names only


def test_an_output_write_is_named_relative_and_only_the_trusted_outputs_root_admits_it(base_registry):
    """A test author (VERIFICATION_JOB, a no-effect kind) writes only its run outputs: `outputs/<name>`, relative,
    under the outputs root its confinement names. Without that root, or outside outputs/, B's floor refuses."""
    (req,) = T.permission_requests(read, "write", {"path": "outputs/t.json", "content": "{}"})
    assert req == ("write_file", {"path": "outputs/t.json", "content": "{}"})
    author = {**CTX, "role": "test_author", "task_kind": "VERIFICATION_JOB",
              "confinement": {"workspace_root": "/assurance", "outputs_root": "/tmp/asmh-outputs"}}

    def decide(ctx, params, key):
        dec = run_permission_decider(PolicyEngine(base_registry, InMemoryStateStore()), context_of=lambda run: ctx)
        return dec.decide(run_view(), request("write_file", params, idempotency_key=key))
    assert decide(author, req[1], "o1")["decision"] == "ALLOW"
    assert decide({**author, "confinement": {"workspace_root": "/assurance"}}, req[1], "o2")["decision"] == "DENY"
    assert decide(author, {"path": "app.py", "content": "{}"}, "o3")["decision"] == "DENY"


def test_b_s_floor_refuses_a_root_named_in_params_and_a_write_without_trusted_roots(base_registry):
    dec = run_permission_decider(PolicyEngine(base_registry, InMemoryStateStore()), context_of=lambda run: CTX)
    d = dec.decide(run_view(), request("write_file", {"path": "app.py", "content": APP}))
    assert d["decision"] == "DENY" and "write_outside_workspace" in d["reasons"], d
    dec = run_permission_decider(PolicyEngine(base_registry, InMemoryStateStore()), context_of=lambda run: CONFINED)
    d = dec.decide(run_view(), request("write_file", {"path": "app.py", "content": APP, "workspace_root": "/"}))
    assert d["decision"] == "DENY" and "untrusted_workspace_root" in d["reasons"], d
