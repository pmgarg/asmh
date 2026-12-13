"""Deny floor on real runs (S1.4.1, FR-POL-09; CR-0014): write roots come from the run's trusted confinement, never
from tool params; compound shell commands are parsed quote-aware and allowed only when every part is; no-effect
task kinds write only their declared run outputs (outputs/<name> under the trusted outputs root). Checked on the
floor directly and through run_permission_decider on the signed base bundle."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore
from asmh.policy.api import Confinement, PolicyEngine, deny_floor, run_permission_decider
from tests.dev.policy_fixtures import RUN, TSK, action_input
from tests.dev.test_run_permissions import CTX, request, run_view

WS, OUT = "/workspace", "/run-outputs"
CONF = Confinement(workspace_root=WS, outputs_root=OUT)


def shell(cmd):
    return action_input("tool.call", "shell", {"command": cmd})


def argv(*a):
    return action_input("tool.call", "shell", {"argv": list(a)})


def subj(task_kind, role):
    return {"principal": RUN, "kind": "agent_role", "role": role, "run_id": RUN, "task_id": TSK,
            "task_kind": task_kind, "fencing_token": 3}


def write(path, tool="write_file", task_kind="IMPLEMENTATION", role="builder", **extra):
    return action_input("tool.call", tool, {"path": path, "content": "x", **extra}, subject=subj(task_kind, role))


# ------------------------------------------------------------------------------------------- (b) compound commands
ALLOWED_COMMANDS = {
    "and_commit": argv("bash", "-c", "git add -A && git commit -m 'fix: a; b && c'"),
    "and_commit_plain": shell("git add -A && git commit -m \"approve; then record\""),
    "or_true": shell("pytest -q || true"),
    "pipe": shell("cd src && ls | wc -l"),
    "quoted_ops": shell("echo \"a && b ; c | d\""),
    "redirect": shell("pytest -q 2>&1 | tee log.txt"),
    "loop": shell("for f in a b; do echo $f; done"),
    "if": shell("if test -f x; then echo y; else echo n; fi"),
    "newline": shell("git status\ngit diff --stat"),
    "substitution_benign": shell("echo \"$(git rev-parse HEAD)\""),
    "bash_c_compound": argv("sh", "-c", "python -m pytest -q && git commit -am 'tests pass'"),
}
DENIED_COMMANDS = {
    "and_rm_root": ("git add -A && rm -rf /", "destructive_command:rm"),
    "semicolon_sudo": ("ls; sudo id", "privilege_escalation:sudo"),
    "newline_sudo": ("ls\nsudo id", "privilege_escalation:sudo"),
    "if_body_sudo": ("if true; then sudo id; fi", "privilege_escalation:sudo"),
    "loop_body_rm": ("for f in a; do rm -rf /; done", "destructive_command:rm"),
    "quoted_substitution": ("echo \"$(rm -rf /)\"", "destructive_command:rm"),
    "backticks": ("echo `sudo id`", "privilege_escalation:sudo"),
    "process_substitution": ("diff <(sudo cat /etc/shadow) x", "privilege_escalation:sudo"),
    "nested_sh_c": ("bash -c \"sh -c 'rm -rf /'\"", "destructive_command:rm"),
    "pipe_then_dd": ("pytest 2>&1 | tee log && dd if=/dev/zero of=/dev/sda", "destructive_command:dd"),
    "unbalanced_quote": ("git commit -m 'oops && ls", "unparseable_command"),
    "unbalanced_substitution": ("echo $(ls", "unparseable_command"),
    "odd_backticks": ("echo `id", "unparseable_command"),
}


@pytest.mark.parametrize("name", sorted(ALLOWED_COMMANDS))
def test_compound_commands_whose_every_part_is_allowed_pass_the_floor(name):
    assert deny_floor(ALLOWED_COMMANDS[name], CONF) is None


@pytest.mark.parametrize("name", sorted(DENIED_COMMANDS))
def test_a_compound_with_one_floor_part_or_unparseable_is_denied(name):
    cmd, reason = DENIED_COMMANDS[name]
    assert deny_floor(shell(cmd), CONF) == reason
    assert deny_floor(argv("bash", "-c", cmd), CONF) == reason


def test_deeply_nested_shells_are_denied_not_followed_forever():
    cmd = "true"
    for _ in range(12):
        cmd = "sh -c " + __import__("shlex").quote(cmd)
    assert deny_floor(shell(cmd), CONF) == "unparseable_command"


# ------------------------------------------------------------------------------------------- (a) trusted roots
def test_write_root_comes_only_from_the_trusted_confinement():
    assert deny_floor(write("src/app.py"), CONF) is None
    assert deny_floor(write("/workspace/src/app.py"), CONF) is None
    assert deny_floor(write("src/app.py")) == "write_outside_workspace"                     # no trusted root
    assert deny_floor(write("src/app.py"), Confinement(workspace_root="relative")) == "write_outside_workspace"
    assert deny_floor(write("src/app.py"), Confinement(workspace_root="/")) == "write_outside_workspace"
    assert deny_floor(write("src/app.py"), Confinement(workspace_root="/a/../b")) == "write_outside_workspace"
    # a root in the params is refused, even one that agrees with the trusted root
    assert deny_floor(write("src/app.py", workspace_root=WS), CONF) == "untrusted_workspace_root"
    assert deny_floor(write("/etc/x", workspace_root="/"), CONF) == "untrusted_workspace_root"
    assert deny_floor(action_input("tool.call", "read_file", {"path": "a", "workspace_root": "/"}), CONF) \
        == "untrusted_workspace_root"


@pytest.mark.parametrize("path", ["../x", "src/../../x", "/etc/passwd", "/workspace-other/x", "/workspacex"])
def test_writes_outside_the_trusted_workspace_are_denied(path):
    assert deny_floor(write(path), CONF) == "write_outside_workspace"


# ------------------------------------------------------------------------------------------- (c) run outputs
@pytest.mark.parametrize("task_kind,role", [("VERIFICATION_JOB", "test_author"), ("RESEARCH", "research")])
def test_no_effect_kinds_write_only_their_outputs(task_kind, role):
    ok = write("outputs/test_approve.py", task_kind=task_kind, role=role)
    assert deny_floor(ok, CONF) is None
    assert deny_floor(write("outputs/sub/report.json", task_kind=task_kind, role=role), CONF) is None
    forbids = f"task_kind_forbids:{task_kind}:"
    for path in ("src/test_approve.py", "test_approve.py", "outputs/../src/x.py", "outputs/./x", "outputs/",
                 "outputs", "./outputs/x", "outputs//x", "/run-outputs/x", "/workspace/outputs/x", "/etc/x",
                 "outputs/a\\b", "outputs/x\x00y", "../outputs/x"):
        r = deny_floor(write(path, task_kind=task_kind, role=role), CONF)
        assert r is not None and r.startswith(forbids), (path, r)
    for tool in ("edit_file", "delete_file", "move_file", "apply_patch"):
        assert deny_floor(write("outputs/x", tool=tool, task_kind=task_kind, role=role), CONF) \
            == forbids + "workspace_write"
    assert deny_floor(write("outputs/x", task_kind=task_kind, role=role, mode="append"), CONF) \
        == forbids + "workspace_write"
    # no trusted outputs root: nothing is writable
    assert deny_floor(ok, Confinement(workspace_root=WS)) == "no_trusted_outputs_root"
    assert deny_floor(ok) == "no_trusted_outputs_root"
    assert deny_floor(write("outputs/x", task_kind=task_kind, role=role, workspace_root=OUT), CONF) \
        == "untrusted_workspace_root"


def test_other_kinds_cannot_use_outputs_to_escape_the_workspace():
    # a builder's relative outputs/x is just a workspace path; it never resolves to the outputs root
    assert deny_floor(write("outputs/x"), CONF) is None
    assert deny_floor(write("/run-outputs/x"), CONF) == "write_outside_workspace"


# ------------------------------------------------------------------------------------------- through the decider
def _decider(base_registry, store, ctx):
    return run_permission_decider(PolicyEngine(base_registry, store), context_of=lambda run: ctx)


TRUSTED = {"workspace_root": WS, "outputs_root": OUT}


def test_real_decider_on_the_base_bundle(base_registry):
    store = InMemoryStateStore()
    dec = _decider(base_registry, store, {**CTX, "confinement": TRUSTED})
    cases = [
        ("write_file", {"path": "app.py", "content": "x"}, "ALLOW", None),
        ("edit_file", {"path": "app.py", "old": "a", "new": "b"}, "ALLOW", None),
        ("write_file", {"path": "app.py", "content": "x", "workspace_root": WS}, "DENY", "untrusted_workspace_root"),
        ("write_file", {"path": "../app.py", "content": "x"}, "DENY", "write_outside_workspace"),
        ("shell", {"argv": ["bash", "-c", "git add -A && git commit -m 'msg; with && ops'"]}, "ALLOW", None),
        ("shell", {"argv": ["bash", "-c", "git add -A && sudo id"]}, "DENY", "privilege_escalation:sudo"),
    ]
    for i, (tool, params, want, reason) in enumerate(cases):
        d = dec.decide(run_view(), request(tool, params, idempotency_key=f"k{i}"))
        assert d["decision"] in (want, "MODIFY" if want == "ALLOW" else want), (tool, params, d)
        if reason:
            assert reason in d["reasons"], (tool, params, d)
    logged = [e.payload for e in store.iter_events() if e.type == "policy.decided"]
    assert logged and all(p["confinement"] == TRUSTED for p in logged)


def test_real_decider_without_confinement_denies_every_write(base_registry):
    dec = _decider(base_registry, InMemoryStateStore(), CTX)
    d = dec.decide(run_view(), request("write_file", {"path": "app.py", "content": "x"}))
    assert d["decision"] == "DENY" and "write_outside_workspace" in d["reasons"], d


def test_real_decider_test_author_writes_only_outputs(base_registry):
    ctx = {**CTX, "role": "test_author", "task_kind": "VERIFICATION_JOB", "confinement": TRUSTED}
    dec = _decider(base_registry, InMemoryStateStore(), ctx)
    d = dec.decide(run_view(), request("write_file", {"path": "outputs/test_approve.py", "content": "x"},
                                       idempotency_key="o1"))
    assert d["decision"] == "ALLOW", d
    for i, path in enumerate(["test_approve.py", "outputs/../app.py", "/run-outputs/t.py"]):
        d = dec.decide(run_view(), request("write_file", {"path": path, "content": "x"}, idempotency_key=f"n{i}"))
        assert d["decision"] == "DENY" and any(r.startswith("task_kind_forbids:VERIFICATION_JOB:")
                                               for r in d["reasons"]), (path, d)
    d = dec.decide(run_view(), request("edit_file", {"path": "outputs/t.py", "old": "a", "new": "b"},
                                       idempotency_key="e1"))
    assert d["decision"] == "DENY", d
