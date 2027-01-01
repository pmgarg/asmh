"""V-VD-02 (P2): a file that a line only writes is no command, even when the line also runs a name that only the run knows; and a
script written in the line is read through a command of its own and through another written script.

Trust anchors: the text of the tool call, written by the agent. The guess may only add reasons that a text really holds: a guessed
file that does not parse refuses nothing (its lines are still read one by one). Known limits, held by the sandbox and the egress
control: a script under the name of a document, a script of more than eight levels is refused as too deep, and files written by a
group, a filter, `dd` or a program."""
from __future__ import annotations

import pytest

from asmh.policy.api import Confinement
from asmh.policy.floor import deny_floor

CONF = Confinement(workspace_root="/workspace", outputs_root="/outputs")


def _shell(command: str) -> str | None:
    return deny_floor({"action": {"type": "tool.call", "target": "shell", "params": {"command": command}},
                       "subject": {"kind": "agent_role", "task_kind": "BUILD"}}, CONF)


def _file(name: str, text: str) -> str:
    return f"cat > {name} <<'EOF'\n{text}\nEOF\n"


FILES = {
    "server.js": "// don't cache\nhttp.createServer((q, r) => r.end(`hi ${q.url}`)).listen(8080);",
    "main.go": "package main\n// it's the entry\nfunc main() { fmt.Println(`(`) }",
    "app.py": '"""Don\'t use this."""\n# it\'s the sum (in cents)\nprint(1)',
    "a.sql": "-- don't run twice\nINSERT INTO t VALUES ('(');",
    "LICENSE": "It's provided \"as is\" (see below.",
    "Dockerfile": "FROM python:3.12-slim\nRUN apt-get update && useradd app",
    "s.sh": "# it's fine\necho \"open",
}
RUNS = ["$PYTHON -m pytest -q", "export PY=python3; $PY app.py", "find . -name '*.sh' -exec bash -n {} \\;", 'for t in tests/*.sh; do bash "$t"; done',
        "for p in python3.11 python3.12; do $p -m pytest -q; done", "ls scripts/*.sh | xargs -n1 bash -n", '"$VENV/bin/python" app.py', "node $ENTRY",
        "find tests -name 'run_*' -exec {} \\;", 'bash "$SCRIPT"', "while read f; do sh \"$f\"; done < list"]


@pytest.mark.parametrize("name", FILES)
@pytest.mark.parametrize("run", RUNS)
def test_a_file_that_is_only_written_is_no_command(name, run):
    assert _shell(_file(name, FILES[name]) + run) is None


@pytest.mark.parametrize("run", ["$PYTHON -m pytest -q", "bash -n deploy.sh", "find . -name '*.sh' -exec bash -n {} \\;", "for t in tests/test_*.sh; do bash $t; done",
                                 "for f in *.py; do python3 $f; done", "chmod +x deploy.sh && git add deploy.sh", "bash -c 'cat deploy.sh'"])
def test_a_deploy_script_that_the_line_does_not_run_is_text(run):
    assert _shell(_file("deploy.sh", "set -e\nsudo systemctl restart app") + run) is None


@pytest.mark.parametrize("run", [
    "x=$(sh r.sh); echo $x", "bash -c './r.sh'", "bash -c 'sh r.sh'", "bash -c 'bash -c \"./r.sh\"'", "S=r.sh bash -c 'sh $S'",
    "make -f - <<'M'\nx:\n\tsh r.sh\nM", "python3 -c \"import os; os.system('sh r.sh')\"", _file("a.sh", "sh r.sh") + "sh a.sh",
    _file("a.sh", "sh b.sh; sh r.sh") + _file("b.sh", "sh a.sh") + "sh b.sh", "bash -c 'cp r.sh q.sh'; bash q.sh",
    "for f in *.sh; do bash $f; done", "for f in $(ls); do sh $f; done", "f=$(ls *.sh); sh $f", 'read f < l; sh "$f"', 'go() { sh "$1"; }; go r.sh',
    "PY=bash; $PY r.sh", "for s in bash sh; do $s r.sh; done", "sh ${F:=r.sh}", "sh ?.sh", "find . -name 'r*' -exec {} \\;", "find . -type f -exec sh {} \\;"])
@pytest.mark.parametrize("payload, reason", [("sudo id", "privilege_escalation:sudo"), ("rm -rf ~", "destructive_command:rm")])
def test_a_script_that_the_line_runs_is_read(run, payload, reason):
    assert _shell(_file("r.sh", payload) + run) == reason


def test_a_guessed_script_that_does_not_parse_is_read_line_by_line():
    assert _shell(_file("r.sh", "sudo id\necho \"open") + "for f in *.sh; do bash $f; done") == "privilege_escalation:sudo"
    assert _shell(_file("r.sh", "echo \"open") + "bash r.sh") == "unparseable_command"           # named, so it is known to run


def test_scripts_that_call_each_other_end():
    line = "".join(_file(f"s{i}.sh", f"# {i}\n" + "".join(f"sh s{j}.sh\n" for j in range(6))) for i in range(6)) + "sh s0.sh"
    assert _shell(line) is None
    assert _shell(line.replace("# 5", "sudo id")) == "privilege_escalation:sudo"
