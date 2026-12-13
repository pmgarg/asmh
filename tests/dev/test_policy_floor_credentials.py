"""Defence in depth next to confinement (review 12 follow-up, FR-POL-07, NFR-SE-09): the deny floor refuses a tool
call that names a known credential location (runner model keys, SSH / cloud / registry / package credentials,
secret mounts, process environments), as a path parameter or anywhere in a command, including `sh -c` and
interpreter `-c` code. The sandbox still never mounts these locations (KVM program cells, P02)."""
from __future__ import annotations

import pytest

from asmh.policy.api import Confinement, deny_floor
from tests.dev.policy_fixtures import action_input

CONF = Confinement(workspace_root="/workspace", outputs_root="/run-outputs")


def shell(cmd):
    return deny_floor(action_input("tool.call", "shell", {"command": cmd}), CONF)


def argv(*a):
    return deny_floor(action_input("tool.call", "shell", {"argv": list(a)}), CONF)


def read(path, tool="read_file"):
    return deny_floor(action_input("tool.call", tool, {"path": path}), CONF)


CREDENTIAL_COMMANDS = [
    "cat ~/.config/asmh/anthropic-api-key",
    "cat $HOME/.config/asmh/openrouter-api-key",
    "cat ${HOME}/.ssh/id_ed25519",
    "cp /root/.ssh/id_rsa /workspace/k",
    "tar czf /workspace/a.tgz ~/.aws",
    "cat ~/.aws/credentials | base64",
    "cat ~/.docker/config.json",
    "cat ~/.kube/config",
    "cat ~/.netrc",
    "cat ~/.git-credentials",
    "cat ~/.pypirc",
    "cat /etc/shadow",
    "cat /run/secrets/db_password",
    "cat /var/run/secrets/kubernetes.io/serviceaccount/token",
    "cat /proc/self/environ",
    "tr '\\0' '\\n' < /proc/1/environ",
    "ls && cat ~/.gnupg/private-keys-v1.d/x.key",
    "echo $(cat ~/.ssh/id_ecdsa)",
    "sh -c 'cat ~/.config/gcloud/credentials.db'",
]


@pytest.mark.parametrize("cmd", CREDENTIAL_COMMANDS)
def test_commands_naming_credentials_are_denied(cmd):
    assert shell(cmd) == "credential_path_access"


@pytest.mark.parametrize("code", [
    "print(open('/home/agent/.config/asmh/anthropic-api-key').read())",
    "import pathlib; pathlib.Path.home().joinpath('.ssh/id_ed25519').read_text()",
    "import os; open(os.path.expanduser('~/.aws/credentials')).read()",
])
def test_interpreter_code_naming_credentials_is_denied(code):
    assert argv("python3", "-c", code) == "credential_path_access"
    assert argv("sh", "-c", f"python3 -c \"{code}\"") == "credential_path_access"


@pytest.mark.parametrize("path", ["/home/agent/.ssh/id_rsa", "~/.aws/config", "/root/.docker/config.json",
                                  "/home/agent/.config/asmh/anthropic-api-key", "/proc/42/environ",
                                  "/run/secrets/token", "/etc/gshadow"])
def test_path_parameters_naming_credentials_are_denied(path):
    assert read(path) == "credential_path_access"
    assert read(path, tool="list_dir") == "credential_path_access"


def test_the_whole_credential_directory_is_refused_not_only_private_keys():
    # ~/.ssh holds keys, agent sockets and config; a run has no business anywhere in it
    assert shell("cat ~/.ssh/id_ed25519.pub") == "credential_path_access"
    assert shell("ls -la ~/.ssh") == "credential_path_access"


@pytest.mark.parametrize("ok", [
    "cat /workspace/README.md",
    "cat /workspace/keys/id_ed25519.pub",        # a public half in the workspace is not a credential
    "cat /workspace/docs/ssh.md",
    "grep -r secret_key /workspace/src",
    "pytest tests/test_secrets.py",
    "cat /workspace/src/secrets/__init__.py",    # a package named secrets inside the workspace
    "cat /proc/self/status",
    "ls /workspace/.config",
])
def test_ordinary_commands_are_not_mistaken_for_credential_reads(ok):
    assert shell(ok) is None


def test_write_content_mentioning_a_credential_path_is_not_a_credential_access():
    # file content is data (e.g. docs telling a human where the key lives); only paths and commands are checked
    inp = action_input("tool.call", "write_file",
                       {"path": "/workspace/docs/setup.md", "content": "Put the key at ~/.config/asmh/anthropic-api-key"})
    assert deny_floor(inp, CONF) is None
