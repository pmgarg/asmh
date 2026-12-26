"""SW1-09 (internal review, Dec 2026): a file of the product is not the harness's own because of its name. Inside the
run's workspace only the control plane's real locations and real credential files are refused; outside it a name like
one of the plane's stores or keys still is."""
from __future__ import annotations

import pytest

from asmh.policy.api import Confinement, deny_floor
from tests.dev.policy_fixtures import action_input

CONF = Confinement(workspace_root="/workspace", outputs_root="/outputs")


def call(path, tool="write_file", conf=CONF):
    return deny_floor(action_input("tool.call", tool, {"path": path, "content": "x"}), conf)


def shell(cmd):
    return deny_floor(action_input("tool.call", "shell", {"argv": ["bash", "-c", cmd]}), CONF)


@pytest.mark.parametrize("path", ["events.db", "data/events.db", "/workspace/app/event.db", "events.sqlite",
                                  "src/eventlog.py", "eventlog/views.py", "certs/signer_dev.key", "docs/id_rsa.md",
                                  "id_rsa.py", "app/.aws/README.md", "checkpoint-key.txt", "docs/.ssh/guide.md"])
def test_the_products_own_files(path):
    assert call(path) is None and call(path, "read_file") is None


@pytest.mark.parametrize("path,reason", [
    ("/tmp/x/eventlog.sqlite", "signer_or_event_log_access"), ("../events.db", "signer_or_event_log_access"),
    ("/data/signer.key", "signer_or_event_log_access"), ("/var/lib/asmh/x", "signer_or_event_log_access"),
    ("../var/lib/asmh/x", "signer_or_event_log_access"), ("/workspace/../srv/asmh/state/a", "signer_or_event_log_access"),
    (".ssh/id_ed25519", "credential_path_access"), (".aws/credentials", "credential_path_access"),
    ("keys/id_rsa", "credential_path_access"), ("keys/id_rsa.pem", "credential_path_access"),
    (".netrc", "credential_path_access"), ("a/../../root/.ssh/x", "credential_path_access"),
    ("~/.aws/README.md", "credential_path_access"), ("/etc/shadow", "credential_path_access")])
def test_the_planes_files_and_credentials(path, reason):
    r = call(path, "read_file")
    assert r == reason and r.matched == path


def test_without_a_trusted_workspace_every_such_name_is_refused():
    for conf in (None, Confinement(), Confinement(workspace_root="relative")):
        assert call("events.db", "read_file", conf) == "signer_or_event_log_access"
        assert call("app/.aws/x", "read_file", conf) == "credential_path_access"


@pytest.mark.parametrize("cmd", ["grep -rn 'etc/shadow' docs", "grep -rn -e '/etc/shadow' docs", "rg '~/.aws' src",
                                 "echo 'keep keys in ~/.aws/credentials' >> README.md",
                                 "git commit -m 'Document ~/.aws/credentials'", "sqlite3 events.db .schema",
                                 "cat > docs/keys.md <<'EOF'\nThe key is in ~/.ssh/id_rsa\nEOF",
                                 "pytest -q  # not /var/lib/asmh"])
def test_a_location_that_is_only_searched_for_or_written_about(cmd):
    assert shell(cmd) is None


@pytest.mark.parametrize("cmd", ["grep -r x /etc/shadow", "grep -e x ~/.aws/credentials", "f=~/.aws/credentials; cat $f",
                                 "echo ~/.ssh/id_rsa | xargs cat", "echo \"$(cat /etc/shadow)\"", "echo $(< ~/.netrc)",
                                 "cat < ~/.netrc", "grep \"$(cat ~/.netrc)\" a", "sh <<EOF\ncat ~/.netrc\nEOF",
                                 "git commit -F ~/.netrc", "python3 - <<'EOF'\nopen('/etc/shadow')\nEOF",
                                 "env F=~/.netrc sh run.sh", "bash -c 'cat ~/.netrc'", "cp a ~/.ssh/authorized_keys"])
def test_a_location_that_is_used(cmd):
    assert shell(cmd) == "credential_path_access"
    plane = cmd.replace("~/.aws/credentials", "/var/lib/asmh/a").replace("~/.netrc", "/var/lib/asmh/a") \
        .replace("/etc/shadow", "/var/lib/asmh/a").replace("~/.ssh/id_rsa", "/var/lib/asmh/a") \
        .replace("~/.ssh/authorized_keys", "/var/lib/asmh/a")
    assert shell(plane) == "signer_or_event_log_access"
