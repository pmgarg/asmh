"""Gateway key file checks (S0.3.7; review 04). Synthetic keys only."""
import os

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.security.secrets import file_secret, read_secret_file

FAKE = "sk-ant-test-" + "x" * 40          # synthetic, never a real key


def _key(tmp_path, body=FAKE, dmode=0o700, fmode=0o600):
    d = tmp_path / "asmh"
    d.mkdir(mode=dmode)
    os.chmod(d, dmode)
    f = d / "anthropic-api-key"
    f.write_text(body)
    os.chmod(f, fmode)
    return f


def test_private_file_read_and_rechecked_every_call(tmp_path):
    f = _key(tmp_path, FAKE + "\n")
    s = file_secret(f)
    assert s() == FAKE
    os.chmod(f, 0o644)
    with pytest.raises(PolicyDenied, match="group or others"):
        s()


@pytest.mark.parametrize("dmode,fmode", [(0o755, 0o600), (0o700, 0o640), (0o700, 0o604)])
def test_group_or_other_access_refused(tmp_path, dmode, fmode):
    with pytest.raises(PolicyDenied, match="group or others"):
        read_secret_file(_key(tmp_path, dmode=dmode, fmode=fmode))


def test_symlink_refused_and_message_never_contains_the_value(tmp_path):
    f = _key(tmp_path)
    link = f.parent / "link"
    link.symlink_to(f)
    with pytest.raises(PolicyDenied) as e:
        read_secret_file(link)
    assert FAKE not in str(e.value)


@pytest.mark.parametrize("body", ["", "  \n", "two tokens", "k\x00ey", "é" * 10, "x" * 5000])
def test_malformed_content_refused_without_echo(tmp_path, body):
    with pytest.raises(ValidationError) as e:
        read_secret_file(_key(tmp_path, body))
    assert body.strip() == "" or body not in str(e.value)


def test_missing_file_fails_at_start_up(tmp_path):
    d = tmp_path / "asmh"
    d.mkdir(mode=0o700)
    with pytest.raises(ValidationError, match="not found"):
        file_secret(d / "nope")
