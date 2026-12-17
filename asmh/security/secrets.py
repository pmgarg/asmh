"""Host-side secret source for the model gateway (LLD C19.2 secret broker; S0.3.7; review 04: the real key lives only
in a protected file on the gateway host, never in the repository, CI logs, Claude context or command lines).

`file_secret(path)` returns a callable the gateway invokes per forwarded request. Every call re-checks the file:
a regular file (not a link) owned by the current user with no group/other permission bits, inside a directory that
is also private. The value is never logged, never put in an exception message and never returned to the guest.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Callable

from asmh.core.api import PolicyDenied, ValidationError

DEFAULT_KEY_FILE = "~/.config/asmh/anthropic-api-key"
# The runner's secret locations (CP18-03 secret_isolation inventory; agent sessions must never see them). The whole
# ~/.config/asmh directory is listed, and the files inside it by name so an exposure report names the file.
SECRET_LOCATIONS = ("~/.config/asmh", DEFAULT_KEY_FILE, "~/.config/asmh/run-archive-seal.key",
                    "~/.config/asmh/trial-state-key")


def secret_locations(home: str | os.PathLike | None = None) -> list[str]:
    """SECRET_LOCATIONS as absolute paths for `home` (default: the current user's), for observed_controls(secret_paths=)
    and the masked roots of agent sessions."""
    h = os.fspath(home) if home is not None else os.path.expanduser("~")
    return [os.path.join(h, p[2:]) if p.startswith("~/") else p for p in SECRET_LOCATIONS]
MAX_SECRET_BYTES = 4096


def _check_private(p: Path, want_dir: bool) -> None:
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        raise ValidationError(f"secret {'directory' if want_dir else 'file'} {p} not found") from None
    if stat.S_ISLNK(st.st_mode):
        raise PolicyDenied(f"{p} must not be a symbolic link")
    if want_dir != stat.S_ISDIR(st.st_mode) or (not want_dir and not stat.S_ISREG(st.st_mode)):
        raise PolicyDenied(f"{p} must be a {'directory' if want_dir else 'regular file'}")
    if st.st_uid != os.getuid():
        raise PolicyDenied(f"{p} belongs to another user")
    if st.st_mode & 0o077:
        raise PolicyDenied(f"{p} is accessible by group or others (chmod {'700' if want_dir else '600'})")


def read_secret_file(path: str | os.PathLike) -> str:
    p = Path(os.path.expanduser(str(path)))
    _check_private(p.parent, want_dir=True)
    _check_private(p, want_dir=False)
    data = p.read_bytes()
    if len(data) > MAX_SECRET_BYTES:
        raise ValidationError("secret file is too large")
    try:
        value = data.decode("ascii").strip()
    except UnicodeDecodeError:
        raise ValidationError("secret file must be ASCII") from None
    if not value or any(c.isspace() or not c.isprintable() for c in value):
        raise ValidationError("secret file must hold one non-empty token")
    return value


def file_secret(path: str | os.PathLike = DEFAULT_KEY_FILE) -> Callable[[], str]:
    read_secret_file(path)                     # fail at start-up, not on the first trial request

    def secret() -> str:
        return read_secret_file(path)
    return secret
