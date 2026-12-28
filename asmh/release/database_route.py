"""CR-0130 (PROPOSED, not approved): the one way by which the vulnerability database comes (NFR-SE-01; trust-zones.yaml: build_service has the network
class registry_proxy_only).

  python -I -B -m asmh.release.database_route        as root's unit starts it, under a user without a name and without files

It is the harness's egress proxy (asmh.security.egress_proxy) for one asker and a short list: the two registries that publish the database and the host to which
one of them sends for the content. Each request names its host, each address of that host is looked at, and no redirect is followed here. The program that fetches the
database may speak with this address alone (tools/setup_zones.py), so there is no way beside it.

Trusted, and who can write it: the list is this file's. The word that lets an asker in is root's, given by systemd to the two programs. What comes is
signed by nobody: Trivy checks TLS and the digests that the registry names, and the report says which database it was."""
from __future__ import annotations

import base64
import binascii
import hmac
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, Unavailable
from asmh.security.api import EgressProxy

HOSTS = ("mirror.gcr.io:443", "ghcr.io:443", "pkg-containers.githubusercontent.com:443")
ADDRESS, PORT = "127.0.0.3", 18473             # of this computer alone, and no address that another service's unit may speak with
CREDENTIAL, VARIABLE = "registry-route", "ASMH_REGISTRY_ROUTE"
ROLE, ASKER = "build_service", {"run_id": "vulnerability-database", "project_id": "asmh-builder"}


class DatabaseRoute(EgressProxy):
    def __init__(self, word: str, *, log: Callable[[Mapping[str, Any]], None], **more: Any):
        if len(word) < 32:
            raise Unavailable("the word for the way of the vulnerability database is missing or too short")
        self._word = word.encode()
        super().__init__(identity=None, run_profile=lambda _run: ROLE, allowlist=lambda *_: (), registries=lambda _project: HOSTS, log=log, **more)

    def authorize(self, proxy_authorization: str | None) -> dict[str, Any]:
        """The programs of Go name a proxy's password in the Basic form."""
        scheme, _, given = (proxy_authorization or "").partition(" ")
        try:
            said = base64.b64decode(given, validate=True).partition(b":")[2] if scheme.lower() == "basic" else b""
        except (binascii.Error, ValueError):
            said = b""
        if not hmac.compare_digest(said, self._word):
            raise PolicyDenied("this way serves only the program that fetches the vulnerability database")
        return dict(ASKER)


def given_word(env: Mapping[str, str]) -> str:
    """What systemd hands to the two units (LoadCredential); in no environment and no argument of a program."""
    try:
        return (Path(env["CREDENTIALS_DIRECTORY"]) / CREDENTIAL).read_text("ascii").strip()
    except (KeyError, OSError, ValueError):
        raise Unavailable("systemd handed over no word for the way of the vulnerability database (tools/setup_zones.py release-accounts)") from None


def fetching_env(env: Mapping[str, str]) -> dict[str, str]:
    """The environment of the program that fetches: where root's unit names the route, that is its only way. Without it the caller's own, on a computer of
    developers; what is fetched there serves no protected installation, whose database its own unit fetches."""
    at = env.get(VARIABLE)
    if at is None:
        return dict(env)
    if at != f"{ADDRESS}:{PORT}":
        raise PolicyDenied(f"the vulnerability database comes by {ADDRESS}:{PORT} alone, not by {at!r}")
    return {**{k: env[k] for k in ("HOME", "TMPDIR") if k in env}, "PATH": "/usr/bin:/bin", "HTTPS_PROXY": f"http://asmh:{given_word(env)}@{at}"}


def main() -> int:
    log: Callable[[Mapping[str, Any]], None] = lambda entry: print(json.dumps(dict(entry), default=str), flush=True)
    DatabaseRoute(given_word(os.environ), log=log).serve(ADDRESS, PORT)
    log({"event": "database_route.ready", "hosts": list(HOSTS)})
    threading.Event().wait()
    return 0


if __name__ == "__main__":
    sys.exit(main())
