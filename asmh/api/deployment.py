"""The K4 API of a deployed control plane (S1.14.1, FR-POL-10, NFR-PR-04; SEC-08): TLS 1.3 with the deployment's certificate and
people signed in at the organisation's identity provider. `serve(cp, config)` runs in the process that runs the plane, because one
process drives a store.

The deployment's file ($ASMH_API_CONFIG), outside the checkout, like every file it names:

    {"format": "asmh-api-deployment/1", "host": "10.0.0.5", "port": 8443,
     "tls_cert_file": "/etc/asmh/api.pem", "tls_key_file": "/etc/asmh/api.key",
     "issuer": "https://login.example.org", "audience": "asmh-api", "max_session_s": 3600,
     "jwks_url": "https://login.example.org/keys",          (or "jwks_file": "/etc/asmh/idp-keys.json")
     "principals_file": "/etc/asmh/principals.json"}

    principals.json: {"olivia": {"subject": "<sub at the identity provider>", "org_roles": [],
                                 "project_roles": {"prj_...": ["owner"]}}}

Anything missing or wrong refuses the server with the whole list. There is no development mode without TLS or sign-in here."""
from __future__ import annotations

import json
import os
import stat
import threading
from pathlib import Path
from typing import Any, Mapping

from asmh.api.http import make_server
from asmh.api.human_tokens import KeySet, OidcHumanTokens
from asmh.core.api import PolicyDenied

API_CONFIG_ENV = "ASMH_API_CONFIG"
FORMAT = "asmh-api-deployment/1"
_FILES = ("tls_cert_file", "tls_key_file", "principals_file")


def principals(path: str | os.PathLike) -> dict[str, dict[str, Any]]:
    """The owner's principals file, checked; ValueError names what is wrong."""
    from asmh.policy.api import known_roles
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not doc:
        raise ValueError("the principals file names nobody")
    seen: set[str] = set()
    for pid, p in doc.items():
        if not isinstance(p, dict) or set(p) - {"subject", "org_roles", "project_roles"} \
                or not isinstance(p.get("subject"), str) or not p["subject"] or p["subject"] in seen:
            raise ValueError(f"principal {pid}: one own subject, org_roles and project_roles")
        seen.add(p["subject"])
        per_project = p.get("project_roles", {})
        lists = [p.get("org_roles", []), *(per_project.values() if isinstance(per_project, dict) else [None])]
        bad = [r for x in lists for r in (x if isinstance(x, list) else ["not a list"]) if r not in known_roles()]
        if bad:
            raise ValueError(f"principal {pid}: unknown roles {bad}")
    return doc


def _file_problem(name: str, path: Any, checkout: Path | str | None) -> str | None:
    if not isinstance(path, str) or not os.path.isabs(path):
        return f"OWNER: {name} (an absolute path)"
    p = Path(path)
    if checkout is not None and p.resolve().is_relative_to(Path(checkout).resolve()):
        return f"{name} ({path}) lies inside the checkout"
    try:
        st = p.stat()
    except OSError:
        return f"OWNER: {name} ({path}) does not exist"
    if not stat.S_ISREG(st.st_mode) or st.st_mode & (0o077 if name == "tls_key_file" else 0o022):
        return f"{name} ({path}) is no regular file, or others may {'read' if name == 'tls_key_file' else 'write'} it"
    return None


def config_problems(path: str | os.PathLike | None, *, checkout: Path | str | None) -> tuple[dict[str, Any] | None, list[str]]:
    why = _file_problem(f"${API_CONFIG_ENV}", None if not path else os.fspath(path), checkout)
    if why:
        return None, [why]
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or doc.get("format") != FORMAT:
            raise ValueError(f"not {FORMAT}")
    except (OSError, ValueError) as e:
        return None, [f"the API deployment file {path} is not usable: {e}"]
    out = [w for n in _FILES if (w := _file_problem(n, doc.get(n), checkout))]
    out += [f"OWNER: {k} (text)" for k in ("host", "issuer", "audience") if not isinstance(doc.get(k), str) or not doc[k]]
    if type(doc.get("port")) is not int or not 0 <= doc["port"] < 65536:
        out.append("OWNER: port")
    if type(doc.get("max_session_s", 3600)) is not int or not 0 < doc.get("max_session_s", 3600) <= 12 * 3600:
        out.append("max_session_s is a number of seconds up to 12 hours")
    if doc.get("jwks_file") is not None and (w := _file_problem("jwks_file", doc["jwks_file"], checkout)):
        out.append(w)
    try:
        KeySet(file=doc.get("jwks_file"), url=doc.get("jwks_url"))
    except (ValueError, AttributeError) as e:
        out.append(f"OWNER: {e}")
    if not out:
        try:
            principals(doc["principals_file"])
        except (OSError, ValueError) as e:
            out.append(f"OWNER: principals_file: {e}")
    return doc, out


def human_tokens(doc: Mapping[str, Any], **kw: Any) -> OidcHumanTokens:
    return OidcHumanTokens(issuer=doc["issuer"], audience=doc["audience"], max_age_s=doc.get("max_session_s", 3600),
                           keys=KeySet(file=doc.get("jwks_file"), url=doc.get("jwks_url")),
                           principals=lambda: _trusted_principals(doc["principals_file"]), **kw)


def _trusted_principals(path: str) -> dict[str, dict[str, Any]]:
    """The file as it is now, and only while nobody but its owner can write it (V-SB-06: the mode was checked at the start only)."""
    why = _file_problem("principals_file", path, None)
    if why:
        raise ValueError(why)
    return principals(path)


def serve(cp: Any, config: str | os.PathLike | None, *, checkout: Path | str | None) -> tuple[Any, str]:
    """(the running server, its https address) of the plane `cp`. PolicyDenied while the deployment is incomplete."""
    from asmh.security.api import tls13_server_context
    doc, problems = config_problems(config, checkout=checkout)
    if problems:
        raise PolicyDenied("the API is not served: " + "; ".join(problems), issues=problems)
    app = cp.api(verify_token=human_tokens(doc))
    srv = make_server(app, doc["host"], doc["port"], tls=tls13_server_context(doc["tls_cert_file"], doc["tls_key_file"]))
    threading.Thread(target=srv.serve_forever, name="asmh-api", daemon=True).start()
    return srv, f"https://{srv.server_address[0]}:{srv.server_address[1]}"


__all__ = ["API_CONFIG_ENV", "FORMAT", "config_problems", "human_tokens", "principals", "serve"]
