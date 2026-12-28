"""The REST client of the repository host and issue tracker, and the GitHub App identity it speaks with (C01.2; S3.1.1, S3.1.2).

* One origin only: HTTPS, or plain HTTP to this machine's loopback address (a local server). A redirect is never followed, so the
  credential goes to no other place. An answer is read up to a limit, a listing to its end or not at all.
* Two kinds of answers. A status the caller decides on comes back as :class:`Answer`. No usable answer (no connection, time-out, 5xx, a
  rate limit, a body that is not JSON) is ``Outage``: it says nothing about the operation, which may have taken effect. The caller looks up
  what is there before it tries again.
* :class:`AppTokens`: short-lived installation tokens of a GitHub App, made with the App's private key. The key file is read by path at each
  use, must belong to a closed file, and no error or record contains a key or a token.
"""
from __future__ import annotations

import base64
import json
import os
import stat
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Mapping

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from asmh.core.interfaces import Outage, PolicyDenied, Unavailable, ValidationError

API_VERSION = "2022-11-28"
USER_AGENT = "asmh-harness"
MAX_BYTES = 8 * 1024 * 1024
PER_PAGE, MAX_PAGES = 100, 50
LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost"})
MAX_KEY_BYTES = 64 * 1024
RENEW_S = 300.0                      # a token is replaced this long before its end


@dataclass(frozen=True)
class Answer:
    status: int
    body: Any

    @property
    def message(self) -> str:
        said = self.body.get("message") if isinstance(self.body, Mapping) else None
        return f"{self.status}: {str(said)[:300]}" if said else str(self.status)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_a: Any, **_k: Any) -> None:
        return None


def checked_origin(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    if p.username or p.password or p.query or p.fragment or not p.hostname:
        raise ValidationError("the host's address is a plain URL without user, query or fragment")
    if p.scheme != "https" and not (p.scheme == "http" and p.hostname in LOOPBACK):
        raise ValidationError("the host's address is https (http only on this machine's loopback address)")
    return url.rstrip("/")


class RestClient:
    """``token()`` gives the bearer token of a request; ``renew()`` of the same object, when it has one, drops a token the host refused."""

    def __init__(self, base_url: str, token: Callable[[], str], *, timeout_s: float = 20.0, max_bytes: int = MAX_BYTES) -> None:
        self.base, self._token, self.timeout_s, self.max_bytes = checked_origin(base_url), token, timeout_s, max_bytes
        self._open = urllib.request.build_opener(_NoRedirect()).open

    def request(self, method: str, path: str, body: Any = None, *, query: Mapping[str, Any] | None = None) -> Answer:
        got = self._once(method, path, body, query)
        renew = getattr(self._token, "renew", None)
        if got.status == 401 and callable(renew):          # refused before anything was done: once more with a new token
            renew()
            got = self._once(method, path, body, query)
        return got

    def get(self, path: str, *, query: Mapping[str, Any] | None = None) -> Answer:
        return self.request("GET", path, query=query)

    def listing(self, path: str, *, query: Mapping[str, Any] | None = None, key: str | None = None) -> list[Any]:
        """Every row of a paged listing. More rows than are read here is a refusal, never a shorter list."""
        rows: list[Any] = []
        for page in range(1, MAX_PAGES + 1):
            got = self.get(path, query={**(query or {}), "per_page": PER_PAGE, "page": page})
            if got.status != 200:
                raise Unavailable(f"the host does not list {path}: {got.message}", status_of_host=got.status)
            part = got.body.get(key) if key is not None and isinstance(got.body, Mapping) else got.body
            if not isinstance(part, list):
                raise Outage(f"the host's listing of {path} has another form")
            rows += part
            if len(part) < PER_PAGE:
                return rows
        raise Unavailable(f"the host's listing of {path} has more than {PER_PAGE * MAX_PAGES} rows")

    def _once(self, method: str, path: str, body: Any, query: Mapping[str, Any] | None) -> Answer:
        if not path.startswith("/") or path.startswith("//") or "?" in path or "#" in path or ".." in path.split("/"):
            raise ValidationError("a request path starts with one / and has no query of its own")
        url = self.base + path + ("?" + urllib.parse.urlencode(dict(query)) if query else "")
        headers = {"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT, "X-GitHub-Api-Version": API_VERSION,
                   "Authorization": f"Bearer {self._token()}"}
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        what = f"{method} {path}"
        try:
            try:
                with self._open(req, timeout=self.timeout_s) as r:
                    status, head, raw = r.status, r.headers, r.read(self.max_bytes + 1)
            except urllib.error.HTTPError as e:
                with e:
                    status, head, raw = e.code, e.headers, e.read(self.max_bytes + 1)
        except (OSError, ValueError, EOFError) as e:                  # http.client's own errors are not all OSError
            why = getattr(e, "reason", None)                          # URLError hides the cause: a name not found, a refused or cut connection, TLS
            raise Outage(f"no answer of the host to {what} ({type(e).__name__}{f': {type(why).__name__}' if isinstance(why, Exception) else ''})") from None
        except Exception as e:                                        # noqa: BLE001  http.client.HTTPException
            raise Outage(f"no whole answer of the host to {what} ({type(e).__name__})") from None
        if len(raw) > self.max_bytes:
            raise Unavailable(f"the host's answer to {what} is above {self.max_bytes} bytes")
        limited = status == 429 or status == 403 and (head.get("Retry-After") or head.get("X-RateLimit-Remaining") == "0")
        if status >= 500 or limited:
            raise Outage(f"the host does not serve {what} now ({status}{', rate limit' if limited else ''})")
        if not raw.strip():
            return Answer(status, None)
        try:
            return Answer(status, json.loads(raw))
        except ValueError:
            raise Outage(f"the host's answer to {what} ({status}) is not JSON") from None


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def read_key(path: Path | str) -> rsa.RSAPrivateKey:
    """The App's private key. A file that others can read, a link or anything that is no RSA key is refused by name of the file."""
    p = Path(path)
    try:
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as e:
        raise Unavailable(f"the App's key file {p} cannot be read ({type(e).__name__})") from None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:
            raise PolicyDenied(f"the App's key file {p} is open to other users: chmod 600")
        raw = f.read(MAX_KEY_BYTES)
    try:
        key = serialization.load_pem_private_key(raw, password=None)
    except (ValueError, TypeError):
        raise ValidationError(f"{p} is not a private key in PEM form") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValidationError(f"{p} is not an RSA key")
    return key


class AppTokens:
    """``AppTokens(...)()`` -> an installation token for one repository. ``clock`` gives real time in seconds: the host compares it with its
    own, so a wrong clock is refused there."""

    def __init__(self, base_url: str, *, app_id: str, installation_id: str, repository: str, key_file: Path | str,
                 clock: Callable[[], float], timeout_s: float = 20.0) -> None:
        for what, v in (("app id", app_id), ("installation id", installation_id)):
            if not str(v).isascii() or not str(v).isalnum():
                raise ValidationError(f"the {what} is a plain id")
        self.app_id, self.installation_id, self.repo = str(app_id), str(installation_id), repository.split("/")[-1]
        self.key_file, self.clock = key_file, clock
        self._lock, self._held = threading.Lock(), None
        self._client = RestClient(base_url, self._jwt, timeout_s=timeout_s)

    def _jwt(self) -> str:
        now = int(self.clock())
        part = ".".join(_b64(json.dumps(x, separators=(",", ":")).encode()) for x in (
            {"alg": "RS256", "typ": "JWT"}, {"iat": now - 60, "exp": now + 540, "iss": self.app_id}))
        return part + "." + _b64(read_key(self.key_file).sign(part.encode(), padding.PKCS1v15(), hashes.SHA256()))

    def renew(self) -> None:
        with self._lock:
            self._held = None

    def __call__(self) -> str:
        with self._lock:
            if self._held is None or self.clock() >= self._held[1] - RENEW_S:
                got = self._client.request("POST", f"/app/installations/{self.installation_id}/access_tokens",
                                           {"repositories": [self.repo]})
                b = got.body if isinstance(got.body, Mapping) else {}
                if got.status != 201 or not isinstance(b.get("token"), str):
                    raise Unavailable(f"the host gives the App no token for {self.repo}: {got.message}")
                try:
                    end = datetime.fromisoformat(str(b.get("expires_at")).replace("Z", "+00:00")).timestamp()
                except ValueError:
                    raise Outage("the host's token has no readable end") from None
                self._held = (b["token"], end)
            return self._held[0]


__all__ = ["Answer", "AppTokens", "RestClient", "checked_origin", "read_key"]
