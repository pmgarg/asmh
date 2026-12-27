"""Calls between a service of a zone and the holder of one of its sessions (asmh/security/zones.py): one POST per call over TLS 1.3 with the
session's client certificate. The certificate names the caller; the service asks its fingerprint and serves nobody else.

:class:`CallServer` is the service's side: `call(fingerprint, name, body) -> body`. What `call` raises is the caller's refusal, by the
name of its class (:data:`ERRORS`); anything unforeseen is told as unavailable, without its text. :class:`CallClient` is the caller's side."""
from __future__ import annotations

import http.client
import json
import logging
import re
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, Conflict, NotFound, PolicyDenied, Unavailable, ValidationError
from asmh.security.signer_server import SignerCa, fingerprint
from asmh.security.zones import Credential, ServiceSession

MAX_BODY = 512 << 20
ERRORS: dict[str, type[AsmhError]] = {e.__name__: e for e in (PolicyDenied, ValidationError, Conflict, NotFound, Unavailable)}
NAME = re.compile(r"[a-z_]{1,60}\Z")
_LOG = logging.getLogger("asmh.security.zone")


def refusal(e: AsmhError) -> dict[str, Any]:
    kind = next((c.__name__ for c in type(e).__mro__ if c.__name__ in ERRORS), "Unavailable")
    return {"error": kind, "detail": e.detail, "issues": [str(i) for i in e.extensions.get("issues") or ()]}


def raised(doc: Mapping[str, Any]) -> AsmhError:
    issues = doc.get("issues")
    return ERRORS.get(str(doc.get("error")), Unavailable)(str(doc.get("detail")), **({"issues": list(issues)} if issues else {}))


class CallServer:
    def __init__(self, ca: SignerCa, call: Callable[[str, str, bytes], bytes], *, host: str = "127.0.0.1", name: str = "zone-server"):
        self.ca, self.host, self.name, self._renewing = ca, host, name, threading.Lock()
        ctx = self._tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version, ctx.verify_mode = ssl.TLSVersion.TLSv1_3, ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(ca.ca_pem))
        self.renew()

        class Handler(BaseHTTPRequestHandler):
            timeout = 120

            def setup(self) -> None:                                 # in the call's own thread: a silent client delays nobody
                self.request.settimeout(self.timeout)
                self.request = ctx.wrap_socket(self.request, server_side=True)
                super().setup()

            def do_POST(self) -> None:  # noqa: N802
                size = self.headers.get("content-length", "")
                if not size.isascii() or not size.isdigit() or int(size) > MAX_BODY or not NAME.match(self.path[1:]):
                    return self.send_error(400)
                raw = self.rfile.read(int(size))
                if len(raw) != int(size):
                    return None
                try:
                    status, body = 200, call(fingerprint(self.request.getpeercert(binary_form=True)), self.path[1:], raw)
                except AsmhError as e:
                    status, body = 409, json.dumps(refusal(e)).encode()
                except Exception as e:  # noqa: BLE001 - this call only; the service goes on, and its log says what it was
                    _LOG.error("%s: the call %s failed", name, self.path[1:], exc_info=True)
                    status, body = 409, json.dumps(refusal(Unavailable(f"the {name} failed on this call ({type(e).__name__}); its log says why"))).encode()
                self.send_response(status)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return None

            def log_message(self, *a: Any) -> None:
                pass

        class Server(ThreadingHTTPServer):
            daemon_threads, request_queue_size = True, 64

            def handle_error(self, request: Any, client_address: Any) -> None:
                _LOG.info("%s: a connection ended early", name)
        self._http = Server((host, 0), Handler)
        threading.Thread(target=self._http.serve_forever, name=f"asmh-{name}", daemon=True).start()

    def renew(self) -> None:
        """The server's certificate ends after 7 days: a new one for the connections from now on."""
        with self._renewing:
            self._tls.load_cert_chain(*map(str, self.ca.issue(self.name, server_host=self.host)))

    def where(self) -> dict[str, Any]:
        return {"address": list(self._http.server_address[:2]), "server_name": self.host, "ca_pem": self.ca.ca_pem.read_text("ascii")}

    def close(self) -> None:
        self._http.shutdown()
        self._http.server_close()


class CallClient:
    """`reopen`: gives the session that takes this one's place after the service was started again. A call is asked again in it only when
    its first connection could not even be made: a call that was sent is never repeated here."""

    def __init__(self, session: ServiceSession, *, reopen: Callable[[ServiceSession], ServiceSession] | None = None, timeout: float = 300.0):
        self.timeout, self._reopen, self._lock = timeout, reopen, threading.Lock()
        self._use(session)

    def _use(self, session: ServiceSession) -> None:
        a = session.answer
        self.session, self._address = session, tuple(a["address"])
        self._credential = Credential(a["ca_pem"], a["client"]["cert"], a["client"]["key"])

    def _connected(self) -> http.client.HTTPSConnection:
        with self._lock:
            session = self.session
            conn = http.client.HTTPSConnection(*self._address, timeout=self.timeout, context=self._credential.context)
        try:
            conn.connect()
            return conn
        except OSError as e:
            conn.close()
            if self._reopen is None:
                raise Unavailable(f"no connection to the {session.service} service: {type(e).__name__}") from None
        try:
            with self._lock:
                if self.session is session:                          # no other call has renewed it meanwhile
                    self._use(self._reopen(session))
                conn = http.client.HTTPSConnection(*self._address, timeout=self.timeout, context=self._credential.context)
            conn.connect()
            return conn
        except OSError as e:
            conn.close()
            raise Unavailable(f"no connection to the {session.service} service: {type(e).__name__}") from None

    def __call__(self, name: str, body: bytes) -> bytes:
        conn = self._connected()
        try:
            conn.request("POST", f"/{name}", body=body)
            r = conn.getresponse()
            answer = r.read()
        except (OSError, http.client.HTTPException) as e:
            raise Unavailable(f"the {self.session.service} service did not answer the call {name}: {type(e).__name__}") from None
        finally:
            conn.close()
        if r.status == 200:
            return answer
        try:
            doc = json.loads(answer)
        except ValueError:
            doc = {"detail": f"the {self.session.service} service refused the call {name} ({r.status})"}
        raise raised(doc)


__all__ = ["CallClient", "CallServer", "ERRORS", "MAX_BODY", "raised", "refusal"]
