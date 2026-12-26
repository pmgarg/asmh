"""Egress proxy for run sandboxes (S1.5.2; LLD C19.2; NFR-SE-01, NFR-SE-03, FR-RT-10; threat-model Z4 egress, B3).

Default deny. Every request must carry the run's workload token (`Proxy-Authorization: Bearer <token>`, audience
`egress_proxy`); the proxy derives the run's execution profile from the control plane (`run_profile`) and allows
egress only for the network classes that have a proxy route:

* proxy_only            the policy allow-list for (project, role)
* registry_proxy_only   the project's package registries only
* every other class     nothing (none, none_external, test_interface_only have no proxy egress)

Each destination goes through `EgressPolicy.decide_resolved`: canonical host and port on the allow-list, metadata deny
floor, and every resolved address public. The proxy then connects to the address it checked (no second lookup, so DNS
rebinding cannot swap it) and never follows redirects (a redirect is the guest's next request, checked again).

Two request forms:

* `CONNECT host:port`  a TLS tunnel the proxy does not open (no interception). Credential handles are refused here.
* absolute-form `http://host[:port]/path`  forwarded by the proxy. With `X-ASMH-Credential: cred:<name>` the secret
  broker supplies one header and the proxy ORIGINATES TLS to the host (port 443 unless the URL names one), verifying
  the certificate for the name. The secret never enters the sandbox: the guest speaks plain HTTP to the proxy on its
  isolated link and the proxy removes every occurrence of the secret from the response before returning it. There is
  no interception CA in the guest at all.

Every request is logged with the run ID, role, destination, decision and reason (never a secret value).
"""
from __future__ import annotations

import http.client
import select
import socket
import ssl
import threading
import urllib.parse
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, PolicyDenied, body_length
from asmh.security.broker import SecretBroker
from asmh.security.egress import EgressPolicy, canonical_host, connect_any
from asmh.security.roles import role_matrix
from asmh.security.telemetry import DEFAULT as REDACTOR, RedactingSink

AUDIENCE = "egress_proxy"
CREDENTIAL_HEADER = "X-ASMH-Credential"
PROXY_CLASSES = ("proxy_only", "registry_proxy_only")
MAX_BODY = 32 * 1024 * 1024
HOP_BY_HOP = frozenset({"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
                        "transfer-encoding", "upgrade", "proxy-connection", "host", "content-length",
                        CREDENTIAL_HEADER.lower()})
REDACTED = b"[REDACTED-BY-ASMH-PROXY]"


def _default_resolve(host: str, port: int) -> list[str]:
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})
    except socket.gaierror:
        return []


def _default_tls(sock: socket.socket, host: str) -> socket.socket:
    return ssl.create_default_context().wrap_socket(sock, server_hostname=host)


@dataclass(frozen=True)
class Route:
    run_id: str
    project_id: str
    role: str
    host: str
    port: int
    addresses: tuple[str, ...]                 # every resolved address, each checked (decide_resolved)


class EgressProxy:
    def __init__(self, *, identity: Any, run_profile: Callable[[str], str],
                 allowlist: Callable[[str, str], Iterable[str]], registries: Callable[[str], Iterable[str]],
                 log: Callable[[Mapping[str, Any]], None], broker: SecretBroker | None = None,
                 resolve: Callable[[str, int], list[str]] = _default_resolve,
                 connect: Callable[[str, int], socket.socket] = lambda a, p: socket.create_connection((a, p), 10),
                 tls: Callable[[socket.socket, str], socket.socket] = _default_tls):
        self.identity, self.run_profile, self.allowlist, self.registries = identity, run_profile, allowlist, registries
        # every log entry passes the telemetry redaction pipeline before storage (S1.13.3, NFR-PR-05)
        self.log, self.broker, self.resolve, self.connect, self.tls = (RedactingSink(log), broker, resolve, connect,
                                                                       tls)

    # ---- decisions -------------------------------------------------------------------------------------------
    def authorize(self, proxy_authorization: str | None) -> dict[str, Any]:
        scheme, _, token = (proxy_authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise PolicyDenied("egress needs the run's workload token (Proxy-Authorization: Bearer)")
        return self.identity.verify_claims(token.strip(), AUDIENCE)

    def route(self, claims: Mapping[str, Any], host: str, port: int) -> Route:
        run_id, project_id = claims["run_id"], claims["project_id"]
        role = self.run_profile(run_id)
        row = role_matrix().get(role)
        if row is None:
            raise PolicyDenied(f"run {run_id} has no known execution profile")
        if row["network"] == "proxy_only":
            allow = list(self.allowlist(project_id, role))
        elif row["network"] == "registry_proxy_only":
            allow = list(self.registries(project_id))
        else:
            raise PolicyDenied(f"network class {row['network']} of role {role} has no proxy egress")
        policy = EgressPolicy(allow)
        d = policy.decide(host, port)
        if not d.allowed:
            raise PolicyDenied(f"{host}:{port}: {d.reason}")
        addrs = self.resolve(d.host, port)
        d = policy.decide_resolved(d.host, port, addrs)
        if not d.allowed:
            raise PolicyDenied(f"{host}:{port}: {d.reason}")
        return Route(run_id, project_id, role, d.host, int(port), tuple(addrs))

    def _log(self, entry: dict[str, Any]) -> None:
        self.log({"event": "egress.request", **entry})

    # ---- server ----------------------------------------------------------------------------------------------
    def serve(self, host: str, port: int) -> ThreadingHTTPServer:
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):          # the proxy's own log is structured (self._log)
                pass

            def _refuse(self, code: int, reason: str, entry: dict) -> None:
                proxy._log({**entry, "decision": "DENY", "reason": reason, "status": code})
                body = f"asmh egress proxy: {reason}\n".encode()
                self.send_response(code)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

            def _claims(self, entry: dict) -> dict | None:
                try:
                    claims = proxy.authorize(self.headers.get("Proxy-Authorization"))
                except AsmhError as e:
                    self._refuse(407, str(e), entry)
                    return None
                entry["run_id"] = claims["run_id"]
                return claims

            def do_CONNECT(self):
                entry: dict[str, Any] = {"method": "CONNECT", "target": self.path}
                claims = self._claims(entry)
                if claims is None:
                    return
                if self.headers.get(CREDENTIAL_HEADER):
                    return self._refuse(403, "credential handles are injected only on forwarded requests, not in "
                                             "tunnels", entry)
                host, sep, port = self.path.rpartition(":")
                if not sep or not port.isdigit():
                    return self._refuse(400, "CONNECT target must be host:port", entry)
                try:
                    r = proxy.route(claims, host.strip("[]"), int(port))
                except AsmhError as e:
                    return self._refuse(403, str(e), entry)
                entry.update(role=r.role, host=r.host, port=r.port, address=r.addresses[0])
                self.send_response(200, "Connection established")
                self.end_headers()
                self.wfile.flush()
                self.close_connection = True
                # Destination binding inside the tunnel (review P09): the TLS ClientHello must name the host that
                # was checked (SNI), so a tunnel opened for one name cannot be used to speak to another name served
                # from the same address (domain fronting). Anything that is not a TLS ClientHello is refused.
                try:
                    hello = _read_client_hello(self.connection)
                    sni = _client_hello_sni(hello)
                except (OSError, ValueError) as e:
                    proxy._log({**entry, "decision": "DENY", "status": 200, "reason": f"no TLS ClientHello: {e}"})
                    return
                if sni is None or _canon_or_none(sni) != r.host:
                    proxy._log({**entry, "decision": "DENY", "status": 200, "sni": sni,
                                "reason": "TLS server name does not match the CONNECT destination"})
                    return
                try:
                    entry["address"], up = connect_any(r.addresses, r.port, proxy.connect)
                    up.sendall(hello)
                except OSError as e:
                    proxy._log({**entry, "decision": "DENY", "status": 200,
                                "reason": f"upstream connect failed: {e.__class__.__name__}"})
                    return
                proxy._log({**entry, "decision": "ALLOW", "status": 200, "sni": sni})
                _relay(self.connection, up)

            def _forward(self):
                entry: dict[str, Any] = {"method": self.command, "target": self.path}
                claims = self._claims(entry)
                if claims is None:
                    return
                u = urllib.parse.urlsplit(self.path)
                if u.scheme != "http" or not u.hostname:
                    return self._refuse(400, "forwarded requests use absolute-form http:// URLs (the proxy "
                                             "originates TLS for credentialed requests; use CONNECT otherwise)", entry)
                handle = self.headers.get(CREDENTIAL_HEADER)
                port = u.port or (443 if handle else 80)
                try:
                    r = proxy.route(claims, u.hostname, port)
                except AsmhError as e:
                    return self._refuse(403, str(e), entry)
                entry.update(role=r.role, host=r.host, port=r.port, address=r.addresses[0])
                inj = None
                if handle:
                    if proxy.broker is None:
                        return self._refuse(403, "no secret broker configured", entry)
                    try:
                        inj = proxy.broker.inject(run_id=r.run_id, project_id=r.project_id, role=r.role,
                                                  handle=handle, host=r.host, port=r.port)
                    except AsmhError as e:
                        return self._refuse(403, str(e), {**entry, "handle": handle})
                    entry["handle"] = handle
                    REDACTOR.register_secret(inj.secret)       # any later telemetry carrying it is scrubbed
                try:
                    n = body_length(self.headers)
                except ValueError as e:
                    return self._refuse(400, str(e), entry)
                if n > MAX_BODY:
                    return self._refuse(413, "request body too large", entry)
                body = self.rfile.read(n) if n else b""
                headers = [(k, v) for k, v in self.headers.items() if k.lower() not in HOP_BY_HOP
                           and (inj is None or k.lower() != inj.header.lower())]
                if inj is not None:          # the response must be scannable for the secret: no compression
                    headers = [(k, v) for k, v in headers if k.lower() != "accept-encoding"]
                    headers += [(inj.header, inj.value), ("Accept-Encoding", "identity")]
                try:
                    status, reason, rheaders, rbody = _exchange(proxy, r, entry, inj is not None, self.command,
                                                                u.path or "/", u.query, headers, body)
                except (OSError, http.client.HTTPException, ValueError) as e:
                    return self._refuse(502, f"upstream failed: {e.__class__.__name__}", entry)
                scrubbed = 0
                enc = next((v for k, v in rheaders if k.lower() == "content-encoding"), "identity").strip().lower()
                if inj is not None and enc != "identity":
                    return self._refuse(502, f"credentialed response is {enc}-encoded and cannot be scrubbed",
                                        entry)
                if inj is not None:
                    for needle in {inj.secret.encode(), inj.value.encode()}:
                        scrubbed += rbody.count(needle)
                        rbody = rbody.replace(needle, REDACTED)
                    if any(inj.secret in v for _, v in rheaders):
                        scrubbed += 1
                        rheaders = [(k, v.replace(inj.secret, REDACTED.decode())) for k, v in rheaders]
                proxy._log({**entry, "decision": "ALLOW", "status": status, "scrubbed": scrubbed,
                            "redirect_not_followed": 300 <= status < 400})
                self.send_response(status, reason)
                for k, v in rheaders:
                    if k.lower() not in HOP_BY_HOP:
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(rbody)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(rbody)
                self.close_connection = True

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _forward

        srv = ThreadingHTTPServer((host, port), Handler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv


def _exchange(proxy: EgressProxy, r: Route, entry: dict[str, Any], use_tls: bool, method: str, path: str, query: str,
              headers: list[tuple[str, str]], body: bytes) -> tuple[int, str, list[tuple[str, str]], bytes]:
    entry["address"], sock = connect_any(r.addresses, r.port, proxy.connect)
    try:
        if use_tls:
            sock = proxy.tls(sock, r.host)
        target = path + (f"?{query}" if query else "")
        lines = [f"{method} {target} HTTP/1.1", f"Host: {r.host}" + ("" if r.port in (80, 443) else f":{r.port}"),
                 f"Content-Length: {len(body)}", "Connection: close"]
        lines += [f"{k}: {v}" for k, v in headers]
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body)
        resp = http.client.HTTPResponse(sock, method=method)
        resp.begin()
        data = resp.read(MAX_BODY + 1)
        if len(data) > MAX_BODY:
            raise ValueError("response too large")
        return resp.status, resp.reason, list(resp.getheaders()), data
    finally:
        sock.close()


MAX_HELLO = 16 * 1024 + 5


def _read_client_hello(conn: socket.socket, timeout_s: float = 10.0) -> bytes:
    """The first TLS record from the guest (a handshake record holding the ClientHello), read whole."""
    conn.settimeout(timeout_s)
    buf = b""
    while len(buf) < 5:
        chunk = conn.recv(5 - len(buf))
        if not chunk:
            raise ValueError("connection closed before a TLS record")
        buf += chunk
    if buf[0] != 0x16 or buf[1] != 0x03:
        raise ValueError("not a TLS handshake record")
    need = 5 + int.from_bytes(buf[3:5], "big")
    if need > MAX_HELLO:
        raise ValueError("TLS record too large")
    while len(buf) < need:
        chunk = conn.recv(need - len(buf))
        if not chunk:
            raise ValueError("connection closed inside the TLS record")
        buf += chunk
    conn.settimeout(None)
    return buf


def _client_hello_sni(record: bytes) -> str | None:
    try:
        return _parse_sni(record)
    except (IndexError, UnicodeDecodeError) as e:
        raise ValueError(f"malformed ClientHello: {e.__class__.__name__}") from None


def _parse_sni(record: bytes) -> str | None:
    """server_name (host_name) from a TLS ClientHello record; None when the hello carries none. Raises ValueError on
    a malformed hello. A hello with encrypted_client_hello (0xfe0d) is refused: its outer name is not the real one."""
    body = record[5:]
    if len(body) < 4 or body[0] != 0x01:
        raise ValueError("first handshake message is not a ClientHello")
    n = int.from_bytes(body[1:4], "big")
    h = body[4:4 + n]
    if len(h) != n:
        raise ValueError("ClientHello spans more than one record")
    i = 2 + 32                                                  # legacy_version, random
    i += 1 + h[i]                                               # session id
    i += 2 + int.from_bytes(h[i:i + 2], "big")                  # cipher suites
    i += 1 + h[i]                                               # compression methods
    if i + 2 > len(h):
        return None
    end = i + 2 + int.from_bytes(h[i:i + 2], "big")
    i += 2
    sni = None
    while i + 4 <= end:
        etype, elen = int.from_bytes(h[i:i + 2], "big"), int.from_bytes(h[i + 2:i + 4], "big")
        data = h[i + 4:i + 4 + elen]
        if etype == 0xFE0D:
            raise ValueError("encrypted ClientHello hides the server name")
        if etype == 0:
            j = 2
            while j + 3 <= len(data):
                ntype, nlen = data[j], int.from_bytes(data[j + 1:j + 3], "big")
                if ntype == 0:
                    if sni is not None:
                        raise ValueError("more than one server name")
                    sni = data[j + 3:j + 3 + nlen].decode("ascii")
                j += 3 + nlen
        i += 4 + elen
    return sni


def _canon_or_none(h: str) -> str | None:
    try:
        return canonical_host(h)
    except (ValueError, AsmhError):
        return None


def _relay(a: socket.socket, b: socket.socket, idle_s: float = 300.0) -> None:
    try:
        socks = [a, b]
        while True:
            ready, _, _ = select.select(socks, [], [], idle_s)
            if not ready:
                return
            for s in ready:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except OSError:
        return
    finally:
        b.close()


def canonical_allowlist(entries: Iterable[str]) -> list[str]:
    """Normalise host:port entries (same canonical form the proxy matches)."""
    out = []
    for e in entries:
        h, _, p = str(e).rpartition(":")
        out.append(f"{canonical_host(h)}:{int(p)}")
    return sorted(set(out))
