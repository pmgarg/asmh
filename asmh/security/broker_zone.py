"""The broker's service (HLD section 8: `asmh-broker` holds "identity, secrets, egress proxy, model gateway", "the only route out of Z4;
injects credentials"; LLD C19.2; NFR-SE-03; owner decision 12 of 2026-12-27).

    python -m asmh.security.broker_zone serve [--deployment /etc/asmh/zones.json]

It runs under its own operating system user and holds the provider's key and the one connection to the provider: a paid trial's process
has neither. The caller opens a session for its trial's base reservation (asmh/security/zones.py) and sends each call over mTLS. For
every call the service's own `ModelGateway` checks the request, holds its highest price in the :class:`SpendBook`, sends it to the one
allowed host through the deny floor, with the key as a header, and settles with what the provider reported. The owner's limits lie in the
deployment file, which only root writes: the highest budget of one trial and the most this service ever spends.

What stays with the caller, as control plane data: which run may call at all (data admission, policy, inventory), the reservation in the
governance ledger, the run's and the project's budget. Its own gateway settles the same answer once more, so both books must agree
(tests/dev/protected_composition.py compares them)."""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError, body_length
from asmh.security import gateway as G
from asmh.security.model_routes import redact_request
from asmh.security.sandbox import trust_zones
from asmh.security.secrets import file_secret
from asmh.security.signer_server import SignerCa, fingerprint
from asmh.security.zones import Credential, ServiceSession, SessionDesk, code_facts, own_state

ANSWER, NOT_SENT, LOST = "ANSWER", "NOT_SENT", "LOST"
LOOK = "look"
OUTCOME, WHY = "x-asmh-broker", "x-asmh-broker-why"
RESERVATION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$")


def _usd(v: Any, what: str) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 < v < 1e6:
        raise ValidationError(f"{what} must be a positive amount in USD")
    return float(v)


class SpendBook:
    """What every trial may spend, has spent and holds for calls under way, in a file of the service's own. A call whose end this
    process never saw (it was killed) counts at its highest price."""

    def __init__(self, path: Path, *, total_usd: float):
        self.path, self.total, self._lock = Path(path), _usd(total_usd, "total_usd"), threading.Lock()
        self._rows: dict[str, dict[str, Any]] = json.loads(self.path.read_text()) if self.path.exists() else {}
        for row in self._rows.values():
            row["spent"] += sum(row["held"].values())
            row["held"] = {}
        self._write()

    def _write(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(json.dumps(self._rows, indent=1, sort_keys=True))
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(self.path)

    @staticmethod
    def _used(row: Mapping[str, Any]) -> float:
        return row["spent"] + sum(row["held"].values())

    def open(self, reservation: str, budget: float) -> dict[str, float]:
        """The trial's limit is the lowest budget any of its sessions named: a later one never raises it."""
        with self._lock:
            row = self._rows.setdefault(reservation, {"limit": budget, "spent": 0.0, "held": {}})
            row["limit"] = min(row["limit"], budget)
            self._write()
            return {"limit_usd": row["limit"], "spent_usd": self._used(row)}

    def spent(self, reservation: str) -> float:
        with self._lock:
            return self._used(self._rows[reservation])

    def reserve(self, reservation: str, amount: float) -> str:
        with self._lock:
            row = self._rows[reservation]
            if self._used(row) + amount > row["limit"] + 1e-9:
                raise PolicyDenied(f"the broker's limit of this trial (USD {row['limit']}) leaves no room for USD {amount:.4f}")
            if sum(map(self._used, self._rows.values())) + amount > self.total + 1e-9:
                raise PolicyDenied(f"the broker's total limit (USD {self.total}) leaves no room for USD {amount:.4f}: the owner sets it")
            ticket = os.urandom(8).hex()
            row["held"][ticket] = amount
            self._write()
            return ticket

    def settle(self, reservation: str, ticket: str, charged: float) -> None:
        with self._lock:
            row = self._rows[reservation]
            row["held"].pop(ticket)
            row["spent"] += charged
            self._write()


class _Account:
    """One session's reservation as the gateway's account (asmh.security.gateway.Authority)."""

    def __init__(self, book: SpendBook, reservation: str):
        self.book, self.reservation = book, reservation

    def reserve(self, amount_usd: float) -> str:
        return self.book.reserve(self.reservation, amount_usd)

    def settle(self, ticket: str, charged_usd: float, *, basis: str | None = None) -> None:
        self.book.settle(self.reservation, ticket, charged_usd)


class BrokerService:
    """`entry`: the deployment file's `broker` part. `transport`: a stand-in for the provider in tests; the service has no option for it."""

    def __init__(self, entry: Mapping[str, Any], *, uid: int, transport: Any = None, host: str = "127.0.0.1"):
        self.state, self.host, self._transport = own_state(entry["state"]), host, transport
        # what a caller's report may say of the answers' source: the provider only through the pinned connection
        self.upstream = f"{entry['upstream_host']}:443" if transport is None else None
        self.max_run = _usd(entry["max_run_usd"], "max_run_usd")
        self.config = {"upstream_host": str(entry["upstream_host"]), "secret": file_secret(entry["key_file"]),
                       "prices": {m: G.Price(**p) for m, p in entry["prices"].items()}}
        self.book = SpendBook(self.state / "spend.json", total_usd=entry["total_usd"])
        self._lock, self._session = threading.Lock(), None
        (self.identity,) = trust_zones()["services"]["broker"]["accepts_identities"]
        self.ca = SignerCa(self.state / "ca", clients=[self.identity])
        self.http = self._serve_https()
        self.desk = SessionDesk(entry["socket"], uid=uid, open_=self._open)

    def _log(self, **entry: Any) -> None:
        with open(self.state / "calls.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({"at": time.time(), **entry}, sort_keys=True) + "\n")

    def _open(self, request: dict, pid: int) -> tuple[dict, Any, Any]:
        if set(request) != {"reservation", "budget_usd", "prices"} or not RESERVATION.match(str(request["reservation"])) or \
                not isinstance(request["prices"], dict) or not request["prices"]:
            raise ValidationError("a session names its reservation, budget_usd and prices")
        reservation, budget = request["reservation"], _usd(request["budget_usd"], "budget_usd")
        look = reservation == LOOK                                   # asked before a trial opens: would a session be granted?
        if budget > self.max_run:
            raise PolicyDenied(f"a budget of USD {budget} is above the owner's limit of one trial (USD {self.max_run})")
        for model, digest in request["prices"].items():
            price = self.config["prices"].get(model)
            if price is None or G.price_table_digest(model, price) != digest:
                raise PolicyDenied(f"OWNER: the deployment file has another price of {model}, so the two books would differ")
        if look:
            return {"code": code_facts(), "upstream": self.upstream}, dict, lambda: None
        with self._lock:
            if self._session is not None:
                raise PolicyDenied("another session calls the provider now")
            self._session = session = {"reservation": reservation, "calls": 0, "print": None}
        try:
            credential, session["print"] = self.ca.credential(f"session-{pid}-{os.urandom(6).hex()}", identity=self.identity)
            room = self.book.open(reservation, budget)
            session["before"] = room["spent_usd"]
            session["gateway"] = G.ModelGateway(G.GatewayConfig(budget_usd=room["limit_usd"], **self.config), transport=self._transport)
        except BaseException:
            self._session = None
            raise
        self._log(event="session", reservation=reservation, pid=pid, **room)

        def status() -> dict:
            return {"calls": session["calls"], "spent_usd": self.book.spent(reservation), "before_usd": session["before"]}

        def end() -> None:
            self._session = None
            self._log(event="end", reservation=reservation, **status())
        return {"address": list(self.http.server_address[:2]), "server_name": self.host, "ca_pem": self.ca.ca_pem.read_text("ascii"),
                "client": credential, "code": code_facts(), "upstream": self.upstream, "limit_usd": room["limit_usd"], **status()}, status, end

    def _call(self, mark: str, path: str, headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes, str, str]:
        session = self._session
        if session is None or session["print"] != mark:
            return 403, "text/plain", b"", NOT_SENT, "the session of this client certificate has ended"
        clean, _ = redact_request(body)
        own: list = []
        status, ctype, answer = session["gateway"].handle(path, headers, clean, authority=_Account(self.book, session["reservation"]),
                                                          sink=own)
        rec = own[-1]
        with self._lock:
            session["calls"] += 1
        self._log(event="call", reservation=session["reservation"], model=rec.model, status=rec.status, charged_usd=rec.charged_usd,
                  basis=rec.basis, refused=rec.refused)
        if rec.usage_status == G.TRANSPORT_ERROR:
            return status, ctype, b"", LOST, rec.refused
        if rec.refused:
            return status, ctype, b"", NOT_SENT, rec.usage_problem or rec.refused
        return status, ctype, answer, ANSWER, ""

    def _serve_https(self) -> ThreadingHTTPServer:
        service, limit = self, G.GatewayConfig.max_request_bytes
        cert, key = self.ca.issue("broker-server", server_host=self.host)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version, ctx.verify_mode = ssl.TLSVersion.TLSv1_3, ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(self.ca.ca_pem))
        ctx.load_cert_chain(str(cert), str(key))

        class Handler(BaseHTTPRequestHandler):
            timeout = 60

            def setup(self) -> None:                                 # in the call's own thread: a silent client delays nobody
                self.request.settimeout(self.timeout)
                self.request = ctx.wrap_socket(self.request, server_side=True)
                super().setup()

            def do_POST(self) -> None:  # noqa: N802
                try:
                    n = body_length(self.headers)
                except ValueError as e:
                    return self.send_error(400, str(e))
                if n > limit:
                    return self.send_error(413)
                mark = fingerprint(self.request.getpeercert(binary_form=True))
                status, ctype, body, outcome, why = service._call(mark, self.path, dict(self.headers), self.rfile.read(n))
                self.send_response(status)
                for k, v in (("content-type", ctype or "application/octet-stream"), ("content-length", str(len(body))), (OUTCOME, outcome),
                             (WHY, re.sub(r"[^ -~]", " ", why)[:500])):
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a: Any) -> None:
                pass

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request: Any, client_address: Any) -> None:
                service._log(event="broken connection", error=type(sys.exc_info()[1]).__name__)
        srv = Server((self.host, 0), Handler)
        threading.Thread(target=srv.serve_forever, name="asmh-broker", daemon=True).start()
        return srv

    def close(self) -> None:
        self.desk.close()
        self.http.shutdown()
        self.http.server_close()


class BrokerTransport:
    """The caller's gateway sends through the broker instead of to the provider: a paid transport (it does not declare otherwise). What
    the broker did not send cost nothing (`NotSent`); a call whose end nobody knows raises and is booked at its highest price."""

    def __init__(self, session: ServiceSession, *, timeout: float = 660.0):
        a = session.answer
        self.session, self.address, self.server_name, self.timeout = session, tuple(a["address"]), a["server_name"], timeout
        self.upstream = a["upstream"]                                # None: a stand-in answers there (tests)
        self.credential = Credential(a["ca_pem"], a["client"]["cert"], a["client"]["key"])

    def __call__(self, path: str, headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes]:
        if G._CALL_TICKET.get() is None:
            raise PolicyDenied("[AUTHORITY] the broker is called only for a call that holds a ticket of a reservation's aggregate account")
        conn = http.client.HTTPSConnection(*self.address, timeout=self.timeout, context=self.credential.context)
        try:
            try:
                conn.connect()
            except OSError as e:
                raise G.NotSent(f"no connection to the broker: {type(e).__name__}") from e
            conn.request("POST", path, body=body, headers={k: v for k, v in headers.items() if k.lower() in G.FORWARD_HEADERS})
            r = conn.getresponse()
            answer, outcome, why = r.read(), r.getheader(OUTCOME), r.getheader(WHY) or ""
            if outcome == NOT_SENT:
                raise G.NotSent(f"the broker refused or could not send it: {why}")
            if outcome != ANSWER:
                raise ConnectionError(f"the broker lost the provider's answer: {why}")
            return r.status, r.getheader("content-type", ""), answer
        finally:
            conn.close()


def open_broker(doc: Mapping[str, Any], *, reservation: str, budget_usd: float, prices: Mapping[str, G.Price], **kw: Any) -> ServiceSession:
    """`budget_usd`: the trial's whole budget, the same for each of its generations."""
    return ServiceSession("broker", {"reservation": reservation, "budget_usd": budget_usd,
                                     "prices": {m: G.price_table_digest(m, p) for m, p in prices.items()}}, doc=doc, **kw)


def main(argv: Sequence[str] | None = None) -> int:
    from asmh.security import zones
    from asmh.security.signer_deploy import _serve_until_stopped
    ap = argparse.ArgumentParser(description="ASMH broker: the provider's key and the one connection to the provider")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve").add_argument("--deployment", type=Path, default=zones.DEPLOYMENT)
    a = ap.parse_args(argv)
    doc = zones.deployment(a.deployment)
    return _serve_until_stopped(BrokerService(doc["broker"], uid=doc["runner_uid"]))


if __name__ == "__main__":
    sys.exit(main())
