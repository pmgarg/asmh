"""The broker's service (HLD section 8: `asmh-broker` holds "identity, secrets, egress proxy, model gateway", "the only route out of Z4;
injects credentials"; LLD C19.2; NFR-SE-03; owner decision 12 of 2026-12-27).

    python -m asmh.security.broker_zone serve [--deployment /etc/asmh/zones.json]

It runs under its own operating system user and holds the provider's key and the one connection to the provider: a paid trial's process
has neither. The caller opens a session for its trial's base reservation (asmh/security/zones.py) and sends each call over mTLS. For
every call the service's own `ModelGateway` checks the request, holds its highest price in the :class:`SpendBook`, sends it to the one
allowed host through the deny floor, with the key as a header, and settles with what the provider reported. The owner's limits lie in the
deployment file, which only root writes: the highest budget of one trial and the most this service ever spends. A session opens only for
a reservation that an owner signed the evaluation protocol for (owner decision 4): the caller brings the signed review, the service checks it
against the owners' public keys in the deployment file, so a program of the caller's account without such a trial cannot spend.

CR-0098. The approval is for one project and one scope, which the books keep with the reservation: another project, another candidate than the
installed one or another execution is refused, also after a restart. The deployment file is read again before every call: a key or a
reservation that the owner revoked there (`tools/setup_zones.py revoke`) ends the session, and while the copy of the reviewer register in that
file still names a revoked key as in use, no call is sent for anybody.

What stays with the caller, as control plane data: which run may call at all (data admission, policy, inventory), the reservation in the
governance ledger, the run's and the project's budget. Its own gateway settles the same answer once more, so both books must agree
(tests/dev/protected_composition.py compares them): the book here is kept by session, and a trial knows which sessions were its own."""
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
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import AsmhError, BodyTooLarge, PolicyDenied, Unavailable, ValidationError, body_length, canonical_json, documents, http_post
from asmh.security import gateway as G
from asmh.security.model_routes import redact_request
from asmh.security.sandbox import trust_zones
from asmh.security.secrets import file_secret
from asmh.security.signer_server import SignerCa, fingerprint
from asmh.security.zones import Credential, ServiceSession, SessionDesk, code_facts, open_revocations, own_state, register_now, revocations

ANSWER, NOT_SENT, LOST = "ANSWER", "NOT_SENT", "LOST"
OUTCOME, WHY = "x-asmh-broker", "x-asmh-broker-why"
RESERVATION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$")


def _usd(v: Any, what: str) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 < v < 1e6:
        raise ValidationError(f"{what} must be a positive amount in USD")
    return float(v)


CALL_LOG = "calls.jsonl"


def _put(path: Path, rows: Mapping[str, Any]) -> None:
    tmp = path.with_suffix(".tmp")
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(json.dumps(rows, indent=1, sort_keys=True))
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)


class SpendBook:
    """What every trial may spend, has spent and holds for calls under way, in a file of the service's own. A call whose end this
    process never saw (it was killed) counts at its highest price."""

    def __init__(self, path: Path, *, total_usd: float):
        self.path, self.total, self._lock = Path(path), _usd(total_usd, "total_usd"), threading.Lock()
        self._rows: dict[str, dict[str, Any]] = {}
        if self.path.exists():
            self._rows = documents.read(self.path, "OWNER: the broker's books", refuse=Unavailable)
        elif (self.path.parent / CALL_LOG).exists():                  # gone is not new: what was spent would be forgotten
            raise Unavailable(f"OWNER: the broker's books {self.path} are gone, but {CALL_LOG} beside them says that sessions were served: "
                              "put the books back (tools/setup_zones.md says how); no session is opened until then")
        self._names_all()
        for reservation, row in self._rows.items():
            try:
                for session, amount in row["held"].values():
                    row["spent"][session] = row["spent"].get(session, 0.0) + amount
                row["held"] = {}
                if not 0 <= self._used(row) <= self._of_limit(row) < float("inf") or not row["limit"] > 0:
                    raise ValueError("not an amount")
            except (AttributeError, KeyError, TypeError, ValueError) as e:
                raise Unavailable(f"OWNER: the broker's books {self.path} cannot be counted at {reservation} ({type(e).__name__}): put them "
                                  "right (tools/setup_zones.md says how); no session is opened until then") from None
        self._write()

    def _names_all(self) -> None:
        """Every reservation that had a session is in the books: they were written before the session was logged, so one that is missing was lost."""
        try:
            logged = (self.path.parent / CALL_LOG).read_bytes().splitlines()
        except FileNotFoundError:
            return
        lost = set()
        for line in logged:
            try:
                entry = json.loads(line)
                if entry["event"] == "session" and entry["reservation"] not in self._rows:
                    lost.add(str(entry["reservation"]))
            except (ValueError, KeyError, TypeError):
                continue                                             # a line cut by a crash: this log is for people, the books count
        if lost:
            raise Unavailable(f"OWNER: the broker's books {self.path} do not name {', '.join(sorted(lost))}, but {CALL_LOG} beside them says that a "
                              "session was served for it: put the books back (tools/setup_zones.md says how); no session is opened until then")

    def _write(self) -> None:
        _put(self.path, self._rows)

    @staticmethod
    def _used(row: Mapping[str, Any]) -> float:
        return sum(row["spent"].values()) + sum(amount for _, amount in row["held"].values())

    @classmethod
    def _of_limit(cls, row: Mapping[str, Any]) -> float:
        """What counts for the trial's own limit: also what the owner named as spent since the backup these books came back from, when a
        session of this trial may have spent it (spent_by_hand). In the total that amount stands once, as a reservation of its own."""
        return cls._used(row) + row.get("since_backup", 0.0)

    def open(self, reservation: str, budget: float, *, session: str = "", look: bool = False, scope: Mapping[str, Any] | None = None,
             beside: Mapping[str, Any] | None = None) -> dict[str, float]:
        """The trial's limit is the lowest budget any of its sessions named: a later one never raises it. Refused unless the whole rest of
        that budget is left in the total too (V-XA-06): a trial that must stop half way has spent for nothing. `look`: asked, not opened. `scope`: the
        project and the execution that the owner signed; the first session writes it down, and a reservation is never used for another (CR-0098).
        `beside`: another trial (`reservation`, `budget_usd`) that spends before this one: its whole rest has to be left too (V-QBC-04)."""
        def rest(reservation: str, budget: float) -> tuple[dict[str, Any], float, float]:
            row = self._rows.get(reservation) or {"limit": budget, "spent": {}, "held": {}, "scope": scope}
            return row, min(row["limit"], budget), self._of_limit(row)
        with self._lock:
            row, limit, used = rest(reservation, budget)
            if canonical_json(row.get("scope")) != canonical_json(scope):
                raise PolicyDenied(f"OWNER: the broker's books have {reservation} for {json.dumps(row.get('scope'), sort_keys=True)}, not for "
                                   f"{json.dumps(scope, sort_keys=True)}: begin a new trial under a new reservation")
            left = self.total - sum(map(self._used, self._rows.values()))
            if beside is not None:
                _, first, spent = rest(beside["reservation"], _usd(beside["budget_usd"], "budget_usd"))
                left -= max(first - spent, 0.0)
            if limit - used <= 0:
                raise PolicyDenied(f"OWNER: the broker's books say that {reservation} has spent its limit (USD {used:.4f} of {limit})" +
                                   (f"; USD {since} of it is what was named as spent since a backup, when this trial had a session open: begin a new "
                                    "trial under a new reservation" if (since := row.get("since_backup")) else ""))
            if limit - used > left + 1e-9:
                raise PolicyDenied(f"OWNER: the broker's total limit (USD {self.total}) has USD {max(left, 0.0):.4f} left" +
                                   (f" after what {beside['reservation']} may still spend" if beside is not None else "") +
                                   f", and {reservation} may still spend USD {limit - used:.4f}: raise the total (tools/setup_zones.md)")
            if not look:
                self._rows[reservation] = {**row, "limit": limit, "sessions": [*row.get("sessions", ()), session]}
                self._write()
            return {"limit_usd": limit, "spent_usd": used}

    def sessions(self, reservation: str) -> dict[str, float]:
        """What each session of this reservation has spent, calls under way at their highest price."""
        with self._lock:
            row = self._rows[reservation]
            out = dict(row["spent"])
            for session, amount in row["held"].values():
                out[session] = out.get(session, 0.0) + amount
            return out

    def opened(self, reservation: str) -> list[str]:
        """Every session of this reservation, those that called nothing too: one that is missing was opened after a backup (V-RAA-01)."""
        with self._lock:
            return list(self._rows[reservation].get("sessions", ()))

    def reserve(self, reservation: str, amount: float, session: str = "") -> str:
        with self._lock:
            row = self._rows[reservation]
            if self._of_limit(row) + amount > row["limit"] + 1e-9:
                raise PolicyDenied(f"the broker's limit of this trial (USD {row['limit']}) leaves no room for USD {amount:.4f}")
            if sum(map(self._used, self._rows.values())) + amount > self.total + 1e-9:
                raise PolicyDenied(f"the broker's total limit (USD {self.total}) leaves no room for USD {amount:.4f}: the owner sets it")
            ticket = os.urandom(8).hex()
            row["held"][ticket] = [session, amount]
            try:
                self._write()
            except OSError:                                          # the call is not sent, so nothing is held for it
                del row["held"][ticket]
                raise
            return ticket

    def settle(self, reservation: str, ticket: str, charged: float) -> None:
        with self._lock:
            row = self._rows[reservation]
            session, _ = row["held"].pop(ticket)
            row["spent"][session] = row["spent"].get(session, 0.0) + charged
            self._write()


def kept_books(state: Path) -> dict[str, Any]:
    """What a copy of the broker's books holds; refused when it cannot be counted."""
    if not (state / "spend.json").exists() and not (state / CALL_LOG).exists():
        return {"reservations": 0}
    book = SpendBook(state / "spend.json", total_usd=999_999.0)
    return {"reservations": len(book._rows)}


def _ended(state: Path) -> set[str]:
    """The sessions whose end the log names. A line that does not read names none, so its session counts as open."""
    out = set()
    for line in (state / CALL_LOG).read_bytes().splitlines() if (state / CALL_LOG).exists() else ():
        try:
            entry = json.loads(line)
            if entry["event"] == "end":
                out.add(str(entry["session"]))
        except (ValueError, KeyError, TypeError):
            continue
    return out


def spent_by_hand(state: Path, reservation: str, usd: float) -> float:
    """What the owner says was spent after the books in a backup, as a reservation of its own: it counts for the total. It counts for the limit of
    each trial too whose last session these books do not know to have ended (V-OAA-01): that one may have spent it, and nobody can say how much of it."""
    if usd > 0:
        path = state / "spend.json"
        rows = documents.read(path, "the broker's books", refuse=Unavailable) if path.exists() else {}
        ended = _ended(state)
        for row in rows.values():
            if (row.get("sessions") or [None])[-1] not in ended:
                row["since_backup"] = row.get("since_backup", 0.0) + usd
        _put(path, {**rows, reservation: {"limit": usd, "spent": {"by hand": usd}, "held": {}}})
    return usd


class _Account:
    """One session's reservation as the gateway's account (asmh.security.gateway.Authority)."""

    def __init__(self, book: SpendBook, reservation: str, session: str):
        self.book, self.reservation, self.session = book, reservation, session

    def reserve(self, amount_usd: float) -> str:
        return self.book.reserve(self.reservation, amount_usd, self.session)

    def settle(self, ticket: str, charged_usd: float, *, basis: str | None = None) -> None:
        self.book.settle(self.reservation, ticket, charged_usd)


class BrokerService:
    """`entry`: the deployment file's `broker` part; `now`: reads that whole file again. `transport`: a stand-in for the provider in tests; the service has no option for it."""

    def __init__(self, entry: Mapping[str, Any], *, uid: int, now: Callable[[], Mapping[str, Any]], transport: Any = None, host: str = "127.0.0.1"):
        self.state, self.host, self._transport = own_state(entry["state"]), host, transport
        # what a caller's report may say of the answers' source: the provider only through the pinned connection
        self.upstream = f"{entry['upstream_host']}:443" if transport is None else None
        self.max_run = _usd(entry["max_run_usd"], "max_run_usd")
        self.config = {"upstream_host": str(entry["upstream_host"]), "secret": file_secret(entry["key_file"]),
                       "prices": {m: G.Price(**p) for m, p in entry["prices"].items()}}
        from asmh.evals.api import protocol_review_problems          # loaded here, so that the digests below cover it
        self._now, self._review_problems = now, protocol_review_problems
        self.commit = str(entry.get("commit") or "")                 # what is installed: of the start, as the code that runs
        self.book = SpendBook(self.state / "spend.json", total_usd=entry["total_usd"])
        self._lock, self._session = threading.Lock(), None
        (self.identity,) = trust_zones()["services"]["broker"]["accepts_identities"]
        self.ca = SignerCa(self.state / "ca", clients=[self.identity])
        self.http = self._serve_https()
        self._code = code_facts()                                    # of what was loaded, not of what lies there later (V-XA-09)
        self.desk = SessionDesk(entry["socket"], uids=(uid,), open_=self._open)

    def _log(self, **entry: Any) -> None:
        with open(self.state / CALL_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({"at": time.time(), **entry}, sort_keys=True) + "\n")

    def _open(self, request: dict, pid: int, _uid: int) -> tuple[dict, Any, Any]:
        if set(request) != {"reservation", "project", "budget_usd", "prices", "protocol_review", "look", "beside"} or not isinstance(request["prices"], dict) or \
                not RESERVATION.match(str(request["reservation"])) or not request["prices"] or type(request["look"]) is not bool or not self._beside(request):
            raise ValidationError("a session names its reservation, project, budget_usd and prices, and brings the owner's protocol_review")
        reservation, budget = request["reservation"], _usd(request["budget_usd"], "budget_usd")
        scope = self._signed_for(reservation, request["protocol_review"], project=request["project"], budget_usd=budget,
                                 models=None if request["look"] else list(request["prices"]))
        if budget > self.max_run:
            raise PolicyDenied(f"a budget of USD {budget} is above the owner's limit of one trial (USD {self.max_run})")
        for model, digest in request["prices"].items():
            price = self.config["prices"].get(model)
            if price is None or G.price_table_digest(model, price) != digest:
                raise PolicyDenied(f"OWNER: the deployment file has another price of {model}, so the two books would differ")
        session_id, facts = os.urandom(12).hex(), {"code": self._code, "upstream": self.upstream}
        if request["look"]:                                          # asked before a trial opens: would a session be granted, and reached?
            room = self.book.open(reservation, budget, look=True, scope=scope, beside=request["beside"])
            self._renew()
            credential, _ = self.ca.credential(f"look-{pid}-{session_id}", identity=self.identity)
            return {**facts, **self._where(), "client": credential, **room}, dict, lambda: None
        # DEC28-03: a session's gateway knows the models of the owner's signed review for this reservation and no other of the deployment, so a
        # call for any other is refused before anything is held or sent; the review itself (its key's end, too) is asked again at each call
        approved = {m: self.config["prices"][m] for m in request["prices"]}
        with self._lock:
            if self._session is not None:
                raise PolicyDenied("another session calls the provider now")
            self._session = session = {"id": session_id, "reservation": reservation, "calls": 0, "print": None, "over": "", "still_signed": lambda: self._signed_for(
                reservation, request["protocol_review"], project=request["project"], budget_usd=budget, models=list(approved))}
        try:
            self._renew()
            credential, session["print"] = self.ca.credential(f"session-{pid}-{os.urandom(6).hex()}", identity=self.identity)
            room = self.book.open(reservation, budget, session=session_id, scope=scope)
            session["gateway"] = G.ModelGateway(G.GatewayConfig(budget_usd=room["limit_usd"], **{**self.config, "prices": approved}),
                                                transport=self._transport)
            self._log(event="session", session=session_id, reservation=reservation, pid=pid, **room)
        except BaseException as e:                                   # FR-10-6: whatever failed, the next session is not refused for it
            self._session = None
            if isinstance(e, OSError):                               # the desk would take it for a caller that broke off
                raise Unavailable(f"the broker cannot open a session: {e}") from e
            raise

        def status() -> dict:
            return {"calls": session["calls"], "spent_by_session": self.book.sessions(reservation), "sessions": self.book.opened(reservation)}

        def end() -> None:
            self._session = None
            self._log(event="end", session=session_id, reservation=reservation, **status())
        return {**facts, **self._where(), "client": credential, "session": session_id, **room, **status()}, status, end

    @staticmethod
    def _beside(request: Mapping[str, Any]) -> bool:
        """Only a look asks for the room of another trial too, and that trial is another one."""
        b = request["beside"]
        return b is None or (request["look"] and isinstance(b, dict) and set(b) == {"reservation", "budget_usd"}
                             and bool(RESERVATION.match(str(b["reservation"]))) and b["reservation"] != request["reservation"])

    def _where(self) -> dict[str, Any]:
        return {"address": list(self.http.server_address[:2]), "server_name": self.host, "ca_pem": self.ca.ca_pem.read_text("ascii")}

    def _renew(self) -> None:
        """The server's certificate ends after 7 days (V-XA-01): a new one for the connections from now on."""
        with self._renewing:
            self._tls.load_cert_chain(*map(str, self.ca.issue("broker-server", server_host=self.host)))

    def _signed_for(self, reservation: str, record: Any, **run: Any) -> dict[str, Any]:
        """Owner decision 4 here too: no session without an owner's own signature of the evaluation protocol for this reservation, its project,
        the installed candidate, its budget and its model; what the books keep of it. The keys are those of root's deployment file as it is
        now; what the governance ref says today, and the policy and the program that the approval names too, are asked by the caller."""
        doc = self._now()
        if waits := open_revocations(doc):
            raise PolicyDenied(f"OWNER: the key {', '.join(waits)} was revoked, and the reviewer register installed here still names it as in use: no call is "
                               "sent until the updated register is installed (tools/setup_zones.md, \"Revoke\")")
        if reservation in revocations(doc)["reservations"]:
            raise PolicyDenied(f"OWNER: {reservation} was revoked: begin a new trial under a new reservation")
        problems = self._review_problems(record, register_now(doc, "broker"), reservation=reservation, commit=self.commit, **run)
        if problems:
            raise PolicyDenied(f"OWNER: the broker opens no session for {reservation} without the owner's signed review of the evaluation "
                               "protocol: " + "; ".join(problems))
        return {"project": run["project"], "execution": next(e["execution"] for e in record["body"]["scope"] if e["reservation"] == reservation)}

    def _call(self, mark: str, path: str, headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes, str, str]:
        session = self._session
        if session is None or session["print"] != mark:
            return 403, "text/plain", b"", NOT_SENT, "the session of this client certificate has ended"
        try:
            if not session["over"]:
                session["still_signed"]()
        except Unavailable as e:                                     # the file cannot be read now: this call is not sent
            return 403, "text/plain", b"", NOT_SENT, str(e)
        except AsmhError as e:                                       # the approval has ended, and with it the session: what comes back opens a new one
            session["over"] = str(e)
            self._log(event="approval ended", session=session["id"], reservation=session["reservation"], why=str(e)[:500])
        if session["over"]:
            return 403, "text/plain", b"", NOT_SENT, session["over"]
        clean, _ = redact_request(body)
        own: list = []
        status, ctype, answer = session["gateway"].handle(path, headers, clean, authority=_Account(self.book, session["reservation"], session["id"]),
                                                          sink=own)
        rec = own[-1]
        with self._lock:
            session["calls"] += 1
        try:
            self._log(event="call", reservation=session["reservation"], model=rec.model, status=rec.status, charged_usd=rec.charged_usd,
                      basis=rec.basis, refused=rec.refused)
        except OSError as e:                                         # FR-10-6: it is paid and in the books; the answer is not lost for a line
            print(f"the broker could not write {CALL_LOG} ({e}): a call of USD {rec.charged_usd} for {session['reservation']} is not in it",
                  file=sys.stderr, flush=True)
        if rec.usage_status == G.TRANSPORT_ERROR:
            return status, ctype, b"", LOST, rec.refused
        if rec.refused:
            return status, ctype, b"", NOT_SENT, rec.usage_problem or rec.refused
        return status, ctype, answer, ANSWER, ""

    def _serve_https(self) -> ThreadingHTTPServer:
        service, limit = self, G.GatewayConfig.max_request_bytes
        ctx = self._tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version, ctx.verify_mode = ssl.TLSVersion.TLSv1_3, ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(self.ca.ca_pem))
        self._renewing = threading.Lock()
        self._renew()

        class Handler(BaseHTTPRequestHandler):
            timeout = 60

            def setup(self) -> None:                                 # in the call's own thread: a silent client delays nobody
                self.request.settimeout(self.timeout)
                self.request = ctx.wrap_socket(self.request, server_side=True)
                super().setup()

            def do_POST(self) -> None:  # noqa: N802
                try:
                    n = body_length(self.headers, limit)
                except ValueError as e:
                    return self.send_error(413 if isinstance(e, BodyTooLarge) else 400, str(e))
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
            daemon_threads, request_queue_size = True, 64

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

    def __init__(self, session: ServiceSession, *, timeout: float = 660.0, reopen: Callable[[ServiceSession], ServiceSession] | None = None):
        """`reopen`: gives the session that takes this one's place after the service was started again (V-XA-02)."""
        self.timeout, self._reopen, self._lock = timeout, reopen, threading.Lock()
        self._use(session)

    def _use(self, session: ServiceSession) -> None:
        a = session.answer
        self.session, self.address, self.server_name = session, tuple(a["address"]), a["server_name"]
        self.upstream = a["upstream"]                                # None: a stand-in answers there (tests)
        self.credential = Credential(a["ca_pem"], a["client"]["cert"], a["client"]["key"])

    def _connected(self) -> http.client.HTTPSConnection:
        with self._lock:
            session, conn = self.session, http.client.HTTPSConnection(*self.address, timeout=self.timeout, context=self.credential.context)
        try:
            conn.connect()
            return conn
        except OSError as e:                                         # nothing was sent
            conn.close()
            if self._reopen is None:
                raise G.NotSent(f"no connection to the broker: {type(e).__name__}") from e
        try:
            with self._lock:
                if self.session is session:                          # no other call has renewed it meanwhile
                    self._use(self._reopen(session))
                conn = http.client.HTTPSConnection(*self.address, timeout=self.timeout, context=self.credential.context)
            conn.connect()
            return conn
        except (OSError, AsmhError) as e:
            conn.close()
            raise G.NotSent(f"no connection to the broker, and no new session: {type(e).__name__}") from e

    def __call__(self, path: str, headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes]:
        if G._CALL_TICKET.get() is None:
            raise PolicyDenied("[AUTHORITY] the broker is called only for a call that holds a ticket of a reservation's aggregate account")
        conn = self._connected()
        try:
            r, answer = http_post(conn, path, body, {k: v for k, v in headers.items() if k.lower() in G.FORWARD_HEADERS})
            outcome, why = r.getheader(OUTCOME), r.getheader(WHY) or ""
            if outcome == NOT_SENT:
                raise G.NotSent(f"the broker refused or could not send it: {why}")
            if outcome != ANSWER:
                raise ConnectionError(f"the broker lost the provider's answer: {why}")
            return r.status, r.getheader("content-type", ""), answer
        finally:
            conn.close()


def open_broker(doc: Mapping[str, Any], *, reservation: str, project: str, budget_usd: float, prices: Mapping[str, G.Price],
                protocol_review: Mapping[str, Any] | None, look: bool = False, beside: Mapping[str, Any] | None = None, **kw: Any) -> ServiceSession:
    """`project`: the one the calls are for. `budget_usd`: the trial's whole budget, the same for each of its generations. `protocol_review`: the
    owner's signed record for this reservation. `look`: nothing is opened; the answer says that a session would be, and how the service is reached.
    `beside`: with `look`, another trial (`reservation`, `budget_usd`) that spends first; the room of both is asked for."""
    return ServiceSession("broker", {"reservation": reservation, "project": project, "budget_usd": budget_usd, "look": look, "beside": beside,
                                     "protocol_review": protocol_review,
                                     "prices": {m: G.price_table_digest(m, p) for m, p in prices.items()}}, doc=doc, **kw)


def main(argv: Sequence[str] | None = None) -> int:
    from asmh.security import zones
    from asmh.security.signer_deploy import _serve_until_stopped
    ap = argparse.ArgumentParser(description="ASMH broker: the provider's key and the one connection to the provider")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve").add_argument("--deployment", type=Path, default=zones.DEPLOYMENT)
    a = ap.parse_args(argv)
    doc = zones.deployment(a.deployment)
    return _serve_until_stopped(BrokerService(doc["broker"], uid=doc["runner_uid"], now=lambda: zones.deployment(a.deployment)))


if __name__ == "__main__":
    sys.exit(main())
