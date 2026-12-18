"""Model gateway for the benchmark environment (LLD C19.2 model gateway and secret broker, C17.4 usage records,
C02.5 budgets; S0.3.7; SI-01 #8).

The trial microVM has no credentials and no route except to this gateway. The agent inside talks plain HTTP to the
gateway (for example `ANTHROPIC_BASE_URL=http://<gateway>:<port>`); the gateway

* accepts only POST on an allow-listed path set (the provider's message endpoints), with a size cap;
* refuses requests it cannot bound in cost: unknown model, missing or oversized `max_tokens`, non-text content
  blocks (images, documents), server-side tools (they spend and reach the network outside this gateway);
* reserves the worst-case cost BEFORE forwarding (hard pre-execution budget cap): input tokens <= request bytes,
  priced at the cache-write rate, plus `max_tokens` at the output rate; refuses when the reservation does not fit;
* strips every client credential and non-allow-listed header, injects the credential from the host-side secret
  source (never logged, never returned), resolves the upstream name, refuses any resolved address on the deny floor
  (egress.decide_resolved) and connects to the checked address with TLS verification for the original name;
* settles the reservation with the usage the provider reports (JSON or SSE) ONLY when the answer is
  protocol-complete and every billing field is present and valid (assess_usage, checkpoint 23 CP22-01); any other
  answer (incomplete, cut, invalid, contradictory, an error, an unsupported format, a transport failure) books the
  full reservation, and appends one usage record per call (no prompts, no headers, no secrets).

Not implemented here (documented limits): request redaction and data-class routing (phase 1 C19.2), multiple
providers.
"""
from __future__ import annotations

import contextvars
import functools
import http.client
import json
import socket
import ssl
import sys
import threading
import time
import types
import urllib.request
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Mapping, Protocol

from asmh.core.api import PolicyDenied, ValidationError
from asmh.security.egress import EgressPolicy

FORWARD_HEADERS = ("content-type", "anthropic-version")
CACHE_WRITE_FACTOR = 1.25        # 5-minute cache write (the default TTL), times the input rate, on every model
CACHE_WRITE_FACTOR_1H = 2.0      # 1-hour cache write, times the input rate, on every model
OVERHEAD_TOKENS = 4096           # provider-added input (tool-use system prompt etc.) not present in the body


@dataclass(frozen=True)
class Price:
    """USD per million tokens. Optional long-prompt tier: prompts with more than `long_above_tokens` input tokens
    are billed at the `long_*` rates (for example Claude Haiku 5.5 above 100K tokens)."""
    input_per_mtok: float
    output_per_mtok: float
    long_input_per_mtok: float | None = None
    long_output_per_mtok: float | None = None
    long_above_tokens: int | None = None
    cache_read_factor: float = 0.1      # cache reads, times the input rate: 0.1 on Claude Haiku 5.5, 0.05 on Claude
                                        # Sonnet 5.5 and Claude Opus 5.5 (provider price list); a model's own value

    def __post_init__(self):
        for v in (self.input_per_mtok, self.output_per_mtok):
            if not isinstance(v, (int, float)) or isinstance(v, bool) or not v > 0:
                raise ValidationError("prices must be positive numbers")
        f = self.cache_read_factor
        if not isinstance(f, (int, float)) or isinstance(f, bool) or not 0 < f <= 1:
            raise ValidationError("cache_read_factor must be a number in (0, 1]")
        tier = (self.long_input_per_mtok, self.long_output_per_mtok, self.long_above_tokens)
        if any(v is not None for v in tier):
            if any(v is None or isinstance(v, bool) or not isinstance(v, (int, float)) or not v > 0 for v in tier):
                raise ValidationError("a long-prompt tier needs both rates and a positive token threshold")
            if self.long_input_per_mtok < self.input_per_mtok or self.long_output_per_mtok < self.output_per_mtok:
                raise ValidationError("long-prompt rates must not be below the base rates")

    def rates(self, input_tokens: float) -> tuple[float, float]:
        if self.long_above_tokens is not None and input_tokens > self.long_above_tokens:
            return self.long_input_per_mtok, self.long_output_per_mtok
        return self.input_per_mtok, self.output_per_mtok


@dataclass(frozen=True)
class GatewayConfig:
    upstream_host: str
    prices: Mapping[str, Price]                 # model id -> price; any other model is refused
    budget_usd: float
    secret: Callable[[], str]                   # host-side credential source; called per request
    credential_header: str = "x-api-key"
    upstream_port: int = 443
    paths: tuple[str, ...] = ("/v1/messages",)
    max_request_bytes: int = 2_000_000
    max_output_tokens: int = 64_000
    usage_log: str | None = None


@dataclass
class UsageRecord:
    at: float
    path: str
    model: str
    status: int
    reserved_usd: float
    charged_usd: float
    input_tokens: int = 0
    output_tokens: int = 0
    cache_creation_input_tokens: int = 0
    cache_read_input_tokens: int = 0
    ephemeral_5m_input_tokens: int = 0
    ephemeral_1h_input_tokens: int = 0
    usage_reported: bool = False          # True only when the answer's usage is COMPLETE (assess_usage)
    over_reservation: bool = False
    refused: str = ""
    # checkpoint 23 CP22-01: what the charge rests on. usage_status COMPLETE (measured), else INCOMPLETE, INVALID,
    # ERROR, UNSUPPORTED or TRANSPORT_ERROR (booked at the reserved maximum, or above it when valid partial figures
    # already show more); usage_problem says why; uncertain_usd is the part of the charge no complete usage proves
    # (charge minus the cost the valid partial figures show; 0 when measured)
    usage_status: str = ""
    usage_problem: str = ""
    uncertain_usd: float = 0.0


class Budget:
    """Reservation / settlement ledger; thread-safe. `reserve` refuses when the worst case does not fit."""

    def __init__(self, total_usd: float):
        if not isinstance(total_usd, (int, float)) or isinstance(total_usd, bool) or not total_usd > 0:
            raise ValidationError("budget must be a positive number")
        self.total = float(total_usd)
        self.spent = 0.0
        self.reserved = 0.0
        self.overruns = 0
        self._lock = threading.Lock()

    def reserve(self, amount: float) -> None:
        with self._lock:
            if self.spent + self.reserved + amount > self.total + 1e-12:
                raise PolicyDenied(f"budget: worst-case {amount:.6f} USD does not fit "
                                   f"(remaining {self.total - self.spent - self.reserved:.6f})")
            self.reserved += amount

    def release(self, reserved: float) -> None:
        """Give back a reservation whose call was never forwarded (refused after `reserve`)."""
        with self._lock:
            self.reserved -= reserved

    def settle(self, reserved: float, actual: float) -> float:
        """Charge the reported actual cost (even above the reservation: the overrun is recorded, never hidden);
        an unknown cost (NaN) keeps the whole reservation."""
        charged = max(actual, 0.0) if actual == actual else reserved
        with self._lock:
            if charged > reserved + 1e-12:
                self.overruns += 1
            self.reserved -= reserved
            self.spent += charged
        return charged

    @property
    def remaining(self) -> float:
        return self.total - self.spent - self.reserved


def write_factor(body: bytes) -> float:
    """The cache-write rate a request can be billed at: 2.0 when any cache_control in it asks for a TTL other than
    the 5-minute default (or the body cannot be read), else 1.25."""
    try:
        req = json.loads(body)
    except ValueError:
        return CACHE_WRITE_FACTOR_1H
    stack = [req]
    while stack:
        x = stack.pop()
        if isinstance(x, dict):
            cc = x.get("cache_control")
            if cc is not None and (not isinstance(cc, dict) or cc.get("ttl", "5m") != "5m"):
                return CACHE_WRITE_FACTOR_1H
            stack.extend(x.values())
        elif isinstance(x, list):
            stack.extend(x)
    return CACHE_WRITE_FACTOR


def worst_case_usd(body: bytes, max_tokens: int, price: Price) -> float:
    bound = len(body) + OVERHEAD_TOKENS              # input tokens <= request bytes (+ provider overhead)
    rin, rout = price.rates(bound)                   # the tier the bound falls in is the dearest possible
    return (bound * rin * write_factor(body) + max_tokens * rout) / 1e6


def actual_usd(usage: Mapping[str, int], price: Price, *, unsplit_write_factor: float = CACHE_WRITE_FACTOR_1H) -> float:
    """Cost of a reported usage. Cache writes are billed by TTL when the provider reports the split
    (`ephemeral_5m_input_tokens` / `ephemeral_1h_input_tokens`); written tokens the split does not cover are billed
    at `unsplit_write_factor` - the request's own `write_factor`, else the dearest rate."""
    total_in = usage.get("input_tokens", 0) + usage.get("cache_read_input_tokens", 0) \
        + usage.get("cache_creation_input_tokens", 0)
    rin, rout = price.rates(total_in)
    w5, w1 = usage.get("ephemeral_5m_input_tokens", 0), usage.get("ephemeral_1h_input_tokens", 0)
    rest = max(usage.get("cache_creation_input_tokens", 0) - w5 - w1, 0)
    i = usage.get("input_tokens", 0) + usage.get("cache_read_input_tokens", 0) * price.cache_read_factor \
        + w5 * CACHE_WRITE_FACTOR + w1 * CACHE_WRITE_FACTOR_1H + rest * unsplit_write_factor
    return (i * rin + usage.get("output_tokens", 0) * rout) / 1e6


def check_request(cfg: GatewayConfig, path: str, body: bytes) -> tuple[str, int]:
    """Model and max_tokens of an acceptable request, else PolicyDenied/ValidationError."""
    if path.split("?")[0] not in cfg.paths:
        raise PolicyDenied(f"path {path!r} not allowed")
    if len(body) > cfg.max_request_bytes:
        raise PolicyDenied("request too large")
    try:
        req = json.loads(body)
    except ValueError as e:
        raise ValidationError("request body is not JSON") from e
    if not isinstance(req, dict):
        raise ValidationError("request body must be a JSON object")
    model = req.get("model")
    if model not in cfg.prices:
        raise PolicyDenied(f"model {model!r} not in the price table")
    mt = req.get("max_tokens")
    if not isinstance(mt, int) or isinstance(mt, bool) or not 0 < mt <= cfg.max_output_tokens:
        raise PolicyDenied(f"max_tokens must be an integer in 1..{cfg.max_output_tokens}")
    for t in req.get("tools") or []:
        if not isinstance(t, dict) or t.get("type") not in (None, "custom"):
            raise PolicyDenied("server-side tools are not allowed through the benchmark gateway")
    if "mcp_servers" in req or "container" in req:
        raise PolicyDenied("remote MCP servers and containers are not allowed")
    for blk in _content_blocks(req):
        if blk.get("type") not in ("text", "tool_use", "tool_result", "thinking", "redacted_thinking"):
            raise PolicyDenied(f"content block type {blk.get('type')!r} cannot be cost-bounded")
    return model, mt


def _content_blocks(req: dict):
    sys = req.get("system")
    if isinstance(sys, list):
        yield from (b for b in sys if isinstance(b, dict))
    for m in req.get("messages") or []:
        c = m.get("content") if isinstance(m, dict) else None
        if isinstance(c, list):
            for b in c:
                if isinstance(b, dict):
                    yield b
                    if b.get("type") == "tool_result" and isinstance(b.get("content"), list):
                        yield from (x for x in b["content"] if isinstance(x, dict))


# --------------------------------------------------------------------- usage completeness (checkpoint 23 CP22-01)
# The pinned provider is the Anthropic Messages API. A forwarded call settles BELOW its reserved maximum only when
# its answer is protocol-complete and every billing field is present and valid; anything else books the maximum.
#  * non-streaming: HTTP 200, application/json, an object of `type: "message"` with a non-empty `stop_reason` and a
#    `usage` object holding input_tokens, output_tokens, cache_creation_input_tokens and cache_read_input_tokens;
#  * streaming: HTTP 200, text/event-stream, every event terminated by a blank line; exactly one `message_start`
#    first (its message.usage), content events, one or more `message_delta` (cumulative usage, output_tokens
#    required; the last one carries the final non-empty stop_reason), exactly one `message_stop` as the last event;
#    `ping` anywhere after message_start; an `error` event makes the call an error;
#  * the four counts are non-negative integers (never bool, float, string or null; a missing field is never taken as
#    zero); the optional `cache_creation` TTL split (ephemeral_5m_input_tokens / ephemeral_1h_input_tokens) holds
#    the same kind of counts and never more than cache_creation_input_tokens; cumulative figures never go down.
USAGE_FIELDS = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
SPLIT_FIELDS = ("ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens")
COMPLETE, INCOMPLETE, INVALID, ERROR, UNSUPPORTED, TRANSPORT_ERROR = (
    "COMPLETE", "INCOMPLETE", "INVALID", "ERROR", "UNSUPPORTED", "TRANSPORT_ERROR")
MEASURED, MAXIMUM = "MEASURED", "MAXIMUM"           # what a settlement rests on (the registry records it)


@dataclass(frozen=True)
class UsageVerdict:
    """What a provider answer proves about the call's cost. `usage` only when COMPLETE (every required field,
    validated); `partial` holds the valid counts seen whatever the status (a lower bound used only to charge MORE than
    the maximum when it already shows more, never less); `reason` says what is missing or wrong."""
    status: str
    usage: dict | None
    partial: dict
    reason: str = ""

    @property
    def complete(self) -> bool:
        return self.status == COMPLETE


def _count(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


class _Bad(Exception):
    def __init__(self, status: str, reason: str):
        super().__init__(reason)
        self.status, self.reason = status, reason


def _take(u: Any, where: str, partial: dict, required: tuple[str, ...] = ()) -> dict:
    """The billing counts of one usage object (validated); invalid -> _Bad(INVALID); missing required -> INCOMPLETE."""
    if not isinstance(u, dict):
        raise _Bad(INCOMPLETE if u is None else INVALID,
                   f"{where}: usage is {'absent' if u is None else 'not an object'}")
    out: dict[str, int] = {}
    for k in USAGE_FIELDS:
        if k in u:
            if not _count(u[k]):
                raise _Bad(INVALID, f"{where}: usage.{k} is {u[k]!r}, not a non-negative integer")
            out[k] = u[k]
            partial[k] = max(partial.get(k, 0), u[k])
    if "cache_creation" in u:
        cc = u["cache_creation"]
        if not isinstance(cc, dict):
            raise _Bad(INVALID, f"{where}: usage.cache_creation is not an object")
        for k in SPLIT_FIELDS:
            if k in cc:
                if not _count(cc[k]):
                    raise _Bad(INVALID, f"{where}: usage.cache_creation.{k} is {cc[k]!r}, not a non-negative integer")
                out[k] = cc[k]
    missing = [k for k in required if k not in out]
    if missing:
        raise _Bad(INCOMPLETE, f"{where}: usage lacks {', '.join(missing)} (never taken as zero)")
    return out


def _final(u: dict, where: str) -> dict:
    """The complete usage: all four counts, and a TTL split that fits within cache_creation_input_tokens."""
    missing = [k for k in USAGE_FIELDS if k not in u]
    if missing:
        raise _Bad(INCOMPLETE, f"{where}: usage lacks {', '.join(missing)} (never taken as zero)")
    if sum(u.get(k, 0) for k in SPLIT_FIELDS) > u["cache_creation_input_tokens"]:
        raise _Bad(INVALID, f"{where}: the cache_creation TTL split exceeds cache_creation_input_tokens "
                            f"(contradictory usage)")
    return dict(u)


def _sse_events(text: str) -> tuple[list[tuple[str | None, str]], bool]:
    """(events as (event name, data), whether the stream ended on an event boundary), by the SSE framing rules:
    `field: value` lines, a blank line dispatches, `:` comment lines and fields other than event/data are ignored."""
    events: list[tuple[str | None, str]] = []
    name: str | None = None
    data: list[str] | None = None
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    pending = lines.pop() != ""                      # a last line with no line end: the stream was cut inside it
    open_event = False
    for line in lines:
        if line == "":
            if data is not None:
                events.append((name, "\n".join(data)))
            name, data, open_event = None, None, False
            continue
        open_event = True
        if line.startswith(":"):
            continue
        field, _, value = line.partition(":")
        value = value[1:] if value.startswith(" ") else value
        if field == "event":
            name = value
        elif field == "data":
            data = (data or []) + [value]
    return events, not (pending or open_event)


def _assess_sse(text: str, partial: dict) -> dict:
    events, terminated = _sse_events(text)
    started = stopped = False
    start_u: dict | None = None
    deltas: list[tuple[dict, Any]] = []
    for name, raw in events:
        try:
            ev = json.loads(raw)
        except ValueError:
            raise _Bad(INVALID, "a stream event's data is not JSON (malformed or cut)") from None
        if not isinstance(ev, dict) or not isinstance(ev.get("type"), str):
            raise _Bad(INVALID, "a stream event's data is not an event object")
        t = ev["type"]
        if name is not None and name != t:
            raise _Bad(INVALID, f"stream event named {name!r} carries a {t!r} event (contradictory frame)")
        if stopped:
            raise _Bad(INVALID, f"a {t!r} event after message_stop (duplicate or stale frame)")
        if t == "error":
            raise _Bad(ERROR, "the stream carries an error event")
        if t == "message_start":
            if started:
                raise _Bad(INVALID, "a second message_start (duplicate or stale frame)")
            msg = ev.get("message")
            started = True
            start_u = _take(msg.get("usage") if isinstance(msg, dict) else None, "message_start", partial,
                            required=("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
            continue
        if not started:
            if t == "ping":
                continue
            raise _Bad(INVALID, f"a {t!r} event before message_start")
        if t == "ping":
            continue
        if t.startswith("content_block_"):
            if deltas:
                raise _Bad(INVALID, f"a {t!r} event after message_delta (out of order)")
            continue
        if t == "message_delta":
            u = _take(ev.get("usage"), "message_delta", partial, required=("output_tokens",))
            d = ev.get("delta")
            deltas.append((u, d.get("stop_reason") if isinstance(d, dict) else None))
            continue
        if t == "message_stop":
            stopped = True
            continue
        if "usage" in ev:
            raise _Bad(INVALID, f"an unrecognised {t!r} event carries usage")
    if not started:
        raise _Bad(INCOMPLETE, "the stream has no message_start")
    if not deltas:
        raise _Bad(INCOMPLETE, "the stream has no message_delta (no final output usage)")
    if not stopped:
        raise _Bad(INCOMPLETE, "the stream has no message_stop (not complete)")
    if not terminated:
        raise _Bad(INCOMPLETE, "the stream ends inside an event (cut)")
    final = dict(start_u or {})
    for u, _ in deltas:                                   # cumulative: never below what an earlier frame reported
        for k, v in u.items():
            if k in USAGE_FIELDS and v < final.get(k, 0):
                raise _Bad(INVALID, f"message_delta usage.{k} {v} is below the {final[k]} reported earlier "
                                    f"(stale or contradictory frame)")
            final[k] = v
    stop = deltas[-1][1]
    if not isinstance(stop, str) or not stop:
        raise _Bad(INCOMPLETE, "the last message_delta has no stop_reason")
    return _final(final, "stream")


def _assess_json(body: bytes, partial: dict) -> dict:
    try:
        doc = json.loads(body)
    except ValueError:
        raise _Bad(INVALID, "the JSON answer is malformed or cut") from None
    if not isinstance(doc, dict):
        raise _Bad(INVALID, "the JSON answer is not an object")
    if doc.get("type") == "error":
        raise _Bad(ERROR, "the provider answered an error object")
    u = _take(doc.get("usage"), "message", partial)
    if doc.get("type") != "message":
        raise _Bad(UNSUPPORTED, f"the JSON answer is not a message (type {doc.get('type')!r})")
    stop = doc.get("stop_reason")
    if not isinstance(stop, str) or not stop:
        raise _Bad(INCOMPLETE, "the message has no stop_reason (not a final message)")
    return _final(u, "message")


def assess_usage(status: int, content_type: str, body: bytes) -> UsageVerdict:
    """Checkpoint 23 CP22-01: whether a provider answer proves the call's cost (see the rules above). Only a COMPLETE
    verdict may settle a call below its reserved maximum."""
    partial: dict[str, int] = {}
    ctype = (content_type or "").split(";")[0].strip().lower()
    try:
        if not isinstance(body, (bytes, bytearray)):
            raise _Bad(UNSUPPORTED, "the answer is not bytes")
        if ctype == "text/event-stream":
            try:
                text = bytes(body).decode("utf-8")
            except UnicodeDecodeError:
                raise _Bad(INVALID, "the stream is not UTF-8") from None
            usage = _assess_sse(text, partial)
        elif ctype == "application/json":
            usage = _assess_json(bytes(body), partial)
        else:
            raise _Bad(UNSUPPORTED, f"unsupported response format {content_type!r}")
        if status != 200:
            raise _Bad(ERROR, f"provider HTTP status {status}")
        return UsageVerdict(COMPLETE, usage, partial)
    except _Bad as e:
        st = ERROR if status != 200 else e.status
        why = e.reason if status == 200 or e.status == ERROR else f"provider HTTP status {status}; {e.reason}"
        return UsageVerdict(st, None, partial, why)
    except Exception as e:                           # noqa: BLE001 - e.g. RecursionError on hostile nesting
        return UsageVerdict(INVALID, None, partial, f"the answer cannot be read: {type(e).__name__}")


def parse_usage(content_type: str, body: bytes) -> dict | None:
    """The complete usage of an HTTP 200 answer (assess_usage), else None (the caller books the maximum)."""
    v = assess_usage(200, content_type, body)
    return v.usage if v.complete else None


class Authority(Protocol):
    """A reservation's aggregate spend account (asmh.security.reservation_registry.Authority)."""
    def reserve(self, amount_usd: float) -> str: ...
    def settle(self, ticket: str, charged_usd: float, *, basis: str | None = None) -> None: ...


class Transport(Protocol):
    def __call__(self, path: str, headers: dict[str, str], body: bytes) -> tuple[int, str, bytes]: ...


# ------------------------------------------------------------------ what reaches a provider (cold review 1 C1-06)
# Whether a call may spend is decided by what the transport can reach, never by what the outermost object declares:
#  * the provider's transport (PinnedHTTPS) connects only while the call holds a ticket of a reservation's aggregate
#    account, bound by ModelGateway.handle for that call alone (`_CALL_TICKET`); a wrapper, a relabelled object or a
#    transport that builds a PinnedHTTPS while it runs reaches nothing without one;
#  * a call forwarded with NO account runs with no network (`_NO_NETWORK`): a TCP/IP connection opened while it runs
#    (a raw HTTP client behind a transport declared unpaid) is refused by an audit hook; unix sockets and in-process
#    test doubles are unaffected;
#  * `reaches_provider` walks a transport's chain (wrapped callables, closures, the globals its code names, bound
#    objects, partials, attributes) for the provider's transport or a network client: B's RoutedGateway counts such a
#    transport as PAID whatever it declares (asmh.security.model_routes.transport_paid), and a bare ModelGateway
#    refuses it without an account.
_CALL_TICKET: contextvars.ContextVar[str | None] = contextvars.ContextVar("asmh_gateway_call_ticket", default=None)
_NO_NETWORK: contextvars.ContextVar[bool] = contextvars.ContextVar("asmh_gateway_no_network", default=False)
_HOOK_LOCK = threading.Lock()
_HOOKED = False


def _audit(event: str, args: tuple) -> None:
    if event == "socket.connect" and _NO_NETWORK.get():
        sock = args[0]
        if getattr(sock, "family", None) in (socket.AF_INET, socket.AF_INET6):
            raise PolicyDenied(f"[AUTHORITY] a model call with no reservation account may not open a network "
                               f"connection (to {args[1]!r}): only B's paid route, under the reservation's aggregate "
                               f"account, reaches a provider")


@contextmanager
def _no_network():
    global _HOOKED
    if not _HOOKED:
        with _HOOK_LOCK:
            if not _HOOKED:
                sys.addaudithook(_audit)
                _HOOKED = True
    token = _NO_NETWORK.set(True)
    try:
        yield
    finally:
        _NO_NETWORK.reset(token)


@contextmanager
def _ticket_bound(ticket: str):
    token, net = _CALL_TICKET.set(ticket), _NO_NETWORK.set(False)
    try:
        yield
    finally:
        _NO_NETWORK.reset(net)
        _CALL_TICKET.reset(token)


_SCALARS = (str, bytes, bytearray, int, float, complex, bool, type(None), memoryview, range)


def _tcp_http(cls: type) -> bool:
    """An http.client connection class that connects over TCP/IP: its `connect` is http.client's own (a subclass
    that connects otherwise, such as the Pi channel's unix-socket connection, is not; one that lies about it is
    still stopped at run time by the no-network rule)."""
    return issubclass(cls, http.client.HTTPConnection) and \
        cls.connect in (http.client.HTTPConnection.connect, http.client.HTTPSConnection.connect)


def _network_object(x) -> str:
    """What `x` is when it can reach a provider over the network ('' when it is not such an object)."""
    if isinstance(x, PinnedHTTPS):
        return f"the provider transport PinnedHTTPS({x.host}:{x.port})"
    if isinstance(x, type):
        if issubclass(x, PinnedHTTPS):
            return "the provider transport (PinnedHTTPS)"
        if _tcp_http(x):
            return f"a network client ({x.__module__}.{x.__qualname__})"
        if issubclass(x, urllib.request.OpenerDirector):
            return "a network client (urllib)"
        return ""
    if isinstance(x, http.client.HTTPConnection):
        sock = getattr(x, "sock", None)
        tcp = sock.family in (socket.AF_INET, socket.AF_INET6) if isinstance(sock, socket.socket) \
            else _tcp_http(type(x))
        return f"a network client ({type(x).__qualname__} to {x.host}:{x.port})" if tcp else ""
    if isinstance(x, urllib.request.OpenerDirector):
        return "a network client (urllib)"
    if isinstance(x, socket.socket) and x.family in (socket.AF_INET, socket.AF_INET6):
        try:                                       # a connected TCP/IP socket (a listener or an unused socket is no
            return f"a TCP/IP socket connected to {x.getpeername()!r}"    # client; a connect while called is stopped)
        except OSError:
            return ""
    if x is socket.create_connection or x is urllib.request.urlopen:
        return f"a network client ({getattr(x, '__module__', '')}.{getattr(x, '__name__', '')})"
    return ""


def _code_names(code: types.CodeType) -> set[str]:
    names, stack = set(), [code]
    while stack:
        c = stack.pop()
        names.update(c.co_names)
        stack.extend(k for k in c.co_consts if isinstance(k, types.CodeType))
    return names


def _library(obj_module: str | None) -> bool:
    """Standard-library code: its internals are not walked (what it holds is still checked where it is reached)."""
    return (obj_module or "").split(".")[0] in sys.stdlib_module_names


def _function_children(f: types.FunctionType) -> list:
    out: list = []
    for cell in f.__closure__ or ():
        try:
            out.append(cell.cell_contents)
        except ValueError:
            pass
    out.extend(f.__defaults__ or ())
    out.extend((f.__kwdefaults__ or {}).values())
    out.extend(vars(f).values())                                   # __wrapped__ and other attributes
    if _library(getattr(f, "__module__", None)):
        return out
    names = _code_names(f.__code__)
    g = f.__globals__
    for n in names:
        if n not in g:
            continue
        v = g[n]
        out.append(v)
        mods = [v] if isinstance(v, types.ModuleType) else []
        for _ in range(2):                                         # dotted access: module.attr, module.sub.attr
            nxt = []
            for m in mods:
                for a in names:
                    av = getattr(m, a, None) if a in vars(m) else None
                    if av is None:
                        continue
                    if isinstance(av, types.ModuleType):
                        nxt.append(av)
                    else:
                        out.append(av)
            mods = nxt
    return out


def _children(x) -> list:
    if isinstance(x, (_SCALARS, types.ModuleType, type)):
        return []
    if isinstance(x, dict):
        return list(x.values())[:64]
    if isinstance(x, (list, tuple, set, frozenset)):
        return list(x)[:64]
    if isinstance(x, functools.partial):
        return [x.func, *x.args, *(x.keywords or {}).values()]
    if isinstance(x, types.MethodType):
        return [x.__func__, x.__self__]
    if isinstance(x, types.FunctionType):
        return _function_children(x)
    if isinstance(x, (types.BuiltinFunctionType, types.BuiltinMethodType)):
        s = getattr(x, "__self__", None)
        return [] if s is None or isinstance(s, types.ModuleType) else [s]
    if _library(type(x).__module__):
        return []
    out: list = []
    try:
        out.extend(object.__getattribute__(x, "__dict__").values())
    except AttributeError:
        pass
    for slot in getattr(type(x), "__slots__", ()) or ():
        try:
            out.append(object.__getattribute__(x, slot))
        except (AttributeError, TypeError):
            pass
    call = getattr(type(x), "__call__", None)
    if isinstance(call, types.FunctionType):
        out.append(call)
    return out


def reaches_provider(transport, *, max_objects: int = 2000, max_depth: int = 8) -> str:
    """What in `transport`'s chain can reach a provider over the network (the provider's PinnedHTTPS, an HTTP client,
    a TCP/IP socket, urllib), '' when nothing reachable is one. Looked for whatever the transport declares about
    itself. A transport that makes such an object only while it runs is not seen here; it is stopped at run time
    (PinnedHTTPS needs the call's account ticket; a call with no account has no network)."""
    seen: set[int] = set()
    stack = [(transport, 0)]
    while stack and len(seen) < max_objects:
        x, depth = stack.pop()
        if id(x) in seen:
            continue
        seen.add(id(x))
        why = _network_object(x)
        if why:
            return why
        if depth < max_depth:
            stack.extend((c, depth + 1) for c in _children(x))
    return ""


class PinnedHTTPS:
    """Resolve, check every address against the deny floor, connect to a checked address, verify TLS for the name.
    Never follows redirects (http.client does not). Connects only while the call holds a reservation account's ticket
    (bound by ModelGateway.handle; cold review 1 C1-06), whoever holds or wraps this object."""

    def __init__(self, host: str, port: int, policy: EgressPolicy,
                 resolve: Callable[[str, int], list[str]] | None = None, context: ssl.SSLContext | None = None,
                 timeout: float = 600.0):
        self.host, self.port, self.policy, self.timeout = host, port, policy, timeout
        self.resolve = resolve or (lambda h, p: sorted({ai[4][0] for ai in socket.getaddrinfo(h, p,
                                                                                               type=socket.SOCK_STREAM)}))
        self.context = context or ssl.create_default_context()

    def __call__(self, path, headers, body):
        addrs = self.resolve(self.host, self.port)
        d = self.policy.decide_resolved(self.host, self.port, addrs)
        if not d.allowed:
            raise PolicyDenied(f"upstream refused: {d.reason}")
        if _CALL_TICKET.get() is None:
            raise PolicyDenied("[AUTHORITY] the provider transport connects only for a call that holds a ticket of a "
                               "reservation's aggregate account (B's paid route); this call holds none")
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self.context)
        raw = socket.create_connection((addrs[0], self.port), timeout=self.timeout)
        conn.sock = self.context.wrap_socket(raw, server_hostname=self.host)
        try:
            conn.request("POST", path, body=body, headers=headers)
            r = conn.getresponse()
            return r.status, r.getheader("content-type", ""), r.read()
        finally:
            conn.close()


class ModelGateway:
    def __init__(self, cfg: GatewayConfig, transport: Transport | None = None):
        self.policy = EgressPolicy([f"{cfg.upstream_host}:{cfg.upstream_port}"])
        self.cfg = cfg
        self.budget = Budget(cfg.budget_usd)
        self.transport = transport or PinnedHTTPS(cfg.upstream_host, cfg.upstream_port, self.policy)
        self.records: list[UsageRecord] = []
        self.unsettled = 0                # calls whose aggregate settlement could not be recorded (held at maximum)
        self._lock = threading.Lock()

    def _log(self, rec: UsageRecord, sink: list | None = None) -> None:
        with self._lock:
            self.records.append(rec)
            if sink is not None:          # this call's own record (a caller settling it never reads another's)
                sink.append(rec)
            if self.cfg.usage_log:
                with open(self.cfg.usage_log, "a", encoding="utf-8") as f:
                    f.write(json.dumps(asdict(rec), sort_keys=True) + "\n")

    def handle(self, path: str, headers: Mapping[str, str], body: bytes, *,
               authority: "Authority | None" = None, sink: list | None = None) -> tuple[int, str, bytes]:
        """Forward one request. `authority` (checkpoint 22 CP21-05): the reservation's ONE aggregate account
        (asmh.security.reservation_registry.Authority, bound by B's RoutedGateway on a paid route): the call's maximum
        is held in it, after this gateway's own Budget, before anything is forwarded (refusal: 429, nothing
        forwarded), and settled there with the same charge as here. The provider's own upstream (PinnedHTTPS) is
        never reached without one: a bare ModelGateway has no reservation. Cold review 1 C1-06: not through a
        wrapper either (a transport whose chain reaches the provider is refused here without an account; the
        provider transport connects only under the call's ticket; a call with no account runs with no network)."""
        reach = reaches_provider(self.transport) if authority is None else ""
        if reach:
            why = ("[AUTHORITY] the provider upstream is reached only through a reservation's aggregate account "
                   "(B's RoutedGateway on a paid route); a bare model gateway has none "
                   f"(its transport reaches {reach})")
            self._log(UsageRecord(time.time(), path, "", 403, 0.0, 0.0, refused=why), sink)
            return 403, "application/json", json.dumps({"error": {"type": "gateway_refused",
                                                                  "message": why}}).encode()
        try:
            model, max_tokens = check_request(self.cfg, path, body)
        except (PolicyDenied, ValidationError) as e:
            self._log(UsageRecord(time.time(), path, "", 403, 0.0, 0.0, refused=str(e)), sink)
            return 403, "application/json", json.dumps({"error": {"type": "gateway_refused",
                                                                  "message": str(e)}}).encode()
        price = self.cfg.prices[model]
        reserve = worst_case_usd(body, max_tokens, price)
        try:
            self.budget.reserve(reserve)
        except PolicyDenied as e:
            self._log(UsageRecord(time.time(), path, model, 429, 0.0, 0.0, refused=str(e)), sink)
            return 429, "application/json", json.dumps({"error": {"type": "budget_exhausted",
                                                                  "message": str(e)}}).encode()
        ticket = None
        if authority is not None:
            try:
                ticket = authority.reserve(reserve)
            except PolicyDenied as e:
                self.budget.release(reserve)
                self._log(UsageRecord(time.time(), path, model, 429, 0.0, 0.0, refused=str(e)), sink)
                return 429, "application/json", json.dumps({"error": {"type": "budget_exhausted",
                                                                      "message": str(e)}}).encode()
            except BaseException:
                self.budget.release(reserve)
                raise
        fwd = {k: v for k, v in ((k.lower(), v) for k, v in headers.items()) if k in FORWARD_HEADERS}
        fwd.setdefault("content-type", "application/json")
        fwd.setdefault("anthropic-version", "2023-06-01")
        fwd[self.cfg.credential_header] = self.cfg.secret()
        try:
            # C1-06: the call's own ticket for the provider transport; with no account, no network at all
            with (_ticket_bound(ticket) if ticket is not None else _no_network()):
                status, ctype, rbody = self.transport(path, fwd, body)
        except Exception as e:                       # noqa: BLE001 - outcome unknown: keep the full reservation
            charged = self.budget.settle(reserve, float("nan"))
            self._settle_authority(authority, ticket, charged, MAXIMUM)
            self._log(UsageRecord(time.time(), path, model, 502, reserve, charged,
                                  refused=f"upstream: {type(e).__name__}",
                                  usage_status=TRANSPORT_ERROR, usage_problem=f"transport: {type(e).__name__}",
                                  uncertain_usd=charged), sink)
            return 502, "application/json", json.dumps({"error": {"type": "gateway_upstream_error",
                                                                  "message": type(e).__name__}}).encode()
        # checkpoint 23 CP22-01: below the maximum only on COMPLETE usage; otherwise the maximum (or the valid
        # partial figures when they already show more: an overrun, recorded and closing the account), never less
        verdict = assess_usage(status, ctype, rbody)
        if verdict.complete:
            charged = self.budget.settle(reserve, actual_usd(verdict.usage, price,
                                                             unsplit_write_factor=write_factor(body)))
            basis, uncertain = MEASURED, 0.0
        else:
            shown = actual_usd(verdict.partial, price, unsplit_write_factor=CACHE_WRITE_FACTOR)
            charged = self.budget.settle(reserve, max(reserve, shown))
            basis, uncertain = MAXIMUM, max(charged - shown, 0.0)
        self._settle_authority(authority, ticket, charged, basis)
        figures = {k: v for k, v in (verdict.usage or verdict.partial).items()
                   if k in USAGE_FIELDS or k in SPLIT_FIELDS}
        self._log(UsageRecord(time.time(), path, model, status, reserve, charged, usage_reported=verdict.complete,
                              over_reservation=charged > reserve + 1e-12, usage_status=verdict.status,
                              usage_problem=verdict.reason, uncertain_usd=round(uncertain, 12), **figures), sink)
        return status, ctype, rbody

    def _settle_authority(self, authority: "Authority | None", ticket: str | None, charged: float,
                          basis: str) -> None:
        """Settle the aggregate account with this gateway's charge, once per ticket, with what it rests on (`basis`
        MEASURED: complete usage; MAXIMUM: booked at the maximum, usage unproven). A settlement that cannot be
        recorded (registry unwritable) leaves the call held at its maximum there (never released, never counted
        twice); the provider's answer is still returned, since the call happened."""
        if authority is None or ticket is None:
            return
        try:
            authority.settle(ticket, charged, basis=basis)
        except PolicyDenied:
            self.unsettled += 1

    def serve(self, host: str, port: int) -> ThreadingHTTPServer:
        gw = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                n = int(self.headers.get("content-length") or 0)
                if n > gw.cfg.max_request_bytes:
                    self.send_error(413)
                    return
                status, ctype, body = gw.handle(self.path, dict(self.headers), self.rfile.read(n))
                self.send_response(status)
                self.send_header("content-type", ctype or "application/octet-stream")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                self.send_error(405)

            def log_message(self, *a):
                pass

        srv = ThreadingHTTPServer((host, port), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv
