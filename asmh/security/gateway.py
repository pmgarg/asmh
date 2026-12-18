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
* settles the reservation with the usage the provider reports (JSON or SSE), or keeps the full reservation when
  usage cannot be read, and appends one usage record per call (no prompts, no headers, no secrets).

Not implemented here (documented limits): request redaction and data-class routing (phase 1 C19.2), multiple
providers.
"""
from __future__ import annotations

import http.client
import json
import socket
import ssl
import threading
import time
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Mapping, Protocol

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
    usage_reported: bool = False
    over_reservation: bool = False
    refused: str = ""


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


def parse_usage(content_type: str, body: bytes) -> dict | None:
    keys = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
    split = ("ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens")

    def take(u, out):
        for k in keys:
            if isinstance(u, dict) and isinstance(u.get(k), int):
                out[k] = max(out.get(k, 0), u[k])
        cc = u.get("cache_creation") if isinstance(u, dict) else None
        for k in split:
            if isinstance(cc, dict) and isinstance(cc.get(k), int):
                out[k] = max(out.get(k, 0), cc[k])
    try:
        if "text/event-stream" in content_type:
            out: dict[str, int] = {}
            for line in body.decode("utf-8", "replace").splitlines():
                if not line.startswith("data:"):
                    continue
                ev = json.loads(line[5:].strip() or "{}")
                u = (ev.get("message") or {}).get("usage") if ev.get("type") == "message_start" else ev.get("usage")
                take(u, out)
            return out or None
        u = json.loads(body).get("usage")
        if not isinstance(u, dict):
            return None
        out = {}
        take(u, out)
        return out
    except (ValueError, AttributeError):
        return None


class Authority(Protocol):
    """A reservation's aggregate spend account (asmh.security.reservation_registry.Authority)."""
    def reserve(self, amount_usd: float) -> str: ...
    def settle(self, ticket: str, charged_usd: float) -> None: ...


class Transport(Protocol):
    def __call__(self, path: str, headers: dict[str, str], body: bytes) -> tuple[int, str, bytes]: ...


class PinnedHTTPS:
    """Resolve, check every address against the deny floor, connect to a checked address, verify TLS for the name.
    Never follows redirects (http.client does not)."""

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

    def _log(self, rec: UsageRecord) -> None:
        with self._lock:
            self.records.append(rec)
            if self.cfg.usage_log:
                with open(self.cfg.usage_log, "a", encoding="utf-8") as f:
                    f.write(json.dumps(asdict(rec), sort_keys=True) + "\n")

    def handle(self, path: str, headers: Mapping[str, str], body: bytes, *,
               authority: "Authority | None" = None) -> tuple[int, str, bytes]:
        """Forward one request. `authority` (checkpoint 22 CP21-05): the reservation's ONE aggregate account
        (asmh.security.reservation_registry.Authority, bound by B's RoutedGateway on a paid route): the call's maximum
        is held in it, after this gateway's own Budget, before anything is forwarded (refusal: 429, nothing
        forwarded), and settled there with the same charge as here. The provider's own upstream (PinnedHTTPS) is
        never reached without one: a bare ModelGateway has no reservation."""
        if authority is None and isinstance(self.transport, PinnedHTTPS):
            why = ("[AUTHORITY] the provider upstream is reached only through a reservation's aggregate account "
                   "(B's RoutedGateway on a paid route); a bare model gateway has none")
            self._log(UsageRecord(time.time(), path, "", 403, 0.0, 0.0, refused=why))
            return 403, "application/json", json.dumps({"error": {"type": "gateway_refused",
                                                                  "message": why}}).encode()
        try:
            model, max_tokens = check_request(self.cfg, path, body)
        except (PolicyDenied, ValidationError) as e:
            self._log(UsageRecord(time.time(), path, "", 403, 0.0, 0.0, refused=str(e)))
            return 403, "application/json", json.dumps({"error": {"type": "gateway_refused",
                                                                  "message": str(e)}}).encode()
        price = self.cfg.prices[model]
        reserve = worst_case_usd(body, max_tokens, price)
        try:
            self.budget.reserve(reserve)
        except PolicyDenied as e:
            self._log(UsageRecord(time.time(), path, model, 429, 0.0, 0.0, refused=str(e)))
            return 429, "application/json", json.dumps({"error": {"type": "budget_exhausted",
                                                                  "message": str(e)}}).encode()
        ticket = None
        if authority is not None:
            try:
                ticket = authority.reserve(reserve)
            except PolicyDenied as e:
                self.budget.release(reserve)
                self._log(UsageRecord(time.time(), path, model, 429, 0.0, 0.0, refused=str(e)))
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
            status, ctype, rbody = self.transport(path, fwd, body)
        except Exception as e:                       # noqa: BLE001 - outcome unknown: keep the full reservation
            charged = self.budget.settle(reserve, float("nan"))
            self._settle_authority(authority, ticket, charged)
            self._log(UsageRecord(time.time(), path, model, 502, reserve, charged, refused=f"upstream: {type(e).__name__}"))
            return 502, "application/json", json.dumps({"error": {"type": "gateway_upstream_error",
                                                                  "message": type(e).__name__}}).encode()
        usage = parse_usage(ctype, rbody)
        if usage is not None:
            charged = self.budget.settle(reserve, actual_usd(usage, price, unsplit_write_factor=write_factor(body)))
        else:
            charged = self.budget.settle(reserve, float("nan"))
        self._settle_authority(authority, ticket, charged)
        self._log(UsageRecord(time.time(), path, model, status, reserve, charged, usage_reported=usage is not None,
                              over_reservation=charged > reserve + 1e-12, **(usage or {})))
        return status, ctype, rbody

    def _settle_authority(self, authority: "Authority | None", ticket: str | None, charged: float) -> None:
        """Settle the aggregate account with this gateway's charge. A settlement that cannot be recorded (registry
        unwritable) leaves the call held at its maximum there (never released, never counted twice); the provider's
        answer is still returned, since the call happened."""
        if authority is None or ticket is None:
            return
        try:
            authority.settle(ticket, charged)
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
