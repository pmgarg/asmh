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
* settles the reservation with the usage the provider reports (JSON or SSE) ONLY when the answer follows the
  PINNED provider protocol (PROTOCOL: Anthropic Messages, anthropic-version 2023-06-01; checkpoint 24 CP23-03) in
  its strict shape (every message, block, delta and event field; no duplicate JSON key; the request's model:
  checkpoint 25 CP24-02) and every billing field is present and valid (assess_usage, checkpoint 23 CP22-01); any other answer (incomplete, cut,
  invalid, contradictory, out of order, an unknown event / block / stop reason / billable field, an error inside a
  stream, an unsupported format, a transport failure) books the full reservation, and appends one usage record per
  call (no prompts, no headers, no secrets). Two outcomes are certain to have cost nothing and settle at zero (review
  finding RUN-01, CR-0074): the provider REFUSED the request with its documented error object (provider_refusal: an
  HTTP error status, no message, no usage) and a call that never left this host (NotSent). A request for another protocol version is refused before anything is reserved.

Not implemented here (documented limits): request redaction and data-class routing (phase 1 C19.2), multiple
providers.
"""
from __future__ import annotations

import contextvars
import functools
import hashlib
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

from asmh.core.api import PolicyDenied, ValidationError, body_length
from asmh.security.egress import EgressPolicy, connect_any

FORWARD_HEADERS = ("content-type", "anthropic-version")
CACHE_WRITE_FACTOR = 1.25        # 5-minute cache write (the default TTL), times the input rate, on every model
CACHE_WRITE_FACTOR_1H = 2.0      # 1-hour cache write, times the input rate, on every model
# RUN-03: the options of a request whose worst case is bounded here. Any other top-level field is refused before anything
# is reserved: it may change the price (speed, inference_geo), run work elsewhere (mcp_servers, container, fallbacks) or
# bring content this gateway has not seen (thread, context_management).
REQUEST_FIELDS = frozenset({"model", "max_tokens", "messages", "system", "tools", "tool_choice", "stream", "temperature",
                            "top_p", "top_k", "stop_sequences", "metadata", "thinking", "output_config", "cache_control"})
STANDARD_PRICE = {"speed": ("standard",), "inference_geo": ("global",), "service_tier": ("standard_only",)}  # the priced values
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
    # checkpoint 24 CP23-03: `basis` MEASURED (complete usage under the pinned protocol) or MAXIMUM (booked at the
    # reserved maximum or above); `usage_protocol` the pinned protocol version the answer was assessed against;
    # `settlement_problem` why the reservation's aggregate account could not record the settlement (the call then
    # stays held there at its maximum: never released, never counted twice)
    basis: str = ""
    usage_protocol: str = ""
    settlement_problem: str = ""
    # CR-0028 (K5 usage record carries the settlement): the digest of the price entry that settled the call
    # (price_table_digest) and A's budget-ledger reservation it settled (set by B's RoutedGateway right after the
    # ledger settled it; "" when no run budget reserved for the call)
    price_table_digest: str = ""
    ledger_reservation: str = ""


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


def request_ttl_tiers(body: bytes) -> frozenset | None:
    """Checkpoint 26 cold review: the cache-write TTL tiers ("5m" / "1h") the request's cache_control breakpoints
    asked for, read exactly as write_factor reads them: a breakpoint with ttl absent or "5m" asks "5m", any other
    (ttl "1h", an unknown ttl, a cache_control that is not an object) the dearest tier "1h"; an unreadable body asks
    only "1h". None when the request has no breakpoint at all: it names no TTL, and its write_factor is already the
    cheapest rate (no split can bring a charge below it), so the answer's split is not cross-checked."""
    try:
        req = json.loads(body)
    except ValueError:
        return frozenset({"1h"})
    tiers: set[str] = set()
    stack = [req]
    while stack:
        x = stack.pop()
        if isinstance(x, dict):
            cc = x.get("cache_control")
            if cc is not None:
                tiers.add("5m" if isinstance(cc, dict) and cc.get("ttl", "5m") == "5m" else "1h")
            stack.extend(x.values())
        elif isinstance(x, list):
            stack.extend(x)
    return frozenset(tiers) if tiers else None


def price_table_digest(model: str, price: Price) -> str:
    """CR-0028: the digest of the gateway price entry that settles a call (base rates, long-context tier, cache-read
    factor and both cache-write TTL factors), pinned in the call's K5 usage record."""
    entry = {"model": model, "input_per_mtok": price.input_per_mtok, "output_per_mtok": price.output_per_mtok,
             "long_input_per_mtok": price.long_input_per_mtok, "long_output_per_mtok": price.long_output_per_mtok,
             "long_above_tokens": price.long_above_tokens, "cache_read_factor": price.cache_read_factor,
             "cache_write_factor_5m": CACHE_WRITE_FACTOR, "cache_write_factor_1h": CACHE_WRITE_FACTOR_1H}
    return "sha256:" + hashlib.sha256(json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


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
        req = json.loads(body, object_pairs_hook=_unique_request)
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
    for k, v in req.items():
        if k in STANDARD_PRICE:
            if v is not None and v not in STANDARD_PRICE[k]:
                raise PolicyDenied(f"request option {k} = {str(v)[:80]!r} is not priced here (only {STANDARD_PRICE[k][0]!r})")
        elif k not in REQUEST_FIELDS:
            raise PolicyDenied(f"request option {str(k)[:80]!r} cannot be cost-bounded (not an option this gateway knows)")
    for blk in _content_blocks(req):
        if blk.get("type") not in ("text", "tool_use", "tool_result", "thinking", "redacted_thinking"):
            raise PolicyDenied(f"content block type {blk.get('type')!r} cannot be cost-bounded")
    return model, mt


def _unique_request(pairs: list) -> dict:
    """Checkpoint 25 CP24-02: a request object holding a key twice is refused (json.loads keeps the LAST copy; the
    provider's parser may read the first, so the model or max_tokens bounded here would not be the one billed)."""
    obj: dict = {}
    for k, v in pairs:
        if k in obj:
            raise ValidationError(f"request body holds the key {str(k)[:80]!r} twice in one object (duplicate key: "
                                  f"the provider might read another copy than the one bounded here)")
        obj[k] = v
    return obj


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
# Checkpoint 24 CP23-03: the provider protocol is PINNED here, never guessed. A forwarded call settles BELOW its
# reserved maximum only when its answer follows the pinned protocol (PROTOCOL) exactly and every billing field is
# present and valid; anything else books the maximum (or more, when valid partial figures already show more). The
# table is versioned: a provider evolution (a new event, content block, delta, stop reason or billable usage field)
# is UNSUPPORTED - booked at the maximum - until it is added to the table with a fixture and its rationale.
#
# Normative source: Anthropic Messages API, `anthropic-version: 2023-06-01` (the "Messages" and "Streaming Messages"
# reference); the gateway forwards no other version (check_protocol_headers) and no beta header.
#  * non-streaming: HTTP 200, application/json, an object of `type: "message"` holding EVERY key of
#    PROTOCOL.message_fields: `id` a non-empty string, `role` "assistant", `model` the request's model, `content` a
#    list of blocks of the pinned block types in their strict shape (below), `stop_reason` in the pinned set,
#    `stop_sequence` null or a string, `usage` holding input_tokens, output_tokens, cache_creation_input_tokens and
#    cache_read_input_tokens;
#  * streaming: HTTP 200, text/event-stream, every event named (`event:` equal to its data's `type`) and terminated
#    by a blank line, in the order
#        message_start                 exactly once, first: message.usage holds input_tokens,
#                                      cache_creation_input_tokens and cache_read_input_tokens (output_tokens when
#                                      present starts the cumulative output count); content empty, stop_reason null
#        ( content_block_start i       i = 0, 1, 2 ... in order, one block open at a time, of a pinned block type
#          content_block_delta i *     zero or more, each of a delta type its block admits
#          content_block_stop i ) *
#        message_delta +               usage.output_tokens (cumulative); delta.stop_reason null or pinned, once set
#                                      never changed or withdrawn, set on the last one
#        message_stop                  exactly once, the last event
#    `ping` anywhere before message_stop; an `error` event makes the call an ERROR; any other event type is
#    UNSUPPORTED (the provider documents that new event types may appear: they are not silently accepted here);
#    a delta or stop for an index that is not the open block (never opened, already closed: an orphan), a second or
#    out-of-order start, a block left open, content after message_delta, any frame after message_stop is INVALID;
#  * counts are non-negative integers (never bool, float, string or null; a missing field is never taken as zero);
#    cumulative figures never go down (message_start's figures included);
#  * the cache-creation TTL split (checkpoint 26 CP25-01; protocol asmh-cp26): `cache_creation`, when present, names
#    BOTH pinned tiers (SPLIT_FIELDS: ephemeral_5m_input_tokens at CACHE_WRITE_FACTOR, ephemeral_1h_input_tokens at
#    CACHE_WRITE_FACTOR_1H; a missing tier is INCOMPLETE, never taken as zero; any other non-zero tier UNSUPPORTED);
#    in every frame that also carries cache_creation_input_tokens the tiers sum to EXACTLY that total; each tier is
#    cumulative like the four counts (never goes down from one frame to the next: tokens moved to a cheaper tier, a
#    rolled-back or stale split frame is INVALID); once a split has been reported, the final split sums to the final
#    cache_creation_input_tokens (INVALID otherwise). An answer with no split at all bills its written tokens at the
#    request's own write_factor (as before). Checkpoint 26 cold review: the final split is checked against what the
#    request asked (request_ttl_tiers, the same reading as write_factor; ModelGateway.handle passes it): a non-zero
#    tier that no cache_control breakpoint of the request asked for (5m tokens when every breakpoint asked 1h, 1h
#    tokens when none asked 1h) is a contradiction, INVALID - so tokens first reported without a split and later
#    given one never settle below the request's write_factor unless the split is consistent with the request. A
#    request with no breakpoint names no tier and is not cross-checked (its write_factor is already the cheapest);
#  * the partial figures (UsageVerdict.partial) keep the largest valid value seen per count AND per tier (a lower
#    bound); an answer that is not COMPLETE is charged at least every cache-write token it shows (the larger of the
#    total and the tiers' sum) at the DEAREST tier (charge_floor_usd), never at a cheaper split it claims;
#  * a usage figure the price table does not price - server tool use, a service tier other than standard, any other
#    non-zero count, any other cache_creation count - is UNSUPPORTED (check_request refuses the requests that cause
#    them, so an answer reporting them is not the call this gateway bounded);
#  * what the provider's current answers carry beside the counts (phase 2, trial run 51758007523: every answer was
#    UNSUPPORTED, so three calls were booked at their maximum; reference read 2026-12-25: platform.claude.com/docs/en/api/
#    messages/create and .../manage-claude/data-residency). Named here with the values that change no price, and only those:
#    usage.inference_geo "global" (the standard rate; "us" bills 1.1 times every rate, which the reservation does not hold:
#    UNSUPPORTED); usage.speed "standard" ("fast" is another price); usage.output_tokens_details {thinking_tokens}: a count that
#    is part of output_tokens, "the inclusive, authoritative total used for billing", so above it is a contradiction (INVALID); a
#    tool_use block's caller {"type": "direct"} (the model itself; any other caller is a server tool's); stop_details of a
#    refusal {type, category, explanation}, only with stop_reason "refusal";
#  * plausibility: the generated content the answer itself carries (text, thinking, tool input JSON; not the opaque
#    signature or redacted thinking) is at most `output_bytes_per_token` UTF-8 bytes per reported output token. A
#    deliberately generous BOUND (natural text and code average about 4 bytes a token), never an estimate: it can
#    only make an answer INVALID (booked at its maximum), never lower a charge.
# Strict shapes (checkpoint 25 CP24-02; PROTOCOL.message_fields / block_fields / delta_fields / event_fields):
#  * JSON is parsed strictly at every level - the body and EVERY stream event's data: a key held twice in one object (json.loads would keep the last copy silently; another parser, the
#    provider's included, may read the first) or a NaN/Infinity constant is INVALID; so is a request body holding a
#    key twice (check_request: refused before anything is reserved or forwarded);
#  * blocks: text{text: str}; tool_use{id: non-empty str, name: non-empty str, input: object}; thinking{thinking:
#    str, signature: non-empty str}; redacted_thinking{data: non-empty str}. Streamed, a block's start carries the
#    same fields, except that a thinking signature arrives by signature_delta and must be there by its
#    content_block_stop; a tool_use start carries `input` {} and input_json_delta fragments (input both at the start
#    and in deltas is contradictory). RUN-01: whether the joined fragments are valid JSON says nothing about the call's
#    usage (with eager_input_streaming, which the runtime asks for, the provider does not check them, and an answer cut
#    at max_tokens leaves them open): the runtime judges them and never runs such a call (asmh.adapters.pi.runtime);
#  * deltas: text_delta{text}, input_json_delta{partial_json}, thinking_delta{thinking}, signature_delta{signature},
#    the field present and a string; message_delta.delta holds stop_reason and stop_sequence; each event holds the
#    fields of its type (event_fields); message_start's message holds every message key (content [], stop_reason
#    null) and names the request's model;
#  * a missing field is INCOMPLETE, a wrong type or value INVALID;
#  * unknown fields (decided per object, the same way for every object - message, message_start's message, block,
#    delta, event, message_delta.delta): tolerated only when null (the feature is absent); any other value is
#    UNSUPPORTED, since an unnamed field may carry a feature that bills (a container, citations, server tool use...).
#    Inside `usage` the existing rule stands: an unknown figure is tolerated only when zero/null, else UNSUPPORTED;
#  * the answer's `model` must be the request's (the call is reserved and priced at the request's model): any other
#    is INVALID. A price-table entry that is an alias the provider resolves to a dated id therefore never settles
#    measured (fail safe); the table names pinned ids.
# Stop reasons (rationale): end_turn, max_tokens, stop_sequence, tool_use, pause_turn, refusal and
# model_context_window_exceeded are the provider's documented terminal reasons; each ends a turn whose usage is
# final. The repository itself produces or reads end_turn, tool_use and max_tokens (adapters/scripted_agent.py,
# adapters/pi/channel.py). Any other value - invented, misspelled, or a newer one - is UNSUPPORTED.
# Refused requests (RUN-01, CR-0074): an HTTP error status with the provider's documented error object, {"type": "error",
# "error": {"type", "message", "details"}, "request_id"}, carries no message: nothing was generated, so its complete usage
# is zero. Only the documented error types below, and nothing beside those fields (a `usage` there is an answer this table
# does not know). `timeout_error` is not among them: the provider had begun the work. An error EVENT inside a stream is
# another case (the message had started): it stays an ERROR, booked at the maximum.
REFUSAL_TYPES = frozenset({"invalid_request_error", "authentication_error", "billing_error", "permission_error", "not_found_error",
                           "conflict_error", "request_too_large", "rate_limit_error", "api_error", "overloaded_error"})
USAGE_FIELDS = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
SPLIT_FIELDS = ("ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens")   # the pinned cache-write TTL tiers
COMPLETE, INCOMPLETE, INVALID, ERROR, UNSUPPORTED, TRANSPORT_ERROR = (
    "COMPLETE", "INCOMPLETE", "INVALID", "ERROR", "UNSUPPORTED", "TRANSPORT_ERROR")
MEASURED, MAXIMUM = "MEASURED", "MAXIMUM"           # what a settlement rests on (the registry records it)


@dataclass(frozen=True)
class ProviderProtocol:
    """The provider protocol a measured settlement requires (see the rules above). Changing it is a reviewed code
    change with its fixture; nothing at run time (a header, a response, a configuration file) extends it."""
    version: str
    anthropic_version: str
    stream_events: frozenset
    block_deltas: Mapping[str, frozenset]           # content block type -> the delta types it admits
    stop_reasons: frozenset
    service_tiers: frozenset                        # usage.service_tier values the price table prices (None: absent)
    inference_geos: frozenset                       # usage.inference_geo, the same
    speeds: frozenset                               # usage.speed, the same
    output_bytes_per_token: int
    # checkpoint 25 CP24-02: the strict shapes (see the schema rules above)
    message_fields: tuple                           # every key of a message (JSON answer, message_start.message)
    block_fields: Mapping[str, Mapping[str, str]]   # block type -> field -> "str" | "id" (non-empty str) | "object"
    delta_fields: Mapping[str, str]                 # delta type -> its one string field
    event_fields: Mapping[str, tuple]               # stream event type -> its fields besides `type`


PROTOCOL = ProviderProtocol(
    version="anthropic-messages/2023-06-01/asmh-cp33-1",
    anthropic_version="2023-06-01",
    stream_events=frozenset({"message_start", "content_block_start", "content_block_delta", "content_block_stop",
                             "message_delta", "message_stop", "ping", "error"}),
    block_deltas=types.MappingProxyType({
        "text": frozenset({"text_delta"}),            # citations_delta needs document/search blocks: refused
        "tool_use": frozenset({"input_json_delta"}),
        "thinking": frozenset({"thinking_delta", "signature_delta"}),
        "redacted_thinking": frozenset()}),
    stop_reasons=frozenset({"end_turn", "max_tokens", "stop_sequence", "tool_use", "pause_turn", "refusal",
                            "model_context_window_exceeded"}),
    service_tiers=frozenset({None, "standard"}),
    inference_geos=frozenset({None, "global"}),
    speeds=frozenset({None, "standard"}),
    output_bytes_per_token=64,
    message_fields=("id", "type", "role", "model", "content", "stop_reason", "stop_sequence", "usage"),
    block_fields=types.MappingProxyType({
        "text": types.MappingProxyType({"text": "str"}),
        "tool_use": types.MappingProxyType({"id": "id", "name": "id", "input": "object"}),
        "thinking": types.MappingProxyType({"thinking": "str", "signature": "id"}),
        "redacted_thinking": types.MappingProxyType({"data": "id"})}),
    delta_fields=types.MappingProxyType({"text_delta": "text", "input_json_delta": "partial_json",
                                         "thinking_delta": "thinking", "signature_delta": "signature"}),
    event_fields=types.MappingProxyType({
        "message_start": ("message",), "content_block_start": ("index", "content_block"),
        "content_block_delta": ("index", "delta"), "content_block_stop": ("index",),
        "message_delta": ("delta", "usage"), "message_stop": (), "ping": (), "error": ("error",)}))
# Earlier versions of the pinned protocol and why each was superseded. Every usage record names the version its answer
# was assessed against (UsageRecord.usage_protocol), so a record settled under a superseded, laxer version is told
# apart from one settled under PROTOCOL (and is never re-read as measured under the current rules).
SUPERSEDED_PROTOCOLS = types.MappingProxyType({
    "anthropic-messages/2023-06-01/asmh-cp24": "checkpoint 26 CP25-01: the cache-creation TTL split was not checked "
                                               "across frames (a same-total reclassification to the cheaper tier "
                                               "settled COMPLETE) and was not kept in the partial figures",
    "anthropic-messages/2023-06-01/asmh-cp26": "phase 2, run 51758007523: did not name the provider's current usage fields "
                                               "(inference_geo, speed, output_tokens_details), so no real answer was measured",
    "anthropic-messages/2023-06-01/asmh-p2-1": "independent review RUN-01: booked a request the provider refused, and an answer "
                                               "whose tool input is not valid JSON, at the maximum",
})
if PROTOCOL.version in SUPERSEDED_PROTOCOLS:
    raise RuntimeError("PROTOCOL: the pinned version is listed as superseded")
_DELTA_TYPES = frozenset().union(*PROTOCOL.block_deltas.values())
if set(PROTOCOL.block_fields) != set(PROTOCOL.block_deltas) or set(PROTOCOL.delta_fields) != _DELTA_TYPES \
        or set(PROTOCOL.event_fields) != PROTOCOL.stream_events:
    raise RuntimeError("PROTOCOL: the schema tables and the lifecycle tables name different types")


@dataclass(frozen=True)
class UsageVerdict:
    """What a provider answer proves about the call's cost. `usage` only when COMPLETE (every required field,
    validated); `partial` holds the largest valid value seen per count and per TTL tier whatever the status (a lower
    bound, used only to charge MORE than the maximum when it already shows more, never less: charge_floor_usd);
    `reason` says what is missing or wrong."""
    status: str
    usage: dict | None
    partial: dict
    reason: str = ""

    @property
    def complete(self) -> bool:
        return self.status == COMPLETE


def _count(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool) and x >= 0


def _zero(x: Any) -> bool:
    """An unpriced usage figure that costs nothing: null, a numeric zero, or an object of such."""
    if x is None or (isinstance(x, (int, float)) and not isinstance(x, bool) and x == 0):
        return True
    return isinstance(x, dict) and all(_zero(v) for v in x.values())


class _Bad(Exception):
    def __init__(self, status: str, reason: str):
        super().__init__(reason)
        self.status, self.reason = status, reason


_PRICED_NAMES = {"service_tier": "service_tiers", "inference_geo": "inference_geos", "speed": "speeds"}


def _take(u: Any, where: str, partial: dict, required: tuple[str, ...] = ()) -> dict:
    """The billing counts of one usage object (validated); invalid -> _Bad(INVALID); missing required -> INCOMPLETE;
    a figure the pinned price table does not price -> UNSUPPORTED."""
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
                partial[k] = max(partial.get(k, 0), cc[k])     # CP25-01: the split's lower bound, per tier
        for k, v in cc.items():
            if k not in SPLIT_FIELDS and not _zero(v):
                raise _Bad(UNSUPPORTED, f"{where}: usage.cache_creation.{k} = {v!r} is not priced by the pinned "
                                        f"protocol {PROTOCOL.version}")
        lacks = [k for k in SPLIT_FIELDS if k not in cc]
        if lacks:
            raise _Bad(INCOMPLETE, f"{where}: usage.cache_creation lacks {', '.join(lacks)} (a TTL split names every "
                                   f"pinned tier; never taken as zero)")
        total = out.get("cache_creation_input_tokens")
        if total is not None and sum(out[k] for k in SPLIT_FIELDS) != total:
            tiers = " + ".join(str(out[k]) for k in SPLIT_FIELDS)
            raise _Bad(INVALID, f"{where}: the cache_creation TTL split ({tiers}) does not sum to "
                                f"cache_creation_input_tokens {total} (contradictory usage)")
    for k, v in u.items():
        if k in USAGE_FIELDS or k == "cache_creation":
            continue
        if k in _PRICED_NAMES:
            allowed = getattr(PROTOCOL, _PRICED_NAMES[k])
            if not (v is None or isinstance(v, str)) or v not in allowed:
                raise _Bad(UNSUPPORTED, f"{where}: usage.{k} {v!r} is not priced by the pinned protocol "
                                        f"{PROTOCOL.version}")
        elif k == "output_tokens_details" and isinstance(v, dict):
            t = v.get("thinking_tokens", 0)
            if not _count(t):
                raise _Bad(INVALID, f"{where}: usage.output_tokens_details.thinking_tokens is {t!r}, not a non-negative integer")
            other = {a: b for a, b in v.items() if a != "thinking_tokens" and not _zero(b)}
            if other:
                raise _Bad(UNSUPPORTED, f"{where}: usage.output_tokens_details {other!r} is not in the pinned protocol "
                                        f"{PROTOCOL.version}")
            if t > out.get("output_tokens", 0):
                raise _Bad(INVALID, f"{where}: usage.output_tokens_details.thinking_tokens {t} is more than output_tokens "
                                    f"{out.get('output_tokens', 0)}, which includes them (contradictory usage)")
        elif not _zero(v):
            raise _Bad(UNSUPPORTED, f"{where}: usage.{k} = {v!r} is not priced by the pinned protocol "
                                    f"{PROTOCOL.version} (unpriced spend: never settled below the maximum)")
    missing = [k for k in required if k not in out]
    if missing:
        raise _Bad(INCOMPLETE, f"{where}: usage lacks {', '.join(missing)} (never taken as zero)")
    return out


def _final(u: dict, where: str) -> dict:
    """The complete usage: all four counts, and (once a TTL split was reported) a split of every pinned tier that
    sums to exactly cache_creation_input_tokens (checkpoint 26 CP25-01)."""
    missing = [k for k in USAGE_FIELDS if k not in u]
    if missing:
        raise _Bad(INCOMPLETE, f"{where}: usage lacks {', '.join(missing)} (never taken as zero)")
    if any(k in u for k in SPLIT_FIELDS):
        lacks = [k for k in SPLIT_FIELDS if k not in u]
        if lacks:
            raise _Bad(INCOMPLETE, f"{where}: the cache_creation TTL split lacks {', '.join(lacks)}")
        if sum(u[k] for k in SPLIT_FIELDS) != u["cache_creation_input_tokens"]:
            raise _Bad(INVALID, f"{where}: the final cache_creation TTL split "
                                f"({' + '.join(str(u[k]) for k in SPLIT_FIELDS)}) does not sum to the final "
                                f"cache_creation_input_tokens {u['cache_creation_input_tokens']} (contradictory usage)")
    return dict(u)


def _cumulative(cum: dict, u: dict, where: str) -> None:
    """Fold one frame's usage into the running cumulative figures: every count and every TTL tier (checkpoint 26
    CP25-01) never goes down from one frame to the next (message_start's figures included)."""
    for k in (*USAGE_FIELDS, *SPLIT_FIELDS):
        if k in u:
            if u[k] < cum.get(k, 0):
                what = f"usage.cache_creation.{k}" if k in SPLIT_FIELDS else f"usage.{k}"
                moved = ": tokens moved to another TTL tier" if k in SPLIT_FIELDS else ""
                raise _Bad(INVALID, f"{where} {what} {u[k]} is below the {cum[k]} reported earlier (stale or "
                                    f"contradictory frame{moved})")
            cum[k] = u[k]


def _stop_reason(v: Any, where: str) -> str | None:
    """A pinned stop reason, or None (not set yet); anything else is not a final answer of the pinned protocol."""
    if v is None:
        return None
    if not isinstance(v, str):
        raise _Bad(INVALID, f"{where}: stop_reason {v!r} is not a string")
    if not v:
        raise _Bad(INCOMPLETE, f"{where}: stop_reason is empty")
    if v not in PROTOCOL.stop_reasons:
        raise _Bad(UNSUPPORTED, f"{where}: stop_reason {v[:80]!r} is not a terminal reason of the pinned protocol "
                                f"{PROTOCOL.version}")
    return v


def _stop_sequence(v: Any, where: str) -> None:
    if v is not None and not isinstance(v, str):
        raise _Bad(INVALID, f"{where}: stop_sequence {v!r} is neither null nor a string")


def _unique(pairs: list) -> dict:
    """object_pairs_hook: a JSON object, refusing a key it holds twice (json.loads would silently keep the LAST copy;
    the provider's or another reader's parser may take the first, so the figure the gateway settles on would not be
    the answer's)."""
    obj: dict = {}
    for k, v in pairs:
        if k in obj:
            raise _Bad(INVALID, f"duplicate key {str(k)[:80]!r} in one JSON object (which copy counts depends on the "
                                f"parser)")
        obj[k] = v
    return obj


def _constant(name: str) -> Any:
    raise _Bad(INVALID, f"non-standard JSON constant {name}")


def _loads(raw: Any, what: str) -> Any:
    """Strict JSON: no duplicate key at any depth, no NaN/Infinity constant; else _Bad(INVALID) naming `what`."""
    try:
        return json.loads(raw, object_pairs_hook=_unique, parse_constant=_constant)
    except _Bad as e:
        raise _Bad(e.status, f"{what}: {e.reason}") from None
    except ValueError:
        raise _Bad(INVALID, f"{what} is not JSON (malformed or cut)") from None


def _kind(v: Any) -> str:
    return "null" if v is None else type(v).__name__


def _field(obj: dict, key: str, how: str, where: str) -> Any:
    """A required field of the strict schema: absent -> INCOMPLETE; `how` "str" a string, "id" a non-empty string,
    "object" a JSON object; else INVALID."""
    if key not in obj:
        raise _Bad(INCOMPLETE, f"{where}: {key} is absent")
    v = obj[key]
    if how == "object":
        if not isinstance(v, dict):
            raise _Bad(INVALID, f"{where}: {key} is {_kind(v)}, not an object")
        return v
    if not isinstance(v, str):
        raise _Bad(INVALID, f"{where}: {key} is {_kind(v)}, not a string")
    if how == "id" and not v:
        raise _Bad(INVALID, f"{where}: {key} is empty")
    return v


def _only(obj: dict, known: Any, where: str) -> None:
    """Unknown fields: tolerated only when null (the feature is absent); any other value is UNSUPPORTED - a field the
    pinned table does not name may carry a feature that bills (never settled below the maximum)."""
    for k, v in obj.items():
        if k not in known and v is not None:
            raise _Bad(UNSUPPORTED, f"{where}: field {str(k)[:80]!r} is not in the pinned protocol {PROTOCOL.version} "
                                    f"(an unknown feature may bill: never settled below the maximum)")


def _stop_details(obj: dict, where: str) -> None:
    """What a refusal says about itself (it bills nothing): only its named text fields, only with that stop reason."""
    d = obj.get("stop_details")
    if d is None:
        return
    if not isinstance(d, dict) or obj.get("stop_reason") != "refusal" or d.get("type") != "refusal" \
            or set(d) - {"type", "category", "explanation"} \
            or not all(v is None or isinstance(v, str) for v in d.values()):
        raise _Bad(UNSUPPORTED, f"{where}: stop_details {str(d)[:200]} is not in the pinned protocol {PROTOCOL.version}")


def _block(b: Any, where: str, *, streamed: bool = False) -> int:
    """A content block of a pinned type in its strict shape; the generated bytes it carries. `streamed`: a
    content_block_start's block, whose thinking signature arrives later (signature_delta) and is checked at its
    content_block_stop."""
    if not isinstance(b, dict) or not isinstance(b.get("type"), str):
        raise _Bad(INVALID, f"{where}: a content block is not a typed object")
    kind = b["type"]
    if kind not in PROTOCOL.block_fields:
        raise _Bad(UNSUPPORTED, f"{where}: content block type {kind[:80]!r} is not in the pinned protocol "
                                f"{PROTOCOL.version}")
    fields = PROTOCOL.block_fields[kind]
    direct = kind == "tool_use" and b.get("caller") == {"type": "direct"}      # called by the model itself, not by a server tool
    _only(b, ("type", *fields, *(("caller",) if direct else ())), where)
    for k, how in fields.items():
        if streamed and kind == "thinking" and k == "signature":
            if k in b and not isinstance(b[k], str):
                raise _Bad(INVALID, f"{where}: signature is {_kind(b[k])}, not a string")
            continue
        _field(b, k, how, where)
    if kind == "text":
        return len(b["text"].encode("utf-8"))
    if kind == "thinking":
        return len(b["thinking"].encode("utf-8"))
    if kind == "tool_use":
        return len(json.dumps(b["input"], separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    return 0                                          # redacted_thinking: opaque, not generated text


def _delta(d: Any, kind: str, where: str) -> tuple[str, str]:
    """A content delta its open block admits, in its strict shape: (delta type, its string)."""
    if not isinstance(d, dict) or not isinstance(d.get("type"), str):
        raise _Bad(INVALID, f"{where}: the delta is not a typed object")
    dt = d["type"]
    if dt not in PROTOCOL.delta_fields:
        raise _Bad(UNSUPPORTED, f"{where}: delta type {dt[:80]!r} is not in the pinned protocol {PROTOCOL.version}")
    if dt not in PROTOCOL.block_deltas[kind]:
        raise _Bad(INVALID, f"{where}: a {dt} for a {kind} block (contradictory frame)")
    key = PROTOCOL.delta_fields[dt]
    _only(d, ("type", key), where)
    return dt, _field(d, key, "str", where)


def _message(msg: dict, where: str, model: str | None) -> None:
    """The keys every message carries (PROTOCOL.message_fields), an assistant message named by its id, from the
    request's model (`model`; None: only that it names one)."""
    missing = [k for k in PROTOCOL.message_fields if k not in msg]
    if missing:
        raise _Bad(INCOMPLETE, f"{where}: the message lacks {', '.join(missing)}")
    _only(msg, (*PROTOCOL.message_fields, "stop_details"), where)
    _stop_details(msg, where)
    if msg["type"] != "message":
        raise _Bad(INVALID, f"{where}: carries a {str(msg['type'])[:80]!r}, not a message")
    if msg["role"] != "assistant":
        raise _Bad(INVALID, f"{where}: the message's role is {str(msg['role'])[:80]!r}, not assistant")
    _field(msg, "id", "id", where)
    answered = _field(msg, "model", "id", where)
    if model is not None and answered != model:
        raise _Bad(INVALID, f"{where}: the answer names model {answered[:80]!r}, the request asked {model[:80]!r} "
                            f"(priced as the request's model: never settled below the maximum)")
    if not isinstance(msg["content"], list):
        raise _Bad(INVALID, f"{where}: the message's content is not a list of blocks")


def _plausible(u: dict, generated: int, where: str) -> None:
    if generated > u["output_tokens"] * PROTOCOL.output_bytes_per_token:
        raise _Bad(INVALID, f"{where}: reported output_tokens {u['output_tokens']} is below what the answer carries "
                            f"({generated} bytes of generated content > {PROTOCOL.output_bytes_per_token} bytes a "
                            f"token: low reported usage)")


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


def _start_message(msg: Any, partial: dict, model: str | None) -> dict:
    """message_start's message: a message (PROTOCOL.message_fields) with no content and no stop reason yet; its usage
    (input_tokens and the cache counts) taken first, so valid partial figures are kept whatever follows."""
    if msg is None:
        raise _Bad(INCOMPLETE, "message_start: the message is absent")
    if not isinstance(msg, dict):
        raise _Bad(INVALID, "message_start: the message is not an object")
    u = _take(msg.get("usage"), "message_start", partial,
              required=("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
    _message(msg, "message_start", model)
    if msg["content"] != []:
        raise _Bad(INVALID, "message_start carries content (content arrives in content blocks)")
    if msg["stop_reason"] is not None:
        raise _Bad(INVALID, "message_start already carries a stop_reason (contradictory frame)")
    _stop_sequence(msg["stop_sequence"], "message_start")
    return u


class _Open:
    """The content block a stream has open: its type and what its deltas assemble."""

    def __init__(self, index: int, cb: dict):
        self.index, self.kind = index, cb["type"]
        self.signed = bool(cb.get("signature"))       # thinking: a signature (normally by signature_delta)
        self.input = cb.get("input")                  # tool_use: the input at its start ({} when deltas follow)

    def add(self, dt: str, value: str, where: str) -> int:
        if dt == "signature_delta":
            self.signed = self.signed or bool(value)
            return 0                                  # opaque, not generated text
        if dt == "input_json_delta" and self.input:
            raise _Bad(INVALID, f"{where}: tool input arrives both in the block's start and in its deltas "
                                f"(contradictory frame)")
        return len(value.encode("utf-8"))

    def close(self, where: str) -> None:
        if self.kind == "thinking" and not self.signed:
            raise _Bad(INCOMPLETE, f"{where}: a thinking block closed without its signature")


def _assess_sse(text: str, partial: dict, model: str | None = None) -> dict:
    events, terminated = _sse_events(text)
    started = stopped = False
    deltas: list[dict] = []
    cum: dict[str, int] = {}                              # the running cumulative usage (counts and TTL tiers)
    stop: str | None = None
    blocks, cur, generated = 0, None, 0
    for name, raw in events:
        ev = _loads(raw, "a stream event's data")
        if not isinstance(ev, dict) or not isinstance(ev.get("type"), str):
            raise _Bad(INVALID, "a stream event's data is not an event object")
        t = ev["type"]
        if name is None:
            raise _Bad(INVALID, f"a {t[:80]!r} event without its event name (unnamed frame)")
        if name != t:
            raise _Bad(INVALID, f"stream event named {name[:80]!r} carries a {t[:80]!r} event (contradictory frame)")
        if stopped:
            raise _Bad(INVALID, f"a {t[:80]!r} event after message_stop (duplicate or stale frame)")
        if t == "error":
            raise _Bad(ERROR, "the stream carries an error event")
        if t not in PROTOCOL.stream_events:
            raise _Bad(UNSUPPORTED, f"event type {t[:80]!r} is not in the pinned protocol {PROTOCOL.version}")
        _only(ev, ("type", *PROTOCOL.event_fields[t]), f"a {t} event")
        if t == "ping":
            continue
        if t == "message_start":
            if started:
                raise _Bad(INVALID, "a second message_start (duplicate or stale frame)")
            started = True
            _cumulative(cum, _start_message(ev.get("message"), partial, model), "message_start")
            continue
        if not started:
            raise _Bad(INVALID, f"a {t!r} event before message_start")
        if t == "message_stop":
            if cur is not None:
                raise _Bad(INVALID, f"message_stop while content block {cur.index} is open")
            stopped = True
            continue
        if t == "message_delta":
            if cur is not None:
                raise _Bad(INVALID, f"message_delta while content block {cur.index} is open (out of order)")
            d = ev.get("delta")
            if not isinstance(d, dict):
                raise _Bad(INVALID, "a message_delta without its delta object")
            u = _take(ev.get("usage"), "message_delta", partial, required=("output_tokens",))
            _cumulative(cum, u, "message_delta")      # checked frame by frame: also when the stream is cut later
            for k in ("stop_reason", "stop_sequence"):
                if k not in d:
                    raise _Bad(INCOMPLETE, f"message_delta: delta.{k} is absent")
            _only(d, ("stop_reason", "stop_sequence", "stop_details"), "message_delta.delta")
            _stop_details(d, "message_delta.delta")
            sr = _stop_reason(d["stop_reason"], "message_delta")
            _stop_sequence(d["stop_sequence"], "message_delta")
            if stop is not None and sr != stop:
                raise _Bad(INVALID, f"message_delta stop_reason {sr!r} conflicts with {stop!r} reported earlier "
                                    f"(contradictory frame)")
            stop = sr
            deltas.append(u)
            continue
        # content_block_start / content_block_delta / content_block_stop
        if deltas:
            raise _Bad(INVALID, f"a {t!r} event after message_delta (out of order)")
        i = ev.get("index")
        if not isinstance(i, int) or isinstance(i, bool):
            raise _Bad(INVALID, f"a {t!r} event without an integer index")
        if t == "content_block_start":
            if cur is not None:
                raise _Bad(INVALID, f"content block {i} starts while block {cur.index} is open (interleaved or "
                                    f"duplicate frame)")
            if i != blocks:
                raise _Bad(INVALID, f"content_block_start for index {i} where index {blocks} is next (blocks start "
                                    f"in order 0, 1, 2 ...: a duplicate, skipped or reordered frame)")
            cb = ev.get("content_block")
            generated += _block(cb, f"content_block_start {i}", streamed=True)
            cur, blocks = _Open(i, cb), blocks + 1
        elif t == "content_block_delta":
            if cur is None or i != cur.index:
                raise _Bad(INVALID, f"content_block_delta for index {i}, which is not the open block (never "
                                    f"opened or already closed: an orphan frame)")
            where = f"content_block_delta {i}"
            generated += cur.add(*_delta(ev.get("delta"), cur.kind, where), where)
        else:
            if cur is None or i != cur.index:
                raise _Bad(INVALID, f"content_block_stop for index {i}, which is not the open block")
            cur.close(f"content block {i}")
            cur = None
    if not started:
        raise _Bad(INCOMPLETE, "the stream has no message_start")
    if not deltas:
        raise _Bad(INCOMPLETE, "the stream has no message_delta (no final output usage)")
    if not stopped:
        raise _Bad(INCOMPLETE, "the stream has no message_stop (not complete)")
    if not terminated:
        raise _Bad(INCOMPLETE, "the stream ends inside an event (cut)")
    if stop is None:
        raise _Bad(INCOMPLETE, "the last message_delta has no stop_reason")
    out = _final(cum, "stream")                           # the last cumulative figures (never below an earlier one)
    _plausible(out, generated, "stream")
    return out


def _assess_json(body: bytes, partial: dict, model: str | None = None) -> dict:
    doc = _loads(body, "the JSON answer")
    if not isinstance(doc, dict):
        raise _Bad(INVALID, "the JSON answer is not an object")
    if doc.get("type") == "error":
        raise _Bad(ERROR, "the provider answered an error object")
    u = _take(doc.get("usage"), "message", partial)
    if doc.get("type") != "message":
        raise _Bad(UNSUPPORTED, f"the JSON answer is not a message (type {str(doc.get('type'))[:80]!r})")
    _message(doc, "message", model)
    generated = 0
    for n, b in enumerate(doc["content"]):
        generated += _block(b, f"message content[{n}]")
    stop = _stop_reason(doc["stop_reason"], "message")
    if stop is None:
        raise _Bad(INCOMPLETE, "the message has no stop_reason (not a final message)")
    _stop_sequence(doc["stop_sequence"], "message")
    out = _final(u, "message")
    _plausible(out, generated, "message")
    return out


def check_protocol_headers(headers: Mapping[str, str]) -> None:
    """The request asks for the pinned protocol version (anthropic-version absent: the gateway sets it), else
    PolicyDenied: an answer in another version's protocol could not be assessed against PROTOCOL."""
    for k, v in headers.items():
        if k.lower() == "anthropic-version" and v != PROTOCOL.anthropic_version:
            raise PolicyDenied(f"anthropic-version {str(v)[:80]!r} is not the pinned provider protocol "
                               f"{PROTOCOL.anthropic_version} ({PROTOCOL.version})")


def provider_refusal(status: Any, content_type: str, body: Any) -> str | None:
    """The documented error type of a request the provider refused (REFUSAL_TYPES; the rules there), else None."""
    if not isinstance(status, int) or not 400 <= status <= 599 or not isinstance(body, (bytes, bytearray)) \
            or (content_type or "").split(";")[0].strip().lower() != "application/json":
        return None
    try:
        doc = _loads(bytes(body), "the error answer")
    except (_Bad, RecursionError):
        return None
    err = doc.get("error") if isinstance(doc, dict) else None
    if not isinstance(err, dict) or doc.get("type") != "error" or set(doc) - {"type", "error", "request_id"} \
            or set(err) - {"type", "message", "details"} or not isinstance(err.get("message"), str) \
            or not (doc.get("request_id") is None or isinstance(doc["request_id"], str)):
        return None
    return err["type"] if isinstance(err.get("type"), str) and err["type"] in REFUSAL_TYPES else None


def assess_usage(status: int, content_type: str, body: bytes, model: str | None = None, *,
                 asked_tiers: frozenset | None = None) -> UsageVerdict:
    """Checkpoint 23 CP22-01 / checkpoint 24 CP23-03 / checkpoint 25 CP24-02: whether a provider answer proves the
    call's cost under the pinned protocol (PROTOCOL; the rules above). `model`: the model the request asked for and
    the call is priced at (ModelGateway.handle always passes it); the answer must name it. `asked_tiers`: the TTL
    tiers the request asked (request_ttl_tiers of the request; ModelGateway.handle always passes it): a non-zero
    split tier outside them is INVALID. Only a COMPLETE verdict may settle a call below its reserved maximum."""
    partial: dict[str, int] = {}
    refused = provider_refusal(status, content_type, body)
    if refused:
        return UsageVerdict(COMPLETE, dict.fromkeys(USAGE_FIELDS, 0), partial,
                            f"refused by the provider (HTTP {status} {refused}): no message, nothing generated")
    ctype = (content_type or "").split(";")[0].strip().lower()
    try:
        if not isinstance(body, (bytes, bytearray)):
            raise _Bad(UNSUPPORTED, "the answer is not bytes")
        if ctype == "text/event-stream":
            try:
                text = bytes(body).decode("utf-8")
            except UnicodeDecodeError:
                raise _Bad(INVALID, "the stream is not UTF-8") from None
            usage = _assess_sse(text, partial, model)
        elif ctype == "application/json":
            usage = _assess_json(bytes(body), partial, model)
        else:
            raise _Bad(UNSUPPORTED, f"unsupported response format {content_type!r}")
        _check_asked_tiers(usage, asked_tiers)
        if status != 200:
            raise _Bad(ERROR, f"provider HTTP status {status}")
        return UsageVerdict(COMPLETE, usage, partial)
    except _Bad as e:
        st = ERROR if status != 200 else e.status
        why = e.reason if status == 200 or e.status == ERROR else f"provider HTTP status {status}; {e.reason}"
        return UsageVerdict(st, None, partial, why)
    except Exception as e:                           # noqa: BLE001 - e.g. RecursionError on hostile nesting
        return UsageVerdict(INVALID, None, partial, f"the answer cannot be read: {type(e).__name__}")


_TIER_OF = {"ephemeral_5m_input_tokens": "5m", "ephemeral_1h_input_tokens": "1h"}
if set(_TIER_OF) != set(SPLIT_FIELDS):
    raise RuntimeError("PROTOCOL: every pinned TTL tier needs the request ttl it answers")


def _check_asked_tiers(usage: Mapping[str, int], asked: frozenset | None) -> None:
    """Checkpoint 26 cold review: the final TTL split names only tiers the request asked for (None: the request has no
    cache_control breakpoint, nothing to check). The tiers are cumulative and never go down, so a tier non-zero in any
    frame is non-zero in the final usage."""
    if asked is None:
        return
    for k, tier in _TIER_OF.items():
        if usage.get(k, 0) > 0 and tier not in asked:
            raise _Bad(INVALID, f"usage.cache_creation.{k} = {usage[k]} but no cache_control breakpoint of the request "
                                f"asked the {tier} TTL (it asked {', '.join(sorted(asked))}): a split the request "
                                f"contradicts (charged at the dearest tier, never settled below the maximum)")


def charge_floor_usd(partial: Mapping[str, int], price: Price) -> float:
    """Checkpoint 26 CP25-01: the least an answer that is NOT complete is charged (beside its reserved maximum): its
    valid partial figures with every cache-write token it shows - the larger of cache_creation_input_tokens and the
    TTL tiers' sum, which a contradictory split can make larger - at the DEAREST tier (CACHE_WRITE_FACTOR_1H),
    whatever cheaper split it claims. Never below the proven lower bound (actual_usd of the partial figures)."""
    shown = {k: v for k, v in partial.items() if k not in SPLIT_FIELDS}
    shown["cache_creation_input_tokens"] = max(partial.get("cache_creation_input_tokens", 0),
                                               sum(partial.get(k, 0) for k in SPLIT_FIELDS))
    return actual_usd(shown, price, unsplit_write_factor=CACHE_WRITE_FACTOR_1H)


def parse_usage(content_type: str, body: bytes, model: str | None = None) -> dict | None:
    """The complete usage of an HTTP 200 answer (assess_usage), else None (the caller books the maximum)."""
    v = assess_usage(200, content_type, body, model)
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


class NotSent(ConnectionError):
    """The provider connection could not be opened: not one byte of the request left this host, so it cost nothing."""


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
        try:
            addrs = self.resolve(self.host, self.port)
        except OSError as e:
            raise NotSent(f"the provider's name could not be resolved: {type(e).__name__}") from e
        d = self.policy.decide_resolved(self.host, self.port, addrs)
        if not d.allowed:
            raise PolicyDenied(f"upstream refused: {d.reason}")
        if _CALL_TICKET.get() is None:
            raise PolicyDenied("[AUTHORITY] the provider transport connects only for a call that holds a ticket of a "
                               "reservation's aggregate account (B's paid route); this call holds none")
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self.context)
        try:
            raw = connect_any(addrs, self.port, lambda a, p: socket.create_connection((a, p), timeout=self.timeout))[1]
            conn.sock = self.context.wrap_socket(raw, server_hostname=self.host)
        except OSError as e:
            raise NotSent(f"no TLS connection to the provider: {type(e).__name__}") from e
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
            check_protocol_headers(headers)              # CP23-03: only the pinned protocol version is forwarded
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
            unsent = isinstance(e, NotSent)           # RUN-01: certain, nothing reached the provider
            charged = self.budget.settle(reserve, 0.0 if unsent else float("nan"))
            basis = MEASURED if unsent else MAXIMUM
            problem = self._settle_authority(authority, ticket, charged, basis)
            self._log(UsageRecord(time.time(), path, model, 502, reserve, charged, usage_reported=unsent,
                                  refused=f"upstream: {type(e).__name__}",
                                  usage_status=COMPLETE if unsent else TRANSPORT_ERROR,
                                  usage_problem=f"not sent: {e}" if unsent else f"transport: {type(e).__name__}",
                                  uncertain_usd=charged, basis=basis, usage_protocol=PROTOCOL.version,
                                  settlement_problem=problem, price_table_digest=price_table_digest(model, price)),
                      sink)
            return 502, "application/json", json.dumps({"error": {"type": "gateway_upstream_error",
                                                                  "message": type(e).__name__}}).encode()
        # checkpoint 23 CP22-01: below the maximum only on COMPLETE usage (RUN-01: zero for a refused request); otherwise the maximum (or the valid
        # partial figures when they already show more: an overrun, recorded and closing the account), never less
        # CP24-02: the answer must name the priced model; cold review 26: its TTL split only tiers the request asked
        verdict = assess_usage(status, ctype, rbody, model, asked_tiers=request_ttl_tiers(body))
        if verdict.complete:
            charged = self.budget.settle(reserve, actual_usd(verdict.usage, price,
                                                             unsplit_write_factor=write_factor(body)))
            basis, uncertain = MEASURED, 0.0
        else:
            # CP25-01: charged at least what the partial figures show at the dearest cache-write tier; the uncertain
            # part is the charge minus what they prove (each TTL tier at its own rate, the rest at the cheapest)
            shown = actual_usd(verdict.partial, price, unsplit_write_factor=CACHE_WRITE_FACTOR)
            charged = self.budget.settle(reserve, max(reserve, charge_floor_usd(verdict.partial, price)))
            basis, uncertain = MAXIMUM, max(charged - shown, 0.0)
        problem = self._settle_authority(authority, ticket, charged, basis)
        figures = {k: v for k, v in (verdict.usage or verdict.partial).items()
                   if k in USAGE_FIELDS or k in SPLIT_FIELDS}
        self._log(UsageRecord(time.time(), path, model, status, reserve, charged, usage_reported=verdict.complete,
                              over_reservation=charged > reserve + 1e-12, usage_status=verdict.status,
                              usage_problem=verdict.reason, uncertain_usd=round(uncertain, 12), basis=basis,
                              usage_protocol=PROTOCOL.version, settlement_problem=problem,
                              price_table_digest=price_table_digest(model, price), **figures), sink)
        return status, ctype, rbody

    def _settle_authority(self, authority: "Authority | None", ticket: str | None, charged: float,
                          basis: str) -> str:
        """Settle the aggregate account with this gateway's charge, once per ticket, with what it rests on (`basis`
        MEASURED: complete usage; MAXIMUM: booked at the maximum, usage unproven). A settlement that cannot be
        recorded (registry refused or unwritable, an I/O error: checkpoint 24 CP23-03, any failure, not only a
        refusal) leaves the call held at its maximum there (never released, never counted twice, never retried with
        a lower figure) and is returned as the record's `settlement_problem`; the provider's answer is still
        returned, since the call happened."""
        if authority is None or ticket is None:
            return ""
        try:
            authority.settle(ticket, charged, basis=basis)
        except Exception as e:                       # noqa: BLE001 - the maximum stays held in the account
            self.unsettled += 1
            return (f"aggregate settlement not recorded ({type(e).__name__}: {str(e)[:300]}); the call stays held "
                    f"at its maximum in the reservation's account")
        return ""

    def serve(self, host: str, port: int) -> ThreadingHTTPServer:
        gw = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                try:
                    n = body_length(self.headers)
                except ValueError as e:
                    self.send_error(400, str(e))
                    return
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
