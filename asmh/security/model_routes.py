"""Model gateway routing per data class, private-model route, prompt redaction and aggregate budget binding
(S1.5.4; NFR-SE-05, NFR-PR-06, FR-MR-01; LLD C19.2; owner review 2026-12-12 item 7).

`RoutedGateway` sits in front of one `ModelGateway` per route. The control plane (never the agent) builds it for a
run with the run's data classes, taken from the task's context bundle:

* **Route choice.** A route lists the data classes it may receive, its residency and its terms (no training, retention
  days, private/on-premises). The first route, in the configured order, whose allowed classes cover all of the run's
  classes and whose terms satisfy the run's requirements is used; no route -> every request refused. SECRET is never
  allowed on any route. CUSTOMER_DATA reaches only a route that names it, typically the private route (NFR-PR-06).
* **Pinned models.** A route's price table is its pinned model list; a request for any other model id is refused.
* **Redaction.** Secret-shaped strings and e-mail addresses in text blocks are replaced before forwarding, and the
  cost is bounded on the redacted body.
* **Budget.** Before every call on a PAID route the gateway re-reads the ledger FILE the composition names
  (`ledger_path`, required for a paid route: the protected governance ref's copy the workflow fetched, never a file
  next to this source or in the dispatched checkout) and admits the call only under the exact reservation of the
  composition's `reservation_purpose` (trial, smoke, benchmark) by `reservation_rules.evaluate`, the ONE
  implementation tools/model_budget.py check --reservation uses too, so the two refuse the same cases (cold review
  cp21 P1-1/P1-2; CP20-06). There is no second, weaker cover rule (cold review 2 N2-17: the construction-time
  `aggregate_cover` on the caller's mapping is gone; the mapping `ledger` is kept in the signature and decides nothing).
* **Paid.** A route is paid unless the transport that forwards its calls DECLARES itself unpaid (`paid = False`, e.g.
  `ScriptedTransport`) AND nothing in its chain reaches a provider: the route's own upstream (no injected transport,
  PinnedHTTPS), any undeclared injected transport (such as tools/pipeline_baseline.py `_Upstream`, a real provider
  behind another object) and any transport, declared or not, that wraps or holds the provider's transport or a
  network client are paid (`transport_paid`, the one rule B's gateway and the arm runner's SharedControls use; cold
  review 2 N2-09, cold review 1 C1-06). Below that rule, B's ModelGateway lets the provider's transport connect only
  under the call's account ticket and runs a call without an account with no network.
* **Runtime single use.** Before the first paid call of a process the gateway claims the reservation in the
  runner-local consumed-reservation registry (asmh.security.reservation_registry): an id claimed by one process is
  refused to every other process, crash or not, for every purpose (cold review 2 N2-10).
* **One aggregate account (checkpoint 22 CP21-05).** Every paid call is bound to the reservation's ONE account in that
  registry, limited to what the rules authorise for the reservation as a whole (`reservation_rules.allowance`): the
  call's maximum (request bytes + overhead at the cache-write rate, max_tokens at the output rate) is held there
  before it is forwarded, after this gateway's own Budget, and settled with the measured cost. Gateway instances,
  routes, clients, compositions and threads cannot each spend the reservation: no caller has to share a Budget object
  for the cap to hold. A call never settled stays at its maximum. Checkpoint 23 CP22-01: a call settles below its
  maximum only on protocol-complete, valid provider usage (asmh.security.gateway.assess_usage); incomplete, cut,
  invalid, contradictory, error or unsupported answers book the maximum, here and in the run budget. Checkpoint 24
  CP23-03: "protocol-complete" is the PINNED provider protocol (asmh.security.gateway.PROTOCOL: event lifecycle,
  block and delta types, stop reasons, priced usage fields), the one assessment every route, client and the run
  budget path below share (they all settle through ModelGateway.handle and its record).
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from asmh.core.api import RUNTIME_PHASE, PolicyDenied, ValidationError, class_refusal, phase_profile_problem
from asmh.security.gateway import GatewayConfig, ModelGateway, PinnedHTTPS, Transport, reaches_provider
from asmh.security import reservation_registry
from asmh.security.reservation_rules import Purpose, allowance, evaluate

DATA_CLASSES = ("SOURCE_CODE", "SPEC", "PROMPT_TRACE", "PROJECT_MEMORY", "TEST_DATA", "SECRET", "CUSTOMER_DATA",
                "EVIDENCE_AUDIT")
NEVER = frozenset({"SECRET"})
_SECRETS = re.compile(r"(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[abpr]-[A-Za-z0-9-]{10,}"
                      r"|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
                      r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
# addresses under the RFC 2606 / RFC 6761 reserved top-level names that never resolve (.invalid, .test, .localhost)
# are no one's mailbox: the harness's own git identity (builder@asmh.invalid in every build run's pinned commit
# command) reaches the model unchanged (cp21 scale preflight). example.com-style addresses are still redacted.
_RESERVED_MAIL = re.compile(r"@(?:[A-Za-z0-9-]+\.)+(?:invalid|test|localhost)$", re.IGNORECASE)


@dataclass(frozen=True)
class ModelRoute:
    name: str
    gateway: GatewayConfig
    data_classes: frozenset[str]
    residency: str
    no_training: bool
    retention_days: int
    private: bool = False

    def __post_init__(self):
        unknown = set(self.data_classes) - set(DATA_CLASSES)
        if unknown:
            raise ValidationError(f"route {self.name}: unknown data classes {sorted(unknown)}")
        if self.data_classes & NEVER:
            raise ValidationError(f"route {self.name}: SECRET may not be sent to any model")


@dataclass(frozen=True)
class RunRequirements:
    data_classes: frozenset[str]
    residency: frozenset[str] = frozenset()          # empty = any
    require_no_training: bool = True
    max_retention_days: int = 30


def choose_route(routes: Iterable[ModelRoute], req: RunRequirements) -> ModelRoute:
    """The ONE route choice of every routed client (RoutedGateway, the arm runner, the benchmark environment).

    Checkpoint 25 CP24-04 (NFR-PR-06, fail closed): the run's data classes say what its prompts may carry, so a run
    with NO class (absent requirements, an empty set) or with a class that is not a K5 data class (a non-string, a
    lower-case or unknown name) is refused before any route is chosen. Pre-fix an empty set was "covered" by the
    first route in the table (typically the public one), so an unclassified prompt went to it."""
    if not isinstance(req, RunRequirements):
        raise PolicyDenied("the run has no data-class requirements: no model route may receive its prompts "
                           "(fail closed, NFR-PR-06)")
    classes = req.data_classes
    if not isinstance(classes, (frozenset, set)) or not classes:
        raise PolicyDenied("the run declares no data class: what its prompts carry is unknown, so no model route "
                           "may receive them (fail closed, NFR-PR-06)")
    bad = sorted(repr(c) for c in classes if not isinstance(c, str) or c not in DATA_CLASSES)
    if bad:
        raise PolicyDenied(f"the run declares data classes that are not K5 data classes: {', '.join(bad)} "
                           f"(fail closed, NFR-PR-06)")
    if req.data_classes & NEVER:
        raise PolicyDenied("the run carries SECRET data: no model may receive it")
    for r in routes:
        if (req.data_classes <= r.data_classes and (not req.residency or r.residency in req.residency)
                and (r.no_training or not req.require_no_training) and r.retention_days <= req.max_retention_days):
            return r
    raise PolicyDenied(f"no model route allows data classes {sorted(req.data_classes)} under the run's terms")


_RESERVED_SLOT = "\ue000RESERVEDMAIL\ue001"
# protocol fields of a Messages request that are never text to redact: block types, roles, ids, tool names, the
# provider's thinking signature and encrypted/base64 payloads (changing them corrupts the request, not a secret)
_STRUCTURAL = frozenset({"type", "role", "id", "tool_use_id", "name", "signature", "data", "media_type",
                         "cache_control"})


def redact_text(s: str) -> tuple[str, int]:
    """cp22 Fpolicy-06: the shared telemetry redactor's patterns (secret shapes incl. github_pat_ and bearer tokens,
    secrets registered by the broker/egress proxy, e-mail, payment cards, SSN, IBAN, phone numbers), so the model
    gateway is never narrower than telemetry. E-mail addresses under reserved never-resolving names stay (cp21)."""
    from asmh.security.telemetry import DEFAULT as REDACTOR
    kept: list[str] = []

    def keep(m: re.Match[str]) -> str:
        if _RESERVED_MAIL.search(m.group(0)):
            kept.append(m.group(0))
            return _RESERVED_SLOT
        return m.group(0)
    protected = _EMAIL.sub(keep, s) if "@" in s else s
    out, n = REDACTOR.text(protected)
    for addr in kept:
        out = out.replace(_RESERVED_SLOT, addr, 1)
    return out, n


def redact_request(body: bytes) -> tuple[bytes, int]:
    """Redact every text value of `system` and `messages` (text blocks, tool results, tool_use inputs at any depth,
    thinking text; cp22 Fpolicy-06) except protocol fields (_STRUCTURAL). A thinking block whose text had to be
    redacted no longer matches its signature: the provider refuses that request (fail closed, nothing leaks).
    Anything unparseable is left for the gateway's own checks to refuse."""
    try:
        req = json.loads(body)
    except ValueError:
        return body, 0
    if not isinstance(req, dict):
        return body, 0
    count = 0

    def walk(v: Any) -> Any:
        nonlocal count
        if isinstance(v, str):
            out, k = redact_text(v)
            count += k
            return out
        if isinstance(v, list):
            return [walk(x) for x in v]
        if isinstance(v, dict):
            return {k: (x if k in _STRUCTURAL else walk(x)) for k, x in v.items()}
        return v
    for key in ("system", "messages"):
        if key in req:
            req[key] = walk(req[key])
    # re-serialised only when something was redacted; UTF-8 and compact separators, so the body is not inflated
    # (ensure_ascii would make each non-ASCII character 6 bytes against the gateway's byte limit)
    return (json.dumps(req, ensure_ascii=False, separators=(",", ":")).encode() if count else body), count


class ScriptedTransport:
    """Marks a transport that never reaches a paid provider (a scripted model, a test double, a sink): it declares
    `paid = False`. Wrapping a PinnedHTTPS is refused (that is the provider). Attribute reads go to the wrapped
    callable (its name and qualified name stay visible to model provenance)."""
    paid = False

    def __init__(self, fn: Transport):
        if isinstance(fn, PinnedHTTPS) or not callable(fn):
            raise ValidationError("a scripted transport wraps a callable that is not the provider's PinnedHTTPS")
        self.fn = fn

    def __call__(self, path: str, headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes]:
        return self.fn(path, headers, body)

    def __getattr__(self, name: str) -> Any:
        if name == "fn":
            raise AttributeError(name)
        return getattr(self.fn, name)


def transport_paid(transport: Any) -> bool:
    """Cold review 2 N2-09: the ONE rule for whether a model route spends money. None (the route's own upstream),
    the provider's PinnedHTTPS, and any transport that does not declare `paid` exactly False are PAID. Cold review 1
    C1-06: a declaration is never enough on its own: a transport declared unpaid (`paid = False`, ScriptedTransport)
    is PAID when anything in its chain reaches a provider (the provider's PinnedHTTPS, an HTTP client, a TCP/IP
    socket: asmh.security.gateway.reaches_provider). Whatever this says, the provider transport connects only under
    a reservation account's ticket and a call with no account runs with no network (ModelGateway.handle)."""
    if transport is None or isinstance(transport, PinnedHTTPS):
        return True
    if reaches_provider(transport):
        return True
    return getattr(transport, "paid", True) is not False


def require_paid_composition(reservation: Any, what: str) -> None:
    """Checkpoint 24 review, CP23-06 residual: a PAID model path is composed only under a CURRENT passing $0 replay
    gate of this checkout, bound to the reservation the composition spends (asmh.evals replay_gate
    ``require_paid_composition`` -> ``require_gate_pass``: run attempt, reservation and generation, runner, governance
    copies, check implementation, archive root, owner checkpoint, all recomputed now). Called by every paid
    composition (RoutedGateway below, A's ControlPlane.model_gateway_for, the bench tools) before any credential,
    ledger, reservation claim or network path is opened. PolicyDenied ``[REPLAY_GATE] ...`` otherwise."""
    from asmh.evals.api import ReplayGateError
    from asmh.evals.api import require_paid_composition as gate
    try:
        gate(reservation, what=what)
    except ReplayGateError as e:
        raise PolicyDenied(f"[REPLAY_GATE] {e}") from None


def load_ledger(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text("utf-8"))


# CP20-06 / cold review cp21 P1-2: the reservation a PAID model path spends under, by the same rules as the workflow
# gate (tools/model_budget.py check --reservation): one implementation, asmh.security.reservation_rules, with the
# purpose passed by the composition (no rule here is hard-coded to the real-model trial).
def reservation_cover(ledger: Mapping[str, Any], run: str, budget_usd: float, purpose: Purpose) -> None:
    """Refuse (PolicyDenied, message `[CODE] reason`) unless `run` names exactly one OPEN reservation of `purpose`
    that admits this budget under every rule of `reservation_rules.evaluate` (lint, single use, purpose, amount,
    per-run maximum, numbered continuation, aggregate cap counting the run's own reservation once)."""
    v = evaluate(ledger, run, budget_usd, purpose)
    if not v.ok:
        raise PolicyDenied(f"[{v.code}] {v.reason}")


@dataclass
class RoutedGateway:
    run: str
    requirements: RunRequirements
    routes: tuple[ModelRoute, ...]
    ledger: Mapping[str, Any]
    transports: Mapping[str, Transport] = field(default_factory=dict)
    # S1.17.3 (FR-POL-12): when set, every request's model must be inventoried and QUALIFIED for this risk class at
    # the version the provider currently serves (`observed_version(model)`, e.g. from the conformance probe).
    inventory: Any = None
    risk_class: str = "LOW"
    observed_version: Any = None
    # S1.3.4 (A's per-run / per-project budget ledger, FR-CP-07/08): when set, every forwarded call first reserves its
    # MAXIMUM figures for `run_id` (asmh.sched.api.BudgetControl.reserve_or_suspend: refusal suspends the task and
    # nothing is forwarded), then settles with the provider-reported figures (unknown usage books the whole maximum),
    # or releases the reservation when the gateway refused the call before forwarding it.
    run_budget: Any = None
    run_id: str | None = None
    max_wall_seconds: float = 600.0
    # CP20-06 / cold review cp21 P1-1, P1-2: for a PAID route both are required and composed by the caller: the
    # authoritative ledger file re-read before every paid call (no default: never the file next to this source or in
    # a dispatched checkout) and the kind of paid run the reservation must serve (reservation_rules TRIAL, SMOKE,
    # BENCHMARK). A paid call without them is refused before anything is forwarded.
    ledger_path: Path | str | None = None
    reservation_purpose: Purpose | None = None
    # checkpoint 27 CP26-02 (CR-0025): the composer's data-admission port, called before EVERY request (it raises
    # PolicyDenied when the run's data are no longer admitted: the control plane re-reads the run's committed classes
    # and its project's data admission and compares them with what the run was bound to when this gateway was built).
    # The phase class floor below applies whether or not a port is composed.
    admission: Any = None

    def _phase_floor(self) -> None:
        """CR-0025 (owner decision 2026-12-20): the runtime phase's refused data classes (phase 1: CUSTOMER_DATA) are
        refused on EVERY route of every composer (the plane's runs, the arm sessions, the benchmark tools), whatever a
        route names and whatever the data protection status. Pre-fix a private route naming CUSTOMER_DATA received
        such prompts on a development plane and on a plane whose data protection was proved."""
        # checkpoint 28 CP27-01 (CR-0029, fail closed): no usable governance phase profile, no call at all (whatever
        # classes the requirements name, none included); then every named class must be one the profile admits
        why = phase_profile_problem() or class_refusal(getattr(self.requirements, "data_classes", ()), RUNTIME_PHASE)
        if why:
            raise PolicyDenied(why)

    def __post_init__(self):
        self._phase_floor()
        if self.run_budget is not None and not (isinstance(self.run_id, str) and self.run_id.startswith("run_")):
            raise ValidationError("a run budget needs the run id it reserves for")
        self._calls = 0
        # checkpoint 24: a reservation key unique to THIS gateway instance. The per-instance call counter alone made a
        # second gateway of the same run (a new process resuming on the durable store, a rebuilt gateway) reuse the
        # first one's keys, so an identical request was answered with the earlier, already SETTLED reservation
        self._instance = os.urandom(8).hex()
        self.route = choose_route(self.routes, self.requirements)
        # checkpoint 24 review, CP23-06 residual: a PAID route (B's one rule, transport_paid) is composed only under a
        # current replay gate pass bound to THIS gateway's reservation (`run`), whoever composes it, before the
        # provider transport exists and before any ledger, claim or credential is read
        if transport_paid(self.transports.get(self.route.name)):
            require_paid_composition(self.run, "a paid model gateway (RoutedGateway)")
        self.gateway = ModelGateway(self.route.gateway, transport=self.transports.get(self.route.name))
        self.redactions = 0

    def paid(self) -> bool:
        """The transport that forwards this route's calls may spend money (`transport_paid`: unless it declares
        itself unpaid, it is paid)."""
        return transport_paid(self.gateway.transport)

    @property
    def records(self) -> list:
        return self.gateway.records

    def serve(self, host: str, port: int):
        """Serve this routed gateway over HTTP as ModelGateway.serve does (the route's request size limit); a refusal
        before forwarding (PolicyDenied: reservation, registry, inventory) answers 403 and forwards nothing."""
        outer = self

        class _Served:
            cfg = outer.route.gateway

            def handle(self, path: str, headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes]:
                try:
                    return outer.handle(path, headers, body)
                except PolicyDenied as e:
                    return 403, "application/json", json.dumps({"error": {"type": "gateway_refused",
                                                                          "message": str(e)}}).encode()
        return ModelGateway.serve(_Served(), host, port)      # type: ignore[arg-type]  # uses .cfg and .handle only

    def _reservation_current(self) -> reservation_registry.Authority:
        """Before EVERY paid call: the ledger file the composition named, as it is now (never only the mapping the
        caller passed), still holds this run's exact reservation of the composed purpose, open, admitting the route
        budget (`reservation_cover`). A reservation closed or changed mid-run stops the next call.

        Checkpoint 22 CP21-05: the reservation is then claimed for this process and the call is bound to the
        reservation's ONE aggregate account in the runner registry (reservation_registry.Authority), whose limit is
        what the same rules authorise for the reservation as a whole (reservation_rules.allowance on the same ledger
        read). Every gateway instance, route, client, composition and thread of the process spends from that one
        account, so no constructor creates allowance: a call's maximum is held there before it is forwarded."""
        if self.ledger_path is None or not str(self.ledger_path):
            raise PolicyDenied("[LEDGER] a paid route needs the authoritative ledger path composed by the caller "
                               "(ledger_path); there is no default (fail closed)")
        if not isinstance(self.reservation_purpose, Purpose):
            raise PolicyDenied("[PURPOSE] a paid route needs the reservation purpose composed by the caller "
                               "(reservation_purpose); there is no default (fail closed)")
        path = Path(self.ledger_path)
        try:
            current = load_ledger(path)
        except (OSError, ValueError) as e:
            raise PolicyDenied(f"[LEDGER] the model-spend ledger {path} cannot be read: {type(e).__name__} "
                               f"(fail closed)") from e
        reservation_cover(current, self.run, self.route.gateway.budget_usd, self.reservation_purpose)
        v, limit = allowance(current, self.run, self.reservation_purpose)
        if not v.ok:                         # unreachable after reservation_cover; kept fail closed
            raise PolicyDenied(f"[{v.code}] {v.reason}")
        # N2-10: runtime single use. The reservation is claimed for this process before its first paid call;
        # another process (a second dispatch, a retry after a crash) on the same id is refused here
        reservation_registry.claim(self.run, self.reservation_purpose.name)
        return reservation_registry.Authority(self.run, self.reservation_purpose.name, limit)

    def handle(self, path: str, headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes]:
        self._phase_floor()
        if self.admission is not None:
            self.admission()                 # raises: nothing is reserved, claimed or forwarded
        authority = self._reservation_current() if self.paid() else None
        if self.inventory is not None:
            from asmh.security.ai_governance import request_model
            model = request_model(body)
            if model is None:
                raise PolicyDenied("request names no valid model")
            self.inventory.require(provider=self.route.gateway.upstream_host, model_id=model,
                                   observed_version=None if self.observed_version is None
                                   else self.observed_version(model), risk_class=self.risk_class)
        clean, n = redact_request(body)
        self.redactions += n
        if self.run_budget is None:
            return self.gateway.handle(path, headers, clean, authority=authority)
        return self._budgeted(path, headers, clean, authority)

    def _budgeted(self, path: str, headers: Mapping[str, str], body: bytes,
                  authority: reservation_registry.Authority | None) -> tuple[int, str, bytes]:
        from asmh.core.api import BudgetExhausted
        from asmh.security.gateway import OVERHEAD_TOKENS, check_request, worst_case_usd
        cfg = self.route.gateway
        try:
            model, max_tokens = check_request(cfg, path, body)
        except (PolicyDenied, ValidationError):
            return self.gateway.handle(path, headers, body, authority=authority)   # refused by the gateway itself
        maximum = {"tokens": len(body) + OVERHEAD_TOKENS + max_tokens,
                   "cost_usd": worst_case_usd(body, max_tokens, cfg.prices[model]),
                   "wall_seconds": self.max_wall_seconds}
        self._calls += 1
        key = f"model:{self.run_id}:{self._instance}:{self._calls}:{hashlib.sha256(body).hexdigest()[:16]}"
        try:
            rid = self.run_budget.reserve_or_suspend(self.run_id, maximum, purpose="model", idempotency_key=key)
        except BudgetExhausted as e:
            return 429, "application/json", json.dumps({"error": {"type": "budget_exhausted",
                                                                  "message": str(e)}}).encode()
        t0, own = time.monotonic(), []
        try:
            # checkpoint 23 CP22-01: this call's OWN record (`sink`), never the gateway's latest record, which a
            # concurrent call on the same gateway may have appended
            out = self.gateway.handle(path, headers, body, authority=authority, sink=own)
        except BaseException:
            self.run_budget.ledger.settle(rid, maximum)            # outcome unknown: book the whole maximum
            raise
        rec = own[-1] if own else None
        if rec is None:
            self.run_budget.ledger.settle(rid, maximum)            # no record of this call: book the whole maximum
            return out
        if rec.status in (403, 429) and rec.charged_usd == 0 and rec.reserved_usd == 0:
            self.run_budget.ledger.release(rid)                    # refused by the gateway: never forwarded
            return out
        if rec.usage_reported:                                     # COMPLETE usage only (assess_usage)
            tokens = rec.input_tokens + rec.output_tokens + rec.cache_creation_input_tokens + \
                rec.cache_read_input_tokens
        else:
            tokens = maximum["tokens"]
        self.run_budget.ledger.settle(rid, {"tokens": tokens, "cost_usd": rec.charged_usd,
                                            "wall_seconds": time.monotonic() - t0})
        rec.ledger_reservation = rid           # CR-0028: the K5 usage record names the reservation it settled
        return out
