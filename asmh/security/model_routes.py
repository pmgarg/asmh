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
* **Budget.** The run's inner budget must be covered by an OPEN entry for this run in the aggregate ledger
  (`governance/budget/model-spend.json`, the single authority across workstreams and runners): an entry with this run,
  no recorded actual spend and `reserved_usd >= budget`. The cap arithmetic across entries is the ledger's own check
  (tools/model_budget.py); the gateway refuses to start for a run the ledger does not cover. Before every call on a
  route that forwards to its real upstream (a paid path) the gateway re-reads the ledger file and needs the run's exact
  real-model reservation, still open (`reservation_cover`, CP20-06).
"""
from __future__ import annotations

import hashlib
import json
import time
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError
from asmh.security.gateway import GatewayConfig, ModelGateway, Transport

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
    if req.data_classes & NEVER:
        raise PolicyDenied("the run carries SECRET data: no model may receive it")
    for r in routes:
        if (req.data_classes <= r.data_classes and (not req.residency or r.residency in req.residency)
                and (r.no_training or not req.require_no_training) and r.retention_days <= req.max_retention_days):
            return r
    raise PolicyDenied(f"no model route allows data classes {sorted(req.data_classes)} under the run's terms")


def redact_text(s: str) -> tuple[str, int]:
    n = 0

    def sub(pattern: re.Pattern[str], label: str, text: str) -> str:
        nonlocal n
        out, k = pattern.subn(label, text)
        n += k
        return out
    s = sub(_SECRETS, "[REDACTED_SECRET]", s)

    def mail(m: re.Match[str]) -> str:
        nonlocal n
        if _RESERVED_MAIL.search(m.group(0)):
            return m.group(0)
        n += 1
        return "[REDACTED_EMAIL]"
    return _EMAIL.sub(mail, s), n


def redact_request(body: bytes) -> tuple[bytes, int]:
    """Redact text in system, message content and tool results; anything unparseable is left for the gateway's own
    checks to refuse."""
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
            return {k: (walk(x) if k in ("text", "content", "system", "input", "messages") else x) for k, x in v.items()}
        return v
    for key in ("system", "messages"):
        if key in req:
            req[key] = walk(req[key])
    # re-serialised only when something was redacted; UTF-8 and compact separators, so the body is not inflated
    # (ensure_ascii would make each non-ASCII character 6 bytes against the gateway's byte limit)
    return (json.dumps(req, ensure_ascii=False, separators=(",", ":")).encode() if count else body), count


def aggregate_cover(ledger: Mapping[str, Any], run: str, budget_usd: float) -> None:
    """Refuse unless the aggregate ledger holds an OPEN reservation for this run that covers the inner budget."""
    entries = [e for e in ledger.get("entries", []) if e.get("run") == run]
    if len(entries) != 1:
        raise PolicyDenied(f"the aggregate model budget has no single reservation for run {run}")
    e = entries[0]
    if e.get("usd") is not None:
        raise PolicyDenied(f"the reservation for run {run} is already settled")
    if not isinstance(e.get("reserved_usd"), (int, float)) or budget_usd > e["reserved_usd"] + 1e-9:
        raise PolicyDenied(f"run budget {budget_usd} exceeds its aggregate reservation {e.get('reserved_usd')}")


def load_ledger(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text("utf-8"))


# CP20-06: the reservation a PAID model path spends under, checked at the gateway as well as by the workflow gate
# (tools/model_budget.py check --reservation, A's), with the ledger's own fields.
LEDGER_FILE = Path(__file__).resolve().parents[2] / "governance" / "budget" / "model-spend.json"
REAL_MODEL_WORKFLOW = "real-model-trial.yml"
REAL_MODEL_WORKSTREAMS = ("A", "EXIT")
RESUME_SUFFIX = "-resume"
RESUME_CAP_USD = 10.0


def reservation_cover(ledger: Mapping[str, Any], run: str, budget_usd: float) -> None:
    """Refuse unless `run` names exactly one OPEN real-model reservation that authorises this budget: usd null,
    workstream A or EXIT, a purpose that names the real-model workflow, reserved_usd >= the budget. A `-resume`
    reservation continues its base run: the base must exist exactly once and be closed, and its recorded spend plus
    this budget stays within min(base reserved_usd, USD 10), so a resume never resets the trial's budget."""
    entries = [e for e in ledger.get("entries", []) if isinstance(e, Mapping)]
    mine = [e for e in entries if e.get("run") == run]
    if not mine:
        raise PolicyDenied(f"unknown reservation {run!r}: the model-spend ledger has no such entry")
    if len(mine) > 1:
        raise PolicyDenied(f"reservation {run!r} is duplicated in the model-spend ledger")
    e = mine[0]
    if e.get("usd") is not None:
        raise PolicyDenied(f"reservation {run!r} is closed (actual spend {e.get('usd')} recorded)")
    if e.get("workstream") not in REAL_MODEL_WORKSTREAMS:
        raise PolicyDenied(f"reservation {run!r} belongs to workstream {e.get('workstream')!r}, not a real-model "
                           f"trial workstream {list(REAL_MODEL_WORKSTREAMS)}")
    if REAL_MODEL_WORKFLOW not in str(e.get("purpose") or ""):
        raise PolicyDenied(f"reservation {run!r} is not for the real-model trial ({REAL_MODEL_WORKFLOW})")
    reserved = e.get("reserved_usd")
    if isinstance(reserved, bool) or not isinstance(reserved, (int, float)) or budget_usd > reserved + 1e-9:
        raise PolicyDenied(f"run budget {budget_usd} exceeds the reservation {reserved!r} of {run!r}")
    if run.endswith(RESUME_SUFFIX):
        base_id = run[: -len(RESUME_SUFFIX)]
        base = [b for b in entries if b.get("run") == base_id]
        if len(base) != 1:
            raise PolicyDenied(f"resume reservation {run!r}: its base {base_id!r} is "
                               f"{'unknown' if not base else 'duplicated'}")
        b = base[0]
        spent, b_reserved = b.get("usd"), b.get("reserved_usd")
        if spent is None:
            raise PolicyDenied(f"resume reservation {run!r}: its base {base_id!r} is still open")
        if not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (spent, b_reserved)):
            raise PolicyDenied(f"resume reservation {run!r}: its base {base_id!r} has no numeric spend/reservation")
        if spent + budget_usd > min(b_reserved, RESUME_CAP_USD) + 1e-9:
            raise PolicyDenied(f"resume reservation {run!r}: base spend {spent} + budget {budget_usd} exceeds "
                               f"min({b_reserved}, {RESUME_CAP_USD})")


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
    # CP20-06: the ledger file re-read for a paid route (default: the repository's governance/budget/model-spend.json)
    ledger_path: Path | None = None

    def __post_init__(self):
        if self.run_budget is not None and not (isinstance(self.run_id, str) and self.run_id.startswith("run_")):
            raise ValidationError("a run budget needs the run id it reserves for")
        self._calls = 0
        self.route = choose_route(self.routes, self.requirements)
        aggregate_cover(self.ledger, self.run, self.route.gateway.budget_usd)
        self.gateway = ModelGateway(self.route.gateway, transport=self.transports.get(self.route.name))
        self.redactions = 0

    def paid(self) -> bool:
        """The route forwards to its real upstream (no injected transport): every call may spend."""
        return self.transports.get(self.route.name) is None

    def _reservation_current(self) -> None:
        """CP20-06, before EVERY paid call: the ledger file as it is now (never only the mapping the caller passed)
        still holds this run's exact real-model reservation, open (`reservation_cover`). A reservation closed or
        changed mid-run stops the next call."""
        path = self.ledger_path or LEDGER_FILE
        try:
            current = load_ledger(path)
        except (OSError, ValueError) as e:
            raise PolicyDenied(f"the model-spend ledger {path} cannot be read: {e!r} (fail closed)") from e
        reservation_cover(current, self.run, self.route.gateway.budget_usd)

    def handle(self, path: str, headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes]:
        if self.paid():
            self._reservation_current()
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
            return self.gateway.handle(path, headers, clean)
        return self._budgeted(path, headers, clean)

    def _budgeted(self, path: str, headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes]:
        from asmh.core.api import BudgetExhausted
        from asmh.security.gateway import OVERHEAD_TOKENS, check_request, worst_case_usd
        cfg = self.route.gateway
        try:
            model, max_tokens = check_request(cfg, path, body)
        except (PolicyDenied, ValidationError):
            return self.gateway.handle(path, headers, body)        # refused by the gateway itself: nothing to reserve
        maximum = {"tokens": len(body) + OVERHEAD_TOKENS + max_tokens,
                   "cost_usd": worst_case_usd(body, max_tokens, cfg.prices[model]),
                   "wall_seconds": self.max_wall_seconds}
        self._calls += 1
        key = f"model:{self.run_id}:{self._calls}:{hashlib.sha256(body).hexdigest()[:16]}"
        try:
            rid = self.run_budget.reserve_or_suspend(self.run_id, maximum, purpose="model", idempotency_key=key)
        except BudgetExhausted as e:
            return 429, "application/json", json.dumps({"error": {"type": "budget_exhausted",
                                                                  "message": str(e)}}).encode()
        n_before, t0 = len(self.gateway.records), time.monotonic()
        try:
            out = self.gateway.handle(path, headers, body)
        except BaseException:
            self.run_budget.ledger.settle(rid, maximum)            # outcome unknown: book the whole maximum
            raise
        recs = self.gateway.records[n_before:]
        rec = recs[-1] if recs else None
        if rec is None or rec.status in (403, 429) and rec.charged_usd == 0:
            self.run_budget.ledger.release(rid)                    # never forwarded
            return out
        if rec.usage_reported:
            tokens = rec.input_tokens + rec.output_tokens + rec.cache_creation_input_tokens + \
                rec.cache_read_input_tokens
        else:
            tokens = maximum["tokens"]
        self.run_budget.ledger.settle(rid, {"tokens": tokens, "cost_usd": rec.charged_usd,
                                            "wall_seconds": time.monotonic() - t0})
        return out
