"""The way to the provider for the paid tools of phase 2 that open no trial: the design evaluation, the exploration with a model and level 1
research. The same rules as for a trial (kvm_real_model_trial._real_model): one budgeted, routed gateway on the owner's reservation in the
authoritative ledger; the provider's key is read by this process only where no broker service is set up. Where one is, this account has no key
(NFR-SE-03): the calls go through the broker, which keeps books of its own; books that do not agree fail the run."""
from __future__ import annotations

import json
import os
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any


def provider_key() -> Path | None:
    """The provider's key file of this account; None where the broker service has the key."""
    from tests.dev.protected_composition import zones_deployed
    if zones_deployed():
        return None
    key = Path(os.environ.get("ASMH_MODEL_KEY_FILE", Path.home() / ".config/asmh/anthropic-api-key"))
    assert key.is_file(), "the model key lives only on the self-hosted runner"
    return key


def key_places(key: Path | None) -> tuple[str, ...]:
    """The folders no agent session may see: this account's key, or what the signer and broker services keep."""
    if key is not None:
        return (str(key.parent),)
    from asmh.security import zones
    doc = zones.deployment(zones.DEPLOYMENT)
    return tuple(sorted({str(Path(doc["broker"]["key_file"]).parent), doc["broker"]["state"], doc["signer"]["state"]}))


def gateway(reservation: str, budget_usd: float, *, ledger: Path, classes: frozenset[str], key: Path | None, transport: Any = None):
    from asmh.security.api import RESERVATION_TRIAL
    from asmh.security.gateway import GatewayConfig
    from asmh.security.model_routes import ModelRoute, RoutedGateway, RunRequirements
    from tests.dev.kvm_real_model_trial import model_prices
    config = GatewayConfig("api.anthropic.com", model_prices(), budget_usd, lambda: key.read_text().strip() if key else "")
    return RoutedGateway(reservation, RunRequirements(classes), (ModelRoute("anthropic", config, classes, "US", True, 30),), {},
                         {} if transport is None else {"anthropic": transport}, ledger_path=ledger, reservation_purpose=RESERVATION_TRIAL)


class LaterBroker:
    """The broker's connection, whose session opens with the first call: the service grants one session at a time, and the paired baseline's
    gateway is made (and checked) while the full run still holds its own. Asked at once, at USD 0: would the service take this budget and these
    prices, with this checkout's code, under the owner's signed `protocol` (tests/dev/owner_protocol.OwnerProtocol)? A session that cannot be had later sends nothing.
    `before`: (reservation, budget) of the trial that spends first, whose rest has to be left beside this one's."""

    def __init__(self, reservation: str, budget_usd: float, protocol: Any, before: tuple[str, float] | None = None):
        from asmh.security import zones
        from asmh.security.broker_zone import open_broker
        from tests.dev.kvm_real_model_trial import ROOT, base_reservation, model_prices, trial_project
        self.ask = {"reservation": base_reservation(reservation), "project": trial_project(reservation, None), "budget_usd": budget_usd, "prices": model_prices(),
                    "protocol_review": getattr(protocol, "record", None)}
        self.broker, self._lock = None, threading.Lock()
        open_broker(zones.deployment(zones.DEPLOYMENT), checkout=ROOT, look=True, **self.ask,
                    beside=before and {"reservation": base_reservation(before[0]), "budget_usd": before[1]}).close()

    def __call__(self, path: str, headers: Mapping[str, str], body: bytes) -> tuple[int, str, bytes]:
        from asmh.core.api import AsmhError
        from asmh.security.gateway import NotSent
        from tests.dev.protected_composition import Broker
        with self._lock:
            if self.broker is None:
                try:
                    self.broker = Broker(**self.ask)
                except AsmhError as e:
                    raise NotSent(f"no session with the broker service: {e}") from e
        return self.broker.transport(path, headers, body)

    @property
    def transport(self) -> "LaterBroker":
        return self

    def report(self, booked: Mapping[str, Any]) -> dict[str, Any] | None:
        """The broker's own count beside the caller's (`booked`: calls, upper_usd, uncertain_usd); None when nothing was sent through it."""
        return self.broker and self.broker.report(booked)

    def close(self) -> None:
        if self.broker is not None:
            self.broker.close()


@contextmanager
def paid_gateway(protocol: Any, *, classes: frozenset[str] = frozenset({"SOURCE_CODE"})) -> Iterator[Any]:
    """`protocol`: the owner's signed one (tests/dev/owner_protocol.OwnerProtocol): its run's reservation and budget are the gateway's."""
    from asmh.security.gateway import TRANSPORT_ERROR
    ledger, key, (reservation, budget_usd) = Path(os.environ["ASMH_MODEL_LEDGER"]), provider_key(), (protocol.run.reservation, protocol.run.budget_usd)
    later = LaterBroker(reservation, budget_usd, protocol) if key is None else None
    g = gateway(reservation, budget_usd, ledger=ledger, classes=classes, key=key, transport=later)
    try:
        yield g
        books = later and later.report({"calls": len(g.records), "upper_usd": sum(r.charged_usd for r in g.records),
                                        "uncertain_usd": sum(r.charged_usd for r in g.records if r.usage_status == TRANSPORT_ERROR)})
        if books:
            print("BROKER " + json.dumps(books, sort_keys=True), flush=True)
            assert books["agrees"], f"the broker's books and the gateway's do not agree: {books}"
    finally:
        if later:
            later.close()
