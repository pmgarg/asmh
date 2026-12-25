"""Checkpoint 30 (FR-MR-01; AT-FR-MR-01): the composed routing path refuses an empty or invalid model identity.

The frozen K5 model definition types provider, model id and version as strings only (no minLength), and the CR-0039
overlay makes the model required once a run has started, not meaningful. What keeps an empty, blank, padded,
mistyped, unpinned or unknown identity off an ExecutionRun is the routing path every plane composes (tests/dev/
test_runflow.py RunPlatform: the integration Platform on the production ControlPlane with the runtime path composed,
its `routing` port asmh.router.api.RoutedModels + asmh.adapters.api.routing_gate, as asmh.adapters.trial.PiTrial.bind
composes it with the gateway's served-model list):

* asmh.router.routing.validate_table (run by RoutedModels at composition and by route() on every decision) refuses
  a table entry whose identity is missing, empty, whitespace, padded, not a string, not an entry object, an
  unpinned alias, or whose profile pin is blank; RoutedModels refuses a model the composed gateway does not serve.
  A refused table composes no run path: no run, route or routing record is written.

What the checks trust, and who can write it: the routing table is the composition's configuration (reviewed
commits); RoutedModels, routing_gate and RequestBuilder are production code; the run's state is the plane's
TransitionEngine projection; `adapter.launches` counts real runtime processes the ProcessAdapter started.

Not covered here: a fixed `model=` port (asmh.adapters.trial.PiTrial.bind without routing=, never in an evaluation
trial) is not checked by the router; its identity reaches the run only through the K5 check (strings, required once
started)."""
from __future__ import annotations

import pytest

from asmh.adapters.api import routing_gate
from asmh.core.api import InMemoryStateStore, SqliteStateStore, ValidationError, thaw
from asmh.router.api import RoutedModels
from tests.dev.test_runflow import MODEL, PROFILE, RunPlatform, _workspace, started
from tests.dev.test_integration_flow import Clock
from tests.dev.test_model_routing import PDIG, table, verify

SERVED = {("anthropic", MODEL["model_id"])}

# (case id, the IMPLEMENTATION entry's change): every one an empty or invalid model identity
INVALID = [
    ("empty-provider", lambda e: e.update(provider="")),
    ("empty-model-id", lambda e: e.update(model_id="")),
    ("empty-version", lambda e: e.update(model_version="")),
    ("blank-provider", lambda e: e.update(provider="   ")),
    ("blank-model-id", lambda e: e.update(model_id=" \t")),
    ("blank-version", lambda e: e.update(model_version="\n")),
    ("padded-model-id", lambda e: e.update(model_id=" " + MODEL["model_id"] + " ")),
    ("missing-provider", lambda e: e.pop("provider")),
    ("missing-model-id", lambda e: e.pop("model_id")),
    ("missing-version", lambda e: e.pop("model_version")),
    ("null-model-id", lambda e: e.update(model_id=None)),
    ("int-model-id", lambda e: e.update(model_id=5)),
    ("list-provider", lambda e: e.update(provider=["anthropic"])),
    ("dict-version", lambda e: e.update(model_version={"v": "2026-10-01"})),
    ("unpinned-latest", lambda e: e.update(model_version="latest")),
    ("unpinned-latest-upper", lambda e: e.update(model_version="LATEST")),
    ("unpinned-wildcard", lambda e: e.update(model_version="*")),
    ("blank-profile-ref", lambda e: e.update(model_profile={"ref": "  ", "digest": PDIG})),
    ("profile-not-a-pin", lambda e: e.update(model_profile=PROFILE)),
    # unknown: a well-formed identity the composed gateway does not serve (refused only with its served list)
    ("unknown-model-id", lambda e: e.update(model_id="claude-unknown-9")),
    ("unknown-provider", lambda e: e.update(provider="nobody")),
]
UNKNOWN = {"unknown-model-id", "unknown-provider"}


def _store(tmp_path, kind, clock):
    return InMemoryStateStore(clock=clock.dt) if kind == "memory" else SqliteStateStore(tmp_path / "s.db",
                                                                                         clock=clock.dt)


def _routing(tbl, seen, *, served=True):
    """The plane's routing port as PiTrial.bind composes it: RoutedModels over the table, checked against the
    gateway's served models when `served` (PiTrial's `served` is optional, the dev plane's pinned_routing has none),
    and routing_gate as the start hook (the table is the accepted deployment)."""
    def build(p):
        seen["composed"] = True
        routed = RoutedModels(tbl, data_classes_of=lambda task: ["SOURCE_CODE"],
                              served=(lambda prov, mid: (prov, mid) in SERVED) if served else None)
        return routed, routing_gate(p.eng, routed, accepted=tbl, reports=lambda ref: None, verify_report=verify)
    return build


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
@pytest.mark.parametrize("case,mutate", INVALID, ids=[c for c, _ in INVALID])
def test_a_routing_table_with_an_empty_or_invalid_model_identity_is_refused_and_no_plane_starts_a_run(
        tmp_path, kind, case, mutate):
    """AT-FR-MR-01: composing the plane on a routing table whose IMPLEMENTATION entry carries an empty, blank,
    padded, missing, mistyped or unpinned model identity is refused (ValidationError) by the routing table check
    itself, with no served-model list composed (so a gateway list never masks it); an unknown (well-formed, not
    served) identity is refused by the composed gateway's served list. Either way no run path exists, so no
    ExecutionRun can start on it, and the store holds no run."""
    tbl = table()
    mutate(tbl["entries"]["IMPLEMENTATION"])
    clock, seen = Clock(), {}
    s = _store(tmp_path, kind, clock)
    try:
        unknown = case in UNKNOWN
        why = "does not serve" if unknown else "routing entry IMPLEMENTATION"
        with pytest.raises(ValidationError, match=why):  # AT-FR-MR-01: NEGATIVE empty-or-invalid-model-identity-refused-by-the-composed-routing-table
            RunPlatform(s, clock, _workspace(tmp_path), routing=_routing(tbl, seen, served=unknown))
        assert seen == {"composed": True}             # refused by the routing port, not before it was composed
        with s.read() as u:                           # nothing started: no run, no route, no routing record
            assert [p.entity_type for p in u.projections.list()
                    if p.entity_type in ("execution_run", "record:run_route", "record:model_routing")] == []
    finally:
        s.close()


@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_a_valid_routed_identity_starts_the_run_on_exactly_that_identity(tmp_path, kind):
    """AT-FR-MR-01: the same composition on a valid table starts the build run through the real runtime path; the
    ExecutionRun records the routed provider, model id and version, each a non-empty string."""
    clock, seen = Clock(), {}
    s = _store(tmp_path, kind, clock)
    p = RunPlatform(s, clock, _workspace(tmp_path), routing=_routing(table(), seen))
    try:
        _, run, _ = started(p)
        rec = thaw(p.proj("execution_run", run).data)
        assert rec["model"] == MODEL and all(isinstance(v, str) and v and v == v.strip()
                                             for v in rec["model"].values())  # AT-FR-MR-01: POSITIVE valid-routed-identity-recorded-on-the-started-run
        assert p.adapter.launches == 1
    finally:
        p.close()
        s.close()
