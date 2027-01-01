"""The paid tools of phase 2 reach the provider also where only the broker service has its key (tests/dev/paid_gateway.py; NFR-SE-03): real
signer and broker services of the test's own user, a stand-in for the provider behind them, a ledger with the runs' reservations. USD 0."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import AsmhError, PolicyDenied
from asmh.security.gateway import Price
from tests.dev import kvm_real_model_trial as K
from tests.dev import paid_gateway as PG
from tests.dev import protected_composition as PC
from tests.dev import zone_services as Z
from tests.dev.owner_protocol import PaidRun
from tests.dev.provider_shapes import message_json
from tests.dev.test_ir_protected_composition import services  # noqa: F401

# past the replay gate, whose own tests are test_cp25_paid_composition_gate.py and test_cp24_replay_authority.py
pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")
USAGE = {"input_tokens": 1000, "output_tokens": 100, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
COST = round(1000 * Z.PRICE["input_per_mtok"] / 1e6 + 100 * Z.PRICE["output_per_mtok"] / 1e6, 6)


class Provider:
    def __init__(self):
        self.keys = []

    def __call__(self, path, headers, body):
        self.keys.append({k.lower(): v for k, v in headers.items()}.get("x-api-key"))
        return 200, "application/json", message_json(body, USAGE)


def ask(g) -> int:
    body = json.dumps({"model": Z.MODEL, "max_tokens": 200, "messages": [{"role": "user", "content": "hello"}]}).encode()
    return g.handle("/v1/messages", {"content-type": "application/json"}, body)[0]


def signed(run: str, usd: float = 1.0) -> SimpleNamespace:
    """The owner's protocol for this run, as tests/dev/owner_protocol.owner_signed_protocol gives it to a paid program."""
    return SimpleNamespace(run=PaidRun(run, usd, "tests/dev/x.py", Z.MODEL), record=Z.signed_for(run))


def booked(usd: float, calls: int = 1) -> dict:
    return {"calls": calls, "upper_usd": usd, "uncertain_usd": 0.0}


@pytest.fixture
def world(tmp_path, monkeypatch, services):  # noqa: F811
    ledger = tmp_path / "ledger.json"
    ledger.write_text(json.dumps({"format": "asmh-model-spend/1", "cap_usd": 20.0, "cap_decision": "synthetic test ledger", "committed_usd": 10.0,
                                  "entries": [{"run": run, "workstream": "A", "status": "OPEN", "reserved_usd": 5.0, "usd": None, "purpose": purpose}
                                              for run, purpose in (("res-x", "real-model-trial.yml development run"),
                                                                   ("res-y", "real-model-trial.yml development run"))]}))
    monkeypatch.setenv("ASMH_MODEL_LEDGER", str(ledger))
    monkeypatch.setenv("ASMH_MODEL_KEY_FILE", str(tmp_path / "no-key-here"))
    monkeypatch.setattr(K, "MODEL_ID", Z.MODEL)
    monkeypatch.setattr(K, "model_prices", lambda: {Z.MODEL: Price(**Z.PRICE)})
    monkeypatch.setattr(K, "documented_profile", lambda *a: {})
    provider = Provider()
    broker = Z.start_broker(services.path, provider)
    yield SimpleNamespace(provider=provider, broker=broker, services=services)
    broker.close()


def test_a_paid_tool_without_a_key_of_its_own_goes_through_the_broker(world, capsys):
    with PG.paid_gateway(signed("res-x")) as g:
        assert ask(g) == 200
        assert round(sum(r.charged_usd for r in g.records), 6) == COST
    assert world.provider.keys == ["test-provider-key-0123456789"]                         # the broker put it in; this process never had one
    assert '"agrees": true' in capsys.readouterr().out
    PC.Broker(reservation="res-y", project=K.trial_project("res-y", None), budget_usd=1.0, prices=K.model_prices(), protocol_review=Z.signed_for("res-y")).close()        # the session was given back


def test_books_that_do_not_agree_fail_the_run(world):
    with pytest.raises(AssertionError, match="do not agree"), PG.paid_gateway(signed("res-x")) as g:
        assert ask(g) == 200
        g.records.clear()


def test_where_no_broker_is_set_up_the_key_file_is_asked_for_first(world, monkeypatch, tmp_path):
    monkeypatch.setattr(PC, "zones_deployed", lambda: False)
    with pytest.raises(AssertionError, match="key lives only"), PG.paid_gateway(signed("res-x")):
        pytest.fail("opened without a key")
    (tmp_path / "no-key-here").write_text("k")
    assert PG.provider_key() == tmp_path / "no-key-here" and PG.key_places(PG.provider_key()) == (str(tmp_path),)


@pytest.mark.parametrize("budget, prices, why", [(6.0, Z.PRICE, "above the owner's limit"), (1.0, {**Z.PRICE, "input_per_mtok": 1.0}, "another price")])
def test_what_the_broker_would_refuse_is_refused_before_anything_runs(world, monkeypatch, budget, prices, why):
    monkeypatch.setattr(K, "model_prices", lambda: {Z.MODEL: Price(**prices)})
    with pytest.raises(PolicyDenied, match=why), PG.paid_gateway(signed("res-x", budget)):
        pytest.fail("opened")
    assert world.provider.keys == []


def test_the_paired_baseline_waits_for_the_full_runs_session(world):
    """The service grants one session at a time: the baseline's controls are made while the full run has it, its calls come after."""
    full = K._real_model(1.0, "res-x", None, [], protocol=signed("res-x"))
    base = K._real_model(1.0, "res-y", None, [], protocol=signed("res-y"), later=True)                      # refused before, "another session calls the provider now"
    g = PG.gateway("res-y", 1.0, ledger=base["ledger_path"], classes=frozenset({"SOURCE_CODE"}), key=None,
                   transport=base["transports"]["anthropic"])
    assert ask(g) != 200 and world.provider.keys == [] and g.records[-1].charged_usd == 0.0 and base["broker"].report(booked(0.0, 0)) is None
    full["broker"].close()
    for _ in range(50):                                                                    # the service sees the end a moment later
        if ask(g) == 200:
            break
    assert len(world.provider.keys) == 1 and base["broker"].report(booked(COST))["agrees"]
    base["broker"].close()


def test_the_paired_baselines_own_controls_have_the_brokers_route(world, tmp_path):
    from tests.dev import kvm_rm_research_slice as KS
    c = KS.baseline_controls(ledger_run="res-x-resume-1", key=PG.provider_key(), image="i", protocol=signed("res-x-baseline"), runtime=lambda _rec: SimpleNamespace())(
        tmp_path / "b", SimpleNamespace(engine=None), 1.0)
    assert c["ledger_run"] == "res-x-baseline" and isinstance(c["transports"][c["routes"][0].name], PG.LaterBroker)
    assert c["routes"][0].gateway.secret() == "" and c["secret_paths"] == PG.key_places(None)


def test_the_room_of_both_arms_is_asked_for_before_the_first_one_spends(world, tmp_path):
    """V-QBC-04: with a total for one and a half arms the full arm spent, and the baseline's session was refused at its first call."""
    from tests.dev import kvm_rm_research_slice as KS

    def controls(run):
        return KS.baseline_controls(ledger_run=run, key=None, image="i", protocol=signed("res-x-baseline"), runtime=lambda _rec: SimpleNamespace())(
            tmp_path / run, SimpleNamespace(engine=None), 1.0)
    book = world.broker.book
    book.total = 1.5
    for run in ("res-x", "res-x-resume-1"):
        with pytest.raises(PolicyDenied, match="after what res-x may still spend, and res-x-baseline may still spend USD 1.0000"):
            controls(run)
    assert controls("res-x-baseline") and not book._rows and world.provider.keys == []            # alone: the full arm has ended
    book.total = 2.0
    book.open("res-x", 1.0)
    book.settle("res-x", book.reserve("res-x", 0.75, "s"), 0.75)                                  # resumed: only its rest is asked for
    assert controls("res-x-resume-2")


def test_the_folders_no_session_may_see_are_the_services_own(world):
    places = PG.key_places(PG.provider_key())
    root = Path(world.services.path).parent
    assert places == (str(root / "b"), str(root / "s"))


def test_the_baseline_keeps_what_the_broker_counted_and_a_difference_is_named():
    from tests.dev import research_slice as S
    assert S.broker_problems({"result": "PASS"}) == [] and S.broker_problems({"broker": None}) == [] and S.broker_problems({"broker": {"agrees": True}}) == []
    assert "do not agree" in S.broker_problems({"broker": {"agrees": False, "error": "gone"}})[0]


def test_no_paid_tool_of_phase_2_reads_the_key_file_itself():
    for name in ("design_eval_model", "kvm_explorer_model_run", "research_level1_run", "kvm_rm_research_slice", "kvm_rm_slice2_t2"):
        text = (Path(__file__).parent / f"{name}.py").read_text("utf-8")
        assert "ASMH_MODEL_KEY_FILE\"" not in text and "ModelGateway(" not in text and ("paid_gateway(" in text or "provider_key()" in text), name


def test_an_error_of_the_service_is_an_asmh_error(world):
    world.broker.close()
    with pytest.raises(AsmhError, match="does not run"), PG.paid_gateway(signed("res-x")):
        pytest.fail("opened")
    world.broker.close = lambda: None
