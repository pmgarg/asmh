"""V-VA-04: the paid tools without a plane of their own start only under the owner's signatures of the protocol and of the data they send,
both for exactly their reservation (tests/dev/owner_paid_tool.py). Synthetic owner keys; nothing is spent."""
from __future__ import annotations

import importlib.util
import json
import re

import pytest

from tests.dev import owner_paid_tool as T
from tests.dev.owner_policy import ROOT
from tests.dev.owner_protocol import OwnerProtocolRefused
from tests.dev.owner_signing import owner_key
from tests.dev.test_owner_protocol import CLI, RUN, candidate, paid, protocol_record, register  # noqa: F401 (candidate: autouse)


def tool(name):
    spec = importlib.util.spec_from_file_location(f"{name}_owner_paid", ROOT / "tools" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def admission(tmp_path, name="pi_smoke", run=RUN, change=None) -> bytes:
    """What the owner's command makes of the packet."""
    packet, out = tmp_path / "packet.json", tmp_path / "signed.json"
    out.unlink(missing_ok=True)
    assert T.main(["--tool", name, "--reservation", run, "--out", str(packet)]) == 0
    assert CLI.main(["data-admission", "--packet", str(packet), "--credential-file", str(owner_key()[2]), "--out", str(out)],
                    confirm=lambda text: re.search(r"Type exactly: (.+)\n", text)[1]) == 0
    doc = json.loads(out.read_text())
    if change:
        change(doc)
    return json.dumps(doc).encode()


def ask(name="pi_smoke", run=RUN, **kw):
    signed = paid(usd=1.0, program="pi_smoke")
    given = {"protocol": json.dumps(protocol_record(scope=(signed,))).encode(), "register": register(), "budget_usd": 0.5, "model": signed.model, **kw}
    return T.require_owner(name, run, **given)


def test_both_signatures_for_this_run_let_it_start(tmp_path):
    got = ask(admission=admission(tmp_path))
    assert [e["reservation"] for e in got["protocol_review"]["scope"]] == [RUN] and got["data_admission"]["dataset"]["digest"] == T.data_digest("pi_smoke")


@pytest.mark.parametrize("what", ["other tool", "other run", "changed", "unsigned", "no json", "protocol for another run", "no protocol"])
def test_anything_else_is_refused(tmp_path, what):
    kw = {"admission": admission(tmp_path, *{"other tool": ("bench_env",), "other run": ("pi_smoke", "reservation:other")}.get(what, ()),
                                 change={"changed": lambda d: d["body"]["dataset"].update(description="more"),
                                         "unsigned": lambda d: d.update(signature="")}.get(what))}
    if what == "no json":
        kw["admission"] = b"{"
    if "protocol" in what:
        kw["protocol"] = json.dumps(protocol_record(scope=("reservation:other",))).encode() if "another" in what else b"null"
    with pytest.raises(OwnerProtocolRefused):
        ask(**kw)


def test_a_file_that_changed_since_is_not_what_the_owner_admitted(tmp_path, monkeypatch):
    signed = admission(tmp_path)
    monkeypatch.setitem(T.DATA, "pi_smoke", (T.DATA["pi_smoke"][0], T.DATA["pi_smoke"][1] + ("tools/bench_env.py",)))
    with pytest.raises(OwnerProtocolRefused, match="another dataset"):
        ask(admission=signed)


def test_without_records_on_the_protected_ref_nothing_starts(tmp_path):
    with pytest.raises(OwnerProtocolRefused):
        T.require_owner("pi_smoke", "reservation:never-made", budget_usd=0.5, model="m")


def test_each_dispatched_tool_asks_before_it_reads_the_provider_key(tmp_path, monkeypatch, capsys, replay_gate_stand_in):
    """The reservation, the identity and the replay gate hold (stand-ins, conftest.replay_gate_stand_in); the owner signed nothing."""
    ledger = tmp_path / "gov" / "model-spend.json"
    ledger.parent.mkdir()
    ledger.write_text(json.dumps({"cap_usd": 60.0, "cap_decision": "owner card (test)", "entries": [
        {"run": "r:bench", "purpose": "CR-0006 pipeline baseline (workflow kvm-bench-env.yml)", "workstream": "A", "reserved_usd": 4.0, "usd": None}]}))
    monkeypatch.setenv("ASMH_MODEL_LEDGER", str(ledger))
    monkeypatch.setenv("ASMH_LEDGER_RUN", "r:bench")
    monkeypatch.setattr("asmh.evals.execution_identity.require_trusted", lambda root: ({"commit": "c"}, {}))
    monkeypatch.setattr("asmh.evals.execution_identity.isolate_bytecode", lambda: None)
    key = tmp_path / "no-key"
    assert tool("pi_smoke").main(["--budget-usd", "0.05", "--key-file", str(key), "--ledger-file", str(ledger), "--ledger-run", "r:bench"]) == 2
    assert "no owner-signed review for r:bench" in capsys.readouterr().err
    be, pb = tool("bench_env"), tool("pipeline_baseline")
    with pytest.raises(SystemExit, match="no owner-signed review for r:bench"):
        be.trial(tmp_path / "a", tmp_path / "r", tmp_path / "o", 1, 1.0, str(key))
    for cmd in ("calibrate", "run"):
        with pytest.raises(SystemExit, match="no owner-signed review for r:bench"):
            pb.main([cmd, "--tasks", "rate-limiter", "--model", "m", "--budget-usd", "1", "--price", "0.5", "2.5", "--artefacts", "/x", "--rootfs", "/x",
                     "--out", str(tmp_path / "o2")])
    with pytest.raises(SystemExit, match="no owner-signed review for r:bench"):
        pb.VmExecutor(tmp_path, tmp_path, tmp_path / "o3", "m", pb.Price(1.0, 5.0), "anthropic", tmp_path, reservation="r:bench", ledger_path=ledger)
    assert not any((tmp_path / o).exists() for o in ("o", "o2", "o3"))
