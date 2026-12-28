"""V-VA-04: the paid tools without a plane of their own start only under the owner's signatures of the protocol and of the data they send,
both for exactly their reservation (tests/dev/owner_paid_tool.py). Synthetic owner keys; nothing is spent."""
from __future__ import annotations

import importlib.util
import json
import re
from types import SimpleNamespace as NS

import pytest

from tests.dev import owner_paid_tool as T
from tests.dev.owner_policy import ROOT
from tests.dev.owner_protocol import OwnerProtocolRefused, PaidRun
from tests.dev.owner_signing import owner_key
from tests.dev.test_owner_protocol import CLI, MODEL, RUN, candidate, protocol_record, register  # noqa: F401 (candidate: autouse)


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


def ask(name="pi_smoke", run=RUN, signed=PaidRun(RUN, 1.0, "pi_smoke", MODEL), **kw):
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


@pytest.mark.parametrize("change,ok", [
    ({}, True), ({"tasks": ["md-table-injection", "rate-limiter"]}, True), ({"cmd": "calibrate"}, False), ({"tasks": ["rate-limiter"]}, False), ({"trials": 3}, False),
    ({"upstream": "openrouter"}, False), ({"price": [0.5, 2.6]}, False), ({"long_price": [1.0, 5.0, 100000]}, False), ({"price": [0.5, 2.5000001]}, False),
    ({"continue_run": "run-1"}, False)])
def test_the_owner_signs_what_the_command_line_of_the_baseline_chose(tmp_path, change, ok):
    """V-ZA-04: one signature covered every task list, number of trials and provider."""
    pb = tool("pipeline_baseline")
    a = NS(cmd="run", tasks=["rate-limiter", "md-table-injection"], trials=2, upstream="anthropic", price=[0.5, 2.5], long_price=None)
    signed = PaidRun(RUN, 1.0, "pipeline_baseline", MODEL, pb.owner_settings(a))
    assert str(signed).endswith(",mode=run,tasks=md-table-injection+rate-limiter,trials=2,upstream=anthropic,price=0.5/2.5,continue=none")
    kw = {"signed": signed, "admission": admission(tmp_path, "pipeline_baseline"), "settings": pb.owner_settings(NS(**{**vars(a), **change}))}
    if ok:
        assert ask("pipeline_baseline", **kw)
    else:
        with pytest.raises(OwnerProtocolRefused, match="another execution"):
            ask("pipeline_baseline", **kw)


def test_a_tool_that_does_not_say_what_it_is_about_to_do_is_refused():
    for name, settings in (("pipeline_baseline", None), ("pipeline_baseline", {"mode": "run"}), ("pi_smoke", {"mode": "run"})):
        with pytest.raises(OwnerProtocolRefused, match="of what it is about to do"):
            T.require_owner(name, RUN, budget_usd=0.5, model="m", settings=settings)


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
        pb.VmExecutor(tmp_path, tmp_path, tmp_path / "o3", "m", pb.Price(1.0, 5.0), "anthropic", tmp_path, reservation="r:bench", ledger_path=ledger,
                      signed=dict.fromkeys(T.SETTINGS["pipeline_baseline"], "x"))
    assert not any((tmp_path / o).exists() for o in ("o", "o2", "o3"))


@pytest.mark.parametrize("name", sorted(T.DATA))
def test_every_file_that_can_hold_what_a_tool_sends_is_in_the_digest(tmp_path, name):
    """DEC28-15 (CR-0029): change any one of them and the owner's admission no longer holds."""
    files = T.admitted_files(name)
    for f in files:
        at = tmp_path / f.relative_to(ROOT)
        at.parent.mkdir(parents=True, exist_ok=True)
        at.write_bytes(f.read_bytes())
    before = T.data_digest(name, tmp_path)
    assert before == T.data_digest(name)
    for f in files:
        at = tmp_path / f.relative_to(ROOT)
        at.write_bytes(f.read_bytes() + b"\n#")
        assert T.data_digest(name, tmp_path) != before, f
        at.write_bytes(f.read_bytes())
    assert T.data_digest(name, tmp_path) == before


def test_the_admission_of_the_exploration_covers_every_file_its_products_are_made_from(tmp_path):
    """What is really read while the clean product and each seeded one are prepared, not a list of names."""
    import subprocess
    import sys
    code = f"""
import sys
from pathlib import Path
seen = set()
sys.addaudithook(lambda event, args: seen.add(str(args[0])) if event == "open" and isinstance(args[0], (str, Path)) else None)
from tests.dev import kvm_explorer_model_run as E
E.real_manifest()
for n, variant in enumerate([None, *E.REAL_EXPECT]):
    at = Path({str(tmp_path)!r}) / str(n)
    at.mkdir()
    E.real_snapshot(at, variant)
print("\\n".join(sorted(seen)))
"""
    r = subprocess.run([sys.executable, "-B", "-c", code], cwd=ROOT, capture_output=True, text=True, check=True)
    read = {(ROOT / x).resolve() for x in r.stdout.splitlines()}
    ours = {p for p in read if p.is_file() and p.is_relative_to(ROOT / "tests") and p.suffix != ".pyc"}
    assert any("product_sample" in p.parts for p in ours) and ours <= set(T.admitted_files("kvm_explorer_model_run")), sorted(ours)[:5]
    said = {ROOT / name for name in ("tests/dev/test_explorer_job.py", "tests/dev/test_product_validation.py", "tests/dev/test_product_runtime.py")}
    assert said <= set(T.admitted_files("kvm_explorer_model_run"))                       # the seeded defects and the manifest
    assert ROOT / "tests/dev/phase2_research_world.py" in T.admitted_files("research_level1_run")
