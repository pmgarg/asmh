"""EV2-07 with EV2-01: every paid phase 2 driver agrees with the independent QA of CP33-IR04. A stand-in driver refuses a reservation with a
recorded suite, a run nobody could sign for is refused before it spends, one failed read of the signer register ends nothing, and a
stand-in run says that nobody can sign a QA PASS for it."""
from __future__ import annotations

import importlib
import json
import subprocess
from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, Unavailable
from asmh.evals import qa_review as Q
from asmh.evals.conductor import UNREADABLE_NEED, Conductor
from tests.dev import acceptance_run as A
from tests.dev import test_cp33_independent_qa as T
from tests.dev.test_cp33_acceptance_run import RUN, listed, owner, registered  # noqa: F401 (fixture)

STAND_IN = {"kvm_real_model_trial": 7, "kvm_real_attended_trial": 7, "kvm_rm_research_slice": 4, "kvm_rm_slice2_t2": 4,
            "kvm_rm_attended_research_slice": 4, "kvm_rm_attended_slice2_t2": 4}
QA_PERSON = {"kvm_real_e07_trial", "kvm_real_e07_body", "kvm_real_e07_rehearsal", "kvm_real_protected_e05", "kvm_real_attended_e07_trial",
             "kvm_real_attended_e07_body"}
NO_PRODUCT = {"kvm_rm_design_eval"}                       # grades designs: no manifest, no product


def test_every_driver_the_paid_workflow_accepts_is_classified():
    names = {f.stem for pat in ("kvm_real_*.py", "kvm_rm_*.py") for f in (A.ROOT / "tests/dev").glob(pat)}
    assert names == set(STAND_IN) | QA_PERSON | NO_PRODUCT


@pytest.mark.parametrize("name", STAND_IN)
def test_a_stand_in_driver_refuses_a_reservation_with_a_recorded_suite(name, monkeypatch, tmp_path, owner):  # noqa: F811
    from tests.dev import kvm_real_model_trial as K
    m = importlib.import_module(f"tests.dev.{name}")
    monkeypatch.setenv("ASMH_LEDGER_RUN", RUN + "-resume-1")
    monkeypatch.setenv("ASMH_MODEL_BUDGET_USD", "1")
    monkeypatch.setenv("ASMH_MODEL_KEY_FILE", str(tmp_path / "no-key"))
    monkeypatch.setattr("asmh.evals.replay_gate.require_gate_pass", lambda **k: None)
    monkeypatch.setattr(K, "drive_trial", lambda *a, **k: pytest.fail("the trial opened"))
    (test,) = [v for k, v in vars(m).items() if k.startswith("test_")]
    args = [None] * (STAND_IN[name])
    args[{"kvm_real_model_trial": 6, "kvm_real_attended_trial": 6}.get(name, 2)] = monkeypatch
    monkeypatch.setattr(A, "protected_file", lambda path: listed(owner[1]))
    with pytest.raises(A.AcceptanceRefused, match="kvm_real_e07_trial"):
        test(*args)
    monkeypatch.setattr(A, "protected_file", lambda path: listed({**owner[1], "reservations": ["reservation:other"]}))
    with pytest.raises(AssertionError, match="the model key lives only"):       # the next check of the same driver
        test(*args)


def test_a_run_nobody_could_sign_for_is_refused_before_it_spends(owner):  # noqa: F811
    assert A.acceptance_for(RUN, suites=listed(owner[1]), signers=registered())["loaded"]["task"]
    for signers in (registered(status="REVOKED"), registered(use="DEVELOPMENT"), lambda: None):
        with pytest.raises(A.AcceptanceRefused, match="no ACTIVE QUALIFIED QA key"):
            A.acceptance_for(RUN, suites=listed(owner[1]), signers=signers)
    with pytest.raises(A.AcceptanceRefused, match="could not be fetched"):          # the first read is never a guess
        A.SignerRegister(read=lambda: (_ for _ in ()).throw(A.AcceptanceRefused("the protected governance ref could not be fetched")))


class Net:
    """The protected ref as the runner reads it: its answer can fail, and time moves by hand."""

    def __init__(self, status="ACTIVE"):
        self.now, self.up, self.reads, self.status = 0.0, True, 0, status
        self.register = A.SignerRegister(self.read, clock=lambda: self.now)

    def read(self):
        self.reads += 1
        if not self.up:
            raise A.AcceptanceRefused("the protected governance ref could not be fetched")
        return json.dumps({"entries": T.register(self.status).entries}).encode()

    def ask(self, at):
        self.now = at
        try:
            return self.register()
        finally:
            if self.register._reader is not None:
                self.register._reader.join(10)


def test_a_failed_read_ends_nothing_an_old_register_accepts_no_key_and_a_revocation_counts():
    n = Net()
    assert n.ask(30.0).entries and n.reads == 1                       # not one fetch per round
    n.up = False
    assert n.ask(100.0).entries and n.reads == 2                      # the fault: the last read still counts
    with pytest.raises(Unavailable, match="last read 700 s ago .*could not be fetched"):
        n.ask(700.0)
    n.up, n.status = True, "REVOKED"
    with pytest.raises(Unavailable):
        n.ask(701.0)                                                  # this ask starts the read that works again
    assert n.ask(702.0).entries[0]["status"] == "REVOKED"


def test_a_hanging_fetch_is_a_failed_read(monkeypatch):
    seen = {}

    def run(argv, **kw):
        seen.update(kw)
        raise subprocess.TimeoutExpired(argv, kw["timeout"])
    monkeypatch.setattr(A.subprocess, "run", run)
    with pytest.raises(A.AcceptanceRefused, match="could not be fetched"):
        A.protected_file(A.SUITES_PATH)
    assert seen["timeout"] == A.FETCH_TIMEOUT_S


def test_a_run_waits_while_the_register_cannot_be_read_and_the_signed_answer_stays(tmp_path):
    loaded = Q.load_suite(T.write_zip(tmp_path / "suite.zip"))
    w = T.World(loaded, tmp_path)
    w.ch.step(w.pv, w.prj)
    signed = w.signed()
    n = Net()
    w.pv.qa_signers = w.ch.signers = lambda: n.ask(n.now)
    n.now, n.up = 700.0, False
    c = Conductor(w.p.cp, w.prj, human=SimpleNamespace(decide=lambda a: None), max_rounds=6, wait=lambda s: None,
                  workers={"qa manifest": lambda pid: w.ch.step(w.pv, pid)}, human_dependencies={"qa manifest": lambda pid: w.ch.needs(w.pv, pid)})
    rec = c.run()                                                     # was: the conductor raised and the run ended CRASHED
    assert rec.outcome == "ROUND_LIMIT" and rec.rounds == 6           # it went on (no launcher here: a run stays requested)
    assert "QA_SIGNERS_UNAVAILABLE" in {d.get("kind") for d in c.pending_human()}
    n.up = True
    n.register.refresh()
    assert any("registered, signed by" in s for s in w.deliver(signed))
    assert w.ch.needs(w.pv, w.prj) == []


def test_an_answer_is_not_refused_because_the_network_was_down(tmp_path, monkeypatch):
    loaded = Q.load_suite(T.write_zip(tmp_path / "suite.zip"))
    w = T.World(loaded, tmp_path)
    w.ch.step(w.pv, w.prj)
    signed = w.signed()
    real = w.pv.register_signed
    monkeypatch.setattr(w.pv, "register_signed", lambda *a, **k: (_ for _ in ()).throw(Unavailable("the register is old")))
    assert w.deliver(signed) == ["the signed QA manifest waits: the register is old"]
    assert (w.ch.folder(w.prj) / Q.DECISION_FILE).exists() and not (w.ch.folder(w.prj) / Q.REFUSAL_FILE).exists()
    monkeypatch.setattr(w.pv, "register_signed", real)
    assert any("registered, signed by" in s for s in w.ch.step(w.pv, w.prj))


def test_a_need_that_cannot_be_read_is_a_wait_and_not_the_end_of_the_run():
    from tests.dev import test_integration_flow as IF
    p, *_ = IF._manifest_world(InMemoryStateStore(), given="none")

    def unreadable(pid):
        raise Unavailable("the store of the need is away")
    c = Conductor(p.cp, p.prj, human=SimpleNamespace(decide=lambda a: None), human_dependencies={"x": unreadable})
    assert [d for d in c.pending_human() if d.get("dependency") == "x"] == [
        {"dependency": "x", "kind": UNREADABLE_NEED, "action": "could not be read: Unavailable: the store of the need is away"}]


def test_the_attended_e07_is_e07_under_the_attended_limits(monkeypatch):
    monkeypatch.setenv(A.PRIVATE_ENV, "1")
    from tests.dev import kvm_real_attended_e07_body as B
    from tests.dev import kvm_real_attended_trial as AT
    from tests.dev import kvm_real_model_trial as K
    monkeypatch.setenv("ASMH_LEDGER_RUN", RUN)
    acceptance, used = {"name": "s"}, []
    monkeypatch.setattr(B.E07, "acceptance_for", lambda run: acceptance if run == RUN else pytest.fail(run))
    monkeypatch.setattr(B.E07, "e05_gate", lambda rep: "ok")
    monkeypatch.setattr(K, "_drive", lambda *a, **k: used.append((k, K.CONDUCTOR_OPTS)))
    with monkeypatch.context() as one:
        B.test_one_protected_real_model_trial_that_waits(*[None] * 6, one)
    assert used == [({"acceptance": acceptance}, AT.CONDUCTOR_OPTS)]
    body, outer = ((A.ROOT / f"tests/dev/kvm_real_attended_e07_{x}.py").read_text() for x in ("body", "trial"))
    assert body.index("require_private()\n") < body.index("import kvm_real_model_trial")
    assert "publish_report" not in outer and "kvm_real_model_trial" not in outer      # the launcher must not take the trial's lock
