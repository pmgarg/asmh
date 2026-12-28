"""Round 14 of the review. V-WCC-03 (NFR-PR-02, owner choice G): the daily job decides from one answer of the verification controller's service,
and that service agrees before a key of the trial is destroyed. V-WBB-01 (choices A and B; SEC-09): what root starts does not start in the folder
the owner stands in.

What the checks rest on: the service's answer and refusal, the KMS file; for the setup, that a program's folder is given by the script. Synthetic data."""
from __future__ import annotations

import ast
import contextlib
import importlib.util
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, Unavailable
from asmh.evals import standing_maintenance as SM
from tests.dev.test_at_production_root import lifecycle_signer  # noqa: F401
from tests.dev.test_controller_retention import _events, svc, trial  # noqa: F401
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401
from tests.dev.test_evidence import signer  # noqa: F401
from tests.dev.test_retention_of_waiting_trials import inventory, opened  # noqa: F401

ROOT = Path(__file__).resolve().parents[2]
KEEPS = 730


def _own(t, opened):  # noqa: F811
    """The trial's own copy of a protected test, on the day the service's were written."""
    dp = opened(t).data_protection
    dp.cipher.today = t.at.timestamp
    dp.artifact_store(t.trial).put(b"own copy", data_class="TEST_DATA")
    return _here(t, opened)


def _here(t, opened):  # noqa: F811
    return [s for s in opened(t).data_protection.kms.scopes(t.trial) if s.startswith("TEST_DATA/")]


def _through(svc, *, down=(), refuses=None, dies=None):  # noqa: F811
    """The service, but its questions with a number in `down` are not answered; `refuses`, `dies`: how it ends no scope."""
    asked: list[str] = []

    def controller(project):
        real = svc.look(project)

        def holdings():
            asked.append("holdings")
            if asked.count("holdings") in down:
                raise Unavailable("no connection")
            return real.holdings()

        def end_scope(scope, days, *, ask=False):
            asked.append(f"{'may ' if ask else ''}end {scope.split('/')[0]}")
            if refuses is not None and (ask or refuses == "late"):
                raise PolicyDenied("the retention period is not over by the clock of the service")
            if dies is not None and not ask:
                raise Unavailable("the connection broke")
            return real.end_scope(scope, days, ask=ask)
        return SimpleNamespace(project=project, holdings=holdings, end_scope=end_scope, record_end=real.record_end, legal_hold=real.legal_hold,
                               deletion_records=real.deletion_records)
    return controller, asked


# ------------------------------------------------------------------------------------------------ V-WCC-03
@pytest.mark.parametrize("down", [{n} for n in range(1, 9)] + [set(range(2, 99))])
def test_an_unanswered_question_ends_nothing_before_its_period(trial, svc, opened, down):  # noqa: F811
    """The owner's file says 730 days. One lost answer made it 365, and on day 370 the trial's own key was gone."""
    t = trial
    svc.now.retention_days = {"TEST_DATA": KEEPS}
    mine = _own(t, opened)
    controller, asked = _through(svc, down=down)
    said = t.on(370, controller)
    assert mine and _here(t, opened) == mine and t.there() == {"TEST_DATA", "EVIDENCE_AUDIT"}, said
    states = {s.split("/")[0]: r["status"] for (p, s), r in opened(t).data_protection.expiry.records().items() if p == t.trial}
    assert states == {"PROMPT_TRACE": "DONE"} and "kept past" not in str(said), (states, said)
    lost = any(1 < n <= asked.count("holdings") for n in down)
    assert (bool(SM.problems({"t": said})) or "did not say" in said.get("ends_soon", "")) is lost, (asked, said)                     # said; the first one only asks whether there is work, and the
    #                                                                                  run asks again for all it decides
    said = t.on(371)
    assert SM.problems({"t": said}) == [] and _here(t, opened) == mine, said          # and the next day is a good day
    said = t.on(KEEPS + 1)
    assert SM.problems({"t": said}) == [] and _here(t, opened) == [] and t.there() == {"EVIDENCE_AUDIT"}, said


def test_one_run_asks_once_what_is_kept(trial, svc, opened):  # noqa: F811
    e = opened(trial).data_protection.expiry
    svc.days = 100
    controller, asked = _through(svc)
    e.service, e.dp.cipher.today = controller(trial.trial), svc.now.clock
    with e.one_answer():
        assert e.due() and e.pending() and asked == ["holdings"]
        assert not e.not_yet(trial.trial, e.due()[0][1]) and asked == ["holdings"]
    e.pending()
    e.due()
    assert asked == ["holdings"] * 3                                                 # a later question is a new one


@pytest.mark.parametrize("how", ["asked", "late", "broken"])
def test_the_service_agrees_before_the_trials_key_is_destroyed(trial, svc, opened, how):  # noqa: F811
    t = trial
    mine = _own(t, opened)
    before = len(opened(t).data_protection.expiry.records())
    controller, asked = _through(svc, refuses={"asked": "asked", "late": "late"}.get(how), dies=True if how == "broken" else None)
    if how == "late":                                                               # it agreed when it was asked, and then refused
        agreed = controller

        def controller(project):
            c = agreed(project)
            return SimpleNamespace(project=project, holdings=c.holdings, end_scope=lambda s, d, ask=False: {"over": True} if ask else c.end_scope(s, d))
    said = t.on(370, controller)
    assert mine and _here(t, opened) == mine and t.there() == {"TEST_DATA", "EVIDENCE_AUDIT"} and SM.problems({"t": said}), said
    rows = {s: r["status"] for (p, s), r in opened(t).data_protection.expiry.records().items() if s.startswith("TEST_DATA/")}
    assert rows == ({} if how == "asked" else {mine[0]: "PENDING"}), rows           # refused when asked: no intent, so nothing is withheld either
    if how == "asked":
        assert opened(t).data_protection.artifact_store(t.trial).named()[mine[0]] and "end TEST_DATA" not in asked and before == 0
    said = t.on(371)
    assert SM.problems({"t": said}) == [] and _here(t, opened) == [] and t.there() == {"EVIDENCE_AUDIT"}, said


def test_no_proof_while_nobody_says_whether_the_key_is_still_there(trial, svc, opened):  # noqa: F811
    """The service ended its part and then fell silent: the look for copies has no answer, so the proof waits for the next run."""
    t = trial
    _own(t, opened)
    ended = []

    def controller(project):
        real = svc.look(project)

        def holdings():
            if ended:
                raise Unavailable("no connection")
            return real.holdings()

        def end_scope(scope, days, *, ask=False):
            out = real.end_scope(scope, days, ask=ask)
            ended.extend([] if ask else [scope])
            return out
        return SimpleNamespace(project=project, holdings=holdings, end_scope=end_scope, record_end=real.record_end, legal_hold=real.legal_hold,
                               deletion_records=real.deletion_records)
    said = t.on(370, controller)
    (row,) = [r for (p, s), r in opened(t).data_protection.expiry.records().items() if s.startswith("TEST_DATA/")]
    assert row["status"] == "PENDING" and "does not answer" in said["data_lifecycle"], said
    said = t.on(371)
    assert SM.problems({"t": said}) == [], said


def test_the_service_says_whether_it_would_end_a_scope_and_changes_nothing(trial, svc):  # noqa: F811
    svc.days = 100
    c = svc.look(trial.trial)
    (scope,) = [s for s in c.holdings()["keys"] if s.startswith("TEST_DATA/")]
    before = c.holdings()
    with pytest.raises(PolicyDenied, match="is not over by the clock"):
        c.end_scope(scope, 365, ask=True)
    svc.days = 370
    assert c.end_scope(scope, 365, ask=True)["over"] is True and c.holdings() == before
    first = c.end_scope(scope, 365)
    assert c.end_scope(scope, 365, ask=True) == first                                 # ended already: the receipt


# ------------------------------------------------------------------------------------------------ V-WBB-01
def _setup():
    spec = importlib.util.spec_from_file_location("setup_zones_wbb", ROOT / "tools/setup_zones.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("module", ["venv", "pip"])
def test_nothing_from_the_owners_folder_runs_as_root(tmp_path, monkeypatch, module):
    """A venv.py in the runner's home ran as root when the owner installed from there."""
    ran = tmp_path / "ran"
    (tmp_path / f"{module}.py").write_text(f"open({str(ran)!r}, 'w').write('x')\n")
    monkeypatch.chdir(tmp_path)
    with contextlib.suppress(subprocess.CalledProcessError):                          # a Python without pip
        _setup().Steps(dry=False).run(sys.executable, "-m", module, "--help", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert not ran.exists()
    subprocess.run([sys.executable, "-m", module, "--help"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    assert ran.exists()                                                              # from that folder it would have


def test_the_setup_starts_every_program_in_one_place_and_python_without_a_folder():
    tree = ast.parse((ROOT / "tools/setup_zones.py").read_text())
    (child,) = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "child"]
    starts = [n for n in ast.walk(tree) if isinstance(n, ast.Attribute) and getattr(n.value, "id", "") == "subprocess" and n.attr in
              ("run", "Popen", "call", "check_call", "check_output")]
    assert len(starts) == 1 and child.lineno < starts[0].lineno <= child.end_lineno
    assert not re.search(r"os\.(system|popen|exec|spawn)", (ROOT / "tools/setup_zones.py").read_text())
    lines = [ast.unparse(n) for n in ast.walk(tree) if isinstance(n, ast.Call) and ast.unparse(n.func) == "do.run"]
    ours = [x for x in lines if re.search(r"'-m', '(venv|pip)'|\.py'", x) and "*me" not in x]
    assert len(ours) == 4 and all("'-I'" in x for x in ours), ours                   # *me: the controller's user, in its own folder


def test_the_volume_script_starts_python_without_a_folder():
    lines = [x for x in (ROOT / "tools/setup_data_protection.sh").read_text().splitlines() if re.search(r'"\$PYTHON" -', x)]
    assert len(lines) >= 5 and all('"$PYTHON" -I -B ' in x for x in lines), lines
