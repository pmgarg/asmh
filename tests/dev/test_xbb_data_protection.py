"""Round 13 of the internal review (V-XBB-01, V-XBB-03): a day that a wrong clock had already used, and a legal hold for a trial that has
ended, in the trial's own directory of the inbox."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

import tests.dev.test_standing_data_protection as SDP
from asmh.core.api import SqliteStateStore
from asmh.evals import standing_maintenance as SM
from asmh.evals import trial_resume as TR
from asmh.security.api import Kms, ProjectCipher, scope_due
from tests.dev.owner_signing import owner_register
from tests.dev.test_at_production_root import Deployment, compose, lifecycle_signer  # noqa: F401
from tests.dev.test_cp20_trial_identity import runner_key_file  # noqa: F401
from tests.dev.test_evidence import signer  # noqa: F401
from tests.dev.test_integration_flow import DIRECTORY, Clock, ControlPlane
from tests.dev.test_retention_of_waiting_trials import _waiting, inventory, opened  # noqa: F401
from tests.dev.test_vub_data_protection import _box, _counts, _hold_file

UNSYNC = "the kernel says that the clock is not synchronised"
DAY = 86400.0


# ------------------------------------------------------------------------------------------------ V-XBB-01
def _put(t, lifecycle, at, body, why=None):
    """The trial's own plane writes an artifact while the machine's clock says `at`."""
    s = SqliteStateStore(t.state / "trial.db")
    c = Clock()
    c.at = TR.latest_event_time(s, t.trial)
    cp = ControlPlane(s, DIRECTORY, c, log_anchor=TR.log_anchor_of(t.state, SDP.RES), protected_root=t.state / TR.PROTECTED_DIR)
    compose(cp, t.dep.config, signer=lifecycle, qualified=False, checkout=None, encryption_status=t.dep.status, owner_clock=lambda: at,
            clock_check=lambda: why)
    cp.start()
    try:
        return cp.data_protection.artifact_store(t.trial).put(body, data_class="PROMPT_TRACE")
    finally:
        cp.anchor_due(force=True)
        s.close()


@pytest.mark.parametrize("ahead", [60, 200])                    # the old content's period still runs on that day; or is over
def test_a_day_that_a_wrong_clock_already_used_gives_new_content_its_whole_period(tmp_path, lifecycle_signer, inventory, opened, ahead):  # noqa: F811
    t = _waiting(tmp_path, lifecycle_signer, inventory)
    t0 = datetime.now(timezone.utc).replace(hour=9)

    def day(n):
        said = SM.maintain(t.root, t.dep.config, **{**t.kw, "now": lambda: t0 + timedelta(days=n), "signer": lifecycle_signer,
                                                    "owner_trust_of": owner_register, "clock_check": lambda: None})[t.state.name]
        assert SM.problems({"t": said}) == [], (n, said)

    def there(digest):
        return any((t.dep.enc / "artifacts" / t.trial).rglob(digest.removeprefix("sha256:")))
    old = _put(t, lifecycle_signer, t0 + timedelta(days=ahead), b"written while ahead", UNSYNC)
    assert there(old)
    day(0.1)
    day(88), day(92) if ahead > 92 else None
    assert there(old) is (ahead < 92)
    new = _put(t, lifecycle_signer, t0 + timedelta(days=ahead), b"written on that very day")
    day(max(92, ahead + 1))
    assert not there(old) and there(new)                                             # the old content is not kept longer for the new one
    day(ahead + 88)
    assert there(new)
    day(ahead + 90)
    assert not there(new)


def test_the_second_name_of_a_day(tmp_path):
    at, why = [1.8e9], [UNSYNC]
    kms = Kms(tmp_path / "kms.sqlite", clock=lambda: at[0])
    kms.clock_check = lambda: why[0]
    c = ProjectCipher(kms)

    def write():
        scope = c.day_scope("PROMPT_TRACE", "prj_a")
        c.seal("prj_a", {}, b"x", scope=scope)
        return scope
    first = write()
    assert write() == first and kms.undated() == {("prj_a", first): None}            # nobody looked yet: one period, not begun
    why[0] = None
    assert kms.undated() == {("prj_a", first): at[0]}
    assert write() == f"{first}-2" == write() and len(kms.undated()) == 1
    assert c.day_scope("PROMPT_TRACE", "prj_b") == first                              # another project's day is not used
    why[0] = UNSYNC
    assert write() == f"{first}-2"
    why[0] = None
    assert kms.undated()[("prj_a", first)] == at[0] and write() == f"{first}-3"
    assert scope_due(f"{first}-3", None, 90) == scope_due(first, None, 90)
    c.expire("prj_a", f"{first}-3")
    assert write() == f"{first}-4"


@pytest.mark.parametrize("name", ["PROMPT_TRACE/d2026-12-27-1", "PROMPT_TRACE/d2026-12-27-02", "PROMPT_TRACE/d2026-12-27x", "PROMPT_TRACE/d2026-12-27-"])
def test_no_other_name_is_a_day(name):
    with pytest.raises(ValueError):
        scope_due(name, None, 90)


# ------------------------------------------------------------------------------------------------ V-XBB-03
@pytest.mark.parametrize("where", ["operations project", "trial"])
def test_a_hold_and_its_release_for_an_ended_trial_count_at_the_next_run(tmp_path, lifecycle_signer, where):  # noqa: F811
    made = {}

    def use(cp, trial):
        made["place"] = _hold_file(cp, trial, hours=(2, 25.9))
        made["release"] = _hold_file(cp, trial, hours=(2, 25.9), operation="release")
        made["late"] = _hold_file(cp, trial, hours=(-30, -8))
    t = SDP._trial(Deployment(tmp_path), lifecycle_signer, outcome="DONE", use=use)
    now, box = datetime.now(timezone.utc), t.trial if where == "trial" else t.dep.ops

    def hour(h):
        return t.run(now=lambda: now + timedelta(hours=h), signer=lifecycle_signer, owner_trust_of=owner_register)[t.state.name]
    hour(0)                                                                          # the day's data_lifecycle has run
    f = _box(t, box, made["place"])
    said = hour(3)
    assert not f.exists() and _counts(t)["legal_hold"] == 1 and SM.problems({"t": said}) == [], said
    f = _box(t, box, made["release"], "release.json")
    said = hour(4)
    assert not f.exists() and _counts(t)["legal_hold"] == 2 and SM.problems({"t": said}) == [], said
    f = _box(t, box, made["late"], "late.json")
    said = hour(5)
    assert f.exists() and "Sign it again" in said["legal_holds"] and SM.problems({"t": said})
