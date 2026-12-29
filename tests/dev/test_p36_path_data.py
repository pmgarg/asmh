"""S4.2.2 (FR-RL-07) on the path of phases 3 to 6: the product of the path keeps records, its first release is in production with real ones, and the
second release changes how they are stored. Everything between the change and production is the plane's own: the build, the gates, the rehearsal on a
copy of production's data, the backup, the canary, the rollback.

Not real, each by name: STAND_INS of tests/dev/test_p36_path.py without its GitHub (these worlds merge without one), the customers (`Client`), and
the person who starts the stopped container of production again. A world takes 5 to 25 minutes; the four are independent of each other."""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest

from asmh.release import stored_data
from asmh.release.deploy_verifier import DATA_CHECKS, LEVEL5_CHECKS, LEVEL5_SUITE
from asmh.release.model import PRODUCTION
from tests.dev import path_storing as S
from tests.dev.test_p36_path import Path36
from tests.dev.test_verify_service import needs_grader

pytestmark = [needs_grader, pytest.mark.usefixtures("phase6_data")]
LONG = "the rent of the workshop for the month of December"


class Shop:
    """The product with its first release in production, and what customers have stored there."""

    def __init__(self, w: S.StoringWorld):
        self.w, self.steps = w, Path36(w)
        w.product()
        assert (w.record.outcome, w.record.final_state) == ("DONE", "VERIFICATION"), (w.record.outcome, w.record.blockers, w.record.errors[-3:])
        w.releases()
        w.declared()
        w.stated("id", "a", "b", "note")
        self.steps.reach("DEPLOYED", w.newest)
        self.first = w.newest().entity_id
        self.client = S.Client(w.door())
        for n in range(20):
            assert self.client.keep(n, n * n, f"{LONG}, part {n}") == 201
        for _ in range(3):
            assert self.client.keep(7, 8, "tea") == 201                       # the same sum three times: three records
        assert self.client.listed() == self.client.told and len(self.client.told) == 23

    def next_change(self, **files: str) -> None:
        """An incident asks for the next change, as on the path: production's container is stopped, and a person starts it again."""
        w, before = self.w, len(self.steps.incidents())
        w.agents.script = {**w.agents.script, "REPAIR": S.changes({f"{k}.py": v for k, v in files.items()})}
        name = w.break_production()
        w.until(lambda: len(self.steps.incidents()) > before, turns=5)
        assert len(self.steps.incidents()) == before + 1
        w.started_again(name)

    def second(self) -> Any:
        return r if (r := self.w.newest()).entity_id != self.first else None

    def checks(self, release: str) -> dict[str, dict[str, Any]]:
        """{check: the signed record of the staging check of this release}, the newest of each."""
        got = {}
        commit = self.w.path._manifest_of(release)["source_commit"]
        for r in sorted(self.w.path.store.all_evidence(), key=lambda r: (r["created_at"], r["id"])):
            if r["test_suite"]["suite_id"].startswith(LEVEL5_SUITE) and r["subject"]["source_commit"] == commit:
                got[r["test_suite"]["suite_id"].removeprefix(LEVEL5_SUITE)] = r["result"]
        return got

    def serving(self) -> list[tuple[str, int]]:
        return [(r.release_id, r.percent) for r in self.w.target.running(PRODUCTION) if r.digests]

    def stored(self) -> bytes:
        got = self.w.target.export(PRODUCTION, self.w.runtime(self.w.pid)[1])
        assert got is not None
        return got

    def backups(self) -> list[Path]:
        return sorted((self.w.target.root / PRODUCTION.lower() / "backups").iterdir())

    def every_record_is_there(self) -> None:
        assert self.client.lost == []
        now = self.client.listed()
        assert {i: now.get(i) for i in self.client.told} == self.client.told


@pytest.fixture
def shop(phase4_registry, tmp_path):
    w = S.StoringWorld(tmp_path, policy_registry=phase4_registry)
    try:
        yield Shop(w)
    finally:
        try:
            if getattr(w, "target", None) is not None:
                w.target.remove()
        finally:
            w.close()


def rows(store: bytes, at: Path) -> dict[int, dict[str, Any]]:
    """What lies in this copy of the store. The product of this test wrote it, so it is opened here."""
    at.write_bytes(store)
    c = sqlite3.connect(f"file:{at}?mode=ro&immutable=1", uri=True)
    c.row_factory = sqlite3.Row
    try:
        return {r["id"]: dict(r) for r in c.execute("SELECT * FROM kept")}
    finally:
        c.close()


def test_a_release_that_changes_how_data_is_stored_goes_live_with_every_record(shop, tmp_path):
    """AT-FR-RL-07, the honest case: rehearsed on data that the harness made up (CR-0137: nothing is read from production), backed up and restored,
    reconciled, and live with every record that a customer stored before it and while it came."""
    before = dict(shop.client.told)
    shop.w.stated("id", "a", "b", "note", "total")
    shop.next_change(store=S.KEEPS_ALL)
    shop.client.goes_on()
    try:
        shop.steps.reach("DEPLOYED", shop.second)
    finally:
        shop.client.gone()
    new = shop.second().entity_id
    assert shop.serving() == [(new, 100)]
    checks = shop.checks(new)
    assert {c: r["outcome"] for c, r in checks.items()} == dict.fromkeys((*LEVEL5_CHECKS, *DATA_CHECKS), "PASS"), checks
    assert "records of test data, stored by " + shop.first in checks["migration"]["details"], checks["migration"]
    assert '"kept"' in checks["reconciliation"]["details"] and '"missing":0' in checks["reconciliation"]["details"].replace(" ", "")
    gates = {g["gate"]: g["state"] for g in shop.second().data["gates"]}
    assert gates["DATA"] == "PASS" and set(gates.values()) <= {"PASS", "NOT_APPLICABLE"}, gates
    # live: nothing a customer was told is missing, and the old rows have the new form
    assert len(shop.client.told) > len(before)
    shop.every_record_is_there()
    live = rows(shop.stored(), tmp_path / "live.db")
    assert before.items() <= {i: {k: r[k] for k in ("id", "a", "b", "note")} for i, r in live.items()}.items()
    assert all(live[i]["total"] == r["a"] + r["b"] for i, r in before.items())
    # the backup from before the change has the old form and every record of then
    old = next(rows(p.read_bytes(), tmp_path / "old.db") for p in shop.backups() if "total" not in next(iter(rows(p.read_bytes(), tmp_path / "old.db").values()), {"total": 0}))
    assert before.items() <= old.items()


@pytest.mark.parametrize("migration, said", [("LOSES", "1 rows missing"), ("CUTS", "0 rows missing")])
def test_a_migration_that_loses_or_changes_records_never_reaches_production(shop, tmp_path, migration, said):
    """AT-FR-RL-07, the negative case: the rehearsal finds it on data that the harness made up, no approval is asked and the first release serves with all its data."""
    shop.w.stated("id", "a", "b", "note", "total")
    shop.next_change(store=getattr(S, migration))
    untouched = shop.stored()
    shop.client.goes_on()
    try:
        shop.steps.reach("ROLLED_BACK", shop.second)
    finally:
        shop.client.gone()
    bad = shop.second().entity_id
    checks = shop.checks(bad)
    assert checks["reconciliation"]["outcome"] == "FAIL" and said in checks["reconciliation"]["details"], checks
    assert checks["migration"]["outcome"] == checks["privacy"]["outcome"] == "PASS", checks
    states = [s for s, _ in shop.steps.way(bad)]
    assert "STAGING_VERIFYING" in states and not {"STAGING_VERIFIED", "PRODUCTION_APPROVED", "CANARY", "DEPLOYED"} & set(states), states
    assert not [a for a in shop.steps.all("approval") if a.data["kind"] == "RELEASE" and (a.data.get("subject") or {}).get("id") == bad]
    assert shop.serving() == [(shop.first, 100)]
    shop.every_record_is_there()
    now = shop.stored()
    assert stored_data.columns(now) == {"kept": ["id", "a", "b", "note"]} and stored_data.compared(untouched, now)["why"] == []


def test_a_rollback_after_the_change_keeps_every_record(shop, tmp_path):
    """AT-FR-RL-07 with AT-FR-RL-06: the second release changed production's data and fails its customers in the canary. The first one serves again by
    itself, reads what the second one wrote, and nothing a customer was told is missing."""
    before = set(shop.client.told)
    shop.w.stated("id", "a", "b", "note", "total")
    shop.next_change(store=S.KEEPS_ALL, server=S.FAILS_LARGE)
    shop.client.goes_on(large=True)
    try:
        shop.steps.reach("ROLLED_BACK", shop.second)
    finally:
        shop.client.gone()
    bad = shop.second().entity_id
    way = shop.steps.way(bad)
    assert {"STAGING_VERIFIED", "CANARY", "ROLLING_BACK"} <= {s for s, _ in way}, way
    (why,) = [p for s, p in way if s == "ROLLING_BACK"]
    assert why["trigger"] == "health.breach", why
    assert shop.serving() == [(shop.first, 100)]
    assert shop.client.keep(1, 1, "after the rollback") == 201
    shop.every_record_is_there()
    live = rows(shop.stored(), tmp_path / "live.db")
    assert all(live[i]["total"] is not None for i in before)                        # the change reached production's data and stays
    assert [i for i in shop.client.told if i not in before and live[i]["total"] is not None], "no customer's record was written by the second release"
