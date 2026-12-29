"""S4.2.1, S4.2.2, S4.5.3: AT-FR-RL-06 (each candidate has a rollback rehearsal record), AT-FR-RL-07 and AT-FR-OP-08 (the data records of a
release that changes stored data), on real containers."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from asmh.core.api import ValidationError
from asmh.release import rehearsal_data, stored_data
from asmh.release.deploy_verifier import DATA_CHECKS, LEVEL5_CHECKS
from asmh.release.staging import StagingController
from asmh.release.targets import ContainerTarget, Revision
from tests.dev import release_world as W
from tests.dev.release_files import SELLS, release_file

BUNDLE = {"version": "1", "digest": "sha256:" + "7" * 64}


SALE = {"id": {"personal": False}, "amount": {"personal": False}, "note": {"personal": False}}


def stated(**fields):
    return {"datasets": [{"name": "sales", "table": "sale", "derived_from": [], "fields": {**SALE, **fields}}], "evidence": []}


class Echo:
    def produce(self, record):
        return record


@pytest.fixture
def staged(tmp_path):
    kept, n = {}, iter(range(100))
    target = ContainerTarget(tmp_path / "target", W.PROJECT, file=kept.__getitem__)
    controller = StagingController(target, producer=Echo(), policy_bundle=BUNDLE, clock=lambda: "2026-12-28T10:00:00.000Z", admitted=lambda: "test data for this test")

    def release(version, *, deploy="STAGING", **how):
        digest, data = release_file(tmp_path / f"f{next(n)}", version, **how)
        kept[digest] = data
        m = {"release_id": f"rel_{version}", "project_id": W.PROJECT, "source_commit": "1" * 40, "source_tree": "2" * 40, "changes_data": bool(how),
             "artifacts": [{"name": "shop.tar", "digest": digest}]}
        if deploy:
            target.apply(deploy, Revision(f"int_{version}_{deploy}", m["release_id"], (digest,), 100))
        return m, data
    yield target, controller, release
    target.remove()


def outcomes(records):
    return {r["test_suite"]["suite_id"].removeprefix("asmh-staging/"): r["result"]["outcome"] for r in records}


def said(records, check):
    return json.loads(next(r for r in records if r["test_suite"]["suite_id"].endswith("/" + check))["result"]["details"])


@W.needs_grader
def test_every_candidate_gets_a_smoke_a_recovery_and_a_rollback_rehearsal_record(staged):
    """AT-FR-RL-06. The first release goes back to nothing, the next one to the release that serves."""
    target, controller, release = staged
    first, file = release("1")
    got = controller.run(first, file)
    assert outcomes(got) == dict.fromkeys(LEVEL5_CHECKS, "PASS")
    assert all((r["scope"], r["level"], r["subject"]["artifact_digests"]) == ("STAGING_LEVEL5", 5, [first["artifacts"][0]["digest"]]) for r in got)
    second = release("2")
    got = controller.run(*second, previous=(first, file))
    assert outcomes(got) == dict.fromkeys(LEVEL5_CHECKS, "PASS")
    assert said(got, "rollback_rehearsal")["measured"]["previous"] == "rel_1" and said(got, "recovery")["measured"]["seconds"] > 0
    assert [r.release_id for r in target.running("STAGING")] == ["rel_2"] and target.running("PRODUCTION") == ()


@W.needs_grader
def test_a_release_that_answers_wrongly_or_is_not_the_deployed_one_gets_no_pass(staged):
    """AT-FR-RL-06, the negative cases: a page that answers 500 behind a healthy health path, another file at the door, another file named."""
    _target, controller, release = staged
    broken = release("broken")
    got = controller.run(*broken)
    assert outcomes(got) == dict.fromkeys(LEVEL5_CHECKS, "FAIL") and "/: 500" in said(got, "smoke")["said"]
    other = release("2", deploy=None)
    assert outcomes(controller.run(*other))["smoke"] == "FAIL"
    with pytest.raises(ValidationError, match="another project, commit or digest"):
        controller.run(other[0], broken[1])
    with pytest.raises(ValidationError, match="another project, commit or digest"):
        controller.run({**other[0], "source_commit": "9" * 40}, other[1])


@W.needs_grader
def test_a_data_change_needs_migration_backup_and_reconciliation(staged):
    """AT-FR-RL-07. The honest release adds a column; the other one loses a row while it migrates: its reconciliation fails. Production's
    own records are neither read nor touched: it has one, of 4242."""
    target, controller, release = staged
    first = release("1", deploy="PRODUCTION", stores=True)
    target.ask("PRODUCTION", "rel_1", [{"path": "/add/4242"}])
    good = release("2", stores=True, migrate='ALTER TABLE sale ADD COLUMN note TEXT')
    got = controller.run(*good, previous=first, stated=stated())
    assert outcomes(got) == dict.fromkeys((*LEVEL5_CHECKS, *DATA_CHECKS), "PASS")
    assert said(got, "reconciliation")["measured"]["tables"]["sale"]["rows_before"] == rehearsal_data.ROUNDS
    assert f"{rehearsal_data.ROUNDS} records of test data, stored by rel_1; test data for this test" in said(got, "migration")["said"] and "4242" not in json.dumps(got)
    bad = release("3", stores=True, migrate='DELETE FROM sale WHERE id = 2')
    got = outcomes(controller.run(*bad, previous=first, stated=stated()))
    assert (got["reconciliation"], got["rollback_rehearsal"], got["migration"]) == ("FAIL", "FAIL", "PASS")
    assert stored_data.rows(target.export("PRODUCTION", SELLS), image=target.image) == {"sale": 1}


@W.needs_grader
def test_a_column_nobody_stated_and_an_undeclared_change_of_the_data_do_not_pass(staged):
    """AT-FR-OP-08: the columns are measured in the store after the migration. A release that says it changes no data and does fails its rehearsal."""
    _target, controller, release = staged
    first = release("1", deploy="PRODUCTION", stores=True)
    m, file = release("2", stores=True, migrate="ALTER TABLE sale ADD COLUMN email TEXT")
    got = controller.run(m, file, previous=first, stated=stated())
    assert outcomes(got) == {**dict.fromkeys((*LEVEL5_CHECKS, *DATA_CHECKS), "PASS"), "privacy": "FAIL"}
    assert "sale.email: nobody stated" in said(got, "privacy")["said"]
    got = controller.run({**m, "changes_data": False}, file, previous=first)
    assert outcomes(got) == {"smoke": "PASS", "recovery": "PASS", "rollback_rehearsal": "FAIL"} and "said to change no stored data" in said(got, "rollback_rehearsal")["said"]


@W.needs_grader
def test_a_release_that_stores_in_another_file_leaves_the_customers_data_behind_and_does_not_pass(staged):
    """AT-FR-RL-07: it starts with an empty store, in which every check of the data would pass, while production's records stay in the old file."""
    target, controller, release = staged
    first = release("1", deploy="PRODUCTION", stores=True)
    target.ask("PRODUCTION", "rel_1", [{"path": "/add"}] * 3)
    moved = release("2", stores=True, file="shop2.db")
    got = controller.run(*moved, previous=first, stated=stated())
    assert outcomes(got) == {"smoke": "PASS", "recovery": "PASS", "rollback_rehearsal": "FAIL", **dict.fromkeys(DATA_CHECKS, "UNVERIFIABLE")}
    assert "left behind" in said(got, "rollback_rehearsal")["said"]
    assert outcomes(controller.run(*release("3"), previous=first, stated=stated()))["rollback_rehearsal"] == "FAIL"          # it stores nothing any more


@W.needs_grader
def test_the_backup_check_passes_without_a_store_only_by_the_design_and_a_look(staged, monkeypatch):
    """AT-FR-RL-07 (CR-0133): a manifest declaration alone does not establish a passing backup-restore check."""
    _target, controller, release = staged
    m, file = release("1")
    m["changes_data"] = True
    got = controller.run(m, file)
    assert outcomes(got)["backup_restore"] == "UNVERIFIABLE" and "no approved design" in said(got, "backup_restore")["said"]
    for commands, outcome in ((("install.sh",), "PASS"), (("install.sh", "report"), "UNVERIFIABLE")):          # nobody says how to run `report`
        controller.design = lambda commands=commands: W.design(*commands)
        got = controller.run(m, file)
        assert outcomes(got)["backup_restore"] == outcome, said(got, "backup_restore")
        assert outcome != "PASS" or said(got, "backup_restore")["measured"]["nothing"]["design"] == W.design()["digest"]
    monkeypatch.setattr(W, "SERVER", W.SERVER.replace("        body =", "        open('/tmp/product/visits', 'a').write('x')\n        body ="))
    controller.design = lambda: W.design("install.sh")
    m, file = release("2")
    m["changes_data"] = True
    got = controller.run(m, file)                               # it keeps something that neither the design nor the manifest names
    assert outcomes(got)["backup_restore"] != "PASS" and "keeps something in /tmp/product/visits" in said(got, "backup_restore")["said"]


def test_a_manifest_without_a_store_is_never_said_to_be_a_product_that_keeps_nothing():
    """AT-FR-RL-07 (CR-0133): these checks see the manifest alone; what the product really keeps is the restore drill's question."""
    from asmh.release.stateless import NotSeen
    checks, place = object.__new__(StagingController), SimpleNamespace(export=lambda *_: None)
    checks.design = lambda: None
    place.ask = lambda *_: {"answers": [{"code": 404}]}
    with pytest.raises(NotSeen, match="no approved design"):                     # CR-0133: the manifest alone is no passing backup check
        checks._restored(place, "rel_1", {}, lambda: 0)
    said = checks._reconciled(None, None, {})[0]
    assert "the manifest declares" in said and "decided by the backup check and by the restore drill" in said and "stores nothing" not in said
    store = {"environment": {"store": {"kind": "sqlite", "path": "/tmp/product/data/shop.db"}}}
    assert "nothing in /tmp/product/data/shop.db yet" in checks._reconciled(None, None, store)[0]
    with pytest.raises(ValidationError, match="nothing was stored, so no backup was looked at"):
        checks._restored(place, "rel_1", store, lambda: 0)


def test_the_made_up_data_holds_an_equal_record_and_a_long_text():
    """AT-FR-RL-07 (CR-0137): a migration that drops equal records or cuts texts is seen only on data that has both. A number stays as the example has it."""
    from asmh.release.operations import Operation
    o = Operation("keep", "create", "POST", "/sums", {"a": 2, "note": "rent"})
    sent = [rehearsal_data._varied(o, n)["body"] for n in range(rehearsal_data.ROUNDS)]
    assert sent[0] == {"a": 2, "note": "rent"} and sent.count(sent[0]) == 2 and {b["a"] for b in sent} == {2}
    assert len({b["note"] for b in sent}) == len(sent) - 1 and max(len(b["note"]) for b in sent) == rehearsal_data.LONG


@W.needs_grader
def test_without_a_signed_data_statement_nothing_is_rehearsed(staged):
    """CR-0137: no statement of the owner that admits the data, no rehearsal; what needs none is still seen."""
    _target, controller, release = staged
    m, file = release("1")
    controller.admitted = rehearsal_data.nobody
    assert outcomes(controller.run({**m, "changes_data": True}, file, stated=stated())) == {
        "smoke": "PASS", "recovery": "PASS", "rollback_rehearsal": "UNVERIFIABLE", **dict.fromkeys(DATA_CHECKS, "UNVERIFIABLE")}
