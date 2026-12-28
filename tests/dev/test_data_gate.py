"""S4.5.3: AT-FR-OP-08, what persons state of the product's data sets, their lineage, and what personal data needs. The measured columns and the
three data records on real containers are in test_staging_checks.py."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import AsmhError, InMemoryStateStore, PolicyDenied, ReadView, TransitionEngine, ValidationError
from asmh.release import data_checks as D
from asmh.release.model import tree_digest
from asmh.release.staging import CheckFailed, StagingController
from tests.dev import deploy_case as C

P, OTHER = "prj_01J00000000000000000000001", "prj_01J00000000000000000000002"
OLIVIA, BOT, MARK = {"id": "olivia", "kind": "human"}, {"id": "asmh-coder", "kind": "service"}, {"id": "mark", "kind": "human"}
ROLES = {"olivia": ["owner"], "asmh-coder": ["owner"], "mark": ["viewer"]}
NONE = {"personal": False}
EMAIL = {"personal": True, "classification": "PERSONAL", "minimisation": "the receipt is sent there", "retention_days": 365, "deletion_test": "OBL-DELETE-EMAIL"}
COMMIT = "1" * 40


@pytest.fixture
def book():
    return D.DatasetBook(TransitionEngine(InMemoryStateStore(), guards={}, effects={}), human_roles=lambda who: ROLES.get(who, ()),
                         clock=lambda: "2026-12-28T10:00:00Z")


def state(book, name, *, project=P, actor=OLIVIA, **how):
    how = {"fields": {"id": NONE}, **({"table": name} if "derived_from" not in how else {"made_by": "the nightly report"}), **how}
    return book.declare(project, name=name, actor=actor, source_commit=COMMIT, **how)


def test_the_lineage_answers_which_data_sets_derive_from_a_source(book):
    """AT-FR-OP-08: at any distance, from the links of the digital thread, also after one of them was stated anew."""
    for n in ("customer", "sale"):
        state(book, n)
    state(book, "daily", derived_from=["sale"])
    state(book, "yearly", derived_from=["daily", "customer"])
    state(book, "sale", project=OTHER)
    assert book.derived_datasets(P, "sale") == ("daily", "yearly") and book.derived_datasets(P, "customer") == ("yearly",)
    assert book.derived_datasets(P, "yearly") == () and book.derived_datasets(OTHER, "sale") == ()
    state(book, "daily", derived_from=["sale"], fields={"day": NONE, "sum": NONE})
    state(book, "sale", fields={"id": NONE, "email": EMAIL})
    assert book.derived_datasets(P, "sale") == ("daily", "yearly")
    state(book, "yearly", derived_from=["customer"])
    assert book.derived_datasets(P, "sale") == ("daily",) and book.derived_datasets(P, "customer") == ("yearly",)
    assert {lk["edge"] for lk in book.graph(P).links(P)} == {"built_from"}


@pytest.mark.parametrize("how, error, why", [
    ({"actor": BOT}, PolicyDenied, "a person"), ({"actor": MARK}, PolicyDenied, "a person"), ({"derived_from": ["nowhere"]}, ValidationError, "nobody stated"),
    ({"derived_from": ["sale"]}, ValidationError, "from itself"), ({"derived_from": ["daily"]}, ValidationError, "from itself"),
    ({"fields": {}}, ValidationError, "its fields"), ({"table": None}, ValidationError, "its sources"), ({"fields": {"email": {}}}, ValidationError, "nobody states")])
def test_a_statement_needs_a_person_who_may_and_a_whole_lineage(book, how, error, why):
    """AT-FR-OP-08: the negative cases; nothing is written."""
    state(book, "sale")
    state(book, "daily", derived_from=["sale"])
    with pytest.raises(error, match=why):
        state(book, "sale", **how)
    with book.engine.store.read() as u:
        assert [d["name"] for d in book.stated(ReadView(u), P) if d["derived_from"] or d["table"]] == ["daily", "sale"]


def test_a_statement_written_around_the_book_or_by_somebody_who_lost_the_role_counts_for_nothing(book, monkeypatch):
    """AT-FR-OP-08: the writer of the record decides, not what is in it."""
    state(book, "sale")
    data = {"name": "customer", "table": "customer", "made_by": "", "derived_from": [], "fields": {"email": NONE}, "source_commit": COMMIT, "by": OLIVIA}
    book.engine.put_record(D.DATASET, D.dataset_id(P, "customer"), data, project_id=P, actor=BOT, idempotency_key="x")
    with book.engine.store.read() as u:
        assert [d["name"] for d in book.stated(ReadView(u), P)] == ["sale"]
        monkeypatch.setitem(ROLES, "olivia", [])
        assert book.stated(ReadView(u), P) == []


def refusal(field=EMAIL, tested=lambda ob: None, columns=("id", "email")):
    return D.privacy_refusal({"customer": columns}, [{"name": "customers", "table": "customer", "fields": {"id": NONE, "email": field}}], tested)


@pytest.mark.parametrize("missing", ["classification", "minimisation", "retention_days", "deletion_test"])
def test_personal_data_without_its_rules_fails(missing):
    """AT-FR-OP-08: one rule left out, or empty."""
    assert refusal() is None
    assert missing in refusal({k: v for k, v in EMAIL.items() if k != missing}) and missing in refusal({**EMAIL, missing: ""})
    assert "retention_days" in refusal({**EMAIL, "retention_days": True}) and "classification" in refusal({**EMAIL, "classification": "NONE"})


def test_every_column_that_exists_is_stated_once():
    """AT-FR-OP-08: a column or a table nobody stated, and two statements about one table."""
    assert "customer.phone: nobody stated" in refusal(columns=("id", "email", "phone"))
    assert "table log: nobody stated" in D.privacy_refusal({"log": ["at"]}, [], lambda ob: None)
    one = {"name": "a", "table": "log", "fields": {"at": NONE}}
    assert "more than one data set" in D.privacy_refusal({"log": ["at"]}, [one, {**one, "name": "b"}], lambda ob: None)


def test_the_deletion_test_must_have_passed_on_the_source_of_this_release():
    """AT-FR-OP-08: none, an older release's, another project's, and a later failure after a pass."""
    m = {"project_id": P, "source_commit": COMMIT, "source_tree": "2" * 40, "source_digest": "sha256:" + "d" * 64}

    def record(n, outcome="PASS", commit=COMMIT, project=P, digest="sha256:" + "c" * 64):
        return {"id": f"evd_{n}", "project_id": project, "created_at": f"2026-12-28T10:0{n}:00.000Z", "obligation_id": "OBL-DELETE-EMAIL",
                "subject": {"source_commit": commit, "artifact_digests": [digest]}, "result": {"outcome": outcome}}
    assert refusal(tested=D.deletion_tested([record(1)], m)) is None
    assert refusal(tested=D.deletion_tested([record(1, commit="9" * 40, digest=tree_digest("2" * 40))], m)) is None        # the same merged tree
    for held in ([], [record(1, commit="9" * 40)], [record(1, project=OTHER)]):
        assert "no evidence that its deletion test" in refusal(tested=D.deletion_tested(held, m))
    assert "is FAIL" in refusal(tested=D.deletion_tested([record(1), record(2, "FAIL")], m))


@pytest.fixture(scope="module")
def signers(tmp_path_factory):
    return C.Signers(tmp_path_factory.mktemp("signers"))


def test_the_controller_verifies_the_signature_of_every_deletion_test_it_is_handed(signers, monkeypatch):
    """AT-FR-OP-08, the staging controller's side: signed for this project it counts; signed for another one, or altered, it does not."""
    monkeypatch.setattr("asmh.release.stored_data.columns", lambda store, image: {"customer": ["id", "email"]})
    controller = StagingController(SimpleNamespace(image="none"), producer=None, records=signers.records, policy_bundle={}, clock=lambda: "")
    m = {"project_id": P, "source_commit": C.C2, "source_tree": C.T2, "source_digest": C.SRC}
    sets = [{"name": "customers", "table": "customer", "fields": {"id": NONE, "email": EMAIL}}]

    def look(*envelopes):
        return controller._privacy(m, b"store", {"datasets": sets, "evidence": envelopes})

    def signed(project=P, **over):
        return signers.producer(project).produce(C.evidence(1, gate="DATA", **{"obligation_id": "OBL-DELETE-EMAIL", "project_id": project, **over}))
    assert look(signed())[1]["columns"].startswith("sha256:")
    altered = {**signed(), "signatures": signed(result={**C.evidence(1)["result"], "details": "other"})["signatures"]}
    for wrong in ((), (signed(OTHER),), (altered,), (signed(obligation_id="OBL-OTHER"),)):
        with pytest.raises((CheckFailed, AsmhError)):
            look(*wrong)
