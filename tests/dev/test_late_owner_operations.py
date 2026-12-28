"""The owner's signed operations of phases 3 to 5: the route of a research (S5.3.6), a data set (S4.5.3) and the trust statement (FR-RL-04) of the product, several versions of a
critical part (S5.3.1) and the catalogue of the approved stack (S3.2.2).

Trusts: the reviewer register the channel was composed with, the plane's directory, and the hash-chained log. Untrusted: the files. Probed for each
operation: no signature, another person's key, another project, a used file, a file that a later one has overtaken, and a plane without the phase.

Stand-in, which counts for no acceptance: the project has no real release path here, only the book of data sets in its
place; and the planes of phases 3 and 5 run under phase 1's data profile (tests/dev/later_phase_data.py)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, PreconditionFailed, ReadView, ValidationError, new_id, record_digest, thaw
from asmh.evals.deployment_dependencies import ApprovedStack
from asmh.policy.api import Directory, operation_claims
from asmh.release.api import DatasetBook, project_trust, signed_body
from asmh.release.data_checks import dataset_id
from asmh.sched.api import OwnerOperations
from asmh.sched.composition import project_binds
from asmh.sched.late_phases import LatePhases
from asmh.sched.research_decisions import CATALOG_RECORD, owner_catalog
from tests.dev import test_integration_flow as IF
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases
from tests.dev.owner_signing import owner_key, owner_register, signed_operation
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_phase2_research import plane, records  # noqa: F401
from tests.dev.test_phase2_research_sources import OWN, desk  # noqa: F401
from tests.dev.test_phase5_research import research  # noqa: F401
from tools import reviewer_cli

COMMIT = "1" * 40
EMAIL = {"personal": True, "classification": "PERSONAL", "minimisation": "the receipt is sent there", "retention_days": 365, "deletion_test": "OBL-DELETE-EMAIL"}


def later_machines(monkeypatch):
    """What a plane whose machines of phase 3 and later are enabled asks of this world."""
    use_phase1_data_profile_for_later_phases(monkeypatch)
    report = IF.discovery_report

    def reviewed(pid):                                                       # what phase 3 asks of a discovery report (S3.2.1)
        r = report(pid)
        r["report"] |= {"scope": {"in": ["x"], "out": ["y"], "mvp": ["x"]}, "assumptions": []}
        return r
    monkeypatch.setattr(IF, "discovery_report", reviewed)


class Inbox:
    """The owner's directory of a composed plane, and the owner at their own machine."""

    def __init__(self, f, root, *, who="olivia"):
        self.f, self.cp, self.key = f, f.cp, owner_key(who)
        self.ops = self.cp.owner_operations = OwnerOperations(self.cp, root / "inbox", trust_of=lambda: owner_register(self.key[0]))
        self.dir = root / "inbox" / f.prj
        self.dir.mkdir(parents=True)

    def sign(self, capability, operation, target, *, minutes=0, **more):
        at = self.cp.clock.dt() - timedelta(minutes=minutes)
        return signed_operation({"capability": capability, "operation": operation, "projects": [self.f.prj], "target": target, "decision_ref": "decision 1",
                                 "nonce": new_id("evt"), "granted_at": at.isoformat(), "expires_at": (at + timedelta(hours=1)).isoformat(), **more}, key=self.key)

    def put(self, doc):
        """What the plane says of one file."""
        (self.dir / "op.json").write_text(json.dumps(doc))
        (line,) = self.ops.step(self.f.prj)
        return line

    def give(self, *args, **more):
        return self.put(self.sign(*args, **more))

    def refused_forms(self, *args):
        """The files nobody may act on, whatever the operation is."""
        good = self.sign(*args)
        yield "no signature", {"body": good["body"]}
        yield "altered", {**good, "body": {**good["body"], "target": {**good["body"]["target"], "reason": "another one"}}}
        yield "another project", self.sign(*args, projects=[new_id("prj")])
        yield "a person who is not registered", signed_operation(dict(operation_claims(good)) | {"decided_by": "mallory"}, key=owner_key("mallory"))


# ------------------------------------------------------------------------------------------ the route of a research
def route_of(x):
    return (x.f.cp.research.control(x.f.prj, x.task).get("deep") or {}).get("expert")


def test_at_fr_sm_14_the_owners_file_sends_a_research_to_an_expert_and_back(research, tmp_path):  # noqa: F811
    """AT-FR-SM-14: the person is the one who signed, never one the file names; a used or overtaken file changes nothing."""
    x = research()
    box = Inbox(x.f, tmp_path)
    x.first()
    target = {"research_task": x.task, "reason": "it is our core"}
    for what, bad in box.refused_forms("RESEARCH_ROUTE", "expert", target):
        assert "refused" in box.put(bad) and route_of(x) is None, what
    old = box.sign("RESEARCH_ROUTE", "automated", target, minutes=10)
    first = box.sign("RESEARCH_ROUTE", "expert", target, minutes=5)
    assert "applied" in box.put(first) and route_of(x) == {"by": "olivia", "why": "it is our core"}
    assert "single use" in box.put(first)
    assert "signed later" in box.put(old) and route_of(x) is not None
    assert "applied" in box.give("RESEARCH_ROUTE", "automated", target) and route_of(x) is None
    assert "signed later" in box.give("RESEARCH_ROUTE", "expert", target, minutes=1) and route_of(x) is None
    assert "applied" in box.give("RESEARCH_ROUTE", "expert", target)
    x.check()
    x.f.step()
    assert x.rounds() == [] and x.asked() == [("REVIEW", "REQUESTED")]


@pytest.mark.parametrize("target, why", [
    ({"research_task": new_id("tsk"), "reason": "r"}, "no research task"), ({"research_task": "", "reason": "r"}, "names exactly"),
    ({"research_task": "x", "reason": "r", "by": "rita"}, "names exactly"), ({"research_task": "x"}, "names exactly")])
def test_at_fr_sm_14_a_file_about_no_research_of_the_project_is_refused(research, tmp_path, target, why):  # noqa: F811
    """AT-FR-SM-14: also one that names a person in its target."""
    box = Inbox(research().f, tmp_path)
    for operation in ("expert", "automated"):
        assert why in box.give("RESEARCH_ROUTE", operation, target)


def test_at_fr_sm_14_an_owner_of_another_project_and_an_earlier_phase_choose_nothing(research, plane, tmp_path):  # noqa: F811
    """AT-FR-SM-14: `rita` is registered with an owner's key, but the plane's directory knows no owner of that name."""
    x = research()
    x.first()
    box = Inbox(x.f, tmp_path / "a", who="rita")
    assert "no human owner" in box.give("RESEARCH_ROUTE", "expert", {"research_task": x.task, "reason": "r"}) and route_of(x) is None
    f = plane(phase=4)
    task = f.new_product()
    assert "before phase 5" in Inbox(f, tmp_path / "b").give("RESEARCH_ROUTE", "expert", {"research_task": task, "reason": "r"})


def test_a_route_whose_record_was_lost_in_a_crash_is_chosen_once_more(research, tmp_path, monkeypatch):  # noqa: F811
    """AT-FR-SM-14: the choice is written, its record is not, and the research went on in between."""
    x = research()
    x.first()
    box, put = Inbox(x.f, tmp_path), x.f.cp.engine.put_record

    def crash(kind, *a, **kw):
        if kind == "owner_operation":
            raise OSError("the machine went off")
        return put(kind, *a, **kw)
    monkeypatch.setattr(x.f.cp.engine, "put_record", crash)
    assert "waits" in box.give("RESEARCH_ROUTE", "expert", {"research_task": x.task, "reason": "r"}) and route_of(x)
    monkeypatch.setattr(x.f.cp.engine, "put_record", put)
    x.check()
    assert "applied" in box.ops.step(x.f.prj)[0] and route_of(x) == {"by": "olivia", "why": "r"}


# ------------------------------------------------------------------------------------------ a data set of the product
@pytest.fixture
def product(plane, tmp_path, monkeypatch):  # noqa: F811
    later_machines(monkeypatch)
    f = plane(phase=5, enabled_phase=5)
    f.new_product()
    box = Inbox(f, tmp_path)
    book = DatasetBook(f.cp.engine, human_roles=f.cp.directory.human_roles, clock=f.cp.clock.iso)
    f.cp.release_paths[f.prj] = SimpleNamespace(datasets=book)
    return f, box, book


def statement(**how):
    return json.dumps({"name": "customer", "table": "customer", "made_by": "", "derived_from": [], "source_commit": COMMIT,
                       "fields": {"id": {"personal": False}, "email": EMAIL}, **how})


def held(f, book):
    with f.cp.store.read() as u:
        return {d["name"]: d["fields"] for d in book.stated(ReadView(u), f.prj)}


def declared(box, text, **more):
    return box.give("DATASET", "declare", {"dataset": text, "reason": "we looked at it"}, **more)


def test_at_fr_op_08_the_owner_states_a_data_set_and_states_it_anew(product):
    """AT-FR-OP-08: the record is written as the person who signed; an earlier file never replaces a later statement."""
    f, box, book = product
    older = box.sign("DATASET", "declare", {"dataset": statement(fields={"id": {"personal": False}}), "reason": "first look"}, minutes=9)
    assert "applied" in declared(box, statement(), minutes=5)
    assert held(f, book) == {"customer": {"id": {"personal": False}, "email": EMAIL}}
    assert "signed later" in box.put(older)
    assert "applied" in declared(box, statement(name="report", table=None, made_by="the nightly report", derived_from=["customer"],
                                                fields={"n": {"personal": False}}), minutes=8)
    assert book.derived_datasets(f.prj, "customer") == ("report",)
    assert "applied" in declared(box, statement(fields={"email": EMAIL}))
    assert held(f, book)["customer"] == {"email": EMAIL}
    with f.cp.store.read() as u:
        last = ReadView(u).record_provenance("record:product_dataset", dataset_id(f.prj, "customer"))[-1]
    assert dict(last.envelope["actor"]) == {"id": "olivia", "kind": "human"}


@pytest.mark.parametrize("text, why", [
    ("{", "not a statement"), ("[]", "names exactly"), (statement(actor="rita"), "names exactly"), (statement(source_commit="main"), "full id"),
    (statement(derived_from="customer"), "names exactly"), (statement(fields={"email": {}}), "nobody states"), (statement(fields={}), "its fields"),
    (statement(derived_from=["nowhere"]), "nobody stated"), (statement(name=7), "names exactly"), (statement(table=7), "its table"),
    ('{"name": "sale", ' + statement()[1:], "twice"), (statement().replace("365", "NaN"), "not JSON")])
def test_at_fr_op_08_a_statement_that_is_not_whole_is_refused(product, text, why):
    """AT-FR-OP-08: the negative cases; nothing is written."""
    f, box, book = product
    line = declared(box, text)
    assert "refused" in line and why in line, line
    assert held(f, book) == {}


def test_at_fr_op_08_a_file_of_nobody_states_nothing_and_one_without_a_release_path_waits(product):
    """AT-FR-OP-08: refused forms; and a project whose release path is not composed yet keeps the file."""
    f, box, book = product
    args = ("DATASET", "declare", {"dataset": statement(), "reason": "r"})
    for what, bad in box.refused_forms(*args):
        assert "refused" in box.put(bad) and held(f, book) == {}, what
    path = f.cp.release_paths.pop(f.prj)
    assert "waits: the project has no release path" in box.give(*args)
    f.cp.release_paths[f.prj] = path
    assert "applied" in box.ops.step(f.prj)[0] and set(held(f, book)) == {"customer"}


def test_the_owners_tool_signs_the_content_of_the_statement(tmp_path):
    """AT-FR-OP-08: the file's content is what is signed, not its name."""
    from datetime import datetime, timezone
    (tmp_path / "d.json").write_text(statement())
    args = SimpleNamespace(capability="DATASET", operation="declare", project="prj_x", hours=1, ref="d", target=[f"dataset=@{tmp_path / 'd.json'}", "reason=r"])
    p = reviewer_cli.owner_operation_predicate(args, datetime.now(timezone.utc))
    assert json.loads(p["target"]["dataset"]) == json.loads(statement())


# ------------------------------------------------------------------------------------------ who builds the project's releases (FR-RL-04)
POLICY = {"policy": "the trust policy in force"}


class Trust:
    """The owner's trust statement of the project, given to a plane whose release path holds POLICY."""

    def __init__(self, f, box):
        self.f, self.box = f, box
        f.cp.release_paths[f.prj].verifier = SimpleNamespace(policy=POLICY)

    def record(self, version=1, **how):
        return {"format": "asmh-project-trust/1", "project_id": self.f.prj, "version": version, "trust_policy_digest": record_digest(POLICY),
                "source_repository": "git+https://example.com/shop", "release_branch": "main", "source_baseline": COMMIT,
                "workflow": {"path": "build.json", "digest": "sha256:" + "a" * 64},
                "builders": [{"builder_id": "https://example.com/builder", "signing_identity": "build", "build_type": "t", "level": 2,
                              "qualification_digest": "sha256:" + "b" * 64}], **how}

    def signed(self, record, key=None):
        cred = (key or self.box.key)[1]
        return {"record": record, "signed_by": {"identity": cred.identity, "key_id": cred.key_id}, "signature": cred.sign(signed_body(record))}

    def target(self, signed):
        return {"signed": signed if isinstance(signed, str) else json.dumps(signed), "reason": "our build service"}

    def give(self, signed, **more):
        return self.box.give("PROJECT_TRUST", "record", self.target(signed), **more)

    def held(self):
        """What a deployment gets: the version in force, by the reader every deployment asks; None when it refuses."""
        with self.f.cp.store.read() as u:
            try:
                return project_trust(ReadView(u), self.f.prj, owner=owner_register(self.box.key[0]), policy=POLICY)["version"]
            except PolicyDenied:
                return None


@pytest.fixture
def trust(product):
    f, box, _book = product
    return Trust(f, box)


def test_at_fr_rl_04_the_owners_file_puts_the_trust_statement_in_force(trust):
    """AT-FR-RL-04: a deployment reads what the owner signed, then its next version; an older one never comes back, in no wrapping."""
    assert trust.held() is None
    first, second = trust.signed(trust.record()), trust.signed(trust.record(2, release_branch="release"))
    late = trust.box.sign("PROJECT_TRUST", "record", trust.target(second), minutes=9)
    assert "applied" in trust.give(first, minutes=5) and trust.held() == 1
    assert "signed later" in trust.box.put(late) and trust.held() == 1
    assert "applied" in trust.give(second) and trust.held() == 2
    for old in (first, second):                                             # signed anew around an older or the same statement
        line = trust.give(old)
        assert ("refused" in line) is (old is first) and trust.held() == 2, line
    assert "in version 4" in trust.give(trust.signed(trust.record(4))) and trust.held() == 2
    with trust.f.cp.store.read() as u:
        last = ReadView(u).record_provenance("record:project_trust", trust.f.prj)
    assert len(last) == 2 and dict(last[-1].envelope["actor"]) == {"id": "olivia", "kind": "human"}


def test_at_fr_rl_04_a_file_nobody_may_act_on_puts_no_trust_in_force(trust):
    """AT-FR-RL-04: no signature, altered, another project's file, an unknown signer."""
    for what, bad in trust.box.refused_forms("PROJECT_TRUST", "record", trust.target(trust.signed(trust.record()))):
        assert "refused" in trust.box.put(bad) and trust.held() is None, what


@pytest.mark.parametrize("how, why", [
    (lambda t: t.signed(t.record(project_id=new_id("prj"))), "the trust record is for"),
    (lambda t: t.signed(t.record(), key=owner_key("mallory")), "another person"),
    (lambda t: t.signed(t.record(), key=owner_key("mallory")) | {"signed_by": t.signed(t.record())["signed_by"]}, "signature"),
    (lambda t: t.signed(t.record()) | {"record": t.record(release_branch="attic")}, "signature"),
    (lambda t: t.signed(t.record(2)), "in version 2"),
    (lambda t: t.signed(t.record(trust_policy_digest="sha256:" + "c" * 64)), "another trust policy"),
    (lambda t: t.signed(t.record(builders=[])), "each builder has exactly"),
    (lambda t: t.signed(t.record()) | {"note": "x"}, "names exactly"),
    (lambda t: {"record": t.record()}, "names exactly"),
    (lambda t: "[]", "names exactly"), (lambda t: "{", "not a signed trust statement"),
    (lambda t: '{"record": 1, ' + json.dumps(t.signed(t.record()))[1:], "twice")])
def test_at_fr_rl_04_a_statement_that_is_not_the_owners_own_is_refused(trust, how, why):
    """AT-FR-RL-04: the file is the owner's, the statement in it is not theirs, not this project's or not whole."""
    line = trust.give(how(trust))
    assert "refused" in line and why in line, line
    assert trust.held() is None


def test_at_fr_rl_04_without_a_release_path_the_file_waits_and_a_crash_does_not_lose_it(trust, monkeypatch):
    """AT-FR-RL-04: the statement is written and the operation's own record is not: the next round finishes it, with one version."""
    f, put = trust.f, trust.f.cp.engine.put_record
    path = f.cp.release_paths.pop(f.prj)
    assert "waits" in trust.give(trust.signed(trust.record())) and trust.held() is None
    f.cp.release_paths[f.prj] = path

    def crash(kind, *a, **kw):
        if kind == "owner_operation":
            raise OSError("the machine went off")
        return put(kind, *a, **kw)
    monkeypatch.setattr(f.cp.engine, "put_record", crash)
    assert "waits" in trust.box.ops.step(f.prj)[0] and trust.held() == 1
    monkeypatch.setattr(f.cp.engine, "put_record", put)
    assert "applied" in trust.box.ops.step(f.prj)[0] and trust.held() == 1


def test_the_owners_tool_signs_the_trust_statement_and_the_plane_takes_it(trust, tmp_path):
    """AT-FR-RL-04: tools/reviewer_cli.py, from the file to the statement in force; it signs none that is incomplete or another project's."""
    def sign(record, project=trust.f.prj):
        (tmp_path / "t.json").write_text(json.dumps(record))
        args = SimpleNamespace(capability="PROJECT_TRUST", operation="record", project=project, hours=1, ref="d", status=None,
                               target=[f"trust=@{tmp_path / 't.json'}", "reason=r"])
        return reviewer_cli.owner_operation(trust.box.key[1], args, confirm=lambda shown: shown.split("Type exactly: ")[1].strip().strip("'\""))
    for record, project, why in ((trust.record(builders=[]), trust.f.prj, "each builder"), (trust.record(), new_id("prj"), "it is about")):
        with pytest.raises(ValidationError, match=why):
            sign(record, project)
    doc = sign(trust.record())
    trust.box.ops.now = lambda: datetime.now(timezone.utc)                   # the tool signs at the machine's time
    assert "applied" in trust.box.put(doc) and trust.held() == 1


# ------------------------------------------------------------------------------------------ the approved stack
STACK = {"format": "asmh-catalogue/1", "organisation_id": "acme", "approved_stack": [
    {"id": "stack-1", "category": "framework", "name": "FastAPI", "versions": ">=0.115,<1"},
    {"id": "stack-2", "category": "datastore", "name": "sqlite", "versions": "*", "profile": "another"}]}


@pytest.fixture
def phase3(desk, monkeypatch):  # noqa: F811
    """The desk of phase 2's tests, with the plane of phase 3 (the fixture `desk` composes phase 2)."""
    from tests.dev import phase2_research_world as PW
    later_machines(monkeypatch)
    start = PW.Plane.__init__
    monkeypatch.setattr(PW.Plane, "__init__", lambda self, research=None, **kw: start(self, research, phase=3, enabled_phase=3, **kw))
    f, res, d = desk()
    assert isinstance(f.cp.late, LatePhases)
    return f, res, d


def test_at_fr_kn_02_the_owners_catalogue_reaches_research_admission_and_plans(phase3):
    """AT-FR-KN-02: from the signed decision in force; once it does not verify any more, nothing counts as approved."""
    f, res, d = phase3
    late, admission = f.cp.late, ApprovedStack(f.cp, f.prj)
    assert late.stack_names(f.prj) == () == tuple(admission) and late.stack_text(f.prj) is None and late.cite(f.prj) == 0
    assert d.place(d.catalog({**OWN, "approved_stack": ["redis"], "stack_catalogue": STACK}))[0] == "applied decision.json"
    assert late.stack_names(f.prj) == ("FastAPI",) == tuple(admission) and "FastAPI" in admission and len(admission) == 1
    assert "[stack-1]" in late.stack_text(f.prj)
    with f.cp.store.read() as u:
        view = ReadView(u)
        assert f.research.signals(view, f.prj, view.projection("task", res)).approved_stack == ("FastAPI", "redis")
    f.cp.maintenance(f.prj).jobs["knowledge"].fn()
    (c,) = records(f, "stack_citation")
    assert c.data["catalogue_digest"].startswith("sha256:") and late.cite(f.prj) == 0 and len(records(f, "stack_citation")) == 1
    f.p.eng.put_record("design_compilation", new_id("art"), {"project_id": f.prj, "content": {"interfaces": []}}, project_id=f.prj,
                       actor=IF.DESIGNER, idempotency_key="design")
    assert late.cite(f.prj) == 1 and len({r.data["plan_digest"] for r in records(f, "stack_citation")}) == 2
    f.cp.reviewer_trust = None
    assert late.stack_names(f.prj) == () and list(admission) == [] and late.stack_text(f.prj) is None


def test_at_fr_kn_02_a_catalogue_that_is_none_or_comes_another_way_is_refused(phase3):
    """AT-FR-KN-02: an unknown member, a version nobody can read, an unsigned change, and the K4 operation, which would drop the signed one."""
    from asmh.sched.phase2_owner_ops import OwnerOperations as Phase2Operations
    from asmh.sched.research_decisions import catalog_content
    f, _, d = phase3
    for bad in ({**STACK, "extra": 1}, {}, [], None, {**STACK, "approved_stack": [{**STACK["approved_stack"][0], "versions": "latest"}]}):
        with pytest.raises(ValidationError):
            catalog_content({**OWN, "stack_catalogue": bad})
    good = d.catalog({**OWN, "stack_catalogue": STACK})
    forged = json.loads(json.dumps(good))
    forged["body"]["content"]["stack_catalogue"]["approved_stack"][0]["name"] = "left-pad"
    assert "refused" in d.place(forged)[0] and not records(f, CATALOG_RECORD) and f.cp.late.stack_names(f.prj) == ()
    k4, olivia = Phase2Operations(f.cp), {"id": "olivia", "kind": "human"}
    with pytest.raises(PolicyDenied, match="signed file only"):
        k4.set_sources(f.prj, {**OWN, "stack_catalogue": STACK}, olivia, k4.sources(f.prj, olivia)["etag"])
    assert d.place(good)[0] == "applied decision.json"
    seen = k4.sources(f.prj, olivia)
    assert "stack_catalogue" not in seen["in_force"]
    with pytest.raises(PolicyDenied, match="signed file only"):
        k4.set_sources(f.prj, OWN, olivia, seen["etag"])
    assert f.cp.late.stack_names(f.prj) == ("FastAPI",)


def test_at_fr_kn_02_before_phase_3_no_catalogue_is_taken(desk):  # noqa: F811
    """AT-FR-KN-02: the signed decision is refused whole, so the owner knows."""
    f, _, d = desk()
    assert "phase 3" in d.place(d.catalog({**OWN, "stack_catalogue": STACK}))[0]
    assert owner_catalog(f.cp, f.prj) == (False, None) and tuple(ApprovedStack(f.cp, f.prj)) == ()


# ------------------------------------------------------------------------------------------ several versions of a critical part
def test_at_fr_tg_11_the_owner_allows_several_versions_and_takes_it_back(product):
    """AT-FR-TG-11 (FR-TG-11, LLD C03.8): so many, for this project, until withdrawn; the signature is asked for at every reading."""
    f, box, _ = product
    ask = box.ops.nversion_approved
    yes = {"candidates": "3", "reason": "payments may not fail"}
    assert not ask(f.prj)
    for what, bad in box.refused_forms("NVERSION", "approve", yes):
        assert "refused" in box.put(bad) and not ask(f.prj), what
    early = box.sign("NVERSION", "approve", yes, minutes=30)
    assert "applied" in box.give("NVERSION", "approve", yes, minutes=20)
    assert ask(f.prj) and ask(f.prj, 3) and not ask(f.prj, 4) and not ask(f.prj, 1) and not ask(f.prj, True) and not ask(new_id("prj"))
    register = box.ops.trust_of
    for trust in (lambda: None, lambda: owner_register({**box.key[0], "status": "REVOKED"}), lambda: owner_register(owner_key("someone")[0])):
        box.ops.trust_of = trust
        assert not ask(f.prj)
    box.ops.trust_of = register
    known = f.cp.directory
    f.cp.directory = Directory({"olivia": {"kind": "human", "roles": ["reviewer"]}})           # no owner any more
    assert not ask(f.prj)
    f.cp.directory = known
    assert ask(f.prj)
    assert "applied" in box.give("NVERSION", "withdraw", {"reason": "too dear"}, minutes=10) and not ask(f.prj)
    assert "signed later" in box.put(early) and not ask(f.prj)
    assert "applied" in box.give("NVERSION", "approve", {**yes, "candidates": "2"}) and ask(f.prj) and not ask(f.prj, 3)


def test_at_fr_tg_11_a_record_that_says_more_than_the_signed_file_allows_nothing(product):
    """AT-FR-TG-11: an altered record, and an old yes recorded once more after it was withdrawn."""
    f, box, _ = product
    assert "applied" in box.give("NVERSION", "approve", {"candidates": "2", "reason": "r"}, minutes=20)
    (yes,) = records(f, "owner_operation")

    def again(key, **change):
        f.cp.engine.put_record("owner_operation", new_id("art"), {**thaw(yes.data), **change}, project_id=f.prj, actor=IF.SVC, idempotency_key=key)
    assert "applied" in box.give("NVERSION", "withdraw", {"reason": "r"}, minutes=10)
    again("copy")
    assert not box.ops.nversion_approved(f.prj)
    forged = thaw(yes.data)["envelope"]
    forged["body"] |= {"granted_at": f.cp.clock.iso(), "target": {"candidates": "5", "reason": "r"}}
    again("forged", envelope=forged)
    assert not box.ops.nversion_approved(f.prj)


@pytest.mark.parametrize("operation, target, why", [
    ("approve", {"candidates": "1", "reason": "r"}, "one of 2"), ("approve", {"candidates": "6", "reason": "r"}, "one of 2"), ("approve", {"reason": "r"}, "names exactly"),
    ("approve", {"candidates": "2"}, "names exactly"), ("withdraw", {"candidates": "2", "reason": "r"}, "names exactly"), ("raise", {"reason": "r"}, "no owner operation")])
def test_at_fr_tg_11_another_number_or_form_is_refused(product, operation, target, why):
    """AT-FR-TG-11: K5 knows 2 to 5 candidates."""
    f, box, _ = product
    assert why in box.give("NVERSION", operation, target) and not box.ops.nversion_approved(f.prj)


def test_at_fr_tg_11_before_phase_5_nobody_allows_it(plane, tmp_path):  # noqa: F811
    """AT-FR-TG-11: the file is refused, so the owner knows."""
    f = plane(phase=4)
    f.new_product()
    box = Inbox(f, tmp_path)
    assert "phase 5" in box.give("NVERSION", "approve", {"candidates": "2", "reason": "r"}) and not box.ops.nversion_approved(f.prj)


# ------------------------------------------------------------------------------------------ the end of a project
def test_at_fr_op_05_the_owners_file_asks_whether_the_project_ends(product):
    """AT-FR-OP-05: it asks once more in full and ends nothing; a plane that cannot do it yet keeps the file."""
    f, box, _ = product
    asked, said = [], {"why": None}

    def ask(project, reason, binds):
        if said["why"]:
            raise PreconditionFailed(said["why"])
        asked.append((project, reason, binds))
        return "apr_1"
    order = ("PROJECT_END", "ask", {"reason": "nobody uses it"})
    assert "phase 6" in box.give(*order, minutes=30)
    f.cp.engine.enabled_phase = 6
    for what, bad in box.refused_forms(*order):
        assert "refused" in box.put(bad) and asked == [], what
    assert "names exactly" in box.give("PROJECT_END", "ask", {"reason": "r", "archive": "none"}, minutes=25) and asked == []
    assert "no owner operation" in box.give("PROJECT_END", "end", {"reason": "r"}, minutes=25) and asked == []
    f.cp.late.retirement = None
    assert "waits: the retirement of projects is not composed" in box.give(*order, minutes=20)
    f.cp.late.retirement = SimpleNamespace(ask=ask)
    (line,) = box.ops.step(f.prj)
    with f.cp.store.read() as u:
        assert "applied" in line and asked == [(f.prj, "nobody uses it", project_binds(ReadView(u), f.prj))]
    said["why"] = "project is DESIGN"
    assert "refused" in (line := box.give(*order)) and "cannot be ended now: project is DESIGN" in line and len(asked) == 1
