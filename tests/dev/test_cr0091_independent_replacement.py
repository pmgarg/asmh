"""CR-0091 (owner decision F of 27 December 2026, FR-POL-06): the person who wrote a replacement QA obligation never approves it. An owner
or a QA reviewer who did not write it does, and the owner's protected registers must say that the two keys belong to two people.

The check trusts the two registers (governance) and the hash-chained log. Untrusted: every file in the review directory and the request
the runner writes. Probes: ABSENT (no approval, no `person`), EMPTY (no object, no reason), OLDER COPY (an approval of another manifest),
ALTERED WITH ITS METADATA (body or shown request changed), ALTERNATE PATH (the same person's second key, the owner's own QA key)."""
from __future__ import annotations

import copy
import json
import os
from datetime import datetime, timedelta, timezone

import pytest

from asmh.core.api import PolicyDenied, ValidationError, new_id, record_digest, thaw
from asmh.evals import qa_review as Q
from asmh.sched.api import OwnerOperations
from asmh.verify.api import register_entry, replacement_approval_body, sign_attestation
from asmh.verify.manifest import RuntimeManifestRegistry, declared_obligations, manifest_obligations, replaced_obligations
from tests.dev import test_cp33_independent_qa as T
from tests.dev import test_product_validation as TPV
from tests.dev.owner_signing import owner_key, owner_register, signed_operation
from tests.dev.test_cp33_independent_qa import loaded  # noqa: F401 - a fixture
from tests.dev.test_ir2_ver04 import QB, WRONG, journey, manifest
from tests.dev.test_product_validation import AGENT, QA, REQV

WHY = [{"obligation": f"a-1.{f}", "by": ["a-2.code"], "reason": "check 1 does not show it"} for f in ("code", "body.result")]


class Correction(T.World):
    """A registered manifest, and its author's signed correction in the review directory (an open defect ticket is about a check)."""

    def __init__(self, loaded, tmp_path):  # noqa: F811
        super().__init__(loaded, tmp_path)
        self.people = {}
        self.pv.qa_signers = self.ch.signers = lambda: T.register(**self.people)
        self.ch.step(self.pv, self.prj)
        self.deliver(self.signed())
        self.pv._open_obligations = lambda pid: {"a-1.code"}
        self.ch.step(self.pv, self.prj)
        self.d = self.ch.folder(self.prj)
        packet = json.loads((self.d / Q.CORRECTION_FILE).read_text())
        self.answer = Q.answer(packet, self.loaded, ask=T.typed("", "2"), **T.signer(), replaced=WHY)
        self.said = self.deliver(self.answer)

    @property
    def request(self):
        return json.loads((self.d / Q.REPLACEMENT_FILE).read_text())

    def approve(self, who=None, change=lambda b: None):
        """An approval as somebody would write it who does not use our tool: nothing but the plane judges it."""
        who, r = who or T.approver(), self.request
        body = replacement_approval_body(project_id=r["project_id"], signed_manifest=r["signed_manifest"], reason="it still shows it",
                                         replaced=[x["obligation"] for x in r["replaced"]], qa_identity=who["identity"],
                                         key_id=who["key_id"], approved_at="2026-12-27T05:00:00Z", use=who["use"])
        change(body)
        return dict(who["sign"](body))

    def give(self, approval):
        (self.d / Q.APPROVAL_FILE).write_text(approval if isinstance(approval, str) else json.dumps(approval))
        os.utime(self.d / Q.APPROVAL_FILE, (1_700_000_000, 1_700_000_000))         # not just being copied
        return self.ch.step(self.pv, self.prj)

    def versions(self):
        return sorted(x.data["record"]["manifest_version"] for x in self.p.listing("record:runtime_manifest"))

    def refused(self, approval, why):
        assert "refused" in self.give(approval)[0], self.versions()
        assert why in (self.d / Q.APPROVAL_REFUSAL_FILE).read_text()
        assert not (self.d / Q.APPROVAL_FILE).exists() and (self.d / Q.DECISION_FILE).exists() and self.versions() == [1]
        assert [n["kind"] for n in self.ch.needs(self.pv, self.prj)] == ["QA_REPLACEMENT"]


@pytest.fixture
def c(loaded, tmp_path):  # noqa: F811
    return Correction(loaded, tmp_path)


def test_a_signed_correction_waits_and_another_qa_reviewer_lets_it_through(c):
    assert "waits for an independent approval of 2 replacements" in c.said[0] and c.versions() == [1]
    assert c.ch.step(c.pv, c.prj) == [] and [n["kind"] for n in c.ch.needs(c.pv, c.prj)] == ["QA_REPLACEMENT"]
    assert Q.request_problems(c.request) == []
    shown = []
    ask = T.typed("", "check 2 shows the refusal")                                  # an empty reason is asked again
    ok = Q.approve(c.request, ask=lambda t: (shown.append(t), ask(t))[1], **T.approver())
    assert "as it was (v1)" in shown[0] and "a-1.body.result is replaced by a-2.code" in shown[0] and "states its reason" in shown[1]
    assert "registered" in c.give(ok)[0] and c.versions() == [1, 2]
    row = max((thaw(x.data) for x in c.p.listing("record:runtime_manifest")), key=lambda x: x["record"]["manifest_version"])
    assert row["record"]["manifest"]["replacement_decision"]["by"] == {"kind": "human", "id": "rhea"}
    assert row["attestation"]["qa"]["id"] == "quinn" and row["replacement_approval"]["reason"] == "check 2 shows the refusal"
    assert c.pv.manifest_ready(c.prj) == (True, "") and c.ch.needs(c.pv, c.prj) == []


def test_the_author_never_approves_their_own_replacement(c):
    with pytest.raises(PolicyDenied, match="author never approves"):
        Q.approve(c.request, ask=T.typed("fine"), **T.signer())
    c.refused(c.approve(T.signer()), "quinn wrote it")
    assert "registered" in c.give(c.approve())[0]                                   # the refused one spoiled nothing


@pytest.mark.parametrize("people, why", [
    ({"second": {"person": " quinn  ONE"}}, "are the same person"),                  # their second key under another name
    ({"second": {"person": "QuinnOne"}}, "are the same person"),                     # V-YB-03: names that differ by a space only
    ({"second": {"person": None}}, "do not say which person holds the key of rhea"),
    ({"author": {"person": None}}, "do not say which person holds the key of quinn"),
    ({"second": {"status": "REVOKED"}}, "not an ACTIVE QA key"),
    ({"second": {"identity": "quinn"}}, "not an ACTIVE QA key")])
def test_two_keys_are_no_proof_of_two_people(c, people, why):
    c.people = people
    c.refused(c.approve(), why)


@pytest.mark.parametrize("change, why", [
    (lambda b: b.update(signed_manifest="sha256:" + "0" * 64), "for another manifest"),
    (lambda b: b.update(project_id="prj_other"), "for another manifest"),
    (lambda b: b["replaced"].pop(), "exactly the obligations"),
    (lambda b: b.update(reason="  "), "states no reason"),
    (lambda b: b.update(use="QUALIFIED"), "of its own use"),
    (lambda b: b.update(format="asmh-qa-verdict/1"), "format is not")])
def test_an_approval_of_something_else_is_none(c, change, why):
    c.refused(c.approve(change=change), why)


def test_an_altered_an_unregistered_and_an_empty_approval_are_none(c, tmp_path):
    a = c.approve()
    c.refused({**a, "body": {**a["body"], "reason": "changed"}, "body_digest": None}, "does not verify")
    key, pub = T.second_key("stranger")
    c.refused(c.approve({"identity": "stranger", "key_id": register_entry(pub, "stranger", use="DEVELOPMENT", registered_by="x")["key_id"],
                         "use": "DEVELOPMENT", "sign": lambda b: sign_attestation(b, key)}), "not an ACTIVE QA key")
    for empty in ("{}", "[]", "not json", "null "):
        if empty.strip() == "null":                                                 # says nothing at all: the plane goes on waiting
            assert c.give(empty) == [] and c.versions() == [1]
            continue
        c.refused(empty, "not a signed QA attestation")


def test_an_approval_counts_for_one_signed_manifest_only(c):
    """OLDER COPY: the author signs the correction again (another reason); the approval of the first one does not carry over."""
    old = c.approve()
    packet = json.loads((c.d / Q.CORRECTION_FILE).read_text())
    again = Q.answer(packet, c.loaded, ask=T.typed("", "2"), **T.signer(), replaced=[{**r, "reason": "another"} for r in WHY])
    c.deliver(again)
    assert c.request["replaced"][0]["reason"] == "another"
    c.refused(old, "for another manifest")
    assert "registered" in c.give(c.approve())[0]


@pytest.mark.parametrize("change, why", [
    (lambda r: r["replaced"][0]["after"][0].update(mandatory=False), "not shown with what replaces it"),
    (lambda r: r["replaced"][0]["before"][0]["obligation"]["oracle"].update(expected=1), "not shown as it was"),
    (lambda r: r["replaced"][0].update(before=[]), "not shown as it was"),
    (lambda r: r["replaced"][0].update(reason="the owner wants it"), "not shown with what replaces it"),
    (lambda r: r["manifest"]["checks"].pop(), "not the one its author signed"),
    (lambda r: r["packet"].update(previous=[]), "not the one its author answered"),
    (lambda r: r["author"].update(identity="somebody"), "another author"),
    (lambda r: r["signed_body"].update(attested_at="2027-01-01T00:00:00Z"), "not the one the approval would name"),
    (lambda r: r.update(replaced=[]), "shows no replacement"), (lambda r: r.pop("packet"), "malformed")])
def test_the_approver_signs_nothing_that_the_runner_shows_wrongly(c, change, why):
    r = copy.deepcopy(c.request)
    change(r)
    with pytest.raises(PolicyDenied, match=why):
        Q.approve(r, ask=T.typed("fine"), **T.approver())


def test_an_approver_whose_key_is_revoked_later_vouches_for_nothing(c):
    c.give(c.approve())
    c.people = {"second": {"status": "REVOKED"}}
    ok, why = c.pv.manifest_ready(c.prj)
    assert not ok and "replaces ['a-1.body.result', 'a-1.code'], and" in why and "not ACTIVE" in why


def test_a_manifest_registered_before_the_rule_counts_no_more(c, monkeypatch):
    """A replacement whose record holds only its author's signature (as every one before CR-0091) needs a new manifest."""
    real = RuntimeManifestRegistry._store
    monkeypatch.setattr(RuntimeManifestRegistry, "_store", lambda self, m, req, *, produced_by, extra=None: real(
        self, m, req, produced_by=produced_by, extra={k: v for k, v in extra.items() if k != "replacement_approval"}))
    c.give(c.approve())
    assert c.versions() == [1, 2]
    ok, why = c.pv.manifest_ready(c.prj)
    assert not ok and "no independent person approved that" in why


def _sign_again(c, who, why=WHY):
    """``who`` answers the same packet and signs it: the same checks under another signature."""
    packet = json.loads((c.d / Q.CORRECTION_FILE).read_text())
    return c.deliver(Q.answer(packet, c.loaded, ask=T.typed("", "2"), **who, replaced=why))


def _third():
    key, pub = T.second_key("thea")
    return (register_entry(pub, "thea", use="DEVELOPMENT", registered_by="owner", person="Thea Four"),
            {"identity": "thea", "key_id": register_entry(pub, "thea", use="DEVELOPMENT", registered_by="x")["key_id"], "use": "DEVELOPMENT",
             "sign": lambda b: sign_attestation(b, key)})


def test_the_first_author_stays_the_author_when_a_colleague_signs_the_same_content(c):
    """V-ZA-03: rhea wrote it, quinn signs the same checks (with other words for the reason): rhea does not approve, nor does quinn."""
    _sign_again(c, T.approver())
    _sign_again(c, T.signer(), [{**r, "reason": "said otherwise"} for r in WHY])
    assert c.request["author"]["identity"] == "quinn" and c.request["replaced"][0]["reason"] == "said otherwise"
    c.refused(c.approve(), "rhea wrote it")
    c.refused(c.approve(T.signer()), "quinn wrote it")
    entry, thea = _third()                                                          # the way on: somebody who signed none of it
    real = c.pv.qa_signers
    c.pv.qa_signers = c.ch.signers = lambda: type(real())([*real().entries, entry])
    assert "registered" in c.give(c.approve(thea))[0] and c.pv.manifest_ready(c.prj) == (True, "")


def test_the_person_of_an_earlier_author_is_asked_too(c):
    """ALTERNATE PATH: rhea wrote it first; her other identity approves what quinn signed. Her first key has ended since."""
    _sign_again(c, T.approver())
    _sign_again(c, T.signer())
    entry, thea = _third()
    c.people = {"second": {"status": "REVOKED"}}
    real = c.pv.qa_signers
    c.pv.qa_signers = c.ch.signers = lambda: type(real())([*real().entries, {**entry, "person": T.register().entries[1]["person"]}])
    c.refused(c.approve(thea), "rhea and thea are the same person")


def test_a_request_from_before_its_checks_were_kept_bars_its_author_by_their_names(c):
    reg = c.pv.registry(c.prj)
    row = {**reg._records("replacement_request")[0], "author": {"identity": "rhea"}, "signed_manifest": "sha256:" + "1" * 64}
    old = {k: v for k, v in row.items() if k not in ("holds", "record")}
    real = reg._records
    reg._records = lambda name: real(name) + ([old] if name == "replacement_request" else [])
    assert reg._replacement_authors(c.answer["manifest"], ["a-1.code"], 2, "quinn") == ["quinn", "rhea"]
    old["replaced"] = [{"obligation": "a-1.code", "by": ["something.else"]}]
    assert reg._replacement_authors(c.answer["manifest"], ["a-1.code"], 2, "quinn") == ["quinn"]
    old["replaced"] = row["replaced"]
    old["version"] = 3                                                              # signed after the version that is asked about
    assert reg._replacement_authors(c.answer["manifest"], ["a-1.code"], 2, "quinn") == ["quinn"]


def test_who_signed_the_version_that_first_held_the_check_wrote_it(c):
    """rhea lets a check of quinn's first version take over: quinn wrote it, so quinn does not approve that."""
    reg = c.pv.registry(c.prj)
    m = copy.deepcopy(reg.latest_active().manifest)
    other = next(o["id"] for o in [*m["journeys"], *m["checks"]] if not o["id"].startswith("a-1"))
    m["replacements"] = [{"obligation": "a-1.code", "by": [other], "reason": "r"}]
    assert reg._replacement_authors(m, ["a-1.code"], 2, "rhea") == ["quinn", "rhea"]


# ---------------------------------------------------------------------------------------------- the owner approves
class Owner:
    def __init__(self, c, tmp_path, person="Olivia Three"):
        self.c, self.person = c, person
        c.p.cp.products[c.prj] = c.pv
        self.ops = c.p.cp.owner_operations = OwnerOperations(c.p.cp, tmp_path / "ops", trust_of=self.register, clock=lambda: datetime.now(timezone.utc))
        c.pv.owner_entries = c.p.cp.owner_entries                                   # as the plane composes it
        self.d = tmp_path / "ops" / c.prj
        self.ops.step(c.prj)

    def register(self):
        return owner_register({**owner_key("olivia")[0], **({"person": self.person} if self.person else {})})

    def waiting(self):
        return json.loads((self.d / "questions.json").read_text()).get("replacements")

    def sign(self, digest, **target):
        now = datetime.now(timezone.utc)
        self.d.mkdir(parents=True, exist_ok=True)
        (self.d / "op.json").write_text(json.dumps(signed_operation({
            "capability": "QA_REPLACEMENT", "operation": "approve", "projects": [self.c.prj],
            "target": {"signed": digest, "reason": "read both", **target}, "decision_ref": "d", "nonce": new_id("evt"),
            "granted_at": (now - timedelta(minutes=1)).isoformat(), "expires_at": (now + timedelta(hours=1)).isoformat()}, key=owner_key("olivia"))))
        return self.ops.step(self.c.prj)[0]


def test_an_owner_who_did_not_write_it_approves_it(c, tmp_path):
    o = Owner(c, tmp_path)
    (row,) = o.waiting()
    assert row["signed_manifest"] == record_digest(c.answer["signed"]["body"]) and row["author"]["identity"] == "quinn"
    assert "oracle" not in json.dumps(row)                                          # names and digests; the file on the runner has the checks
    assert "applied" in o.sign(row["signed_manifest"])
    assert not o.waiting() and "registered" in c.ch.step(c.pv, c.prj)[0]
    m = c.pv.registry(c.prj).latest_active()
    assert m.manifest["replacement_decision"]["by"] == {"kind": "human", "id": "olivia"} and c.pv.manifest_ready(c.prj) == (True, "")
    assert "waits for the approval" in o.sign(row["signed_manifest"])               # nothing waits any more


@pytest.mark.parametrize("person, why", [("Quinn One", "are the same person"), (None, "do not say which person holds the key of olivia")])
def test_an_owner_who_is_the_author_or_may_be_is_refused(c, tmp_path, person, why):
    o = Owner(c, tmp_path, person)
    out = o.sign(c.request["signed_manifest"])
    assert "refused" in out and why in out and c.ch.step(c.pv, c.prj) == [] and c.versions() == [1]


@pytest.mark.parametrize("person, why", [("Rhea Two", "rhea and olivia are the same person"), ("Quinn One", "quinn and olivia are the same person")])
def test_an_owner_who_is_an_earlier_author_is_refused(c, tmp_path, person, why):
    people = {e["identity"]: e["person"] for e in T.register().entries}
    assert person in people.values()
    _sign_again(c, T.approver())
    _sign_again(c, T.signer())
    o = Owner(c, tmp_path, person)
    out = o.sign(c.request["signed_manifest"])
    assert "refused" in out and why in out and c.versions() == [1]


@pytest.mark.parametrize("registered", [False, True])
def test_the_register_is_asked_who_the_owner_is_whenever_the_approval_counts(c, tmp_path, registered):
    """V-ZA-02 for CR-0091: the register is corrected after the owner's approval, before or after the manifest is registered."""
    o = Owner(c, tmp_path)
    assert "applied" in o.sign(c.request["signed_manifest"])
    if registered:
        assert "registered" in c.ch.step(c.pv, c.prj)[0] and c.pv.manifest_ready(c.prj) == (True, "")
    o.person = "Quinn One"
    if registered:
        ok, why = c.pv.manifest_ready(c.prj)
        assert not ok and "quinn and olivia are the same person" in why
        o.person = "Olivia Three"                                                   # a slip of the register, put right
        assert c.pv.manifest_ready(c.prj) == (True, "")
    else:
        assert "does not count" in c.ch.step(c.pv, c.prj)[0] and c.ch.step(c.pv, c.prj) == [] and c.versions() == [1]
        assert "quinn and olivia are the same person" in (c.d / Q.APPROVAL_REFUSAL_FILE).read_text()
        o.ops.step(c.prj)
        assert o.waiting()                                                          # it is asked for again
        assert "registered" in c.give(c.approve())[0]                               # rhea still can


def test_the_owner_approves_only_what_waits(c, tmp_path):
    o = Owner(c, tmp_path)
    assert "no signed QA manifest" in o.sign("sha256:" + "0" * 64)
    assert "names exactly" in o.sign(c.request["signed_manifest"], more="x")
    assert c.ch.step(c.pv, c.prj) == [] and c.versions() == [1]


# ---------------------------------------------------------------------------------------------- the path without signatures (development)
def _second(author, decider, produced_by=AGENT, both=False):
    reg = RuntimeManifestRegistry(TPV.PROJECT, TPV.CLOCK, human_roles=lambda i: {**TPV.ROLES, "own": {"owner"}}.get(i, ()))
    first = manifest(WRONG)
    reg.attest_obligations([*first["journeys"], *first["checks"]], QA)
    reg.register(first, REQV, produced_by=AGENT)
    m = manifest(journey("J-right"), replacements=[{"obligation": "J-wrong", "by": ["J-right"], "reason": "wrong control"}])
    reg.attest_obligations(m["journeys"], author)
    if both:
        reg.attest_obligations(m["journeys"], both)
    return reg.register(m, REQV, produced_by=produced_by, decided_by=decider, reason="wrong control")


OWN = {"kind": "human", "id": "own"}


@pytest.mark.parametrize("decider", [QB, OWN])
def test_without_signatures_another_qa_or_an_owner_decides(decider):
    assert _second(QA, decider).manifest["replacement_decision"]["by"] == decider


@pytest.mark.parametrize("kw", [{"author": QA, "decider": QA}, {"author": QA, "decider": QB, "produced_by": QB},
                                {"author": QA, "decider": QB, "both": QB}])
def test_without_signatures_no_author_decides(kw):
    with pytest.raises(ValidationError, match="its author never approves it"):
        _second(**kw)


def test_with_the_verification_service_the_approver_reads_the_checks_in_the_authors_answers(loaded, tmp_path):  # noqa: F811
    """Owner decision I: the request that the runner writes names checks by digest. Nothing is approved until the author's answers fill it in."""
    from asmh.verify.api import filled_in
    from asmh.verify.acceptance_suite import outline
    w, taken = T.World(loaded, tmp_path), []
    w.pv.qa_signers = w.ch.signers = lambda: T.register()
    w.pv.remote, w.ch.suite = object(), {k: v for k, v in loaded.items() if k != "suite"}
    w.ch.answers = lambda packet: {"manifest": outline(taken[-1]["manifest"]), "signed": taken[-1]["signed"]} if taken else None
    w.ch.step(w.pv, w.prj)
    taken.append(w.signed())
    assert "registered" in w.ch.step(w.pv, w.prj)[-1] and w.ch.step(w.pv, w.prj) == []        # the same answer again changes nothing
    w.pv._open_obligations = lambda pid: {"a-1.code"}
    w.ch.step(w.pv, w.prj)
    d = w.ch.folder(w.prj)
    taken.append(Q.answer(json.loads((d / Q.CORRECTION_FILE).read_text()), loaded, ask=T.typed("", "2"), **T.signer(), replaced=WHY))
    assert "waits for an independent approval of 2 replacements" in w.ch.step(w.pv, w.prj)[-1] and w.ch.step(w.pv, w.prj) == []
    ask = json.loads((d / Q.REPLACEMENT_FILE).read_text())
    assert "/add" not in json.dumps(ask)
    for known in ([], [taken[1]["manifest"]] * 2):
        given = filled_in(ask, known) if not known else {**filled_in(ask, known), "replaced": ask["replaced"]}
        with pytest.raises(PolicyDenied, match="by its digest only"):
            Q.approve(given, ask=T.typed("I trust it"), **T.approver())
    whole = filled_in(ask, [a["manifest"] for a in taken])
    assert Q.request_problems(whole) == [] and "/add" in json.dumps(whole["replaced"])
    (d / Q.APPROVAL_FILE).write_text(json.dumps(Q.approve(whole, ask=T.typed("it shows the same"), **T.approver())))
    assert "registered" in w.ch.step(w.pv, w.prj)[-1] and not (d / Q.REPLACEMENT_FILE).exists() and not (d / Q.APPROVAL_FILE).exists()
    assert w.pv.manifest_ready(w.prj) == (True, "") and w.ch.step(w.pv, w.prj) == []


# ---------------------------------------------------------------------------------------------- what a view may leave out
def views(settle=(), back=(), more=()):
    """A manifest whose settling operation is declared to take an expense out of the views ``settle``."""
    m = manifest()
    m["interfaces"]["api"] += [{"name": "settle_expense", "kind": "update", "entity": "expense", "required": ["id"], "takes_out_of": list(settle),
                                **({"puts_back_into": list(back)} if back else {})}, *more]
    return m


PAGE, ALWAYS = "page:expenses", [{"obligation": "view:page:expenses", "by": ["view:page:expenses"], "reason": "the page shows open expenses"}]
PAID = {"view": PAGE, "when": {"status": ["paid"]}}


def registry(first):
    reg = RuntimeManifestRegistry(TPV.PROJECT, TPV.CLOCK, human_roles=lambda i: TPV.ROLES.get(i, ()))
    reg.attest_obligations(first["journeys"], QA)
    reg.register(first, REQV, produced_by=QA)
    return reg


@pytest.mark.parametrize("before, after", [
    (views(), views([PAGE])), (views([PAID]), views([PAGE])), (views([PAID]), views([{"view": PAGE, "when": {"status": ["paid", "open"]}}])),
    (views([PAGE], [PAID]), views([PAGE])),
    (views(), views(more=[{"name": "hide_expense", "kind": "update", "entity": "expense", "required": ["id"], "takes_out_of": [PAGE]}]))],
    ids=["none to all", "some to all", "one value more", "no longer brought back", "a new operation"])
def test_a_view_that_may_leave_out_more_than_before_needs_another_person(before, after):
    """The verifier's note on V-ZE-01: a declaration excuses what an earlier version called a fault, so it is replaced like a check."""
    reg = registry(before)
    with pytest.raises(ValidationError, match="changes or drops declaration view:page:expenses of v1 without a listed replacement"):
        reg.register(after, REQV, produced_by=QA)
    listed = {**after, "replacements": ALWAYS}
    with pytest.raises(ValidationError, match="FR-POL-06"):
        reg.register(listed, REQV, produced_by=QA, decided_by=QA, reason="the page shows open expenses")
    assert reg.register(listed, REQV, produced_by=QA, decided_by=QB, reason="checked with the design").version == 2


def _declares(change):
    m = views()
    m["interfaces"]["page_views"] = {"expenses": "expense"}
    m["dependencies"] = [{"name": "ledger", "role": "EXTERNAL_READWRITE"}]
    change(m)
    return m


def _op(m, name):
    return next(o for o in m["interfaces"]["api"] if o["name"] == name)


@pytest.mark.parametrize("change, what", [
    (lambda m: m["interfaces"]["page_views"].update(expenses="other"), "view:page:expenses"),
    (lambda m: _op(m, "settle_expense").update(kind="action"), "operation:settle_expense"),
    (lambda m: _op(m, "settle_expense").update(entity="other"), "operation:settle_expense"),
    (lambda m: _op(m, "settle_expense").update(required=[]), "operation:settle_expense"),
    (lambda m: _op(m, "settle_expense").update(transform={"note": ["casefold"]}), "operation:settle_expense"),
    (lambda m: m["dependencies"][0].update(role="CACHE"), "dependency:ledger")],
    ids=["a page of another entity", "another kind", "another entity", "nothing required", "a transform", "another role"])
def test_a_changed_declaration_is_replaced_by_another_person(change, what):
    """V-XDD-04: a page said to show another entity was compared with nothing from then on, and nobody was asked or told."""
    old, new = _declares(lambda m: None), _declares(change)
    got = [p["id"] for p, _keep in replaced_obligations(manifest_obligations(old, 1), new, [], [])]
    assert got == [what] and replaced_obligations(manifest_obligations(old, 1), _declares(lambda m: None), [], []) == []
    reg = registry(old)
    listed = {**new, "replacements": [{"obligation": what, "by": [what], "reason": "the design says so"}]}
    with pytest.raises(ValidationError, match=f"changes or drops declaration {what} of v1 without a listed replacement"):
        reg.register(new, REQV, produced_by=QA)
    with pytest.raises(ValidationError, match="FR-POL-06"):
        reg.register(listed, REQV, produced_by=QA, decided_by=QA, reason="the design says so")
    assert reg.register(listed, REQV, produced_by=QA, decided_by=QB, reason="checked with the design").version == 2


@pytest.mark.parametrize("change, what", [
    (lambda m: m["interfaces"]["api"].remove(_op(m, "settle_expense")), "drops declared operation"),
    (lambda m: m["profile"]["oracles"].remove("STATE_MODEL"), "drops declared oracle"),
    (lambda m: m["dependencies"].clear(), "drops declared dependency")])
def test_what_was_declared_is_never_dropped(change, what):
    with pytest.raises(ValidationError, match=what):
        registry(_declares(lambda m: None)).register(_declares(change), REQV, produced_by=QA)


def test_the_same_declaration_in_other_words_order_or_with_a_new_view_needs_nobody():
    two = {"view": PAGE, "when": {"status": ["paid", "void"]}}
    reg = registry(views([two, "list_expenses"]))
    after = views(["list_expenses", {"view": PAGE, "when": {"status": ["void", "paid"]}}],
                  more=[{"name": "list_open_expenses", "kind": "list", "entity": "expense"}])
    assert reg.register(after, REQV, produced_by=QA).version == 2


def test_the_author_and_the_approver_read_what_the_views_may_leave_out(c, monkeypatch):
    """Both sign the digest of the manifest, so both are shown the declaration in plain words before they type the phrase."""
    said = "after settle_expense when status is paid, page:expenses may leave out the expense, and that is no fault"
    real = Q.build_manifest

    def declared(packet, *a):
        m = real({**packet, "previous": [o for o in packet["previous"] if o["kind"] != "declaration"]}, *a)         # its own has no list
        m["interfaces"] = {**m["interfaces"], "api": views([PAID])["interfaces"]["api"], "page_views": {"expenses": "expense"}}
        return {**m, "replacements": Q.replacements(packet, m, a[-1])}
    monkeypatch.setattr(Q, "build_manifest", declared)
    packet = json.loads((c.d / Q.CORRECTION_FILE).read_text())
    packet["previous"].append(next(o for o in manifest_obligations(views(), 1) if o["id"] == "view:page:expenses"))
    shown, ask = [], T.typed("", "2")
    a = Q.answer(packet, c.loaded, ask=lambda t: (shown.append(t), ask(t))[1], **T.signer(), replaced=WHY)
    assert said in shown[-1] and "\n  page:expenses shows the records of expense\n" in shown[-1] and "view:page:expenses is replaced by view:page:expenses" in shown[-1]
    now = {o["id"]: o for o in [*a["manifest"]["checks"], *declared_obligations(a["manifest"])]}
    old = {o["id"]: o for o in [*c.request["manifest"]["checks"], *declared_obligations(views())]}
    first = {r["obligation"]: r["before"] for r in c.request["replaced"]}
    request = {**c.request, "manifest": a["manifest"], "packet": packet, "signed_body": a["signed"]["body"], "author": a["signed"]["body"]["qa"],
               "signed_manifest": record_digest(a["signed"]["body"]),
               "replaced": [{**r, "before": first.get(r["obligation"], [{"version": 1, "obligation": old.get(r["obligation"])}]),
                             "after": [now[b] for b in r["by"]]} for r in a["manifest"]["replacements"]]}
    assert Q.request_problems(request) == []
    shown.clear()
    Q.approve(request, ask=lambda t: (shown.append(t), T.typed("the design says so")(t) if len(shown) == 1 else T.typed()(t))[1], **T.approver())
    assert said in shown[0] and said in shown[-1]
