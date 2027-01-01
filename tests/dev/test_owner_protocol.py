"""Owner decision EV2-09 (2026-12-27): a paid run takes the evaluation protocol only under the owner's own signed review, bound to its
exact version and to the run (CR-0098: reservation, candidate, policy, budget, program and model; tests/dev/owner_protocol.py), written
by tools/reviewer_cli.py protocol-review.

Trusts: the reviewer register of the protected governance ref. Untrusted: the record. Probes: ABSENT, malformed, ALTERED, another scope,
another version, a signer who is not an active owner."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest

from asmh.core.api import thaw
from asmh.evals.api import load_protocol
from asmh.evals.protocol import PROTOCOL_REVIEW_FORMAT, checkout_scope, paid_run_scope, protocol_digest, protocol_review_body
from tests.dev import owner_protocol as P
from tests.dev.owner_policy import ROOT
from tests.dev.owner_signing import owner_key

sys.path.insert(0, str(ROOT / "tools"))
import reviewer_cli as CLI  # noqa: E402

RUN = "reservation:paid-1"
COMMIT, TREE, POLICY = "c" * 40, "d" * 40, "sha256:" + "e" * 64
MODEL = "claude-haiku-5-5"


def paid(run: str = RUN, usd: float = 5.0, program: str = "tests/dev/kvm_real_model_trial.py", model: str = MODEL,
         **settings: str) -> P.PaidRun:
    return P.PaidRun(run, usd, program, model, {"request": "full", **settings})


def scope_of(run: P.PaidRun, **over) -> dict:
    return {**paid_run_scope(reservation=run.reservation, commit=COMMIT, tree=TREE, policy_digest=POLICY, budget_usd=run.budget_usd,
                             program=run.program, model=run.model, settings=run.settings), **over}


@pytest.fixture(autouse=True)
def candidate(monkeypatch):
    """The checkout is the candidate COMMIT with the policy POLICY (`checkout_scope` itself: the last tests of this file)."""
    monkeypatch.setattr("asmh.evals.protocol.checkout_scope", lambda root, *, reservation, budget_usd, program, model, settings: scope_of(
        P.PaidRun(reservation, budget_usd, program, model, settings)))


def stamp(days: float = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def protocol_record(*, scope=(RUN,), decision="APPROVED", key=None, protocol=None, **over) -> dict:
    """What the owner's command writes; `scope`: runs, by their reservation, as a PaidRun or as a whole entry; `over` changes the body
    before it is signed."""
    scope = [scope_of(paid(e)) if isinstance(e, str) else scope_of(e) if isinstance(e, P.PaidRun) else e for e in scope]
    _entry, cred, _path = key or owner_key()
    body = {**protocol_review_body(protocol or load_protocol(), reviewer=cred.identity, decision=decision, reviewed_at=stamp(),
                                   decision_ref="test", scope=scope), **over}
    return {"format": PROTOCOL_REVIEW_FORMAT, "body": body, "signer": {"identity": cred.identity, "key_id": cred.key_id},
            "signature": cred.sign(body)}


def resigned(**over) -> dict:
    """A body the owner's key signed although the command never writes it."""
    r, cred = protocol_record(), owner_key()[1]
    body = {**r["body"], **over}
    return {**r, "body": body, "signature": cred.sign(body)}


def register(*entries) -> bytes:
    return json.dumps({"entries": list(entries) or [owner_key()[0]]}).encode()


def read(record, reg=None, run=paid()):
    raw = record if isinstance(record, bytes) else json.dumps(record).encode()
    return P.owner_signed_protocol(run, record=raw, register=reg or register())


def test_the_owners_command_signs_exactly_what_the_paid_run_needs(tmp_path):
    out, shown = tmp_path / "review.json", []

    def confirm(text):
        shown.append(text)
        return re.search(r"Type exactly: (.+)\n", text)[1]
    assert CLI.main(["protocol-review", "--credential-file", str(owner_key()[2]), "--decision", "APPROVED", "--decision-ref", "card",
                     "--scope", str(paid()), "--out", str(out)], confirm=confirm) == 0
    got = read(out.read_bytes())
    assert got.review.protocol_digest == protocol_digest(load_protocol()) and thaw(got.review.scope) == [scope_of(paid())]
    assert protocol_digest(got.protocol) == protocol_digest(load_protocol())
    for part in (RUN, scope_of(paid())["project_id"], protocol_digest(load_protocol()), COMMIT, TREE, POLICY, "at most USD 5 ", "tests/dev/kvm_real_model_trial.py", MODEL, "request full"):
        assert part in shown[0], part                                                           # the person sees what it is for
    assert got.as_report()["key"] == "GOVERNANCE" and got.as_report()["reviewer"] == owner_key()[0]["identity"]


def test_a_reservation_has_one_project_and_the_owner_sees_it():
    """CR-0098, DEC28-18: the project follows from the reservation, so no signature gives one to another project, whoever wrote the body."""
    from asmh.core.api import is_id
    from asmh.evals.protocol import project_of
    assert is_id(project_of(RUN), "prj") and project_of(RUN) == project_of(RUN) != project_of(RUN + "-resume-1")
    assert scope_of(paid())["project_id"] == project_of(RUN)
    for wrong in (project_of("reservation:other"), "", None):
        with pytest.raises(P.OwnerProtocolRefused, match="that reservation's project"):
            read(resigned(scope=[scope_of(paid(), project_id=wrong)]))
    with pytest.raises(P.OwnerProtocolRefused, match="that reservation's project"):                 # an approval from before the field
        read(resigned(scope=[{k: v for k, v in scope_of(paid()).items() if k != "project_id"}]))


def test_a_trial_goes_on_only_with_the_project_of_its_reservation(monkeypatch):
    from asmh.core.api import PolicyDenied
    from asmh.evals.protocol import project_of
    from tests.dev import kvm_real_model_trial as K
    mine = project_of(RUN)
    assert K.trial_project(RUN, None) == K.trial_project(f"{RUN}-resume-1", mine) == mine
    with pytest.raises(PolicyDenied, match="the kept trial is of prj_other: begin a new trial"):
        K.trial_project(f"{RUN}-resume-1", "prj_other")


def _altered():
    r = protocol_record(scope=("reservation:other",))
    return {**r, "body": {**r["body"], "scope": [scope_of(paid())]}}


@pytest.mark.parametrize("record,reg,why", [
    (lambda: b"{", None, "refused"), (lambda: b"[]", None, "refused"), (lambda: b"{}", None, "refused"),
    (lambda: b"[" * 100_000, None, "refused"),
    (lambda: protocol_record(scope=()), None, "but for no paid run"),
    (lambda: protocol_record(scope=("reservation:other",)), None, "is not for reservation:paid-1"),
    (lambda: protocol_record(scope=("",)), None, "scope is a list of runs"),
    (lambda: resigned(scope=[RUN]), None, "scope is a list of runs"),
    (lambda: resigned(scope=[{k: v for k, v in scope_of(paid()).items() if k != "policy_digest"}]), None, "scope is a list of runs"),
    (lambda: resigned(scope=[scope_of(paid(), budget_usd=True)]), None, "scope is a list of runs"),
    (lambda: resigned(scope=[scope_of(paid(), execution={"program": "p", "model": "m"})]), None, "scope is a list of runs"),
    (lambda: resigned(scope=[scope_of(paid(request=""))]), None, "scope is a list of runs"),
    (lambda: protocol_record(scope=(RUN, RUN)), None, "scope is a list of runs"),
    (lambda: protocol_record(scope=(RUN,), decision="CHANGES_REQUESTED"), None, "CHANGES_REQUESTED"),
    (lambda: protocol_record(protocol={**thaw(load_protocol()), "version": 99}), None, "another version"),
    (_altered, None, "refused"),
    (lambda: protocol_record(key=owner_key("someone-else")), None, "refused"),
    (lambda: protocol_record(key=owner_key("a-reviewer", "RELEVANCE_REVIEWER")), lambda: register(owner_key("a-reviewer", "RELEVANCE_REVIEWER")[0]), "refused"),
    (protocol_record, lambda: register({**owner_key()[0], "status": "REVOKED"}), "refused"),
    (protocol_record, lambda: register({**owner_key()[0], "expires_at": stamp(-1)}), "expired on"),
    (protocol_record, lambda: register({**owner_key()[0], "expires_at": "next year"}), "expires_at is a time like"),
    (lambda: protocol_record(reviewed_at="1999-01-01T00:00:00Z"), None, "dated 1999-01-01T00:00:00Z"),
    (lambda: protocol_record(reviewed_at=stamp(1)), None, "in the future"), (lambda: protocol_record(reviewed_at="today"), None, "dated today")],
    ids=["cut", "list", "empty", "deep", "no-scope", "other-run", "bad-scope", "reservation-alone", "no-policy", "no-budget", "no-settings", "empty-setting", "twice", "not-approved", "other-version", "altered", "unregistered",
         "not-an-owner", "revoked", "expired", "unreadable-expiry", "too-old", "future", "no-time"])
def test_any_other_record_opens_no_paid_run(record, reg, why):
    with pytest.raises(P.OwnerProtocolRefused, match=re.escape(why)):
        read(record(), reg() if reg else None)


def test_without_a_merged_review_the_run_is_refused_and_says_what_to_sign(monkeypatch):
    def absent(root, path):
        raise P.OwnerPolicyRefused(f"no owner's register at {path}")
    monkeypatch.setattr(P, "protected_register", absent)
    with pytest.raises(P.OwnerProtocolRefused, match="protocol-review --scope reservation:paid-1,usd=5,program="):
        P.owner_signed_protocol(paid())


def test_one_review_covers_both_reservations_of_a_pair_or_the_pair_is_refused():
    record = protocol_record(scope=(RUN, f"{RUN}-baseline"))
    kw = {"record": json.dumps(record).encode(), "register": register({**owner_key()[0], "expires_at": stamp(1)})}      # not expired yet
    assert [e["reservation"] for e in P.owner_signed_protocol(paid(), also=(paid(f"{RUN}-baseline"),), **kw).review.scope] == [
        RUN, f"{RUN}-baseline"]
    one = json.dumps(protocol_record()).encode()
    with pytest.raises(P.OwnerProtocolRefused, match="is not for reservation:paid-1-baseline"):
        P.owner_signed_protocol(paid(), also=(paid(f"{RUN}-baseline"),), record=one, register=register())


def test_every_paid_driver_asks_for_it_before_its_trial_opens():
    import inspect

    from tests.dev import kvm_real_model_trial as K
    from tests.dev import kvm_rm_research_slice as R
    from tests.dev import kvm_rm_slice2_t2 as S
    for of, opens in ((K._drive, "drive_trial(ledger_run"), (R.test_the_research_to_code_slice, "S.drive("),
                      (S.test_the_paired_simdjson_extension_task, "P.drive(")):
        text = inspect.getsource(of)
        assert text.index("owner_signed_protocol(") < text.index(opens) and "protocol=protocol" in text, of


@pytest.mark.parametrize("signed,why", [
    ({"candidate": {"commit": "1" * 40, "tree": TREE}}, "another candidate"), ({"candidate": {"commit": COMMIT, "tree": "1" * 40}}, "another candidate"),
    ({"policy_digest": "sha256:" + "1" * 64}, "another policy bundle"), ({"budget_usd": 4.99}, "at most USD 4.99"),
    (paid(program="tests/dev/kvm_real_e07_trial.py"), "another execution"), (paid(model="claude-opus-5-5"), "another execution"),
    (paid(request="service-only"), "another execution"), (paid(more="1"), "another execution"),
    (P.PaidRun(RUN, 5.0, "tests/dev/kvm_real_model_trial.py", MODEL), "another execution")],
    ids=["commit", "tree", "policy", "budget", "program", "model", "setting", "one-more-setting", "no-setting"])
def test_an_approval_for_the_same_reservation_covers_nothing_else(signed, why):
    """The owner's condition on CR-0098: protocol, candidate, policy, reservation, budget and execution are all exactly what was signed."""
    with pytest.raises(P.OwnerProtocolRefused, match=why):
        read(protocol_record(scope=[scope_of(signed) if isinstance(signed, P.PaidRun) else scope_of(paid(), **signed)]))


def test_a_run_may_cost_less_than_the_owner_approved_and_the_plane_asks_with_its_own_budget_and_policy():
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    got, trust = read(protocol_record(), run=paid(usd=1.0)), ReviewerTrust(ReviewerRegister([owner_key()[0]]))
    assert got.problems(trust) == [] and got.problems(trust, run=paid(), policy_digest=POLICY) == []
    assert "at most USD 5" in got.problems(trust, run=paid(usd=5.01))[0]
    assert "another policy bundle" in got.problems(trust, policy_digest="sha256:" + "0" * 64)[0]


@pytest.mark.parametrize("text", ["", RUN, f"{RUN},usd=5,program=x", f"{RUN},usd=five,program=x,model=m", f"{RUN},usd=5,program=x,model=",
                                  f"{RUN},usd=5,usd=5,program=x,model=m", f",usd=5,program=x,model=m",
                                  f"{RUN},usd=5,program=x,model=m,request=", f"{RUN},usd=5,program=x,model=m,=full"])
def test_the_owners_command_takes_only_a_whole_run(text, tmp_path):
    out = tmp_path / "review.json"
    assert CLI.main(["protocol-review", "--credential-file", str(owner_key()[2]), "--decision", "APPROVED", "--decision-ref", "card",
                     "--scope", text, "--out", str(out)], confirm=lambda t: re.search(r"Type exactly: (.+)\n", t)[1]) == 2 and not out.exists()


def test_the_candidate_is_the_commit_of_the_checkout_and_a_changed_file_is_no_candidate(tmp_path):
    from asmh.core.api import PolicyDenied, Unavailable
    from asmh.policy.api import BASE_BUNDLE, bundle_digest, read_bundle_files

    def git(*a):
        return subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@t", *a], check=True, capture_output=True,
                              text=True).stdout.strip()
    kw = {"reservation": RUN, "budget_usd": 5, "program": "p", "model": "m"}
    with pytest.raises(Unavailable):
        checkout_scope(tmp_path, **kw)
    git("init", "-q")
    (tmp_path / "f").write_text("1")
    git("add", "f")
    git("commit", "-qm", "1")
    got = checkout_scope(tmp_path, **kw)
    assert got["candidate"] == {"commit": git("rev-parse", "HEAD"), "tree": git("rev-parse", "HEAD^{tree}")}
    assert got["policy_digest"] == bundle_digest(read_bundle_files(BASE_BUNDLE))
    (tmp_path / "f").write_text("2")
    with pytest.raises(PolicyDenied, match="not the committed candidate"):
        checkout_scope(tmp_path, **kw)


def test_a_resume_goes_on_with_the_request_the_trial_was_signed_for(monkeypatch, tmp_path):
    """V-ZA-04: the kept trial's request decides what is executed, so the dispatch must be for the same one."""
    from tests.dev import kvm_real_model_trial as K
    (tmp_path / "trial.db").touch()
    monkeypatch.setattr(K.TR, "read_record", lambda state: {"config": {"request_variant": "service-only"}})
    kw = {"ledger_run": f"{RUN}-resume-1", "budget": 1.0, "environment": None, "process": {}}
    with pytest.raises(K.TR.TrialStateError, match="for the request 'service-only', this dispatch for 'full'"):
        K._open_generation(tmp_path, **kw)
    monkeypatch.setenv("ASMH_REQUEST_VARIANT", "service-only")
    with pytest.raises(K.TR.TrialStateError, match="stops here"):
        K._open_generation(tmp_path, **kw, anchor_witness=lambda *a: ["stops here"])
