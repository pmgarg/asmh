"""Checkpoint 27 / CP26-01: an owner decision is delivered at most once, and applied at most once.

Before (19f0ee5): ``owner_decision._deliver`` wrote the journal PUBLISHED when the staged copy was complete, then linked
it to the output name and only then wrote the receipt. When the publisher died after the link and before the receipt
and the channel then read and removed the delivered name (or moved it aside and its cleanup removed it), the staged
copy was left with one name, exactly as after a crash BEFORE the link: the retry linked it again (the same decision
was published twice) and marked the journal CONSUMED. The reviewer's probe (synthetic journal via ``_put_journal``,
``_stage`` with known bytes, ``os.link(staged, target)``, read then unlink the target, retry ``_deliver``) returned True,
republished the exact bytes and ended CONSUMED. The consumer (``SignedRequirementReview.step``) had no durable record of
which signed decision it had applied: a second delivery of an applied decision was left in place (map) or re-recorded
(review), never identified as a duplicate.

After:
* the publication intent is committed BEFORE the link: the staging journal write (PUBLISHED, ``intent`` n) is the
  intent, atomic (``_put_journal``); a PUBLISHED journal therefore always means "the link may have happened", unless
  the journal proves that intent was never linked (a POSIX-failed link with the staged inode holding one name:
  ``unlinked``);
* the consumer acknowledges every signed decision it applies: ``record:owner_decision_ack`` (keyed by the signed digest
  the publisher's journal binds as ``decision_digest``) is created create-only IN THE SAME TRANSACTION as the
  application (C: ``record_signed_stakeholder_map`` / ``record_signed_quality_review``); a second delivery of an
  acknowledged decision is refused (DecisionAlreadyApplied) and moved aside as ``duplicate``, never applied again;
* the consumer mirrors that into the channel directory's ack store (asmh.evals.decision_acks): a durable CLAIM before
  it applies, the OUTCOME (APPLIED / DUPLICATE / REFUSED) after;
* recovery of an ambiguous delivery (intent committed, no receipt, the delivered name gone): an outcome for this
  decision digest = consumed by the channel: finalised CONSUMED with a receipt that names the consumer's
  acknowledgement, never published again; a valid ack store with no claim and no outcome = proven never applied:
  redelivered ONCE, the journal records why (``redelivered``); anything else (no store, an invalid store or record, a
  claim without outcome, a second ambiguity after the redelivery, a checkpoint 26 journal) = ESCALATED, UNPROVEN,
  never delivered again, and listed for the owner (``owner_escalations``). Past expiry nothing is delivered again.

TRUST ANCHORS (who can write what is trusted):
* the ledger (journal, receipt): the runner OS user's own directory, not group/other writable (unchanged);
* the consumer ack store ``<channel dir>/.owner-decision-acks``: the same user's private directory with a manifest bound
  to the real channel directory; written only by the consumer. No key on the runner (CP23-05), so no MAC: a same-user
  forgery is the stated residual, bounded by the authoritative acknowledgement below (a rolled-back or deleted claim
  can at most cause ONE redelivery, which the consumer refuses as a duplicate; a forged outcome can only stop a
  redelivery: fail safe);
* the consumer's acknowledgement ``record:owner_decision_ack`` in the plane's state store: written only by C's service
  actor through the engine, create-only, in the application's own transaction (hash-chained event log).
Probes: ABSENT (no ack store; a deleted receipt), EMPTY (an empty manifest, an empty claim, an empty receipt), OLDER
COPY (another request's receipt; an ack store rolled back to before the claim), ALTERED TOGETHER WITH ITS OWN METADATA
(an ack record or receipt rewritten consistently for another directory/output), ALTERNATE PATH/ROOT (an ack store
copied from another directory, a receipt outside the ledger).

Synthetic keys only (ssh-keygen, empty passphrase, in tmp): never a real key, never ~/.config/asmh.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, record_digest
from asmh.evals.reviewers import OWNER_APPROVER, REGISTER_FORMAT, ReviewerRegister, ReviewerTrust, _provision_ssh

import test_cp25_offline_import_durable as T
import test_cp26_offline_receipt as R

ROOT = Path(__file__).resolve().parents[2]
RUNNER = T.RUNNER
ACK_DIR = ".owner-decision-acks"
OWNER_ID = "owner-test-approver"


def _od():
    from asmh.evals import owner_decision
    return owner_decision


def _acks():
    from asmh.evals import decision_acks
    return decision_acks


@pytest.fixture()
def world(tmp_path):
    return T._world(tmp_path)


def _no_store(w) -> None:
    """The channel directory without a consumer ack store (ABSENT)."""
    shutil.rmtree(w["state"] / ACK_DIR, ignore_errors=True)


def _with_store(w) -> Path:
    """The channel directory with the consumer's ack store, as the consumer creates it with the packet."""
    return _acks().ensure_store(w["state"])


def _crash_after_link(w) -> None:
    """The publisher dies right after its publication (the link ran) and before its receipt."""
    assert R._fail(w, R._is_publish) != 0
    assert w["dest"].read_bytes() == w["expected"]
    assert not R._receipt_path(w).exists() and R._state(w) not in ("CONSUMED", "DELIVERED")


def _rogue_take(w) -> bytes:
    """Something reads the delivered file and removes it, without the consumer's claim (a reader, a cleanup)."""
    raw = w["dest"].read_bytes()
    w["dest"].unlink()
    return raw


def _not_republished(w, note: str = "") -> None:
    assert not w["dest"].exists(), f"{note}: the decision was published again"
    assert R._copies(w) == 0, note


def _escalated(w, delivery: str, note: str = "") -> dict:
    j = R._journal(w)
    assert j["state"] == "ESCALATED", (note, j.get("state"))
    assert j["escalation_delivery"] == delivery, (note, j.get("escalation_delivery"), j.get("escalation"))
    return j


# ------------------------------------------------------------------------------------- the reviewer's probe
def test_reviewer_probe_synthetic_journal_link_then_consumed_is_escalated_never_republished(tmp_path):
    """CP26-01 verbatim: a synthetic journal through _put_journal, _stage with known bytes, os.link(staged, target)
    (the publisher's link), read then unlink the target, retry _deliver. Before: True, the exact bytes published again,
    journal CONSUMED. After: the staging committed the intent, so the state is ambiguous; with no consumer ack store
    nothing can prove the decision was not applied: ESCALATED (UNPROVEN), nothing published."""
    import hashlib
    import secrets
    od = _od()
    ledger, outd = tmp_path / "ledger", tmp_path / "out"
    ledger.mkdir(mode=0o700)
    outd.mkdir(mode=0o700)
    target = od._target(outd / "stakeholder-map.json")
    data = b'{"synthetic": true}\n'
    rid = "odr-" + secrets.token_hex(16)
    doc = {"format": od.JOURNAL_FORMAT, "request_id": rid, "request_digest": "sha256:" + "1" * 64,
           "envelope_digest": "sha256:" + "2" * 64, "decision_digest": "sha256:" + "3" * 64,
           "signer": {"identity": "x"}, "out": str(target), "out_digest": "sha256:" + hashlib.sha256(data).hexdigest(),
           "txn": secrets.token_hex(16), "state": od.RECORDED, "recorded_at": "2026-12-21T00:00:00Z"}
    od._put_journal(ledger, rid, doc, create=True)
    partial = od._partial(target)
    doc = od._stage(ledger, rid, doc, partial, data, None)
    os.link(partial, target)
    assert target.read_bytes() == data
    target.unlink()
    assert os.stat(partial).st_nlink == 1 and not od._receipt_path(ledger, rid).exists()
    with pytest.raises(od.DeliveryEscalation, match="ESCALATION"):
        od._deliver(ledger, rid, doc, target, data, "stakeholder-map", None)
    assert not target.exists(), "the decision was published again"
    j = json.loads((ledger / f"{rid}.used").read_text())
    assert j["state"] == "ESCALATED" and j["escalation_delivery"] == "UNPROVEN", j


# ------------------------------------------------------------------- post-link crash, then the file is gone
def test_post_link_crash_then_output_read_and_deleted_is_never_republished_without_proof(world, capsys):
    w = world
    _no_store(w)
    _crash_after_link(w)
    _rogue_take(w)
    rc = T._import(w)
    err = capsys.readouterr().err
    assert rc == 2 and "ESCALATION" in err, (rc, err)          # before: 0 (published again, CONSUMED)
    _not_republished(w, "consumed and deleted")
    j = _escalated(w, "UNPROVEN")
    assert "no consumer ack store" in j["escalation"], j["escalation"]
    assert T._import(w) == 2 and "ESCALATION" in capsys.readouterr().err      # stable on every later attempt
    _not_republished(w, "retry after escalation")


def test_post_link_crash_then_moved_aside_and_cleaned_up_is_never_republished(world, capsys):
    from asmh.evals.review_files import move_aside
    w = world
    _no_store(w)
    _crash_after_link(w)
    moved = move_aside(w["dest"], w["dest"].read_bytes(), "ingested")
    assert moved is not None
    moved.unlink()                                             # the channel's cleanup after consumption
    rc = T._import(w)
    assert rc == 2 and "ESCALATION" in capsys.readouterr().err
    _not_republished(w, "moved aside then cleaned up")
    _escalated(w, "UNPROVEN")


def test_post_link_crash_then_moved_aside_and_kept_is_proven_by_its_inode(world, capsys):
    """Positive control: the moved-aside file is the published inode: proof of the delivery, finalised once."""
    from asmh.evals.review_files import move_aside
    w = world
    _no_store(w)
    _crash_after_link(w)
    moved = move_aside(w["dest"], w["dest"].read_bytes(), "ingested")
    rc = T._import(w)
    assert rc == 2 and "already used" in capsys.readouterr().err
    assert R._state(w) == "CONSUMED" and R._copies(w) == 1 and moved.exists()
    r = R._valid_receipt(w)
    assert r["channel"]["taken_as"] == moved.name and "consumer" not in r


def test_kill_between_the_intent_and_the_link_is_ambiguous_without_an_ack_store(tmp_path):
    """SIGKILL at each step around the publication; without the consumer's ack store a PUBLISHED journal whose
    delivered name is absent cannot be told from a consumed delivery: it is escalated, never published blindly; once
    published (receipt or inode) it is finalised exactly once."""
    n = T._steps(T._world(tmp_path / "count"))
    seen = 0
    for k in range(1, n + 1):
        w = T._world(tmp_path / f"k{k}")
        _no_store(w)
        p = T._run_child(w, "after", k)
        assert p.returncode == -signal.SIGKILL, (k, p.stderr[-1500:])
        j = R._journal(w) or {}
        if j.get("state") != "PUBLISHED" or w["dest"].exists() or R._receipt_path(w).exists():
            continue
        seen += 1
        rc = T._import(w)
        assert rc == 2, k
        _not_republished(w, f"kill after step {k}")
        _escalated(w, "UNPROVEN", f"kill after step {k}")
    assert seen, "no kill point between the committed intent and the link"


# ------------------------------------------------------------------------------- the consumer's ack store
def test_proven_never_applied_is_redelivered_once_and_the_journal_records_why(world, capsys):
    """A valid ack store with no claim and no outcome for this decision: the consumer never applied it. The retry
    redelivers ONCE and the journal says why; a second ambiguity after that redelivery escalates (never a third)."""
    w = world
    _with_store(w)
    _crash_after_link(w)
    _rogue_take(w)
    assert T._import(w) == 0, capsys.readouterr().err
    assert w["dest"].read_bytes() == w["expected"] and R._state(w) == "CONSUMED"
    j = R._journal(w)
    assert j["redelivered"]["after_intent"] == 1 and "never applied" in j["redelivered"]["why"], j
    assert j["intent"] == 2
    R._valid_receipt(w)
    assert T._import(w) == 2                                    # single use


def test_redelivery_happens_at_most_once(world, capsys):
    w = world
    _with_store(w)
    _crash_after_link(w)
    _rogue_take(w)
    assert R._fail(w, R._is_publish) != 0                       # the redelivery: published, then the crash again
    assert w["dest"].read_bytes() == w["expected"] and R._journal(w)["redelivered"]
    _rogue_take(w)
    rc = T._import(w)
    assert rc == 2 and "ESCALATION" in capsys.readouterr().err
    _not_republished(w, "after the one redelivery")
    j = _escalated(w, "UNPROVEN")
    assert "never delivered a third time" in j["escalation"], j["escalation"]


def test_consumer_claim_without_outcome_is_unproven_and_an_outcome_is_proof(world, capsys):
    w = world
    da = _acks()
    _with_store(w)
    _crash_after_link(w)
    digest = R._journal(w)["decision_digest"]
    da.claim(w["state"], digest, w["dest"].name)                # the consumer claimed it, then nothing more
    _rogue_take(w)
    assert T._import(w) == 2 and "ESCALATION" in capsys.readouterr().err
    _not_republished(w, "claimed")
    j = _escalated(w, "UNPROVEN")
    assert "claimed" in j["escalation"], j["escalation"]
    # the same with an outcome: proof that the channel consumed it: finalised, never published again
    w2 = T._world(w["base"] / "second")
    _with_store(w2)
    _crash_after_link(w2)
    d2 = R._journal(w2)["decision_digest"]
    da.claim(w2["state"], d2, w2["dest"].name)
    _rogue_take(w2)
    da.record_outcome(w2["state"], d2, w2["dest"].name, da.APPLIED)
    assert T._import(w2) == 2 and "already used" in capsys.readouterr().err
    assert R._state(w2) == "CONSUMED" and not w2["dest"].exists()
    r = R._valid_receipt(w2)
    assert r["consumer"]["outcome"] == "APPLIED", r


def test_ack_store_trust_probes_empty_altered_alternate_root_prove_nothing(tmp_path, capsys):
    """EMPTY (manifest, claim), ALTERED TOGETHER WITH ITS OWN METADATA (an outcome of this digest bound to another
    directory), ALTERNATE ROOT (a store copied from another directory, manifest and all), a store that is a link, a
    store writable by others: none is proof either way: ESCALATED, never published again."""
    da = _acks()

    def empty_manifest(w, s, dg):
        (s / "STORE.json").write_bytes(b"")

    def empty_claim(w, s, dg):
        p = s / f"{dg[7:]}.claim.json"
        p.write_bytes(b"")
        os.chmod(p, 0o600)

    def altered_outcome(w, s, dg):
        other = w["base"] / "elsewhere"
        other.mkdir(mode=0o700)
        da.record_outcome(other, dg, w["dest"].name, da.APPLIED)        # genuine format, bound to another dir
        shutil.copyfile(other / ACK_DIR / f"{dg[7:]}.outcome.json", s / f"{dg[7:]}.outcome.json")

    def alternate_root(w, s, dg):
        other = w["base"] / "other-channel"
        other.mkdir(mode=0o700)
        da.ensure_store(other)
        shutil.rmtree(s)
        shutil.copytree(other / ACK_DIR, s)

    def symlinked_store(w, s, dg):
        other = w["base"] / "linked"
        other.mkdir(mode=0o700)
        da.ensure_store(other)
        shutil.rmtree(s)
        s.symlink_to(other / ACK_DIR)

    def shared_store(w, s, dg):
        os.chmod(s, 0o777)

    for name, forge in {"empty manifest": empty_manifest, "empty claim": empty_claim,
                        "altered outcome": altered_outcome, "alternate root": alternate_root,
                        "symlinked store": symlinked_store, "store writable by others": shared_store}.items():
        w = T._world(tmp_path / name.replace(" ", "-"))
        s = _with_store(w)
        _crash_after_link(w)
        dg = R._journal(w)["decision_digest"]
        _rogue_take(w)
        forge(w, s, dg)
        rc = T._import(w)
        assert rc == 2 and "ESCALATION" in capsys.readouterr().err, name
        _not_republished(w, name)
        _escalated(w, "UNPROVEN", name)


# ---------------------------------------------------------------------------- receipts in the ambiguous state
def test_receipt_probes_in_the_ambiguous_state_never_republish(tmp_path, capsys):
    """ABSENT is the ambiguous case itself (above). EMPTY, OLDER COPY (another delivery's genuine receipt), ALTERED
    TOGETHER WITH ITS OWN METADATA (this journal's fields, another output and inode) in the receipt's place: never
    proof, never ignored: ESCALATED. ALTERNATE PATH (receipt-looking files in the output directory and beside the
    ledger): ignored, and with no ack store the state stays unproven: ESCALATED. Nothing is published again."""
    od = _od()
    first = T._world(tmp_path / "first")
    assert T._import(first) == 0
    genuine = R._receipt_path(first).read_bytes()

    def empty(w):
        R._receipt_path(w).write_bytes(b"")

    def older(w):
        R._receipt_path(w).write_bytes(genuine)

    def altered(w):
        j = R._journal(w)
        rec = od._receipt_doc(j, "stakeholder-map", None, None)
        alt = str(w["state"] / "elsewhere.json")
        rec.update(out=alt)
        rec["channel"] = {**rec["channel"], "file": alt, "inode": [1, 2]}
        p = R._receipt_path(w)
        p.write_text(json.dumps(rec, sort_keys=True))
        os.chmod(p, 0o600)

    def alternate(w):
        fake = json.dumps({"request_id": w["rid"], "out": str(w["dest"]), "state": "CONSUMED"})
        (w["dest"].parent / f"{w['rid']}.receipt").write_text(fake)
        (w["ledger"].parent / f"{w['rid']}.receipt").write_text(fake)

    for name, forge in {"empty": empty, "older": older, "altered": altered, "alternate": alternate}.items():
        w = T._world(tmp_path / name)
        _no_store(w)
        _crash_after_link(w)
        _rogue_take(w)
        forge(w)
        rc = T._import(w)
        assert rc == 2 and "ESCALATION" in capsys.readouterr().err, name
        _not_republished(w, name)
        _escalated(w, "UNPROVEN", name)


def test_a_checkpoint_26_journal_in_the_ambiguous_state_is_unproven_even_with_an_ack_store(world, capsys):
    """OLDER COPY of the journal format: a PUBLISHED checkpoint 26 journal (no publication intent; written by a
    publisher whose consumer kept no acknowledgements) can never be proven unapplied by today's store: UNPROVEN."""
    w = world
    _with_store(w)
    _crash_after_link(w)
    j = R._journal(w)
    legacy = {k: v for k, v in j.items() if k not in ("intent", "intent_at", "unlinked")}
    legacy["format"] = "asmh-owner-decision-journal/2"
    (w["ledger"] / f"{w['rid']}.used").write_text(json.dumps(legacy, sort_keys=True))
    _rogue_take(w)
    assert T._import(w) == 2 and "ESCALATION" in capsys.readouterr().err
    _not_republished(w, "checkpoint 26 journal")
    assert "before publication intents" in _escalated(w, "UNPROVEN")["escalation"]


# ------------------------------------------------------------------------------------------------- expiry
def _late(w) -> datetime:
    req = json.loads(w["req"].read_text())
    return datetime.strptime(req["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) + timedelta(
        seconds=1)


def _import_at(w, now):
    od = _od()
    return od.import_decision(json.loads(w["req"].read_text()), json.loads(w["env"].read_text()),
                              ReviewerTrust(ReviewerRegister.load(w["register"])), runner=RUNNER, ledger=w["ledger"],
                              out=w["dest"], now=now)


def test_expiry_of_an_ambiguous_delivery_never_redelivers(tmp_path):
    """Past expiry: no ack store -> UNPROVEN; a valid store with nothing -> NOT_APPLIED (the staged copy removed); the
    consumer's outcome -> finalised CONSUMED with that acknowledgement as proof. Never published again."""
    da = _acks()
    cases = {}
    for name in ("no-store", "store-empty", "store-applied"):
        w = T._world(tmp_path / name)
        if name == "no-store":
            _no_store(w)
        else:
            _with_store(w)
        _crash_after_link(w)
        dg = R._journal(w)["decision_digest"]
        if name == "store-applied":
            da.claim(w["state"], dg, w["dest"].name)
            da.record_outcome(w["state"], dg, w["dest"].name, da.APPLIED)
        _rogue_take(w)
        with pytest.raises(PolicyDenied) as e:
            _import_at(w, _late(w))
        cases[name] = (w, str(e.value))
        _not_republished(w, name)
    w, msg = cases["no-store"]
    assert "ESCALATION" in msg
    _escalated(w, "UNPROVEN")
    w, msg = cases["store-empty"]
    _escalated(w, "NOT_APPLIED")
    assert not Path(str(w["dest"]) + ".partial").exists()
    w, msg = cases["store-applied"]
    assert "had been committed" in msg and "APPLIED" in msg, msg
    assert R._state(w) == "CONSUMED"
    assert R._valid_receipt(w)["consumer"]["outcome"] == "APPLIED"


def test_expiry_of_a_provably_unlinked_delivery_is_not_delivered(world):
    """The link failed (POSIX: no link created) and the staged inode has one name: provably never published; past
    expiry that is NOT_DELIVERED (the staged copy removed)."""
    w = world
    _no_store(w)
    assert R._fail(w, R._is_publish, before=True) != 0
    j = R._journal(w)
    assert j["state"] == "PUBLISHED" and j["unlinked"] == j["intent"] == 1, j
    with pytest.raises(PolicyDenied, match="expired"):
        _import_at(w, _late(w))
    _escalated(w, "NOT_DELIVERED")
    assert not Path(str(w["dest"]) + ".partial").exists() and not w["dest"].exists()


# ------------------------------------------------------- end to end: the real consumer and its state store
def _confirm(summary: str) -> str:
    return re.search(r"Type exactly: (.+)\n", summary).group(1).strip()


@pytest.fixture
def plane(tmp_path):
    """The plane composed with the owner's channel (as the trial composes it) and an SSH owner key in a governance
    register outside the runner state; the consumer is the plane's signed_requirement_review maintenance job."""
    from asmh.core.api import InMemoryStateStore
    from asmh.evals.api import RequirementReviewChannel
    from asmh.policy.approvals import Directory
    from tests.dev.test_cp23_fix_review import _submitted
    from tests.dev.test_integration_flow import OPERATOR_DIRECTORY, Platform
    keys = tmp_path / "owner-keys"
    keys.mkdir(mode=0o700)
    entry = _provision_ssh(keys / f"{OWNER_ID}.json", OWNER_ID, OWNER_APPROVER, now=None, passphrase="")
    register = tmp_path / "governance-ref" / "register.json"
    register.parent.mkdir()
    register.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": [entry]}))
    trust = ReviewerTrust(ReviewerRegister.load(register))
    rv = tmp_path / "rv"
    rv.mkdir(mode=0o700)
    ch = RequirementReviewChannel(rv, trust)
    directory = Directory({**{k: dict(v) for k, v in OPERATOR_DIRECTORY.principals.items()}, **ch.principals})
    s = InMemoryStateStore()
    p = Platform(s, directory=directory, reviewer_trust=ch.trust, requirement_review_dir=ch.review_dir)
    _submitted(p, map_=False)
    job = p.cp.maintenance(p.prj).jobs["signed_requirement_review"].fn
    job()
    ledger = rv / "owner-decisions-used"
    ledger.mkdir(mode=0o700)
    yield SimpleNamespace(p=p, ch=ch, job=job, rv=rv, d=rv / p.prj, ledger=ledger, register=register, trust=trust,
                          cred=keys / f"{OWNER_ID}.json", base=tmp_path)
    s.close()


def _sign(s, step: dict, extra=()) -> tuple[dict, dict]:
    """Export on the runner, sign offline from the transferred request only; (request, signed envelope)."""
    cli = T._cli()
    req_path = Path(step["transfer_out"])
    if not req_path.exists():
        assert cli.main(["export-request", "--kind", step["step"], "--packet", step["packet"], "--runner", RUNNER,
                         "--out", str(req_path)]) == 0
    req = json.loads(req_path.read_text())
    owner = s.base / "owner-machine" / step["step"]
    owner.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(req_path, owner / req_path.name)
    signed = owner / "signed.json"
    assert cli.main(["sign-offline", "--request", str(owner / req_path.name), "--expect-digest", record_digest(req),
                     "--credential-file", str(s.cred), "--out", str(signed), *extra], confirm=_confirm) == 0
    return req, json.loads(signed.read_text())


def _import(s, req, env, out):
    return _od().import_decision(req, env, s.trust, runner=RUNNER, ledger=s.ledger, out=out)


def _journal_of(s, req) -> dict:
    return json.loads((s.ledger / f"{req['request_id']}.used").read_text())


def _acks_in_store(p) -> list:
    return [x for x in p.listing("record:owner_decision_ack")]


def _map_step(s) -> dict:
    (step,) = [x for x in s.ch.owner_steps(s.p.prj) if x["step"] == "stakeholder-map"]
    return step


def test_e2e_consumer_applied_then_cleanup_after_a_post_link_crash_is_finalised_never_republished(plane):
    """The real consumer applies the map (its acknowledgement committed with it), moves the file aside, and a cleanup
    removes it; the publisher had died after the link. The retry proves the delivery from the consumer's
    acknowledgement: CONSUMED, never published again, nothing applied twice. Before: published again."""
    s = plane
    step = _map_step(s)
    out = Path(step["out"])
    req, env = _sign(s, step)
    with R._Inject(R._is_publish):
        with pytest.raises(OSError):
            _import(s, req, env, out)
    assert out.is_file()
    s.job()                                                     # the consumer applies it
    m = s.p.proj("record:stakeholder_map", s.p.prj)
    assert m is not None and m.data["use"] == "HUMAN"
    v0 = m.version
    for f in s.d.glob("stakeholder-map.json.ingested-*"):
        f.unlink()                                              # cleanup after consumption
    assert not out.exists()
    with pytest.raises(PolicyDenied, match="already used"):
        _import(s, req, env, out)
    assert not out.exists(), "the applied decision was published again"
    j = _journal_of(s, req)
    assert j["state"] == "CONSUMED", j
    receipt = json.loads((s.ledger / f"{req['request_id']}.receipt").read_text())
    assert receipt["consumer"]["outcome"] == "APPLIED", receipt
    s.job()
    assert s.p.proj("record:stakeholder_map", s.p.prj).version == v0
    acks = _acks_in_store(s.p)
    assert len(acks) == 1 and acks[0].data["decision_digest"] == j["decision_digest"]


def test_e2e_a_second_delivery_of_an_applied_map_is_a_duplicate_never_reapplied(plane):
    """Duplicate application attempt: the exact signed map put back after it was applied. Before: left in place for
    ever (never identified, the consumer's state held no acknowledgement). After: refused as a duplicate (its signed
    digest is acknowledged), moved aside as such, nothing recorded, no refusal shown."""
    s = plane
    step = _map_step(s)
    out = Path(step["out"])
    req, env = _sign(s, step)
    _import(s, req, env, out)
    s.job()
    m = s.p.proj("record:stakeholder_map", s.p.prj)
    digest = record_digest(env["decision"])
    out.write_text(json.dumps(env["decision"], indent=1, sort_keys=True) + "\n")    # the same decision again
    s.job()
    assert not out.exists(), "the second delivery of an applied decision was not identified (left in place)"
    assert list(s.d.glob("stakeholder-map.json.duplicate-*"))
    assert s.p.proj("record:stakeholder_map", s.p.prj).version == m.version
    acks = _acks_in_store(s.p)
    assert [a.data["decision_digest"] for a in acks] == [digest]       # one acknowledgement, of the signed digest
    assert not (s.d / "refused.txt").exists()
    st, _, _ = _acks().status(s.d, digest, out.name)
    assert st in ("APPLIED", "DUPLICATE")


def test_e2e_a_duplicate_review_decision_is_refused_by_the_state_store_itself(plane):
    """The consumer's acknowledgement is checked by C in the application path, not only by the file job: a second
    record_signed_quality_review of the same signed decision raises DecisionAlreadyApplied and records nothing; the
    file job moves the duplicate aside as such (never re-recorded, settlement untouched)."""
    from asmh.req.api import DecisionAlreadyApplied
    s = plane
    step = _map_step(s)
    req, env = _sign(s, step)
    _import(s, req, env, Path(step["out"]))
    s.job()
    s.job()
    (rstep,) = [x for x in s.ch.owner_steps(s.p.prj) if x["step"] == "requirement-review"]
    packet = json.loads(Path(rstep["packet"]).read_text())
    rreq, renv = _sign(s, rstep, extra=[a for i in packet["items"] for a in ("--verdict", f"{i}=PASS:read {i}")])
    rout = Path(rstep["out"])
    _import(s, rreq, renv, rout)
    # another path applies the same signed decision first (its ask still open): C acknowledges it in that transaction
    s.p.req.record_signed_quality_review(s.p.prj, renv["decision"], idempotency_key="first")
    before = {r.entity_id: r.version for r in s.p.listing("record:requirement_review")}
    rows = {r.entity_id: r.version for r in s.p.listing("record:requirement_review_settlement")}
    with pytest.raises(DecisionAlreadyApplied):
        s.p.req.record_signed_quality_review(s.p.prj, renv["decision"], idempotency_key="again")
    assert {r.entity_id: r.version for r in s.p.listing("record:requirement_review")} == before
    assert {r.entity_id: r.version for r in s.p.listing("record:requirement_review_settlement")} == rows
    s.job()                                                     # the delivered file: a duplicate, never re-recorded
    assert not rout.exists() and list(rout.parent.glob("decision.json.duplicate-*"))
    assert {r.entity_id: r.version for r in s.p.listing("record:requirement_review")} == before
    decided = [r for r in s.p.listing("record:requirement_review") if r.data.get("status") == "DECIDED"]
    assert len(decided) == 1
    settled = [r.data["status"] for r in s.p.listing("record:requirement_review_settlement")]
    assert settled == ["SETTLED"], settled                      # settled once, from the one recorded decision
    assert len(_acks_in_store(s.p)) == 2


def test_e2e_rolled_back_ack_store_causes_at_most_one_redelivery_and_never_a_second_application(plane):
    """OLDER COPY of the ack store (rolled back to before the consumer's claim): the publisher cannot tell and
    redelivers once (recorded); the consumer's authoritative acknowledgement in its state store refuses to apply it
    again (duplicate). The residual of a same-user rollback is bounded to one redundant publication."""
    s = plane
    step = _map_step(s)
    out = Path(step["out"])
    req, env = _sign(s, step)
    with R._Inject(R._is_publish):
        with pytest.raises(OSError):
            _import(s, req, env, out)
    s.job()
    v0 = s.p.proj("record:stakeholder_map", s.p.prj).version
    for f in s.d.glob("stakeholder-map.json.ingested-*"):
        f.unlink()
    store = s.d / ACK_DIR
    for f in store.glob("*.json"):
        if f.name != "STORE.json":
            f.unlink()                                          # rolled back to before the claim
    _import(s, req, env, out)                                    # the one redelivery
    assert out.is_file() and _journal_of(s, req)["redelivered"]
    s.job()
    assert not out.exists() and list(s.d.glob("stakeholder-map.json.duplicate-*"))
    assert s.p.proj("record:stakeholder_map", s.p.prj).version == v0
    assert len(_acks_in_store(s.p)) == 1


def test_e2e_an_escalated_delivery_is_surfaced_to_the_owner(plane):
    s = plane
    step = _map_step(s)
    out = Path(step["out"])
    req, env = _sign(s, step)
    shutil.rmtree(s.d / ACK_DIR)                                 # ABSENT store: nothing can prove non-application
    with R._Inject(R._is_publish):
        with pytest.raises(OSError):
            _import(s, req, env, out)
    out.unlink()
    with pytest.raises(_od().DeliveryEscalation):
        _import(s, req, env, out)
    (e,) = s.ch.owner_escalations(s.p.prj)
    assert e["request_id"] == req["request_id"] and e["escalation_delivery"] == "UNPROVEN"
    assert "only if the decision was not applied" in e["next"]
    st = _od().delivery_status(s.ledger, req["request_id"])
    assert st["state"] == "ESCALATED" and st["consumer"] == "STORE_ABSENT"
    assert s.ch.owner_escalations("prj_other") == []


def test_e2e_kill_at_every_step_with_the_real_ack_store_delivers_exactly_once(tmp_path):
    """SIGKILL after each durable step of the import (the ack store present, as the consumer creates it): the replay
    ends with the decision delivered exactly once (a redelivery only where the store proves it was never applied)."""
    n = T._steps(T._world(tmp_path / "count"))
    failures = []
    for k in range(1, n + 1):
        w = T._world(tmp_path / f"k{k}")
        _with_store(w)
        p = T._run_child(w, "after", k)
        assert p.returncode == -signal.SIGKILL
        before = (R._journal(w) or {}).get("state")
        rc = T._import(w)
        try:
            assert rc == 0 or before == "CONSUMED", (rc, before)
            T._assert_delivered_once_and_final(w, f"killed after step {k}/{n}")
        except AssertionError as e:
            failures.append(f"step {k}: {e}")
    assert not failures, "\n".join(failures)


def test_e2e_unproven_escalation_is_settled_later_only_by_the_consumers_proof(plane, monkeypatch):
    """The consumer applied the map (acknowledgement committed) and died before writing its outcome; the file was then
    removed and the publisher, which had died after its link, retried: a claim without outcome is UNPROVEN
    (escalated, nothing published). The consumer's next round completes its outcome from its state store; the next
    import then finalises the escalation from that proof (CONSUMED, receipt naming the acknowledgement), still
    without publishing anything, and nothing is applied twice."""
    from asmh.evals import decision_acks as DA
    s = plane
    step = _map_step(s)
    out = Path(step["out"])
    req, env = _sign(s, step)
    with R._Inject(R._is_publish):
        with pytest.raises(OSError):
            _import(s, req, env, out)
    real = DA.record_outcome

    def dies(*a, **k):
        raise OSError(5, "the consumer dies before its outcome")
    monkeypatch.setattr(DA, "record_outcome", dies)
    with pytest.raises(OSError):
        s.job()
    monkeypatch.setattr(DA, "record_outcome", real)
    v0 = s.p.proj("record:stakeholder_map", s.p.prj).version
    out.unlink()                                                # removed before the consumer's next round
    with pytest.raises(_od().DeliveryEscalation, match="claimed"):
        _import(s, req, env, out)
    assert not out.exists() and _journal_of(s, req)["escalation_delivery"] == "UNPROVEN"
    s.job()                                                     # completes its outcome from the state store
    assert DA.status(s.d, _journal_of(s, req)["decision_digest"], out.name)[0] == "APPLIED"
    with pytest.raises(PolicyDenied, match="already used"):
        _import(s, req, env, out)
    j = _journal_of(s, req)
    assert j["state"] == "CONSUMED" and j["resolved_escalation"]["escalation_delivery"] == "UNPROVEN", j
    assert "escalation" not in j
    receipt = json.loads((s.ledger / f"{req['request_id']}.receipt").read_text())
    assert receipt["consumer"]["outcome"] == "APPLIED"
    assert not out.exists() and s.p.proj("record:stakeholder_map", s.p.prj).version == v0
    assert len(_acks_in_store(s.p)) == 1 and s.ch.owner_escalations(s.p.prj) == []
