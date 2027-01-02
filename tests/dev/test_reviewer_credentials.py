"""Review 04: reviewer provisioning and signing. SYNTHETIC keys only, generated in temporary directories by the
tests themselves; no real credential exists in the repository, CI or the builder's context. Builder tests."""
import json
import shutil
import os
import pathlib

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.evals.admission import AdmissionAuthority, AdmissionVerifier
from asmh.evals.reviewers import (HELDOUT_TASK_AUTHOR, RELEVANCE_REVIEWER, ReviewerRegister, ReviewerTrust,
                                  attestation_of, confirmation_phrase, load_credential, prepare_record, provision,
                                  sign_record, verify_record)

ROOT = pathlib.Path(__file__).resolve().parents[2]
DIGEST = "sha256:" + "d" * 64
TESTS = ["step-1/test_a.py::test_one", "step-1/test_a.py::test_two"]
AUTHOR = "ChatGPT (independent technical reviewer)"


def registry(digest=DIGEST, tests=TESTS):
    return {"tasks": [{"task_id": "synthetic-task", "task_digest": digest, "admitted_tests": list(tests)}]}


@pytest.fixture
def env(tmp_path):
    rev_e = provision(tmp_path / "rev.cred", "synthetic-relevance-signer", RELEVANCE_REVIEWER, now="t0")
    aut_e = provision(tmp_path / "aut.cred", "synthetic-task-author", HELDOUT_TASK_AUTHOR, now="t0")
    rev, aut = load_credential(tmp_path / "rev.cred"), load_credential(tmp_path / "aut.cred")
    register = ReviewerRegister([rev_e, aut_e])
    return {"tmp": tmp_path, "rev": rev, "aut": aut, "register": register, "trust": ReviewerTrust(register, [rev, aut]),
            "rev_e": rev_e}


def record(env, **kw):
    args = dict(verdict="RELEVANT_ALL", review_author=AUTHOR, review_ref="sha256:" + "e" * 64,
                signer_identity=env["rev"].identity, signer_key_id=env["rev"].key_id)
    args.update(kw)
    return prepare_record(registry(), "synthetic-task", **args)


def owner_types(phrase_of):
    return lambda summary: phrase_of


def signed(env, **kw):
    r = record(env, **kw)
    return sign_record(r, env["rev"], lambda s: confirmation_phrase(r))


# ------------------------------------------------------------------ credential files
def test_provision_writes_private_file_and_public_entry_only(env):
    p = env["tmp"] / "rev.cred"
    assert oct(p.stat().st_mode & 0o777) == "0o600"
    body = json.loads(p.read_text())
    assert "key_b64" not in env["rev_e"] and body["key_b64"] not in json.dumps(env["rev_e"])
    assert env["rev_e"]["key_id"] == env["rev"].key_id and env["rev_e"]["status"] == "ACTIVE"
    assert body["key_b64"] not in repr(env["rev"])
    with pytest.raises(FileExistsError):                        # never overwritten
        provision(p, "synthetic-relevance-signer", RELEVANCE_REVIEWER)


def test_credential_file_protections(env):
    p = env["tmp"] / "rev.cred"
    os.chmod(p, 0o640)
    with pytest.raises(PolicyDenied, match="group or others"):
        load_credential(p)
    os.chmod(p, 0o600)
    link = env["tmp"] / "link.cred"
    link.symlink_to(p)
    with pytest.raises(PolicyDenied, match="regular file"):
        load_credential(link)
    body = json.loads(p.read_text())
    body["key_id"] = "hmac-sha256:" + "0" * 32
    bad = env["tmp"] / "bad.cred"
    bad.write_text(json.dumps(body))
    os.chmod(bad, 0o600)
    with pytest.raises(ValidationError, match="key id"):
        load_credential(bad)


@pytest.mark.parametrize("ident", ["claude", "Claude-Builder", "builder", "", "claude ", "\u00a0Claude", "asmh- builder"])
def test_builder_and_empty_identities_refused(tmp_path, ident):
    with pytest.raises((PolicyDenied, ValidationError)):
        provision(tmp_path / "x.cred", ident, RELEVANCE_REVIEWER)


# ------------------------------------------------------------------ signing and verification
def test_owner_confirmed_record_signs_and_verifies(env):
    s = signed(env)
    att = verify_record(s, registry(), env["trust"])
    assert att.verdict == "RELEVANT_ALL" and att.reviewer == env["rev"].identity and att.review_author == AUTHOR
    assert att.task_digest == DIGEST and sorted(att.tests) == sorted(TESTS)
    assert s["review_author"] != s["signer"]["identity"]        # author and authenticated signer stay distinct
    # the attestation admits the task through the existing admission interfaces
    ver = AdmissionVerifier({"z6-issuer": (b"z" * 32, "Z6")}, env["trust"])
    z6 = AdmissionAuthority("z6-issuer", b"z" * 32, "Z6", ver)
    man = {"task_id": "synthetic-task", "set": "SEALED", "steps": [{"step": 1, "fail_to_pass": TESTS,
                                                                    "pass_to_pass": []}]}
    sa = z6.issue(set_id="SEALED-91", task_id="synthetic-task", task_digest=DIGEST, set_="SEALED", validity_status="VALID",
                  admitted_tests=tuple(TESTS), manifest=man, attestation=att)
    assert ver.verify(sa).admission == "ACCEPTANCE_ELIGIBLE"


@pytest.mark.parametrize("typed", ["", "yes", "SIGN 0000000000000000", None])
def test_signing_needs_the_exact_owner_confirmation(env, typed):
    with pytest.raises(PolicyDenied, match="did not confirm"):
        sign_record(record(env), env["rev"], lambda s: typed)


def test_unauthorised_records_refused(env):
    other = record(env, signer_identity="someone-else")
    with pytest.raises(PolicyDenied, match="another signer"):
        sign_record(other, env["rev"], lambda s: confirmation_phrase(other))
    with pytest.raises(PolicyDenied, match="already"):
        s = signed(env)
        sign_record(s, env["rev"], lambda x: confirmation_phrase(s))
    with pytest.raises(PolicyDenied, match="builder"):
        record(env, review_author="claude")


def test_changed_task_refused(env):
    s = signed(env)
    with pytest.raises(PolicyDenied, match="changed since review"):
        verify_record(s, registry(digest="sha256:" + "f" * 64), env["trust"])
    with pytest.raises(PolicyDenied, match="changed since review"):
        verify_record(s, registry(tests=TESTS[:1]), env["trust"])
    att = attestation_of(s)
    ver = AdmissionVerifier({}, env["trust"])
    with pytest.raises(PolicyDenied, match="not bound"):
        ver.verify_attestation(att, "sha256:" + "f" * 64, tuple(TESTS))


def test_altered_record_refused(env):
    s = signed(env)
    for field, value in (("verdict", "REJECTED"), ("review_author", "someone"), ("notes", "added later"),
                         ("admitted_tests", TESTS[:1])):
        bad = {**s, field: value}
        with pytest.raises(PolicyDenied):
            verify_record(bad, registry(), env["trust"])
    bad = json.loads(json.dumps(s))
    bad["attestation"]["signature"] = "0" * 64
    with pytest.raises(PolicyDenied, match="signature"):
        verify_record(bad, registry(), env["trust"])
    unconfirmed = {**s, "owner_confirmation": None}
    with pytest.raises(PolicyDenied, match="owner confirmation"):
        verify_record(unconfirmed, registry(), env["trust"])


def test_unregistered_and_revoked_signers_refused(env):
    s = signed(env)
    empty = ReviewerTrust(ReviewerRegister([]))
    with pytest.raises(PolicyDenied, match="not registered"):
        verify_record(s, registry(), empty)
    revoked = env["register"].revoke(env["rev"].key_id, "key retired", now="t1")
    trust = ReviewerTrust(revoked, [env["rev"]])
    with pytest.raises(PolicyDenied, match="revoked"):
        verify_record(s, registry(), trust)
    ver = AdmissionVerifier({}, trust)
    with pytest.raises(PolicyDenied, match="revoked"):
        ver.verify_attestation(attestation_of(s), DIGEST, tuple(TESTS))
    assert not ver.reviewer_registered(env["rev"].identity)


def test_revocation_also_blocks_existing_admissions(env):
    s = signed(env)
    ver = AdmissionVerifier({"z6-issuer": (b"z" * 32, "Z6")}, env["trust"])
    man = {"task_id": "synthetic-task", "set": "SEALED", "steps": [{"step": 1, "fail_to_pass": TESTS,
                                                                    "pass_to_pass": []}]}
    sa = AdmissionAuthority("z6-issuer", b"z" * 32, "Z6", ver).issue(
        set_id="SEALED-91", task_id="synthetic-task", task_digest=DIGEST, set_="SEALED", validity_status="VALID",
        admitted_tests=tuple(TESTS), manifest=man, attestation=attestation_of(s))
    later = AdmissionVerifier({"z6-issuer": (b"z" * 32, "Z6")},
                              ReviewerTrust(env["register"].revoke(env["rev"].key_id, "compromised"), [env["rev"]]))
    with pytest.raises(PolicyDenied, match="without a registered reviewer"):
        later.verify(sa)


def test_roles_are_separate(env):
    with pytest.raises(PolicyDenied, match="cannot sign relevance"):
        env["aut"].reviewer()
    with pytest.raises(PolicyDenied, match="cannot sign held-out"):
        env["rev"].holdout_author()
    assert env["aut"].holdout_author().identity == "synthetic-task-author"
    assert set(env["trust"].author_keys()) == {"synthetic-task-author"}
    # an author credential presented as a relevance attestation is refused
    forged = record(env, signer_identity=env["aut"].identity, signer_key_id=env["aut"].key_id)
    with pytest.raises(PolicyDenied):
        sign_record(forged, env["aut"], lambda s: confirmation_phrase(forged))
    from asmh.evals.admission import ReviewerCredential
    att = ReviewerCredential(env["aut"].identity, env["aut"]._key, role=HELDOUT_TASK_AUTHOR,
                             key_id=env["aut"].key_id).attest(DIGEST, tuple(TESTS), review_author=AUTHOR,
                                                              record_digest="sha256:" + "1" * 64)
    with pytest.raises(PolicyDenied, match="cannot attest relevance"):
        AdmissionVerifier({}, env["trust"]).verify_attestation(att, DIGEST, tuple(TESTS))


def test_register_rules(env):
    e = dict(env["rev_e"])
    with pytest.raises(ValidationError, match="twice"):
        ReviewerRegister([e, e])
    both = {**e, "role": HELDOUT_TASK_AUTHOR, "key_id": "hmac-sha256:" + "a" * 32}
    with pytest.raises(ValidationError, match="separate signers"):
        ReviewerRegister([e, both])
    with pytest.raises(ValidationError, match="reason"):
        env["register"].revoke(e["key_id"], "")
    stranger = env["tmp"] / "s.cred"
    provision(stranger, "unlisted-signer", RELEVANCE_REVIEWER)
    with pytest.raises(PolicyDenied, match="not in the register"):
        ReviewerTrust(env["register"], [load_credential(stranger)])


def test_the_register_both_phases_read_may_hold_a_security_approver(env):
    """FR-09-2: phase 1 refused the whole file, and with it every signature of the owner. The role still has its separation."""
    from asmh.evals.reviewers import EVALUATION_SERVICE, OWNER_APPROVER, SECURITY_APPROVER
    def entry(n, role, who):
        return {**env["rev_e"], "identity": who, "role": role, "key_id": "hmac-sha256:" + n * 32}
    mine = entry("b", SECURITY_APPROVER, "second-person")
    path = env["tmp"] / "both.json"
    path.write_text(json.dumps(ReviewerRegister([entry("a", OWNER_APPROVER, "the-owner"), mine]).dump()))
    assert ReviewerRegister.load(path).active("the-owner", OWNER_APPROVER)
    for role in (OWNER_APPROVER, EVALUATION_SERVICE):
        with pytest.raises(ValidationError, match="separate signers"):
            ReviewerRegister([mine, entry("c", role, "Second-Person")])
    with pytest.raises(PolicyDenied, match="security approver is a human"):
        ReviewerRegister([entry("d", SECURITY_APPROVER, "asmh-eval-operator")])
    with pytest.raises(ValidationError, match="role must be one of"):
        ReviewerRegister([entry("e", "SOME_NEW_ROLE", "somebody")])


def test_non_relevant_verdict_is_signed_but_admits_nothing(env):
    s = signed(env, verdict="CHANGES_REQUIRED")
    att = verify_record(s, registry(), env["trust"])
    with pytest.raises(PolicyDenied, match="not bound"):
        AdmissionVerifier({}, env["trust"]).verify_attestation(att, DIGEST, tuple(TESTS))


def test_repository_register_holds_only_public_owner_provisioned_entries():
    """Entries are pasted by the owner from `reviewer_cli.py provision` run on the owner's own machine: public fields
    only (no key material), no builder identity, and the register validates (roles separated, unique key ids)."""
    body = json.loads((ROOT / "governance/reviewers/register.json").read_text())
    entries = ReviewerRegister.load(ROOT / "governance/reviewers/register.json").entries
    public = {"algorithm", "identity", "key_id", "provisioned_at", "role", "status", "registered_by", "public_key",
              "revoked_at", "revocation_reason"}
    assert all(set(e) <= public for e in entries)
    assert "key_b64" not in json.dumps(body) and "PRIVATE KEY" not in json.dumps(body)
    assert all(e.get("registered_by", "").startswith("owner") for e in entries)


# ------------------------------------------------------------------ CLI
def _cli():
    import importlib.util
    spec = importlib.util.spec_from_file_location("reviewer_cli", ROOT / "tools/reviewer_cli.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_cli_end_to_end_with_synthetic_keys(tmp_path, capsys):
    cli = _cli()
    cred = tmp_path / "rev.cred"
    assert cli.main(["provision", "--role", RELEVANCE_REVIEWER, "--identity", "synthetic-signer",
                     "--credential-file", str(cred)]) == 0
    out = capsys.readouterr().out
    entry = json.loads(out)
    assert json.loads(cred.read_text())["key_b64"] not in out
    reg_file, register = tmp_path / "registry.json", tmp_path / "register.json"
    reg_file.write_text(json.dumps(registry()))
    register.write_text(json.dumps(ReviewerRegister([entry]).dump()))
    rec, sig = tmp_path / "rec.json", tmp_path / "signed.json"
    assert cli.main(["prepare", "--registry", str(reg_file), "--task", "synthetic-task", "--verdict", "RELEVANT_ALL",
                     "--review-author", AUTHOR, "--review-ref", "sha256:" + "e" * 64, "--signer", "synthetic-signer",
                     "--key-id", entry["key_id"], "--out", str(rec)]) == 0
    phrase = confirmation_phrase(json.loads(rec.read_text()))
    assert cli.main(["sign", "--credential-file", str(cred), "--record", str(rec), "--out", str(sig)],
                    confirm=lambda s: "nope") == 2 and not sig.exists()
    assert cli.main(["sign", "--credential-file", str(cred), "--record", str(rec), "--out", str(sig)],
                    confirm=lambda s: phrase) == 0
    assert cli.main(["verify", "--registry", str(reg_file), "--register", str(register), "--credential-file",
                     str(cred), "--record", str(sig)]) == 0
    assert "VERIFIED RELEVANT_ALL" in capsys.readouterr().out
    assert cli.main(["revoke", "--register", str(register), "--key-id", entry["key_id"], "--reason", "test"]) == 0
    assert cli.main(["verify", "--registry", str(reg_file), "--register", str(register), "--credential-file",
                     str(cred), "--record", str(sig)]) == 2
    assert "revoked" in capsys.readouterr().err


@pytest.mark.parametrize("name", ["register.json", "qa-signers.json"])
def test_the_owner_states_who_holds_a_key(tmp_path, capsys, name):
    """CR-0083, CR-0091: the committed registers name nobody yet. The command changes the one line and nothing else of the file."""
    cli = _cli()
    from asmh.verify.api import QaSignerRegister
    from asmh.verify.qa_signers import person_of
    for f in ("register.json", "qa-signers.json"):
        shutil.copy(ROOT / "governance/reviewers" / f, tmp_path / f)
    f = tmp_path / name
    before = f.read_text()
    e = json.loads(before)["entries"][-1]
    say = lambda *a, who="Anna Example": cli.main(["person", "--register", str(f), "--person", who, *a])  # noqa: E731
    assert say("--identity", "nobody") == 2 and say("--key-id", "x") == 2 and say("--identity", e["identity"], who="\u200b") == 2
    assert say("--identity", e["identity"], who="Ann\u0430") == 2 and f.read_text() == before               # a Cyrillic letter
    assert say("--identity", f" {e['identity'].upper()}") == 0
    after, kept = f.read_text(), before.splitlines()
    new = [x for x in after.splitlines() if x not in kept]
    assert len(after.splitlines()) == len(kept) + 1 and [x.strip(" ,") for x in new if '"person"' in x] == ['"person": "Anna Example"']
    assert [x for x in json.loads(after)["entries"] if x.pop("person", None)] == [e]
    entries = (QaSignerRegister if name.startswith("qa") else ReviewerRegister).load(f).entries
    assert person_of(entries[-1]) == "annaexample"
    out = capsys.readouterr().out
    assert e["key_id"] in out and "names nobody yet" in out and not (tmp_path / f"{name}.new").exists()
    assert say("--key-id", e["key_id"], who="Anna Other") == 0 and "Anna Example" not in f.read_text()       # put right
    f.write_text(before.replace("asmh-", "other-", 1))
    assert say("--identity", e["identity"]) == 2                                                            # no register: not touched
    assert f.read_text() == before.replace("asmh-", "other-", 1)


def test_a_new_key_may_name_its_person(tmp_path, capsys):
    cli = _cli()
    a = ["provision", "--role", "OWNER_APPROVER", "--identity", "anna", "--credential-file", str(tmp_path / "c")]
    assert cli.main([*a, "--person", " "]) == 2 and not (tmp_path / "c").exists()
    assert cli.main([*a, "--person", "Anna Example"]) == 0
    assert ReviewerRegister([json.loads(capsys.readouterr().out)]).entries[0]["person"] == "Anna Example"


def test_cli_never_takes_a_key_and_signing_needs_a_terminal(tmp_path, monkeypatch):
    cli = _cli()
    text = (ROOT / "tools/reviewer_cli.py").read_text()
    opts = {w for w in text.replace('"', " ").split() if w.startswith("--")}
    assert not {o for o in opts if "key" in o and o != "--key-id"}, opts
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    with pytest.raises(PolicyDenied, match="interactive terminal"):
        cli._tty_confirm("summary")
