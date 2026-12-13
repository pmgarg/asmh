"""S1.4.2 owner key ceremony: tools/policy_sign.py with synthetic keys (two humans, two key directories standing for
two machines). The keys here are test keys; the builder never holds an owner or security-approver key."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from asmh.policy.api import BundleRefused, PolicyBundleRegistry, PolicyTrust, check_bundle_signature
from asmh.security.api import generate_key_pair
from tests.dev.policy_fixtures import copy_base, ensure_tools

ROOT = Path(__file__).resolve().parents[2]


def _cli():
    spec = importlib.util.spec_from_file_location("policy_sign", ROOT / "tools" / "policy_sign.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def ceremony(tmp_path_factory):
    ensure_tools()
    d = tmp_path_factory.mktemp("ceremony")
    keys = {n: generate_key_pair(d / f"machine-{n}", f"pw-{n}") for n in ("prateek", "sasha", "eve")}
    return d, keys


def _register(cli, d, keys, capsys, roles):
    recs = []
    for name, role in roles.items():
        assert cli.main(["register-entry", "--pub", str(d / f"machine-{name}" / "cosign.pub"), "--principal", name,
                         "--role", role]) == 0
        recs.append(json.loads(capsys.readouterr().out))
    path = d / "policy-signers.json"
    path.write_text(json.dumps({"signers": recs}))
    return path


def _prompt(pw):
    calls = []

    def prompt(text):
        calls.append(text)
        return pw
    return prompt, calls


def test_two_machine_ceremony_produces_a_loadable_bundle(ceremony, tmp_path, capsys):
    cli = _cli()
    d, keys = ceremony
    reg = _register(cli, d, keys, capsys, {"prateek": "author", "sasha": "security_approver"})
    rec = json.loads(reg.read_text())["signers"]
    assert {r["principal"]: r["roles"] for r in rec} == {"prateek": ["policy_author"], "sasha": ["security_approver"]}
    assert all("PRIVATE" not in r["public_key_pem"] for r in rec)
    b = copy_base(tmp_path / "bundle")
    prompt, asked = _prompt("pw-prateek")
    assert cli.main(["sign", "--bundle", str(b), "--as", "author", "--principal", "prateek", "--reviewer", "sasha",
                     "--decision-ref", "card-2026-12-13", "--key", str(d / "machine-prateek" / "cosign.key")],
                    prompt=prompt) == 0
    assert len(asked) == 1                                              # the password came from the prompt
    trust = PolicyTrust.from_file(reg)
    with pytest.raises(BundleRefused, match="unreviewed"):            # author alone: not loadable
        check_bundle_signature(b, trust)
    capsys.readouterr()
    prompt, _ = _prompt("pw-sasha")
    assert cli.main(["cosign-review", "--bundle", str(b), "--principal", "sasha", "--register", str(reg),
                     "--key", str(d / "machine-sasha" / "cosign.key")], prompt=prompt,
                    confirm=lambda text: "approve") == 0
    out = capsys.readouterr().out
    assert '"you_are_approving"' in out and '"verified": true' in out
    assert check_bundle_signature(b, trust) == ("prateek", "sasha", "card-2026-12-13")
    assert cli.main(["verify", "--bundle", str(b), "--register", str(reg)]) == 0
    r = PolicyBundleRegistry(trust)
    try:
        assert r.load(b).reviewer == "sasha"
    finally:
        r.close()


def test_review_refusals(ceremony, tmp_path, capsys):
    cli = _cli()
    d, keys = ceremony
    reg = _register(cli, d, keys, capsys, {"prateek": "author", "sasha": "security_approver", "eve": "author"})
    key = {n: str(d / f"machine-{n}" / "cosign.key") for n in keys}

    def signed(name="b", reviewer="sasha"):
        b = copy_base(tmp_path / name)
        assert cli.main(["sign", "--bundle", str(b), "--as", "author", "--principal", "prateek", "--reviewer",
                         reviewer, "--decision-ref", "d1", "--key", key["prateek"]],
                        prompt=lambda t: "pw-prateek") == 0
        return b

    def review(b, who, pw, answer="approve"):
        capsys.readouterr()
        rc = cli.main(["cosign-review", "--bundle", str(b), "--principal", who, "--register", str(reg),
                       "--key", key[who]], prompt=lambda t: pw, confirm=lambda t: answer)
        return rc, capsys.readouterr().err
    b = signed("declined")
    assert review(b, "sasha", "pw-sasha", answer="no")[0] == 1                     # not confirmed: nothing signed
    assert len(json.loads((b / "signatures" / "bundle.dsse.json").read_text())["signatures"]) == 1
    b = signed("changed")
    (b / "data.json").write_text((b / "data.json").read_text().replace("{", "{ ", 1))
    rc, err = review(b, "sasha", "pw-sasha")
    assert rc == 2 and "changed after the author signed" in err
    b = signed("not-named")
    rc, err = review(b, "eve", "pw-eve")
    assert rc == 2 and "names reviewer 'sasha'" in err
    b = signed("eve-named", reviewer="eve")
    rc, err = review(b, "eve", "pw-eve")
    assert rc == 2 and "security_approver" in err                                  # eve has no approver role
    b = signed("wrong-pw")
    rc, err = review(b, "sasha", "not-the-password")
    assert rc == 2 and "cosign" in err
    assert cli.main(["sign", "--bundle", str(copy_base(tmp_path / "self")), "--as", "author", "--principal",
                     "prateek", "--reviewer", "prateek", "--decision-ref", "d", "--key", key["prateek"]],
                    prompt=lambda t: "pw-prateek") == 2                            # separation of duties


def test_register_entry_refuses_private_keys_and_unknown_roles(ceremony, tmp_path, capsys):
    cli = _cli()
    d, _ = ceremony
    assert cli.main(["register-entry", "--pub", str(d / "machine-sasha" / "cosign.key"), "--principal", "sasha",
                     "--role", "security_approver"]) == 2
    assert cli.main(["register-entry", "--pub", str(d / "machine-sasha" / "cosign.pub"), "--principal", "sasha",
                     "--role", "root"]) == 2


def test_password_never_from_argv_or_environment():
    src = (ROOT / "tools" / "policy_sign.py").read_text()
    assert "--password" not in src and "os.environ" not in src and "getpass" in src
