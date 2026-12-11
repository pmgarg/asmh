"""S0.2.1 (FR-AD-01): profile bundles are additive-only. Builder (developer) tests."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.gates.api import apply_profiles, builtin_bundle_path, core_catalogue, read_bundle
from tests.dev.test_config_and_capabilities import BASE

ROOT = Path(__file__).resolve().parents[2]


def make(tmp_path, mutate=None, config=None, extra=None):
    d = tmp_path / "b"
    shutil.copytree(builtin_bundle_path("web-saas"), d)
    if mutate:
        p = json.loads((d / "profile.json").read_text())
        mutate(p)
        (d / "profile.json").write_text(json.dumps(p))
    if config is not None:
        (d / "config.yaml").write_text(config)
    subprocess.run([sys.executable, str(ROOT / "tools/make_profile_bundle.py"), str(d)], check=True)
    for name, text in (extra or {}).items():
        (d / name).write_text(text)
    return d


def test_builtin_bundle_manifest_in_sync():
    subprocess.run([sys.executable, str(ROOT / "tools/make_profile_bundle.py"), str(builtin_bundle_path("web-saas")),
                    "--check"], check=True)


def test_no_profile_equals_core():
    e = apply_profiles(BASE)
    assert e.catalogue.items == core_catalogue().items and dict(e.config) == BASE and e.profiles == ()


def test_web_saas_adds_mandatory_items_and_keeps_core():
    b = read_bundle(builtin_bundle_path("web-saas"))
    assert b.definition["domain"] == "WEB_SAAS" and b.definition["removes_core_control"] is False
    e = apply_profiles(BASE, [b])
    core = core_catalogue().items
    assert e.catalogue.items[:len(core)] == core
    added = e.catalogue.items[len(core):]
    assert {i.id for i in added} == {"WEB-FUN-1", "WEB-QLT-1", "WEB-SEC-1", "WEB-ARC-1", "WEB-SEC-2", "WEB-QLT-2"}
    assert all(i.mandatory and not i.waivable and i.source == "profile:web-saas@1" for i in added)
    assert set(b.definition["interface_kinds"]) == {"UI_VIEW", "API_OPERATION", "DATA_ENTITY", "JOB"}
    assert e.catalogue.digest != core_catalogue().digest


def test_rejects_removes_core_control_true(tmp_path):
    d = make(tmp_path, lambda p: p.update(removes_core_control=True))
    with pytest.raises(ValidationError):
        read_bundle(d)


def test_rejects_redefining_core_item(tmp_path):
    d = make(tmp_path, lambda p: p["gate_additions"].append({"gate": "SECURITY", "item": "SEC-1", "mandatory": False}))
    with pytest.raises(PolicyDenied) as e:
        apply_profiles(BASE, [read_bundle(d)])
    assert any("reuses a core item" in i for i in e.value.extensions["issues"])


def test_rejects_unknown_gate(tmp_path):
    d = make(tmp_path, lambda p: p["gate_additions"].append({"gate": "SPEED", "item": "X-1", "mandatory": True}))
    with pytest.raises(ValidationError):
        read_bundle(d)


def test_rejects_duplicate_addition_across_profiles(tmp_path):
    b = read_bundle(builtin_bundle_path("web-saas"))
    with pytest.raises(PolicyDenied):
        apply_profiles(BASE, [b, b])


def test_rejects_loosening_mandatory_config(tmp_path):
    d = make(tmp_path, config="sandbox.network_default_deny: false\n")
    with pytest.raises(ValidationError, match="loosens"):
        apply_profiles(BASE, [read_bundle(d)])
    d2 = make(tmp_path / "2", config="egress.allowlist_policy: [pypi.org, evil.example]\n")
    with pytest.raises(ValidationError):
        apply_profiles(BASE, [read_bundle(d2)])


def test_accepts_tightening_config(tmp_path):
    d = make(tmp_path, config="identity.token_ttl: 300\n")
    e = apply_profiles(BASE, [read_bundle(d)])
    assert e.config["identity.token_ttl"] == 300 and BASE["identity.token_ttl"] == 900


def test_rejects_unlisted_file_and_digest_mismatch(tmp_path):
    d = make(tmp_path, extra={"hook.py": "print(1)"})
    with pytest.raises(PolicyDenied, match="file set"):
        read_bundle(d)
    d2 = make(tmp_path / "2")
    (d2 / "profile.json").write_text((d2 / "profile.json").read_text() + " ")
    with pytest.raises(PolicyDenied, match="digest"):
        read_bundle(d2)


def test_rejects_symlink_and_subdir(tmp_path):
    d = make(tmp_path)
    (d / "sub").mkdir()
    with pytest.raises(PolicyDenied):
        read_bundle(d)


def test_rejects_inconsistent_layers(tmp_path):
    d = make(tmp_path, lambda p: p["layer_order"].append(["CLI_COMMAND"]))
    with pytest.raises(PolicyDenied) as e:
        apply_profiles(BASE, [read_bundle(d)])
    assert any("layer_order" in i for i in e.value.extensions["issues"])
