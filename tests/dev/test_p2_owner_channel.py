"""Review 3 finding 4 (FR-RS-02, FR-RS-04): the documented composition of the owner's signed decisions, and a phase 2 plane that
says when it was started without it.

Trusted by owner_channel: the register file. Probed: absent, empty, without an owner's key, writable by others, reached through a
link, inside a workspace. The decision directory is not trusted (test_phase2_research_sources.py), only kept from other accounts."""
from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path

import pytest

from asmh.core.api import AsmhError, InMemoryStateStore
from asmh.evals.reviewers import REGISTER_FORMAT
from asmh.sched.api import owner_channel
from asmh.sched.composition import ControlPlane
from asmh.sched.owner_channel import only_written_by
from tests.dev import test_integration_flow as IF
from tests.dev.k5_fixtures import synthetic_owner_credential_file, synthetic_owner_key, typed_phrase
from tests.dev.phase2_research_world import DIRECTORY
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_phase2_research import plane  # noqa: F401 (fixture)
from tests.dev.test_phase2_research_sources import ORG, OWN, in_force
from tools import reviewer_cli

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def register(tmp_path):
    gov = tmp_path / "governance"
    gov.mkdir(mode=0o755)
    reg = gov / "register.json"
    reg.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": [synthetic_owner_key("olivia")[0]]}))
    reg.chmod(0o644)
    return reg


def test_the_readmes_composition_starts_a_plane_without_a_problem(register, tmp_path, caplog):
    """With the real signed bundle of the package and the owners' real signer register (a copy of the protected one)."""
    (code,) = [b for b in re.findall(r"```python\n(.*?)```", (ROOT / "README.md").read_text(), re.S) if "start_control_plane" in b]
    signers, dep, conf = (register.parent / n for n in ("policy-signers.json", "dependencies.json", "control-plane.json"))
    signers.write_bytes((ROOT / "governance/policies/policy-signers.json").read_bytes())
    example = json.loads((ROOT / "tools/control_plane_deployment.example.json").read_text())
    conf.write_text(json.dumps({**example, "policy_signers": str(signers), "reviewer_register": str(register),
                                "decision_directory": str(tmp_path / "decisions")}))
    dep.write_bytes((ROOT / "tools/dependency_deployment.example.json").read_bytes())
    code = code.replace("/etc/asmh/control-plane.json", str(conf)).replace("/etc/asmh/dependencies.json", str(dep))
    ns = {"store": InMemoryStateStore(), "directory": DIRECTORY, "clock": IF.Clock(), "sandbox_roots": (str(tmp_path / "work"),),
          "project_id": "prj_01J00000000000000000000000", "checkout": ROOT}
    with caplog.at_level(logging.WARNING):
        exec(compile(code, "README.md", "exec"), ns)
    try:
        assert ns["deployment"].problems == [] and not [r for r in caplog.records if r.name in ("asmh.startup", "asmh.deployment")]
        assert ns["cp"].policy_bundle_in_force()["version"] == "1.1.0-phase2.1" and ns["cp"].policy_bundle_problems() == []
        assert "research_decisions" in ns["jobs"].jobs and (tmp_path / "decisions").stat().st_mode & 0o777 == 0o700
    finally:
        ns["deployment"].registry.close()


def test_a_decision_signed_from_the_documented_directory_is_applied(plane, register, tmp_path):  # noqa: F811
    f = plane(**owner_channel(register, tmp_path / "decisions"))
    f.new_product()
    jobs = f.cp.maintenance(f.prj)
    jobs.run_due()
    where = tmp_path / "decisions" / f.prj / "research"
    chosen = tmp_path / "catalog.yaml"
    chosen.write_text(json.dumps(OWN))
    assert reviewer_cli.main(["research-catalog", "--packet", str(where / "packet.json"), "--catalog", str(chosen), "--out", str(where / "catalog.json"),
                              "--credential-file", str(synthetic_owner_credential_file("olivia"))], confirm=typed_phrase) in (0, None)
    jobs.jobs["research_decisions"].fn()
    assert set(in_force(f)) == {ORG}


@pytest.mark.parametrize("phase,kw,names", [
    (2, (), ("reviewer register", "decision directory")), (2, ("reviewer_trust",), ("decision directory",)),
    (2, ("requirement_review_dir",), ("reviewer register",)), (1, (), ())])
def test_a_phase_2_plane_without_the_channel_says_so_at_its_start(register, tmp_path, caplog, phase, kw, names):
    channel = owner_channel(register, tmp_path / "decisions")
    cp = ControlPlane(InMemoryStateStore(), DIRECTORY, IF.Clock(), deployed_phase=phase, **{k: channel[k] for k in kw})
    with caplog.at_level(logging.WARNING, logger="asmh.startup"):
        cp.start()
        cp.start()
    said = [r.getMessage() for r in caplog.records if r.name == "asmh.startup"]
    assert said == cp.startup_problems and len(said) == (1 if names else 0)                    # once, however often it is asked
    assert all(n in said[0] for n in names) if names else True


def test_a_register_someone_else_can_write_or_that_names_no_owner_is_refused(register, tmp_path):
    good, d = register.read_text(), tmp_path / "decisions"

    def refused(match, reg=register, directory=d, make=None, **kw):
        if make is not None:
            directory.parent.mkdir()
            directory.parent.chmod(make)
        with pytest.raises((AsmhError, ValueError), match=match):
            owner_channel(reg, directory, **kw)
        assert not d.exists()
    refused("no reviewer register", reg=tmp_path / "none.json")
    register.write_text("")
    refused("empty, cut off or not JSON")
    for entries in ([], [dict(synthetic_owner_key("olivia")[0], status="REVOKED")]):
        register.write_text(json.dumps({"format": REGISTER_FORMAT, "entries": entries}))
        refused("no active OWNER_APPROVER")
    register.write_text(good)
    register.chmod(0o666)
    refused("written by another account")
    register.chmod(0o644)
    register.parent.chmod(0o777)
    refused("written by another account")
    register.parent.chmod(0o755)
    register.chmod(0o664)                                                    # umask 002
    refused("chmod g-w")
    register.chmod(0o644)
    refused("written by another account", directory=tmp_path / "open" / "d", make=0o777)
    tmp_path.chmod(0o775)                                                    # a folder above both could be swapped for another
    refused("written by another account")
    tmp_path.chmod(0o700)
    link = tmp_path / "link.json"
    link.symlink_to(register)
    refused("not by a link", reg=link)
    tmp_path.chmod(0o700)
    refused("sandbox or workspace root", sandbox_roots=(str(tmp_path / "governance"),))
    refused("sandbox or workspace root", directory=tmp_path / "work" / "d", sandbox_roots=(str(tmp_path / "work"),))
    taken = tmp_path / "file"
    taken.write_text("")
    refused("not a directory", directory=taken)
    assert owner_channel(register, d)["requirement_review_dir"] == d and os.access(d, os.W_OK)



def test_a_register_of_another_account_counts_only_when_that_account_is_named(register):
    """`register_owners`: every folder above the register is judged too, so the accounts that hold them must be trusted ones."""
    holders = {p.stat().st_uid for p in (register, *register.resolve().parents)}
    with pytest.raises(AsmhError, match="can be written by another account"):
        only_written_by(register, {4242}, "x")
    only_written_by(register, holders | {4242}, "x")
