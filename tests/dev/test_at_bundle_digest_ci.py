"""Checkpoint 24 (S1.4.2 open integration, CP18 section 10; FR-POL-04, FR-POL-09): the CI step of the governance
workflow, exactly as .github/workflows/ci.yml states it, runs on this branch (the script it guards on is present) and
its result is what it claims: the base bundle's bytes, digested with plain POSIX tools and no ASMH code, equal the
digest recorded for signing review; an altered bundle fails the very same command line.

Trust anchors: the command is read from the protected workflow file (written only through a governance change); the
recorded digest asmh/policy/bundles/base.digest and the bundle are tree files any committer can change. The check
proves only that the two agree (a reviewer signs that digest); a bundle altered TOGETHER WITH its recorded digest
passes this step by design and is refused by the loader, whose signatures (owner author + reviewer) cover the digest
(test_policy_bundles.py::test_tampering_after_signing_refused, test_unsigned_refused). Probes: ABSENT recorded digest
or bundle (exit 2 / refused), EMPTY digest file (exit 2), ALTERED bundle (exit 1, MISMATCH), ALTERED with its metadata
(passes the consistency step; refused at load: not signed over the new digest), ALTERNATE PATH (the step's
`if [ -f tools/check_bundle_digest.sh ]` guard: the script is present here, so the step is not skipped)."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from asmh.policy.api import BASE_BUNDLE, BundleRefused, PolicyBundleRegistry, bundle_digest, read_bundle_files
from tests.dev.policy_fixtures import copy_base, sign

ROOT = Path(__file__).resolve().parents[2]
STEP = "PATH=/usr/bin:/bin sh tools/check_bundle_digest.sh asmh/policy/bundles/base"


def ci_step() -> str:
    """The `run:` line of the workflow step that checks the base bundle digest (protected file)."""
    wf = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    (line,) = [m.group(1) for m in re.finditer(r"^\s*run:\s*(.*check_bundle_digest\.sh.*)$", wf, re.M)]
    return line


def sh(cmd: str, cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(["/bin/sh", "-c", cmd], cwd=cwd, capture_output=True, text=True, timeout=120,
                          env={"PATH": "/usr/bin:/bin"})


def test_at_fr_pol_04_the_ci_bundle_digest_step_runs_and_passes_on_this_branch():
    """Proves AT-FR-POL-04 (CI evidence of the reviewed digest): the workflow's step is exactly
    `PATH=/usr/bin:/bin sh tools/check_bundle_digest.sh asmh/policy/bundles/base` behind a presence guard, the
    script is on this branch (so the guard does not skip it), and running the step's own command line from the
    repository root exits 0 printing the recorded digest, which the loader's digest computation reproduces."""
    step = ci_step()
    # the guarded form (governance ci.yml today) or the unguarded one (proposed patch cp24/ci-bundle-digest-no-skip.patch)
    assert step in (f"if [ -f tools/check_bundle_digest.sh ]; then {STEP}; fi", STEP), step
    assert (ROOT / "tools/check_bundle_digest.sh").is_file() and (ROOT / "tools/bundle_digest.sh").is_file()
    r = sh(step, ROOT)
    recorded = (ROOT / "asmh/policy/bundles/base.digest").read_text().splitlines()[0]
    assert r.returncode == 0 and r.stdout.strip() == f"OK asmh/policy/bundles/base {recorded}", (r.stdout, r.stderr)
    assert recorded == bundle_digest(read_bundle_files(BASE_BUNDLE))


@pytest.fixture
def tree(tmp_path):
    """A copy of the repository's tools and base bundle laid out as in the tree, for altered-bundle probes."""
    for rel in ("tools/check_bundle_digest.sh", "tools/bundle_digest.sh", "asmh/policy/bundles/base.digest"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, tmp_path / rel)
    shutil.copytree(BASE_BUNDLE, tmp_path / "asmh/policy/bundles/base")
    return tmp_path


def test_at_fr_pol_09_an_altered_bundle_fails_the_ci_step(tree):
    """Proves AT-FR-POL-04/09 (negative CI half): the same command line fails on an altered bundle (a rego rule, an
    embedded test or a decision example changed: exit 1, MISMATCH), on an absent or empty recorded digest (exit 2)
    and on an absent bundle; restoring the bytes passes again."""
    step = ci_step()
    assert sh(step, tree).returncode == 0
    bundle = tree / "asmh/policy/bundles/base"
    for pattern in ("policy/*.rego", "**/*_test.rego", "**/*.json"):
        f = next((p for p in sorted(bundle.glob(pattern)) if p.is_file()), None)
        if f is None:
            continue
        orig = f.read_bytes()
        f.write_bytes(orig + b"\n")
        r = sh(step, tree)
        assert r.returncode == 1 and "MISMATCH" in r.stderr, (pattern, r.stdout, r.stderr)
        f.write_bytes(orig)
        assert sh(step, tree).returncode == 0
    digest = tree / "asmh/policy/bundles/base.digest"
    good = digest.read_text()
    digest.write_text("")
    assert sh(step, tree).returncode == 2                       # EMPTY
    digest.unlink()
    assert sh(step, tree).returncode == 2                       # ABSENT
    digest.write_text(good)
    shutil.rmtree(bundle)
    assert sh(step, tree).returncode != 0                       # ABSENT bundle


def test_a_bundle_altered_with_its_recorded_digest_passes_the_step_but_is_refused_at_load(tree, policy_trust,
                                                                                          policy_keys, tmp_path):
    """ALTERED WITH ITS METADATA: the CI step is a consistency check only; a signed bundle changed after signing, with
    the recorded digest updated to match, passes the step and is refused by the loader (signatures bind the digest)."""
    signed = copy_base(tmp_path / "signed")
    sign(signed, policy_keys)
    bundle = tree / "asmh/policy/bundles/base"
    shutil.rmtree(bundle)
    shutil.copytree(signed, bundle)
    rego = next(bundle.glob("policy/*.rego"))
    rego.write_bytes(rego.read_bytes() + b"\n# altered after signing\n")
    (tree / "asmh/policy/bundles/base.digest").write_text(bundle_digest(read_bundle_files(bundle)) + "\n")
    assert sh(ci_step(), tree).returncode == 0
    reg = PolicyBundleRegistry(policy_trust)
    try:
        with pytest.raises(BundleRefused):
            reg.load(bundle)
        assert reg.active() is None
    finally:
        reg.close()
