"""Owner decision 6 on the running control plane (S2.7.4, FR-RL-01): the composed phase 2 plane hands an admitted source archive to the
repository's own test command, and to nothing without the owner's decision.

Real: the control plane, policy engine, approvals, dependency controller, guarded fetcher, git, the verification plane, the C++
verifier. Doubles: the scripted agents, and the network boundary (the fetcher's connection ends at a local server that holds the
archive). TRUST and the content probes: tests/dev/test_p2_source_archives.py. The product configuration that names the admission is
the trusted one. Probes here: an unnamed repository, a wrong tree, and a request the owner did not decide."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, thaw
from asmh.security.dep_install import InstallRefused
from tests.dev import test_integration_flow as IF
from tests.dev import test_p2_native_trial as T
from tests.dev import test_testhost_product as TTH
from tests.dev.policy_fixtures import AGENT
from tests.dev.test_dep_controller import ORG as PYPI_ORG
from tests.dev.test_dep_controller import Registry as Pypi
from tests.dev.test_dependency_admission import DOC
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import evidence, store  # noqa: F401 (fixtures)
from tests.dev.test_native_verify import CMAKE, NATIVE, RUN_TESTS, needs_native
from tests.dev.test_p2_native_trial import library  # noqa: F401 (fixture)
from tests.dev.test_p2_source_archives import ORG, REPO, host, proposed_registry  # noqa: F401 (fixtures)

DATA = """#include <cstdlib>
#include <fstream>
#include <string>
int main() {
  const char *d = std::getenv("ASMH_TEST_DATA");
  std::string s;
  return d && std::ifstream(std::string(d) + "/0/a") >> s && s == "archive-data" ? 0 : 1;
}
"""
FILES = {**T._files(TTH.SAMPLE), "run-tests.sh": RUN_TESTS, "tests/data.cpp": DATA,
         "CMakeLists.txt": CMAKE + "add_executable(data tests/data.cpp)\nadd_test(NAME data COMMAND data)\n"}


def _trial(store, evidence, registry, host, tmp_path, monkeypatch, rounds, decide):  # noqa: F811
    """The library's trial on a plane whose source archive controller is composed; ``decide(p, ctl, lock, sha)`` gives the admission
    the trusted product configuration then names."""
    pypi = Pypi(tmp_path / "pypi")

    def compose(p):
        ctl = p.cp.source_archives(p.prj, registry=host.source(p.clock.dt), org=ORG, wheelhouse=tmp_path / "archives")
        lock, sha = host.pin(host.commit({"a": "archive-data"}))
        aid = decide(p, ctl, lock, sha)
        monkeypatch.setattr(IF, "TRIAL_PRODUCT", {**T.PRODUCT, "native": {**NATIVE, "test_archives": [aid]}})
        return {}
    try:
        return IF.trial(store, evidence=evidence, rounds=rounds, work=tmp_path / "w", merges=True, policy_registry=registry,
                        script=T._script(IMPLEMENTATION=T._builder(lambda p, t: FILES)), extra_workers=compose,
                        dependencies={"registry": pypi.pypi(), "org": PYPI_ORG, "admission_policy": DOC,
                                      "wheelhouse": tmp_path / "wheels"})
    finally:
        pypi.close()


@needs_native
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_an_admitted_archive_reaches_the_test_command_of_the_composed_plane(  # noqa: F811
        store, evidence, proposed_registry, host, tmp_path, monkeypatch, library):
    admitted = []

    def decide(p, ctl, lock, sha):
        def ask(lk):
            return ctl.request(lk, root=lk[0]["name"], subject=AGENT, expected_sha256={lk[0]["name"]: sha[REPO]})
        with pytest.raises(PolicyDenied, match="not an approved source repository"):
            ask([{**lock[0], "name": "acme/other"}])
        with pytest.raises(InstallRefused, match="the pinned tree is"):
            ask([{**lock[0], "version": lock[0]["version"].partition(".")[0] + "." + "0" * 40}])
        out = ask(lock)
        assert out.status == "APPROVAL_REQUIRED", out
        p.grant(out.approval_id)
        out = ask(lock)
        assert out.status == "ADMITTED", out
        admitted.append(out.admission_id)
        return out.admission_id
    p, rec, _op, _agents = _trial(store, evidence, proposed_registry, host, tmp_path, monkeypatch, 60, decide)
    assert rec.outcome == "DONE", (rec.outcome, rec.blockers, rec.errors, rec.actions[-12:])
    assert len(p.listing("record:dependency_admission")) == 1 and len(admitted) == 1                  # nothing from the refused requests
    recs = [thaw(r.data) for r in p.listing("record:system_verification")]
    assert recs[-1]["outcome"] == "PASS" and all(r["facts"].get("own_tests", 2) == 2
                                                 for r in recs[-1]["test_plan"]["results"].values()), recs[-1]


@needs_native
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_an_archive_without_the_owners_approval_never_reaches_the_test_command(  # noqa: F811
        store, evidence, proposed_registry, host, tmp_path, monkeypatch, library):
    def decide(p, ctl, lock, sha):
        out = ctl.request(lock, root=REPO, subject=AGENT, expected_sha256=sha)
        assert out.status == "APPROVAL_REQUIRED" and out.admission_id is None, out
        return out.approval_id                        # all there is: a request nobody decided
    p, rec, _op, _agents = _trial(store, evidence, proposed_registry, host, tmp_path, monkeypatch, 12, decide)
    refused = [a["action"] for a in rec.actions if a["actor"] == "verification" and a["action"].startswith("T12_REFUSED")]
    assert refused and "level 1" in refused[0], (rec.outcome, rec.actions[-12:])
    assert rec.outcome != "DONE" and not [t for t in p.tasks("IMPLEMENTATION") if t.state == "SUCCEEDED"]
