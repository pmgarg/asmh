"""SEC-10 (FR-RL-01, S1.13.5): the dependency closure follows the extras a requirement asks for. Before, `uvicorn[standard]` counted as
`uvicorn`: a lock without the extra's package was admitted and installed, and the complete lock was refused."""
from __future__ import annotations

import pytest

from asmh.security.dep_install import AdmittedArtifact, InstallRefused, _wheelhouse_artifacts
from asmh.security.pep508 import requirement_extras
from tests.dev.policy_fixtures import AGENT
from tests.dev.test_dep_controller import env  # noqa: F401 - fixture
from tests.dev.test_dep_install_hashes import wheel

APP, SRV = {"name": "asmhapp", "version": "1.0.0"}, {"name": "asmhsrv", "version": "0.30.0"}
FAST, TLS = {"name": "asmhfast", "version": "0.6.1"}, {"name": "asmhtls", "version": "1.0.0"}


def _publish(reg):
    reg.add("asmhapp", "1.0.0", "X = 1\n", requires=["asmhsrv[Standard]>=0.1"])
    reg.add("asmhsrv", "0.30.0", "X = 1\n", requires=['asmhfast[tls]>=0.6; extra == "standard"', 'asmhother; extra == "unused"'])
    reg.add("asmhfast", "0.6.1", "X = 1\n", requires=['asmhtls; extra == "tls"'])
    reg.add("asmhtls", "1.0.0", "X = 1\n")
    reg.add("asmhother", "1.0.0", "X = 1\n")


def test_the_complete_closure_of_an_extra_is_admitted_and_installed(env, tmp_path):  # noqa: F811
    ctl, reg, _, _ = env
    _publish(reg)
    out = ctl.request([APP, SRV, FAST, TLS], root="asmhapp", subject=AGENT)
    assert out.status == "ADMITTED"
    rep = ctl.install(out.admission_id, tmp_path / "t", subject=AGENT)
    assert {n for n, _, _ in rep.installed} == {"asmhapp", "asmhsrv", "asmhfast", "asmhtls"}


@pytest.mark.parametrize("lock, match", [
    ([APP, SRV], "asmhsrv requires .*asmhfast.* not in the locked closure"),
    ([APP, SRV, FAST], "asmhfast requires .*asmhtls.* not in the locked closure"),                       # an extra asked by an extra
    ([APP, SRV, FAST, TLS, {"name": "asmhother", "version": "1.0.0"}], r"\['asmhother'\] are not required"),    # an extra nobody asked for
])
def test_an_incomplete_or_padded_closure_is_refused(env, lock, match):  # noqa: F811
    ctl, reg, _, _ = env
    _publish(reg)
    with pytest.raises(InstallRefused, match=match):
        ctl.request(lock, root="asmhapp", subject=AGENT)


def test_an_extra_nobody_asks_for_is_not_needed(env):  # noqa: F811
    ctl, reg, _, _ = env
    _publish(reg)
    assert ctl.request([SRV], root="asmhsrv", subject=AGENT).status == "ADMITTED"


def test_the_installer_checks_the_extras_of_the_admitted_artifacts(tmp_path):
    house = tmp_path / "house"
    house.mkdir()
    files = [wheel(house, "asmhapp", "1.0.0", "X = 1\n", requires=["asmhsrv[standard]"]),
             wheel(house, "asmhsrv", "0.30.0", "X = 1\n", requires=['asmhfast; extra == "standard"']),
             wheel(house, "asmhfast", "0.6.1", "X = 1\n")]
    arts = [AdmittedArtifact("pypi", f.name.split("-")[0], f.name.split("-")[1], sha, "pypi-proxy") for f, sha in files]
    assert _wheelhouse_artifacts(house, arts[:2]) == ["asmhsrv requires asmhfast, which is not in the admitted closure"]
    assert _wheelhouse_artifacts(house, arts) == [] and _wheelhouse_artifacts(house, arts[1:2]) == []


def test_requirement_extras():
    assert requirement_extras("Uvicorn[Standard, http_2]>=0.1; python_version > '3'") == ("http-2", "standard")
    assert requirement_extras("uvicorn>=0.1") == () == requirement_extras("uvicorn[]")
