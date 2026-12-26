"""CR-0080 (P2C-09): the owner may allow named tests of a library's own suite to skip themselves, until a date."""
from __future__ import annotations

import subprocess
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from asmh.core.api import ValidationError
from asmh.verify.native_verify import NativeSession, native_plan, own_tests_skipped

DAY = lambda n: str((datetime.now(timezone.utc) + timedelta(days=n)).date())  # noqa: E731
CASE = '<testcase classname="{0}" name="{1}">{2}</testcase>'
SKIP, FAIL = "<skipped/>", "<failure/>"


def allow(test="gpu::render", approved=-1, expires=30, **kw):
    day = lambda v: v if isinstance(v, str) else DAY(v)  # noqa: E731
    return {"test": test, "reason": "needs a graphics card", "approved": day(approved), "expires": day(expires)} | kw


def product(*skips, **kw):
    return {"build_command": ["sh", "b.sh"], "native": {"artifact": "dist/l.tgz", "install_script": "install.sh", "test_command": ["sh", "t.sh"],
                                                       "allowed_skips": list(skips)} | kw}


def suite(tmp_path, cases, *skips):
    """The verdict on a suite that reports ``cases``."""
    rep = tmp_path / "junit.xml"
    s = NativeSession.__new__(NativeSession)
    s.native, s.timeout_s, s._check = native_plan(product(*skips), 2), 9, lambda: None

    def run(_cmd, **_k):
        rep.write_text("<testsuite>" + "".join(CASE.format(*c) for c in cases) + "</testsuite>")
        return subprocess.CompletedProcess([], 0, b"", b"")
    s._sb = SimpleNamespace(output=lambda _r: rep, run_on_source=run)
    return s.own_tests()


RAN = ("math", "add", "")


@pytest.mark.parametrize("cases, skips, outcome, says", [
    ([RAN, ("gpu", "render", SKIP)], [allow()], "PASS", "1 passed, 1 not run as the owner allowed"),
    ([RAN, ("gpu", "render", SKIP)], [], "UNVERIFIABLE", "were skipped: render"),
    ([RAN, ("gpu", "render", SKIP), ("gpu", "blur", SKIP)], [allow()], "UNVERIFIABLE", "gpu::blur"),
    ([RAN, ("gpu", "render", SKIP)], [allow(approved=-40, expires=-1)], "UNVERIFIABLE", "gpu::render"),
    ([RAN], [allow()], "UNVERIFIABLE", "does not have: ['gpu::render']"),
    ([RAN, ("gpu", "render", "")], [allow()], "PASS", "2 passed"),
    ([RAN, ("gpu", "render", FAIL)], [allow()], "FAIL", "render"),
    ([("gpu", "render", SKIP)], [allow()], "UNVERIFIABLE", "no test ran"),
    ([RAN, ("gpu", "render", ""), ("gpu", "render", SKIP), ("gpu", "x", SKIP)], [allow()], "UNVERIFIABLE", "gpu::x")])
def test_only_a_named_skip_in_its_time_is_an_exclusion(tmp_path, cases, skips, outcome, says):
    got, cls, why, facts = suite(tmp_path, cases, *skips)
    assert got == outcome and says in why, (got, why)
    assert [e["test"] for e in facts.get("excluded", [])] == (["gpu::render"] if skips and skips[0]["expires"] >= DAY(0) and any(
        c[1:] == ("render", SKIP) for c in cases) else [])
    told = own_tests_skipped([SimpleNamespace(level=1, check="own-tests", outcome=got, failure_class=cls, detail=why, facts=facts)])
    assert bool(told) == ("skipped:" in why)                     # the builder is told of a skip, never of the owner's own list


@pytest.mark.parametrize("bad", [allow(expires=90), allow(expires=-2), allow(reason=" "), allow(expires="soon"), {"test": "gpu::render"}, "gpu::render",
                                 allow(by="me")])
def test_an_allowance_needs_a_test_a_reason_and_at_most_90_days(bad):
    with pytest.raises(ValidationError, match="allowed_skips"):
        native_plan(product(bad), 2)


def test_an_allowance_is_distinct_and_of_a_suite():
    for p in (product(allow(), allow()), product(allow(), test_command=None)):
        with pytest.raises(ValidationError, match="allowed_skips"):
            native_plan(p, 2)
    assert "allowed_skips" not in native_plan(product(), 2)
    assert native_plan(product(allow(approved=0, expires=90)), 2)["allowed_skips"][0]["test"] == "gpu::render"
