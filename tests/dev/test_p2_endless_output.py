"""Candidate and agent code that writes without end is ended everywhere, and its report files are read with a bound (VM-04)."""
from __future__ import annotations

import shutil

import pytest

from asmh.evals.arm_runner import NamespaceIsolation
from asmh.evals.validity import run_hidden_tests
from asmh.verify.api import bounded
from tests.dev.test_grader_isolation import _hostile_workspace, _probe_task, needs_grader
from tests.dev.test_native_verify import _own, needs_native

FLOOD = "#!/bin/sh\nyes 0123456789\n"


@needs_native
def test_a_library_whose_own_tests_write_without_end_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(bounded, "MAX_OUTPUT", 1 << 20)
    got = _own(tmp_path, {"run-tests.sh": FLOOD})
    assert got[:3] == ("FAIL", "TIMEOUT", bounded.FLOODED), got


@needs_native
def test_a_report_larger_than_the_bound_is_not_read(tmp_path, monkeypatch):
    monkeypatch.setattr(bounded, "MAX_OUTPUT", 1 << 20)
    got = _own(tmp_path, {"run-tests.sh": "#!/bin/sh\nhead -c 3000000 /dev/zero > \"$ASMH_BUILD_OUT/junit.xml\"\n"})
    assert got[:2] == ("UNVERIFIABLE", "UNPARSEABLE_OUTPUT"), got


@pytest.mark.skipif(shutil.which("unshare") is None, reason="needs unshare")
def test_an_arms_command_that_writes_without_end_is_ended_and_text_that_is_no_utf8_is_kept(tmp_path, monkeypatch):
    iso = NamespaceIsolation(tmp_path / "iso")
    if not iso.available():
        pytest.skip("no user namespaces here")
    src = tmp_path / "src"
    src.mkdir()
    box = iso.open("k", iso.workspace("k", src), masked=())
    assert box.run(["printf", "a\\377b"], 20) == (0, "a\ufffdb")
    monkeypatch.setattr(bounded, "MAX_OUTPUT", 1 << 20)
    code, said = box.run(["yes", "0123456789"], 20)
    assert code == bounded.OUTPUT_LIMIT and said.endswith(bounded.FLOODED) and len(said) < 2 << 20


@needs_grader
def test_a_hidden_test_of_the_grader_that_floods_does_not_pass(tmp_path, monkeypatch):
    task, names = _probe_task(tmp_path, False)
    monkeypatch.setattr(bounded, "MAX_OUTPUT", 10)
    got = run_hidden_tests(_hostile_workspace(tmp_path), task, [1])
    assert got and not set(got.values()) & {"passed"}, got
