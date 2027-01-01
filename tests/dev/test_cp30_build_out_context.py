"""Owner decision 8 (CR-0042 set): every verifier container mounts the candidate read-only and a build writes only
below its own output folder, named by $ASMH_BUILD_OUT. The builder's pinned environment item must say so; otherwise a
normal build.sh that writes dist/ fails with "Read-only file system" on the first real-model build."""
from __future__ import annotations

import inspect
from types import SimpleNamespace

from asmh.context.task_context import TaskContext
from asmh.verify import product_runtime, service

ENV = {"service_command": ["python3", "app.py"], "service_port": 8080, "host": "product", "workspace": "/ws"}


def _item(env=ENV, launch=None):
    stub = SimpleNamespace(verification_environment=lambda task: dict(env), launch_configuration=launch, phase=1)
    (item,) = TaskContext._verification_environment(stub, {"id": "tsk_1"})
    return item


def test_the_builder_is_told_the_build_runs_on_a_read_only_tree_and_writes_below_build_out():
    item = _item()
    assert item.pinned and item.kind == "CONSTRAINTS"
    assert "A build script runs with the source tree READ-ONLY" in item.text
    assert "$ASMH_BUILD_OUT" in item.text and "${ASMH_BUILD_OUT:-.}" in item.text
    assert "relative to that folder" in item.text


def test_the_variable_named_to_the_builder_is_the_one_both_build_paths_set():
    # the text names the variable the verifier really sets; a rename on either side must fail here
    assert '"ASMH_BUILD_OUT=/out"' in inspect.getsource(service)
    assert '"ASMH_BUILD_OUT=/out"' in inspect.getsource(product_runtime)
    assert "$ASMH_BUILD_OUT" in _item().text
