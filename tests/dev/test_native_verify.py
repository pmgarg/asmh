"""S2.7.4: the native (C++) path of the verifier service (asmh.verify.native_verify), on real builds in the pinned C++ verifier image.

TRUST: ``plan.native`` is the trusted product configuration; protected bodies come from the protected store. The candidate writes its
tree, its build output and its own JUnit report (level 1, candidate-reported). Probes for that report: ABSENT, EMPTY, SKIPPED, OLDER
(written by the build), INCONSISTENT with the command's exit code; for the protected body: absent, altered, a pytest body on a
library, a test host body on a Python product."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from asmh.verify.native_verify import NATIVE_IMAGE

NATIVE = {"artifact": "dist/numlib.tar.gz", "install_script": "install.sh", "test_command": ["sh", "run-tests.sh"]}
CMAKE = """cmake_minimum_required(VERSION 3.20)
project(numlib CXX)
set(CMAKE_CXX_STANDARD 17)
enable_testing()
add_library(numlib SHARED src/numlib.cpp)
target_include_directories(numlib PUBLIC include)
add_executable(unit_tests tests/unit_tests.cpp)
target_link_libraries(unit_tests numlib)
add_test(NAME unit_tests COMMAND unit_tests)
"""
RUN_TESTS = """#!/bin/sh
set -eu
cmake -S . -B "$ASMH_BUILD_OUT/t"
cmake --build "$ASMH_BUILD_OUT/t" -j2
ctest --test-dir "$ASMH_BUILD_OUT/t" --output-junit "$ASMH_BUILD_OUT/junit.xml"
"""


def _image_ready() -> bool:
    try:
        return subprocess.run(["docker", "image", "inspect", NATIVE_IMAGE], capture_output=True, timeout=30).returncode == 0
    except Exception:
        return False


needs_native = pytest.mark.skipif(not _image_ready() and os.environ.get("ASMH_REQUIRE_GRADER") != "1",
                                  reason="needs Docker and the C++ verifier image (required in CI)")
