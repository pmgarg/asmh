#!/bin/sh
set -eu
cmake -S . -B "$ASMH_BUILD_OUT/t"
cmake --build "$ASMH_BUILD_OUT/t" -j2
ctest --test-dir "$ASMH_BUILD_OUT/t" --output-junit "$ASMH_BUILD_OUT/junit.xml"
