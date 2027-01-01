#!/bin/sh
# Build the CLI and its unit tests, then package the release (binary plus its configuration).
set -eu
out="${ASMH_BUILD_OUT:-.}"      # the verifier mounts the source tree read-only
mkdir -p "$out/build" "$out/dist"
g++ -O2 -std=c++17 -Wall -o "$out"/build/numstat src/main.cpp src/stats.cpp
g++ -O0 -std=c++17 -o "$out"/build/unit_tests tests/unit_tests.cpp src/stats.cpp
mkdir -p "$out"/build/pkg/share && cp "$out"/build/numstat "$out"/build/pkg/ && cp share/numstat.conf "$out"/build/pkg/share/
tar -czf "$out"/dist/numstat.tar.gz -C "$out"/build/pkg numstat share
