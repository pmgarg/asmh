#!/bin/sh
# Build the shared library and its unit tests, then package the release (headers plus library).
set -eu
out="${ASMH_BUILD_OUT:-.}"      # the verifier mounts the source tree read-only
mkdir -p "$out/build" "$out/dist"
g++ -O2 -g -std=c++17 -Wall -fPIC -shared -Iinclude -Wl,-soname,libnumlib.so.1 -o "$out"/build/libnumlib.so.1 src/numlib.cpp
g++ -O0 -std=c++17 -Iinclude -o "$out"/build/unit_tests tests/unit_tests.cpp src/numlib.cpp
"$out"/build/unit_tests
mkdir -p "$out"/build/pkg/lib "$out"/build/pkg/include/numlib
cp "$out"/build/libnumlib.so.1 "$out"/build/pkg/lib/ && ln -sf libnumlib.so.1 "$out"/build/pkg/lib/libnumlib.so
cp include/numlib/numlib.hpp "$out"/build/pkg/include/numlib/
tar -czf "$out"/dist/numlib.tar.gz -C "$out"/build/pkg lib include
