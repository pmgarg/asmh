#!/bin/sh
# Build the shared library and its unit tests, then package the release (headers plus library).
set -eu
mkdir -p build dist
g++ -O2 -g -std=c++17 -Wall -fPIC -shared -Iinclude -Wl,-soname,libnumlib.so.1 -o build/libnumlib.so.1 src/numlib.cpp
g++ -O0 -std=c++17 -Iinclude -o build/unit_tests tests/unit_tests.cpp src/numlib.cpp
./build/unit_tests
mkdir -p build/pkg/lib build/pkg/include/numlib
cp build/libnumlib.so.1 build/pkg/lib/ && ln -sf libnumlib.so.1 build/pkg/lib/libnumlib.so
cp include/numlib/numlib.hpp build/pkg/include/numlib/
tar -czf dist/numlib.tar.gz -C build/pkg lib include
