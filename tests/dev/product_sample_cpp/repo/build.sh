#!/bin/sh
# Build the CLI and its unit tests, then package the release (binary plus its configuration).
set -eu
mkdir -p build dist
g++ -O2 -std=c++17 -Wall -o build/numstat src/main.cpp src/stats.cpp
g++ -O0 -std=c++17 -o build/unit_tests tests/unit_tests.cpp src/stats.cpp
mkdir -p build/pkg/share && cp build/numstat build/pkg/ && cp share/numstat.conf build/pkg/share/
tar -czf dist/numstat.tar.gz -C build/pkg numstat share
