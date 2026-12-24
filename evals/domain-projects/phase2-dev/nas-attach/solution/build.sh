#!/bin/sh
set -eu
out="${ASMH_BUILD_OUT:?}"
mkdir -p "$out/dist"
tar -czf "$out/dist/product.tar.gz" server.py
