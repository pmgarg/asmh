#!/bin/sh
# Package the product into the build output folder: $ASMH_BUILD_OUT/dist/phoneline.tar.gz
set -eu
out="${ASMH_BUILD_OUT:?the verifier names the build output folder}"
mkdir -p "$out/dist"
tar -czf "$out/dist/phoneline.tar.gz" phoneline
