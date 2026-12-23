#!/bin/sh
# Package the product into the build output folder: $ASMH_BUILD_OUT/dist/expenses_app.tar.gz (owner decision 8: the
# verifier mounts the source read-only and gives the build a separate writable output folder)
set -eu
out="${ASMH_BUILD_OUT:?the verifier names the build output folder}"
mkdir -p "$out/dist"
tar -czf "$out/dist/expenses_app.tar.gz" expenses_app
