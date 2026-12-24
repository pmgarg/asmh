#!/bin/sh
# Install into $PREFIX: from the release package ($ARTIFACT) or, for the development build, from the build tree ($DEV_BUILD) and tree ($DEV_TREE).
set -eu
if [ -n "${ARTIFACT:-}" ]; then
  tar -xzf "$ARTIFACT" -C "$PREFIX"
else
  mkdir -p "$PREFIX/lib" "$PREFIX/include/numlib"
  cp "${DEV_BUILD:-$DEV_TREE}/build/libnumlib.so.1" "$PREFIX/lib/" && ln -sf libnumlib.so.1 "$PREFIX/lib/libnumlib.so"
  cp "$DEV_TREE/include/numlib/numlib.hpp" "$PREFIX/include/numlib/"
fi
