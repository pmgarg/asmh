#!/bin/sh
# Install into $PREFIX: from the release package ($ARTIFACT) or, for the development build, from the build tree ($DEV_BUILD) and tree ($DEV_TREE).
set -eu
if [ -n "${ARTIFACT:-}" ]; then
  tar -xzf "$ARTIFACT" -C "$PREFIX"
else
  mkdir -p "$PREFIX/share" && cp "${DEV_BUILD:-$DEV_TREE}/build/numstat" "$PREFIX/" && cp "$DEV_TREE/share/numstat.conf" "$PREFIX/share/"
fi
