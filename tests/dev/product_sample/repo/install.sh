#!/bin/sh
# install.sh ARTIFACT TARGET: ARTIFACT is the packaged tarball or the source tree (development build)
set -eu
mkdir -p "$2"
if [ -d "$1" ]; then cp -R "$1/expenses_app" "$2/"; else tar -xzf "$1" -C "$2"; fi
