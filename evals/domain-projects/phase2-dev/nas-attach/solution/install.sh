#!/bin/sh
# install.sh ARTIFACT TARGET
set -eu
mkdir -p "$2"
if [ -d "$1" ]; then cp -R "$1/server.py" "$2/"; else tar -xzf "$1" -C "$2"; fi
