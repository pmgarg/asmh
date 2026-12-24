#!/usr/bin/env bash
# Build the repository discovery image for Python projects (S2.1.1): fetch the hash-pinned packages, then build without network.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
bash "$here/../cxx/pull.sh"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
bash "$here/fetch.sh" "$work"
docker build --network none -q -t "${1:-asmh-repo-python:dev}" "$work"
