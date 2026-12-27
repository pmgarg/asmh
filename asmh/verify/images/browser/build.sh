#!/usr/bin/env bash
# Build the product browser adapter image (S1.18.3): download the hash-pinned driver wheels, then build without network.
set -euo pipefail
cd "$(dirname "$0")"
rm -rf wheels && mkdir wheels
if python3 -m pip --version > /dev/null 2>&1; then
  python3 -m pip download --quiet --only-binary=:all: --no-deps --platform manylinux_2_28_x86_64 --platform manylinux1_x86_64 \
    --platform any --python-version 3.12 --implementation cp --require-hashes -r requirements.txt -d wheels
else   # hosts without pip: same hash-pinned download inside the pinned base image
  # whom the wheels belong to in the end, as a container sees it: in a rootless daemon the invoking user is its root
  owner="$(id -u)"
  case "$(docker info --format '{{.SecurityOptions}}')" in *name=rootless*) owner=0 ;; esac
  docker run --rm -v "$PWD:/ctx" -e HOST_UID="$owner" \
    mcr.microsoft.com/playwright/python@sha256:01671e89f7b85dcdc35bebdc96b5fee2a5fd7f10d607fc9ae00bf094f5e94f26 sh -euc '
    python3 -m pip download --quiet --only-binary=:all: --no-deps --require-hashes -r /ctx/requirements.txt -d /ctx/wheels
    chown -R "$HOST_UID" /ctx/wheels'
fi
docker build --network none -q -t "${1:-asmh-browser-adapter:dev}" .
rm -rf wheels
