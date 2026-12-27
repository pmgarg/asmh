#!/usr/bin/env bash
# Build the offline evaluation runner image: download pinned wheels (hash-checked), then build without network.
set -euo pipefail
cd "$(dirname "$0")/../evals/runner-image"
rm -rf wheels && mkdir wheels
if python3 -m pip --version > /dev/null 2>&1; then
  python3 -m pip download --quiet --only-binary=:all: --platform manylinux_2_28_x86_64 --platform any \
    --python-version 3.12 --implementation cp --require-hashes -r requirements.txt -d wheels
else   # hosts without pip (the KVM runner): same hash-pinned download from the pinned base image
  # whom the wheels belong to in the end, as a container sees it: in a rootless daemon the invoking user is its root
  owner="$(id -u)"
  case "$(docker info --format '{{.SecurityOptions}}')" in *name=rootless*) owner=0 ;; esac
  docker run --rm -v "$PWD:/ctx" -e HOST_UID="$owner" \
    python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 sh -euc '
    pip download --quiet --only-binary=:all: --require-hashes -r /ctx/requirements.txt -d /ctx/wheels
    chown -R "$HOST_UID" /ctx/wheels'
fi
docker build --network none -q -t "${1:-asmh-eval-runner:dev}" .
rm -rf wheels
