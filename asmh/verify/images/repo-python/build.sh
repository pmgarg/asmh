#!/usr/bin/env bash
# Build the repository discovery image for Python projects (S2.1.1): download the hash-pinned wheels, then build without network.
set -euo pipefail
# whom the files belong to in the end, as a container sees it: in a rootless daemon the invoking user is its root
owner="$(id -u)"
case "$(docker info --format '{{.SecurityOptions}}')" in *name=rootless*) owner=0 ;; esac
here="$(cd "$(dirname "$0")" && pwd)"
base=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
bash "$here/../cxx/pull.sh"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
mkdir "$work/wheels"
if python3 -m pip --version > /dev/null 2>&1; then
  for r in requirements.txt requirements-backends.txt; do
    python3 -m pip download --quiet --only-binary=:all: --platform manylinux_2_28_x86_64 --platform any \
      --python-version 3.12 --implementation cp --require-hashes -r "$here/$r" -d "$work/wheels"
  done
else   # hosts without pip: the same hash-pinned download from the pinned base image
  docker run --rm -v "$here:/ctx:ro" -v "$work/wheels:/wheels" -e HOST_UID="$owner" "$base" sh -euc '
    for r in requirements.txt requirements-backends.txt; do
      pip download --quiet --only-binary=:all: --require-hashes -r "/ctx/$r" -d /wheels
    done
    chown -R "$HOST_UID" /wheels'
fi
cp "$here/Dockerfile" "$here/requirements.txt" "$work/"
recipe=$(cat "$here/Dockerfile" "$here"/requirements*.txt | sha256sum | cut -d' ' -f1)
docker build --network none -q --label "asmh.recipe=$recipe" -t "${1:-asmh-repo-python:dev}" "$work"
