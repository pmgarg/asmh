#!/usr/bin/env bash
# Everything the Python discovery images are built from without network, hash-pinned, made in the pinned base image:
#   WORK/wheels    the image's own packages (requirements.txt), also the wheel folder of isolated builds, with the back ends that
#                  cannot be installed beside them (requirements-isolated.txt)
#   WORK/uv-cache  a uv cache with the locked packages of the evaluation repository that uses uv (requirements-uv-cache.txt)
# Usage: fetch.sh WORK
set -euo pipefail
work="$(cd "${1:?work directory}" && pwd)"
here="$(cd "$(dirname "$0")" && pwd)"
base=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
mkdir -p "$work/wheels" "$work/uv-cache"
docker run --rm -v "$here:/ctx:ro" -v "$work:/work" -e HOST_UID="$(id -u)" "$base" sh -euc '
  for r in requirements requirements-isolated; do
    pip download --quiet --no-deps --only-binary=:all: --require-hashes -r "/ctx/$r.txt" -d /work/wheels
  done
  pip install --quiet --no-index --find-links /work/wheels --require-hashes -r /ctx/requirements.txt
  UV_CACHE_DIR=/work/uv-cache uv pip install --quiet --target /tmp/locked --only-binary :all: --require-hashes \
    -r /ctx/requirements-uv-cache.txt
  find /work/uv-cache -name "*.lock" -delete      # uv makes its lock files where it runs
  chown -R "$HOST_UID" /work/wheels /work/uv-cache'
cp "$here"/Dockerfile* "$here/requirements.txt" "$work/"
