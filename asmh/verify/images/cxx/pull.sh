#!/usr/bin/env bash
# Fetch the C++ toolchain image of the CLI product sandbox (S2.7.4; asmh/verify/cli_runtime.py CXX_IMAGE), pinned by digest.
set -euo pipefail
IMAGE="${ASMH_CXX_IMAGE:-gcc@sha256:ae5dd864170e7b0829922d8f25a9bf69443d304ef2b86aef6f86b858a4899779}"
case "$IMAGE" in *@sha256:*) ;; *) echo "refusing an image not pinned by digest: $IMAGE" >&2; exit 2 ;; esac
docker image inspect "$IMAGE" > /dev/null 2>&1 || docker pull -q "$IMAGE"
