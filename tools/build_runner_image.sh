#!/usr/bin/env bash
# Build the offline evaluation runner image: download pinned wheels (hash-checked), then build without network.
set -euo pipefail
cd "$(dirname "$0")/../evals/runner-image"
rm -rf wheels && mkdir wheels
python3 -m pip download --quiet --only-binary=:all: --platform manylinux_2_28_x86_64 --platform any \
  --python-version 3.12 --implementation cp --require-hashes -r requirements.txt -d wheels
docker build --network none -q -t "${1:-asmh-eval-runner:dev}" .
rm -rf wheels
