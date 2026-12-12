#!/usr/bin/env bash
# Build the Pi runtime image (S1.6.2). The pinned Node.js tarball and pyflakes wheel are downloaded and hash-checked,
# Pi is installed with `npm ci` from the lockfile (integrity-checked) using the pinned Node, then the image is built.
# Usage: tools/build_pi_image.sh [tag]   (default asmh-pi-runtime:dev)
set -euo pipefail
ctx="$(cd "$(dirname "$0")/../asmh/adapters/pi/image" && pwd)"
node_version=22.24.0
node_sha256=d97f6cf3dcda8aac8401ffc168b0e6b6debb387a10816752e40e4bc88de33fa2
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
cp "$ctx"/Dockerfile "$ctx"/requirements.txt "$work"/
curl -fsSLo "$work/node.tar.xz" "https://nodejs.org/dist/v${node_version}/node-v${node_version}-linux-x64.tar.xz"
echo "${node_sha256}  $work/node.tar.xz" | sha256sum -c - > /dev/null
mkdir "$work/node" && tar -xJf "$work/node.tar.xz" -C "$work/node" --strip-components=1 && rm "$work/node.tar.xz"
rm -f "$work"/node/{CHANGELOG.md,LICENSE,README.md}
mkdir "$work/pi" && cp "$ctx"/package.json "$ctx"/package-lock.json "$work/pi/"
(cd "$work/pi" && PATH="$work/node/bin:$PATH" npm ci --omit=dev --ignore-scripts --no-audit --no-fund > /dev/null)
mkdir "$work/wheels"
if python3 -m pip --version > /dev/null 2>&1; then pip=(python3 -m pip); else pip=(uv run --with pip python -m pip); fi
"${pip[@]}" download --quiet --only-binary=:all: --platform manylinux_2_28_x86_64 --platform manylinux2014_x86_64 --platform any --python-version 3.12 --implementation cp --require-hashes -r "$ctx/requirements.txt" -d "$work/wheels"
# Only the apt step needs the network. Behind an HTTPS-only intercepting proxy (cloud sessions), apt goes through it
# over HTTPS with the proxy's CA; elsewhere (the KVM runner) apt uses the image's own sources directly.
: > "$work/apt-ca.crt"
proxy=()
if [ -n "${https_proxy:-}" ] && [ -f "${ASMH_PROXY_CA:-$HOME/.ccr/ca-bundle.crt}" ]; then
  cp "${ASMH_PROXY_CA:-$HOME/.ccr/ca-bundle.crt}" "$work/apt-ca.crt"
  proxy=(--network host --build-arg "https_proxy=$https_proxy")
fi
docker build "${proxy[@]}" -q -t "${1:-asmh-pi-runtime:dev}" "$work"
