#!/usr/bin/env bash
# Build the ABI_API analyzer image: download the pinned packages (and their dependencies) in the pinned base image, then build
# without network. Behind an HTTPS proxy (cloud sessions) the proxy and its CA bundle are passed to the download step only.
set -euo pipefail
# whom the files belong to in the end, as a container sees it: in a rootless daemon the invoking user is its root
owner="$(id -u)"
case "$(docker info --format '{{.SecurityOptions}}')" in *name=rootless*) owner=0 ;; esac
cd "$(dirname "$0")"
BASE=ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
PKGS="abigail-tools=2.4-3build1 binutils"
rm -rf debs && mkdir debs
args=(--rm -v "$PWD/debs:/debs" -e HOST_UID="$owner")
setup='true'
if [ -n "${https_proxy:-}" ]; then
  args+=(--network host -e "https_proxy=$https_proxy" -v "${ASMH_PROXY_CA:-$HOME/.ccr/ca-bundle.crt}:/ca.crt:ro")
  setup='echo "Acquire::https::CAInfo \"/ca.crt\";" > /etc/apt/apt.conf.d/99ca; sed -i "s|http://|https://|g" /etc/apt/sources.list.d/ubuntu.sources'
fi
docker run "${args[@]}" "$BASE" sh -euc "$setup
  apt-get update -qq > /dev/null
  apt-get install -y -qq --no-install-recommends --download-only -o Dir::Cache::archives=/debs $PKGS > /dev/null
  rm -rf /debs/partial /debs/lock; chown -R \"\$HOST_UID\" /debs"
docker build --network none -q -t "${1:-asmh-abi-analyzer:dev}" .
rm -rf debs
