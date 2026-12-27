#!/usr/bin/env bash
# The C and C++ discovery rootfs for the microVM executor (S2.1.1): the filesystem of the pinned C++ verifier image (built first by
# build.sh), exported to OUT_DIR/repo-cxx-rootfs.ext4. The executor itself adds its init and its guest agent (asmh/verify/microvm.py),
# which need the shell, python3, mount, setpriv, timeout and pkill of that image: checked here. Usage: rootfs.sh OUT_DIR
set -euo pipefail
# whom the files belong to in the end, as a container sees it: in a rootless daemon the invoking user is its root
owner="$(id -u)"
case "$(docker info --format '{{.SecurityOptions}}')" in *name=rootless*) owner=0 ;; esac
out="$(cd "${1:?output directory}" && pwd)"
from="${ASMH_CXX_VERIFIER_IMAGE:-asmh-cxx-verifier:dev}"
tools="ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391"
id=$(docker image inspect -f '{{.Id}}' "$from")
docker run --rm --network none "$id" sh -euc '
  for x in /usr/bin/python3 mount umount setpriv timeout pkill cp chown chmod sync cmake ctest make g++; do command -v "$x" > /dev/null || { echo "missing $x"; exit 1; }; done'
cid=$(docker create "$id" /bin/sh); trap 'docker rm "$cid" > /dev/null' EXIT
rm -f "$out/repo-cxx-rootfs.ext4"
docker export "$cid" | docker run --rm -i --network none -v "$out:/out" -e HOST_UID="$owner" "$tools" sh -euc '
  mkdir /r && tar -x -C /r --exclude="dev/*" --numeric-owner && rm -f /r/.dockerenv && mkdir -p /r/workspace /r/opt/asmh
  size_mb=$(( $(du -sm /r | cut -f1) * 13 / 10 + 256 ))
  E2FSPROGS_FAKE_TIME=1765411200 mkfs.ext4 -q -F -L asmh-root -d /r /out/repo-cxx-rootfs.ext4 "${size_mb}M"
  chown "$HOST_UID" /out/repo-cxx-rootfs.ext4'
echo "image $id"
echo "rootfs sha256:$(sha256sum "$out/repo-cxx-rootfs.ext4" | cut -d' ' -f1)"
