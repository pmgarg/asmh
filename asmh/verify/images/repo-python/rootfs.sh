#!/usr/bin/env bash
# The Python discovery rootfs for the microVM executor (S2.1.1): the trial rootfs image (built first by tools/build_trial_rootfs.sh)
# plus the hash-pinned wheels, exported to OUT_DIR/repo-rootfs.ext4 as tools/build_trial_rootfs.sh exports it. Usage: rootfs.sh OUT_DIR
set -euo pipefail
# whom the files belong to in the end, as a container sees it: in a rootless daemon the invoking user is its root
owner="$(id -u)"
case "$(docker info --format '{{.SecurityOptions}}')" in *name=rootless*) owner=0 ;; esac
out="$(cd "${1:?output directory}" && pwd)"
here="$(cd "$(dirname "$0")" && pwd)"
from="${ASMH_TRIAL_ROOTFS_IMAGE:-asmh-trial-rootfs:dev}"
base="python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
tools="ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391"
docker image inspect "$from" > /dev/null
bash "$here/../cxx/pull.sh"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
mkdir "$work/wheels"
docker run --rm -v "$here:/ctx:ro" -v "$work/wheels:/wheels" -e HOST_UID="$owner" "$base" sh -euc '
  for r in requirements.txt requirements-backends.txt; do
    pip download --quiet --only-binary=:all: --require-hashes -r "/ctx/$r" -d /wheels
  done
  chown -R "$HOST_UID" /wheels'
cp "$here/Dockerfile.rootfs" "$here/requirements.txt" "$work/"
docker build --network none -q --build-arg "BASE=$from" -f "$work/Dockerfile.rootfs" -t asmh-repo-rootfs:dev "$work" > "$out/repo-image-id.txt"
cid=$(docker create asmh-repo-rootfs:dev /asmh-init); trap 'rm -rf "$work"; docker rm "$cid" > /dev/null' EXIT
rm -f "$out/repo-rootfs.ext4"
docker export "$cid" | docker run --rm -i --network none -v "$out:/out" -e HOST_UID="$owner" "$tools" sh -euc '
  mkdir /r && tar -x -C /r --exclude="dev/*" --numeric-owner && rm -f /r/.dockerenv
  size_mb=$(( $(du -sm /r | cut -f1) * 13 / 10 + 256 ))
  E2FSPROGS_FAKE_TIME=1765411200 mkfs.ext4 -q -F -L asmh-root -d /r /out/repo-rootfs.ext4 "${size_mb}M"
  chown "$HOST_UID" /out/repo-rootfs.ext4'
echo "image $(cat "$out/repo-image-id.txt")"
echo "rootfs sha256:$(sha256sum "$out/repo-rootfs.ext4" | cut -d' ' -f1)"
