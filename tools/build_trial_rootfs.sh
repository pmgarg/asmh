#!/usr/bin/env bash
# Build the trial rootfs (S0.3.7): docker image -> exported filesystem -> ext4 image. Prints the image digest and
# the ext4 SHA-256 (both go into the benchmark environment digest). Usage: tools/build_trial_rootfs.sh OUT_DIR
set -euo pipefail
out="${1:?output directory}"
here="$(cd "$(dirname "$0")/.." && pwd)"
ctx="$here/evals/trial-rootfs"
mkdir -p "$out"
# whom the files belong to in the end, as a container sees it: in a rootless daemon the invoking user is its root
owner="$(id -u)"
case "$(docker info --format '{{.SecurityOptions}}')" in *name=rootless*) owner=0 ;; esac
cp "$here/asmh/security/probes/isolation_probe.py" "$ctx/isolation_probe.py"
cp "$here/evals/runner-image/requirements.txt" "$ctx/runner-requirements.txt"
rm -rf "$ctx/wheels" && mkdir "$ctx/wheels"
trap 'rm -rf "$ctx/isolation_probe.py" "$ctx/runner-requirements.txt" "$ctx/wheels"' EXIT
# Download the hash-pinned wheels with pip from the pinned runner base image (the host needs no pip).
docker run --rm -v "$ctx:/ctx" -e HOST_UID="$owner" \
  python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 sh -euc '
  pip download --quiet --only-binary=:all: --require-hashes -r /ctx/runner-requirements.txt -d /ctx/wheels
  chown -R "$HOST_UID" /ctx/wheels' 
docker build -q -t asmh-trial-rootfs:dev "$ctx" > "$out/image-id.txt"
cid=$(docker create asmh-trial-rootfs:dev /asmh-init)
# rootfs_times.sh: the same image content gives the same bytes, so a trial's kept rootfs digest still matches on a resume.
# Unpack and make the ext4 as root INSIDE a throwaway container (pinned base image, no network) so file ownership
# and modes in the image are the rootfs's own (root:root, agent 10001), not the invoking host user's.
base="ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391"
rm -f "$out/rootfs.ext4"
docker export "$cid" | docker run --rm -i --network none -v "$out:/out" -v "$here/tools:/tools:ro" -e HOST_UID="$owner" "$base" sh -euc '
  mkdir /r && tar -x -C /r --exclude="dev/*" --numeric-owner && rm -f /r/.dockerenv
  size_mb=$(( $(du -sm /r | cut -f1) * 13 / 10 + 256 ))
  E2FSPROGS_FAKE_TIME=1765411200 mkfs.ext4 -q -F -L asmh-root -U 6d0c1f5e-0b1a-4c4e-9a59-2f7f3a6b0e01 \
    -E hash_seed=6d0c1f5e-0b1a-4c4e-9a59-2f7f3a6b0e02 -d /r /out/rootfs.ext4 "${size_mb}M"
  sh /tools/rootfs_times.sh /out/rootfs.ext4
  chown "$HOST_UID" /out/rootfs.ext4
  echo "$size_mb" > /out/size-mb.txt'
docker rm "$cid" > /dev/null
size_mb=$(cat "$out/size-mb.txt")
echo "image $(cat "$out/image-id.txt")"
echo "rootfs sha256:$(sha256sum "$out/rootfs.ext4" | cut -d' ' -f1) ${size_mb}M"
