#!/usr/bin/env bash
# Build the trial rootfs (S0.3.7): docker image -> exported filesystem -> ext4 image. Prints the image digest and
# the ext4 SHA-256 (both go into the benchmark environment digest). Usage: tools/build_trial_rootfs.sh OUT_DIR
set -euo pipefail
out="${1:?output directory}"
here="$(cd "$(dirname "$0")/.." && pwd)"
ctx="$here/evals/trial-rootfs"
mkdir -p "$out"
cp "$here/asmh/security/probes/isolation_probe.py" "$ctx/isolation_probe.py"
trap 'rm -f "$ctx/isolation_probe.py"' EXIT
docker build -q -t asmh-trial-rootfs:dev "$ctx" > "$out/image-id.txt"
cid=$(docker create asmh-trial-rootfs:dev /asmh-init)
rm -rf "$out/rootfs" && mkdir -p "$out/rootfs"
docker export "$cid" | tar -x -C "$out/rootfs" --exclude='dev/*'
docker rm -q "$cid" > /dev/null
rm -f "$out/rootfs/.dockerenv"
size_mb=$(( $(du -sm "$out/rootfs" | cut -f1) * 13 / 10 + 256 ))
rm -f "$out/rootfs.ext4"
E2FSPROGS_FAKE_TIME=1765411200 mkfs.ext4 -q -F -L asmh-root -U 6d0c1f5e-0b1a-4c4e-9a59-2f7f3a6b0e01 \
  -E hash_seed=6d0c1f5e-0b1a-4c4e-9a59-2f7f3a6b0e02 -d "$out/rootfs" "$out/rootfs.ext4" "${size_mb}M"
rm -rf "$out/rootfs"
echo "image $(cat "$out/image-id.txt")"
echo "rootfs sha256:$(sha256sum "$out/rootfs.ext4" | cut -d' ' -f1) ${size_mb}M"
