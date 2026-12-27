#!/usr/bin/env bash
# Build the root filesystem of the product-validation microVM: docker image -> exported filesystem -> ext4 image. The engine
# (asmh/verify/product_vm.py) copies it and adds the guest files. Usage: asmh/verify/images/product-vm/build.sh OUT_DIR
set -euo pipefail
out="${1:?output directory}"
here="$(cd "$(dirname "$0")" && pwd)"
tools="$(cd "$here/../../../../tools" && pwd)"
mkdir -p "$out"
# whom the files belong to in the end, as a container sees it: in a rootless daemon the invoking user is its root
owner="$(id -u)"
case "$(docker info --format '{{.SecurityOptions}}')" in *name=rootless*) owner=0 ;; esac
docker build -q -t asmh-product-vm-rootfs:dev "$here" > "$out/product-vm-image-id.txt"
cid=$(docker create asmh-product-vm-rootfs:dev /bin/true)
trap 'docker rm "$cid" > /dev/null' EXIT
# as in tools/build_trial_rootfs.sh: unpacked and made as root inside a throwaway container, with fixed times and ids
base="ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391"
rm -f "$out/product-vm-rootfs.ext4"
docker export "$cid" | docker run --rm -i --network none -v "$out:/out" -v "$tools:/tools:ro" -e HOST_UID="$owner" "$base" sh -euc '
  mkdir /r && tar -x -C /r --exclude="dev/*" --numeric-owner && rm -f /r/.dockerenv
  size_mb=$(( $(du -sm /r | cut -f1) * 13 / 10 + 64 ))
  E2FSPROGS_FAKE_TIME=1765411200 mkfs.ext4 -q -F -L asmh-product -U 6d0c1f5e-0b1a-4c4e-9a59-2f7f3a6b0e03 \
    -E hash_seed=6d0c1f5e-0b1a-4c4e-9a59-2f7f3a6b0e04 -d /r /out/product-vm-rootfs.ext4 "${size_mb}M"
  sh /tools/rootfs_times.sh /out/product-vm-rootfs.ext4
  chown "$HOST_UID" /out/product-vm-rootfs.ext4'
echo "image $(cat "$out/product-vm-image-id.txt")"
echo "rootfs sha256:$(sha256sum "$out/product-vm-rootfs.ext4" | cut -d' ' -f1)"
