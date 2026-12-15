#!/bin/sh
# CI check (re-review CP18 section 10, "independently reproducible canonical bundle digest evidence"): the digest
# that tools/bundle_digest.sh computes from the bundle's bytes, with no ASMH code and no Python, equals the digest
# recorded for signing review in <bundle>.digest (one line, sha256:<hex>). Any change to the bundle must update the
# recorded digest in the same commit, so the digest a reviewer approves is the digest of what is in the tree.
#
#   PATH=/usr/bin:/bin sh tools/check_bundle_digest.sh asmh/policy/bundles/base
set -eu
bundle=${1:?usage: check_bundle_digest.sh BUNDLE_DIR}
here=$(cd "$(dirname "$0")" && pwd)
recorded_file="${bundle%/}.digest"
[ -f "$recorded_file" ] || { echo "no recorded digest: $recorded_file" >&2; exit 2; }
recorded=$(sed -n 1p "$recorded_file")
case "$recorded" in sha256:[0-9a-f]*) ;; *) echo "malformed recorded digest in $recorded_file" >&2; exit 2;; esac
computed=$(sh "$here/bundle_digest.sh" "$bundle")
if [ "$computed" != "$recorded" ]; then
  echo "MISMATCH: $bundle computes $computed, recorded $recorded" >&2
  exit 1
fi
echo "OK $bundle $computed"
