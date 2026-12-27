#!/bin/sh
# Independent reproduction of a policy bundle's canonical digest (re-review 17, bundle signing evidence), with no
# ASMH code and no Python: POSIX sh, find, LC_ALL=C sort, and sha256sum (or shasum -a 256).
#
#   tools/bundle_digest.sh asmh/policy/bundles/base        # prints sha256:<hex>
#
# Definition (asmh/policy/bundle.py bundle_digest; LLD-0.2 digests): every regular file of the bundle except
# signatures/bundle.dsse.json, keyed by its POSIX path relative to the bundle root, mapped to "sha256:<hex of its
# bytes>"; the object {"files": {path: digest, ...}} in RFC 8785 (JCS) canonical form; sha256 of those bytes.
# For string-only values and ASCII paths without quotes or backslashes, JCS is: keys sorted by code unit (= byte
# order for ASCII), no whitespace, "," and ":" separators. The script refuses anything outside that domain (links,
# other file types, non-ASCII or escaped path characters), as the loader does, rather than guess.
set -eu
root=${1:?usage: bundle_digest.sh BUNDLE_DIR}
[ -d "$root" ] && [ ! -L "$root" ] || { echo "not a bundle directory: $root" >&2; exit 2; }
if command -v sha256sum >/dev/null 2>&1; then H="sha256sum"; else H="shasum -a 256"; fi
cd "$root"
LC_ALL=C
export LC_ALL
bad=$(find . ! -type f ! -type d -print | head -1)
[ -z "$bad" ] || { echo "refused: not a regular file or directory: $bad" >&2; exit 3; }
# before the names are split into words below: a name with a space or a line break would be read as others or as none (P0B-08)
bad=$(find . -name '*[!A-Za-z0-9._-]*' -print | head -1)
[ -z "$bad" ] || { echo "refused: path outside the plain ASCII domain: $bad" >&2; exit 3; }
list=$(find . -type f ! -path ./signatures/bundle.dsse.json -print | sed 's|^\./||' | sort)
json='{"files":{'
sep=''
for f in $list; do
  case "$f" in *[!A-Za-z0-9._/-]*) echo "refused: path outside the plain ASCII domain: $f" >&2; exit 3;; esac
  d=$($H "$f" | cut -d' ' -f1)
  [ "${#d}" -eq 64 ] || { echo "refused: cannot hash $f" >&2; exit 3; }
  json="$json$sep\"$f\":\"sha256:$d\""
  sep=','
done
json="$json}}"
printf '%s' "$json" | $H | cut -d' ' -f1 | sed 's/^/sha256:/'
