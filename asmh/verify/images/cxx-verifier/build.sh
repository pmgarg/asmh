#!/usr/bin/env bash
# Build the C and C++ verifier image (S2.7.4): fetch the pinned base (by digest) and the pinned CMake release (by SHA-256), then
# build without network. The digest is Kitware's own cmake-3.31.6-SHA-256.txt; any other archive is refused.
set -euo pipefail
cd "$(dirname "$0")"
VERSION=3.31.6
SHA256=5a1133ff103c71eb5120e2cc3de922733e7d8a26a98ae716397e8676adb367bf
NAME="cmake-$VERSION-linux-x86_64"
bash ../cxx/pull.sh
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 -o "$work/cmake.tar.gz" "https://github.com/Kitware/CMake/releases/download/v$VERSION/$NAME.tar.gz"
echo "$SHA256  $work/cmake.tar.gz" | sha256sum -c --quiet -
mkdir "$work/ctx" "$work/ctx/cmake"
# only the tools and their modules: no GUI, no documentation
tar -xzf "$work/cmake.tar.gz" -C "$work/ctx/cmake" --strip-components=1 "$NAME/bin/cmake" "$NAME/bin/ctest" "$NAME/share/cmake-3.31"
cp Dockerfile "$work/ctx/"
docker build --network none -q -t "${1:-asmh-cxx-verifier:dev}" "$work/ctx"
