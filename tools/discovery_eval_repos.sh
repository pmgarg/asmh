#!/usr/bin/env bash
# AT-FR-RU-01 on the upstream evaluation repositories in one command (S2.1.1): fetch the pinned commits from github.com into CACHE_DIR, then
# index them and run their discovered commands in the discovery containers. Extra arguments go to pytest (-k simdjson, -s, ...).
# ASMH_DISCOVERY_TESTS=tests/dev/kvm_repo_discovery.py runs the microVM legs instead (KVM machine, with the variables that file names).
# Usage: tools/discovery_eval_repos.sh CACHE_DIR [pytest arguments]
# simdjson's commit is the protocol's (SLICE-2), its data the one its own dependencies/CMakeLists.txt pins.
set -euo pipefail
cache="$(mkdir -p "${1:?cache directory}" && cd "$1" && pwd)"; shift
cd "$(dirname "$0")/.."
py="${PYTHON:-.venv/bin/python}"
fetch() {   # URL COMMIT DIR
  if [ "$(git -C "$3" rev-parse -q --verify HEAD 2> /dev/null || true)" = "$2" ]; then return; fi
  rm -rf "$3"; mkdir -p "$3"
  git -C "$3" init -q
  git -C "$3" fetch -q --depth 1 "$1" "$2"
  git -C "$3" -c advice.detachedHead=false checkout -q FETCH_HEAD
  [ "$(git -C "$3" rev-parse HEAD)" = "$2" ]
}
commit=$("$py" -c 'from asmh.evals.api import load_protocol
print(next(s for s in load_protocol()["slices"] if s["id"] == "SLICE-2")["selection"]["subject"]["commit"])')
fetch https://github.com/simdjson/simdjson "$commit" "$cache/simdjson"
data=$(sed -n 's/^import_dependency(simdjson-data simdjson\/simdjson-data \([0-9a-f]\{40\}\))$/\1/p' "$cache/simdjson/dependencies/CMakeLists.txt")
fetch https://github.com/simdjson/simdjson-data "${data:?no pinned commit of simdjson-data}" "$cache/simdjson-data"
mkdir -p "$cache/upstream"
ASMH_EVAL_REPO_CACHE="$cache/upstream" ASMH_SIMDJSON_GIT="$cache/simdjson" ASMH_SIMDJSON_DATA="$cache/simdjson-data" PYTHONPATH="$PWD" \
  exec "$py" -m pytest -p no:cacheprovider "$@" "${ASMH_DISCOVERY_TESTS:-tests/dev/discovery_eval_repos.py}"
