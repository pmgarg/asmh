#!/bin/sh
# Interpreter pin check WITHOUT Python (CP23 full review F-EVALS-02): the root of trust of the execution gate.
#
#   sh tools/verify_interpreter_pin.sh PYTHON        (run in the checkout root, before `uv sync` and before the gate)
#
# A fully compromised interpreter can lie about itself, so its bytes are verified with separate, root-owned runner
# image tools (sh, git, readlink, find, sort, xargs, sha256sum, awk) before it is started at all:
#   1. governance/interpreter-pin.txt is a TRACKED file of this checkout, identical to HEAD (git; the protected,
#      owner-reviewed pin at the dispatched trusted ref; an absent, emptied, older or forged copy is refused);
#   2. PYTHON (a venv's bin/python is followed with readlink -f) is an executable the pin names (another
#      interpreter or the same bytes at another path are refused), and for a venv its pyvenv.cfg `home` is that
#      executable's directory (otherwise the standard library would be loaded from `home`);
#   3. the installation's manifest digest (asmh.evals.interpreter_pin.manifest_shell: every entry's type, mode, path,
#      link target and every file's and link target's SHA-256 under the pinned roots, bytecode caches INCLUDED:
#      cp23 fix wave 2, P2-EVALS-01) equals the pinned manifest_sha256 and entry count (a planted, edited, added or
#      removed file, a planted __pycache__/*.pyc too, is refused). The Python steps after it run with -B and a fresh
#      pycache_prefix, so no bytecode cache of the installation is ever loaded or written by them.
# Exit 0 and "ok: ..." only then; exit 1 with "refused: ..." on stderr otherwise.
set -eu
LC_ALL=C
export LC_ALL
PIN=governance/interpreter-pin.txt
refuse() { echo "refused: $*" >&2; exit 1; }
[ $# -eq 1 ] || refuse "usage: sh tools/verify_interpreter_pin.sh PYTHON"
py=$1

[ -f "$PIN" ] && [ ! -L "$PIN" ] || refuse "no interpreter pin $PIN in the checkout"
git -c core.fsmonitor=false ls-files --error-unmatch -- "$PIN" >/dev/null 2>&1 \
  || refuse "$PIN is not a tracked file of the checkout"
git -c core.fsmonitor=false diff --no-ext-diff --quiet HEAD -- "$PIN" \
  || refuse "$PIN differs from the commit (only the reviewed, committed pin is trusted)"
git -c core.fsmonitor=false diff --no-ext-diff --quiet --cached HEAD -- "$PIN" \
  || refuse "$PIN differs from the commit in the index"
grep -qx 'format = asmh-interpreter-pin/1' "$PIN" || refuse "$PIN is not an asmh-interpreter-pin/1 pin"

exe=$(readlink -f -- "$py") || refuse "$py does not exist"
[ -f "$exe" ] || refuse "$py does not resolve to a file"
for cfg in "$(dirname -- "$py")/pyvenv.cfg" "$(dirname -- "$py")/../pyvenv.cfg"; do
  [ -e "$cfg" ] || continue
  home=$(sed -n 's/^home *= *//p' "$cfg" | head -n 1)
  [ -n "$home" ] && [ "$(readlink -f -- "$home")" = "$(dirname -- "$exe")" ] \
    || refuse "the venv's pyvenv.cfg home '$home' is not the directory of its interpreter $exe"
  break
done

# the entry naming this executable: its roots (one per line), entry count and manifest digest
entry=$(awk -v exe="$exe" '
  function flush() { if (e == exe && n > 0) { for (i = 1; i <= n; i++) print "root " r[i]; print "files " f; print "sha " s; found++ } }
  /^\[interpreter\]$/ { flush(); e = ""; n = 0; f = ""; s = ""; next }
  /^executable = / { e = substr($0, 14) }
  /^root = / { r[++n] = substr($0, 8) }
  /^files = / { f = substr($0, 9) }
  /^manifest_sha256 = / { s = substr($0, 19) }
  END { flush(); if (found != 1) exit 3 }' "$PIN") || refuse "the interpreter $exe is not pinned (exactly once) in $PIN"

set --
inroot=no
while IFS= read -r line; do
  case $line in
    "root "*) r=${line#root }; set -- "$@" "$r"
              case $exe in "$r"|"$r"/*) inroot=yes ;; esac ;;
    "files "*) want_n=${line#files } ;;
    "sha "*) want=${line#sha } ;;
  esac
done <<EOF
$entry
EOF
[ $# -gt 0 ] && [ "$inroot" = yes ] || refuse "the pinned entry for $exe has no root holding it"

got=$( { find "$@" ! -type d -printf '%y %m %p -> %l\n' | sort
         find "$@" -xtype f -print0 | sort -z | xargs -0 -r sha256sum; } | sha256sum)
got=${got%% *}
got_n=$(find "$@" ! -type d -print | wc -l)
[ "$got" = "$want" ] && [ "$got_n" = "$want_n" ] \
  || refuse "the interpreter installation $* differs from its pin (manifest sha256:$got with $got_n entries; pinned sha256:$want with $want_n)"
echo "ok: $exe is the pinned interpreter (manifest sha256:$got, $got_n entries)"
