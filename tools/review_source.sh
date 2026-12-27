#!/usr/bin/env bash
# Human source review of a real-model trial, run by the owner on the KVM runner (CR-0017, owner card 2026-12-16
# 19:51 UTC "Review after the run").
#
#   tools/review_source.sh [--run GITHUB_RUN_ID] [--cred CREDENTIAL_FILE] [--verdict PASS|FAIL|UNVERIFIABLE]
#                          [--notes TEXT] [--requirements FILE] [--no-pager]
#
# What it does, in order:
#   1. gets the review tools: a read-only copy of pmgarg/asmh (branch phase1/ws-exit-realmodel) in
#      ~/asmh-review-tools, so the runner's own work folder is never touched;
#   2. finds your signing credential (your INDEPENDENT_VERIFIER or OWNER_APPROVER credential file, the one you made
#      with `reviewer_cli.py provision` in phase 0) and shows which identity it is;
#   3. finds the run's review packets under ~/asmh-source-reviews/run-<id>/ (the newest run if --run is not given);
#   4. for each packet: unpacks the exact source the trial built (source.tar, the record's commit), shows the
#      requirements, the checklist you are judging, every source file, and lines worth a closer look;
#   5. asks your verdict per checklist item (or uses --verdict for all items), then asks you to type the
#      confirmation phrase; ssh-keygen asks for your key's passphrase itself; the signed decision is written next
#      to the packet as decision.json;
#   6. verifies the signed decision against the packet and the public reviewer register and prints the result.
#
# Your key's passphrase is NEVER an argument: command-line arguments are visible to other processes and kept in
# shell history. ssh-keygen prompts for it on your terminal when it signs. Nothing here prints or copies the key.
set -euo pipefail

RUN="" CRED="${ASMH_REVIEWER_CREDENTIAL_FILE:-}" VERDICT="" NOTES="" REQS="" PAGER_ON=1
REVIEWS="${ASMH_SOURCE_REVIEWS:-$HOME/asmh-source-reviews}"
TOOLS="${ASMH_REVIEW_TOOLS:-$HOME/asmh-review-tools}"
BRANCH="${ASMH_REVIEW_BRANCH:-phase1/ws-exit-realmodel}"

die() { echo "review_source: $*" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --run) RUN="${2:?}"; shift 2 ;;
    --cred|--credential-file) CRED="${2:?}"; shift 2 ;;
    --verdict) VERDICT="$(echo "${2:?}" | tr '[:lower:]' '[:upper:]')"; shift 2 ;;
    --notes) NOTES="${2:?}"; shift 2 ;;
    --requirements) REQS="${2:?}"; shift 2 ;;
    --no-pager) PAGER_ON=0; shift ;;
    --pass|--passkey|--passphrase|--password|--key|--pass-key)
      die "$1: the key's passphrase is never an argument (other processes and shell history would see it). ssh-keygen asks for it on the terminal when it signs." ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) die "unknown argument $1 (see --help)" ;;
  esac
done
case "$VERDICT" in ""|PASS|FAIL|UNVERIFIABLE) ;; *) die "--verdict must be PASS, FAIL or UNVERIFIABLE" ;; esac
[ -t 0 ] || die "run this on an interactive terminal: you type the confirmation phrase and ssh-keygen asks for your passphrase"
command -v ssh-keygen >/dev/null || die "ssh-keygen is not installed"
command -v python3 >/dev/null || die "python3 is not installed"

step() { printf '\n==== %s ====\n' "$*"; }
page() { if [ "$PAGER_ON" = 1 ] && command -v less >/dev/null; then less -R; else cat; fi; }

# 1. review tools ---------------------------------------------------------------------------------------------------
step "1/6 review tools ($BRANCH)"
if [ -n "${ASMH_REVIEW_REPO:-}" ]; then
  TOOLS="$ASMH_REVIEW_REPO"
elif [ -d "$TOOLS/.git" ]; then
  git -C "$TOOLS" fetch -q origin "$BRANCH" && git -C "$TOOLS" checkout -q --detach FETCH_HEAD
else
  git clone -q --depth 1 --branch "$BRANCH" https://github.com/pmgarg/asmh.git "$TOOLS"
fi
echo "tools: $TOOLS at $(git -C "$TOOLS" rev-parse --short HEAD 2>/dev/null || echo '?')"
PY=python3
if ! PYTHONPATH="$TOOLS" "$PY" -c "import asmh.evals.source_review, asmh.evals.reviewers" 2>/dev/null; then
  VENV="$HOME/.cache/asmh/review-venv"
  echo "installing the review tools' Python dependencies into $VENV (one time)"
  [ -x "$VENV/bin/python" ] || python3 -m venv "$VENV"
  "$VENV/bin/python" -m pip install -q -e "$TOOLS"
  PY="$VENV/bin/python"
fi
CLI() { PYTHONPATH="$TOOLS" "$PY" "$TOOLS/tools/reviewer_cli.py" "$@"; }
REGISTER="$TOOLS/governance/reviewers/register.json"

# 2. credential -------------------------------------------------------------------------------------------------------
step "2/6 your signing credential"
if [ -z "$CRED" ]; then
  mapfile -t found < <(grep -rlsE '"role": *"(INDEPENDENT_VERIFIER|OWNER_APPROVER)"' \
      "$HOME/.config/asmh" "$HOME/asmh-keys" "$HOME/.asmh" "$HOME" --include='*.json' --include='*.cred' \
      --exclude-dir=asmh-review-tools --exclude-dir=actions-runner --exclude-dir=asmh-source-reviews \
      --exclude-dir=.cache --exclude-dir=node_modules 2>/dev/null | sort -u | head -5 || true)
  [ "${#found[@]}" -gt 0 ] || die "no credential file found; give --cred PATH (the file you made with reviewer_cli.py provision)"
  CRED="${found[0]}"
  [ "${#found[@]}" -eq 1 ] || { echo "several found, using the first (give --cred to choose):"; printf '  %s\n' "${found[@]}"; }
fi
[ -f "$CRED" ] || die "credential file $CRED not found"
"$PY" - "$CRED" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
print(f"credential {sys.argv[1]}\n  identity {d.get('identity')}  role {d.get('role')}  (the private key stays in its file)")
PYEOF
read -r -p "Sign with this identity? [y/N] " ok; [ "$ok" = y ] || [ "$ok" = Y ] || die "stopped"

# 3. packets ----------------------------------------------------------------------------------------------------------
step "3/6 review packets"
if [ -z "$RUN" ]; then
  RUNDIR="$(ls -1dt "$REVIEWS"/run-* 2>/dev/null | head -1 || true)"
else
  RUNDIR="$REVIEWS/run-$RUN"
fi
[ -n "$RUNDIR" ] && [ -d "$RUNDIR" ] || die "no review folder under $REVIEWS (give --run GITHUB_RUN_ID)"
RUN="${RUNDIR##*/run-}"
mapfile -t PACKETS < <(find "$RUNDIR" -mindepth 2 -maxdepth 2 -name packet.json | sort)
[ "${#PACKETS[@]}" -gt 0 ] || die "no packet.json under $RUNDIR"
echo "run $RUN: ${#PACKETS[@]} packet(s) in $RUNDIR"
if [ -z "$REQS" ] && [ -f "$TOOLS/evals/source-reviews/run-$RUN-requirements.txt" ]; then
  REQS="$TOOLS/evals/source-reviews/run-$RUN-requirements.txt"
fi

# 4-6 per packet ------------------------------------------------------------------------------------------------------
n=0
for PKT in "${PACKETS[@]}"; do
  n=$((n + 1)); DIR="$(dirname "$PKT")"
  if [ -f "$DIR/decision.json" ]; then echo "packet $n ($DIR) already decided; verifying it only"; else
  step "4/6 packet $n of ${#PACKETS[@]}: $(basename "$DIR")"
  [ -f "$DIR/source.tar" ] || die "$DIR has no source.tar"
  # a new folder at every call: a source/ beside the packet can be another text than the one the signature covers (FR-17-4)
  SRC="$(mktemp -d "${TMPDIR:-/tmp}/asmh-source-to-read-XXXXXX")"
  "$PY" - "$DIR" "$SRC" <<'PYEOF'
import hashlib, io, json, sys, tarfile
from pathlib import Path
d = Path(sys.argv[1]); pk = json.loads((d / "packet.json").read_text())
raw = (d / "source.tar").read_bytes()
got = "sha256:" + hashlib.sha256(raw).hexdigest()
if pk.get("source_archive_sha256") not in (got, got[7:]):
    sys.exit(f"source.tar digest {got} does not match the packet: do not review this packet")
with tarfile.open(fileobj=io.BytesIO(raw)) as t:
    t.extractall(sys.argv[2], filter="data")
PYEOF
  "$PY" - "$PKT" <<'PYEOF'
import json, sys
p = json.load(open(sys.argv[1]))
print(f"commit {p.get('commit')}  tree {p.get('tree')}\ncheck {p.get('check')} ({p.get('family')})")
print("criteria this review covers: " + ", ".join(p.get("criteria") or []))
print("CHECKLIST you give a verdict on:")
for i in p.get("checklist") or []:
    print(f"  - {i.get('item')}{'  (critical)' if i.get('critical') else ''}")
PYEOF
  if [ -n "$REQS" ] && [ -f "$REQS" ]; then
    read -r -p "Press Enter to read the requirements (q leaves the pager) " _; page < "$REQS"
  fi
  echo "source files (exact tree the trial built), in $SRC:"
  (cd "$SRC" && find . -type f | sort | while read -r f; do printf '  %6s lines  %s\n' "$(wc -l < "$f")" "$f"; done)
  read -r -p "Press Enter to read every source file " _
  (cd "$SRC" && find . -type f | sort | while read -r f; do
      if grep -Iq . "$f" 2>/dev/null; then printf '\n######## %s ########\n' "$f"; cat -n "$f"; fi; done) | page
  echo "lines worth a closer look (file writes, persistence, auth, imports, network); a hint list, not a verdict:"
  (cd "$SRC" && grep -rnIE "open\(|\.write|makedirs|mkdir|shelve|sqlite|pickle|logging\.(File|basic)|tempfile|Authorization|auth|token|password|^\s*(import|from) |socket|subprocess|os\.environ" . || true) | head -80
  step "5/6 your verdicts and signature"
  args=(source-review --packet "$PKT" --out "$DIR/decision.json" --credential-file "$CRED")
  if [ -n "$VERDICT" ]; then
    while IFS= read -r item; do args+=(--verdict "$item=$VERDICT"); done < <("$PY" -c '
import json,sys
for i in json.load(open(sys.argv[1])).get("checklist") or []: print(i["item"])' "$PKT")
  fi
  [ -z "$NOTES" ] || args+=(--notes "$NOTES")
  CLI "${args[@]}"
  fi
  step "6/6 verify packet $n"
  CLI source-review-verify --packet "$PKT" --decision "$DIR/decision.json" --register "$REGISTER"
done
step "done"
echo "Signed decisions: $RUNDIR/*/decision.json. Tell Claude in the chat that run $RUN is reviewed; it verifies them again."
