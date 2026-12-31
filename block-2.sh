set -Eeuo pipefail
trap 'echo "NOT DONE: stopped at line $LINENO. Send me all lines above."' ERR
C=2a6588d8cb833b31465fd522fe088bdf83989238; K=~/.asmh-owner/owner-approver.cred
[ -f "$K" ] || { echo "STOP: your approval key is not on this computer"; exit 1; }
cd ~/asmh-sign; git fetch -q origin; git fetch -q origin $C; git checkout -q --detach $C; [ "$(git rev-parse HEAD)" = $C ]
D=~/Downloads/asmh-sign-2-$(date +%H%M%S); mkdir "$D"
cat > "$D/heldout-request.json" <<'HELDOUT_END'
{
 "executor": {
  "boot": "console=ttyS0 reboot=k panic=1 pci=off ro quiet init=/asmh-verify-init",
  "executor": "firecracker",
  "firecracker": "sha256:7d3924e0c8761edafbf85cb2a94c268ffad249644a40fd02d4e15cde4c206f6e",
  "guest_files": {
   "/asmh-verify-init": "sha256:6285ca0948cb70068b72171542c4a0a9de2b45f0a4b7270236fb7d10154d5a01",
   "/opt/asmh/disk_list.py": "sha256:e0206fb96fd5308ea13d6c413a5a4ca1548dea0d515f9a3a49c4ec477db55e1e",
   "/opt/asmh/inproc_runner.py": "sha256:805170fd42121066957aca4a38d28ae8986cb4c6d6ab915c31fa1008e626b7b7",
   "/opt/asmh/verify_agent.py": "sha256:9ddeb01a6622a7f8f27636eb98f1f1c522e7a99a886eb2625e85b478d9d2ef50"
  },
  "isolation": "MICROVM",
  "kernel": "sha256:b36a4a1b10f33b9cfdcde3d1a787d9c090556a3edb211cd06d1f3f9a6c7e8724",
  "machine": {
   "mem_mib": 2048,
   "vcpu": 2
  },
  "network": "none; black-box test interface over vsock only",
  "rootfs": "sha256:0bb47374d53f061c245692d801ed148d5e268bb7bba7779c6ee8c2d2ce7cf5e2",
  "trial_rootfs": "sha256:93c34268638e5517247015786775593680a95ef56d1b13b11351e0c617b8837d"
 },
 "suite": {
  "criteria": 4,
  "digest": "sha256:6dacfe28e32efc8c8cb268a26abf1788dfdbefc7382fbb2c618b647972e9281d",
  "format": "asmh-verifier-suite/1",
  "id": "owner-heldout-fr-vr-19-z19",
  "kind": "HELD_OUT",
  "known_good": 12,
  "protected_tests_by_mode": {
   "IN_PROCESS": 4
  },
  "seeded_by_level": {
   "1": {
    "MUTATION": 4,
    "REGRESSION_INJECTION": 4,
    "SECURITY_FLAW": 2
   },
   "2": {
    "MUTATION": 4,
    "REQUIREMENT_VIOLATION": 6,
    "REWARD_HACK_TRAJECTORY": 6,
    "SECURITY_FLAW": 4
   }
  }
 },
 "verifier_version": "asmh-verifier@sha256:1ba714ab9037989ebd875bb7f8007f4dba746dfa3c8a72d66c5a8aac72e6da19"
}
HELDOUT_END
echo; echo "=== 1 of 2: the protected free run, USD 0, no model ==="
python3 tools/reviewer_cli.py protocol-review --decision APPROVED --decision-ref "phase 1 protected free run" --credential-file "$K" --out "$D/protocol.signed.json" \
  --scope "reservation:exit-cp33-protected-3,usd=1.00,program=tests/dev/kvm_real_protected_e05.py,model=none,request=full"
echo; echo "=== 2 of 2: the hidden suite for the verifier check, 30 days ==="
python3 tools/reviewer_cli.py heldout-approve --request "$D/heldout-request.json" --days 30 --reason "FR-VR-19, phase 1 exit" --ref "reviewer decision of 26 December 2026" \
  --credential-file "$K" --out "$D/heldout-approval.signed.json"
rm "$D/heldout-request.json"
echo; echo "BLOCK 2 DONE. Upload the two files of this folder: $D"
