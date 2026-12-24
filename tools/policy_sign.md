# Policy signing ceremony (owner side)

Every policy bundle needs two signatures before ASMH will load it:

1. one from its **author**, and
2. one from a **different human** who holds the `security_approver` role.

Each person signs on their own machine with their own cosign key. Private keys and passwords never leave the machine that holds them, and no repository secret is involved. The tool is `tools/policy_sign.py`.

## 0. One-time setup (each key holder, on their own machine)

```sh
git clone https://github.com/pmgarg/asmh && cd asmh
uv sync --frozen                          # or: python3 -m venv .venv && pip install -e .
python3 tools/fetch_policy_tools.py       # this platform's pinned OPA v1.4.2 + cosign v2.5.0, SHA-256 checked
COSIGN=$(python3 tools/fetch_policy_tools.py --path cosign)
mkdir -p ~/asmh-keys && cd ~/asmh-keys
"$COSIGN" generate-key-pair               # prompts for a password; writes cosign.key + cosign.pub
cd -
```

Supported machines: Linux x86-64, macOS on Apple silicon (arm64) and macOS on Intel (x86-64). Each gets the binary of
the same pinned release built for it (`cosign-darwin-arm64`, `cosign-darwin-amd64`, `cosign-linux-amd64` of v2.5.0),
checked against the SHA-256 pinned in `asmh/security/toolchain.py`; a download with any other digest is deleted and
refused, and any other platform (for example Windows outside WSL, or Linux arm64) is refused. The binary is cached as
`~/.cache/asmh/bin/cosign-v2.5.0-<platform>`. If an older checkout left a Linux binary at
`~/.cache/asmh/bin/cosign-v2.5.0` on a Mac ("exec format error"), delete that file; it is no longer used.

Keep `cosign.key` and its password to yourself. Only `cosign.pub` is ever shared.

## 1. Register the public keys (each key holder)

Author:

```sh
python3 tools/policy_sign.py register-entry --pub ~/asmh-keys/cosign.pub --principal prateek --role author
```

Security approver (the second person):

```sh
python3 tools/policy_sign.py register-entry --pub ~/asmh-keys/cosign.pub --principal <their-name> --role security_approver
```

Each command prints one JSON record, which contains the public key and its keyid. Send that record to the owner.

The records are added to `governance/policies/policy-signers.json` through a reviewed governance pull request. That path is protected, so neither this tool nor any builder writes it. Add `--role owner` to the owner's own key if it will also sign owner authorizations (for example, enabling waivers).

## Before signing: reproduce the bundle digest yourself

Each signer can check the digest they are about to sign without running any ASMH code:

```sh
git clone https://github.com/pmgarg/asmh && cd asmh && git checkout <reviewed commit>
sh tools/bundle_digest.sh asmh/policy/bundles/base
```

It prints `sha256:<hex>`. That value must equal the digest in the review and the one `policy_sign.py` shows before it
signs; for bundle 1.1.0-phase2.1 it is `sha256:23426dace653b4311fa1469be82ede959c900981de1f3157b913d5212a76d11a`.
The script uses only `sh`, `find`, `sort` and `sha256sum` (or `shasum -a 256` on macOS); its header states the
canonical form it computes.

## 2. Author signs (author's machine)

```sh
python3 tools/policy_sign.py sign --bundle asmh/policy/bundles/base --as author --principal prateek \
  --reviewer <approver-name> --decision-ref <card or decision id> --key ~/asmh-keys/cosign.key
```

The command prompts for the key password; the password is never taken from the command line or from an environment variable. It writes `signatures/bundle.dsse.json` with the author's signature only. The bundle is not loadable yet.

Commit that file, or hand it over together with the bundle.

## 3. Security approver co-signs (second machine)

```sh
python3 tools/policy_sign.py cosign-review --bundle asmh/policy/bundles/base --principal <approver-name> \
  --register governance/policies/policy-signers.json --key ~/asmh-keys/cosign.key
```

The tool first prints what is being approved: bundle, version, digest, author and decision. It then refuses to continue in any of these cases:

- the bundle changed after the author signed it;
- the author's signature does not verify against the register;
- the statement names a different reviewer;
- the approver's key is not registered to that person with `security_approver`.

If none of those apply, type `approve` and enter the key password. The tool adds the second signature to the same envelope and runs the full signature check.

## 4. Anyone can verify

```sh
python3 tools/policy_sign.py verify --bundle asmh/policy/bundles/base --register governance/policies/policy-signers.json
```

On success this prints `{"verified": true, "author": ..., "reviewer": ..., "decision_ref": ...}`. Loading the bundle also runs the embedded OPA tests and decision examples. It refuses any bundle whose serial is not above the active one.
