# CR-P4-3 - Source attestation signer for SLSA Source L3 (DRAFT; owner trust-policy change)

* Story S4.5.2; NFR-SE-09 (MC) phase 4: "a protected-branch revision without Source L3 controls is refused".

## Gap
Source L1/L2 (phase 1, asmh/security/source_track.py) store controller-written provenance records in the event log.
Source L3 needs signed source attestations (a VSA) that a deployment verifier can check off-host; the approved trust
policy's record_signers include no identity that may sign them (noted in source_track.py).

## Proposed change (recommended)
Add signer identity `asmh-source-attestor` (zone Z1, KMS-held, one key per project per the C19.3 owner decision of
2026-12-14) allowed predicate `https://slsa.dev/verification_summary/v1` for source; the integration controller
requests the attestation after each protected-branch merge; the deployment verifier check `source.l3_controls` requires
it. Owner action: trust-policy change and key ceremony (tools/policy_sign.md).

## Alternative
Use the existing `asmh-verification-controller` key: fewer keys, but mixes verification and source authority in one
identity; not recommended.
