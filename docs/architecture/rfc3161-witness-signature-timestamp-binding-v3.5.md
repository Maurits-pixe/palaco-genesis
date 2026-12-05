# PALACO INDUSTRIE v3.5 — RFC 3161 Witness Signature-Set Timestamp Binding

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, trust-root promotion, release, or automatic recovery.

## Built

`tools/rfc3161_witness_signature_timestamp_binding.py` introduces
`verify_witness_signature_set_timestamp_binding`, which first repeats
the full v3.3 governance-signed historical witness-registry transition,
v3.2 publication witness signatures, v3.1 consecutive OCSP/CRL history,
and historical register-binding signatures.

It deterministically computes the v3.4 signature-set commitment over
**both exact arrays** of v3.2 publication and v3.3 register-binding
signatures. The expected RFC 3161 TSTInfo SHA-256 `messageImprint` is
SHA-256 of a distinct v3.5 domain prefix followed by the **32-byte**
v3.4 signature-set commitment (not the ASCII hex representation).

The code requires this exact digest to equal the externally specified
TSA token expected imprint. It then invokes the full strict v2.9
issuer-signed OCSP + root-signed CRL, directly issued TSA certificate,
TSA `timeStamping` EKU, exact CMS SHA-256 signed attributes,
ECDSA P-256 CMS signature, pinned token/response and TSTInfo
messageImprint verification.

It rejects altered underlying witness or governance signatures,
different message-imprint policy, tampered TSA token signature,
untrusted CA or CRL, TSA revocation, OCSP REVOKED/UNKNOWN and
missing or incorrectly pinned OCSP evidence. The v3.5 verification is
read-only and never authorizes or mutates runtime state.

## Strict limitations

This is a **restricted, certificate-checked RFC 3161 token binding**,
not a complete RFC 3161 timestamp verifier. The existing v2.6
TSTInfo parser accepts only a conservative DER subset and rejects
additional standard-compliant extensions. The v2.7 CMS verifier
accepts one ECDSA P-256 signer and selected signed attributes.
The v2.8 certificate validation supports only a directly trusted CA;
v2.9 only accepts direct-issuer signed OCSP. Certificate path discovery,
delegated OCSP, timestamp policy agreement, trusted clock
verification, historic revocation publication completeness, and
independently authenticated archival custody remain incomplete.

An authentic timestamp **over the signature-set commitment** may
indicate the commitment was available to the TSA no later than its
claimed generation time, subject to independently authenticated
TSA clock and policy. It **does not establish the creation time**
of the underlying Ed25519 witness signatures, nor prove that those
signatures preceded witness key revocation. None of the earlier
custom witness observation claims are silently promoted to
RFC 3161 authorization.

All outcomes retain `rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false`, and `release_gate: HOLD`.
A cryptographic binding result is evidence for review, not permission.

## Regression tests

`python -m unittest discover -s tests -p test_rfc3161_witness_signature_timestamp_binding.py -v`

Nine new tests exercise the properly signed exact witness-set
imprint with HOLD, wrong imprint, tampered CMS signature, untrusted
root/CRL pin, revoked TSA, wrong OCSP pin and revoked OCSP status,
altered witness bindings, untrusted historical governance, and
invalid or missing OCSP evidence. The dedicated workflow now includes
v1.7–v3.5 security regressions.
