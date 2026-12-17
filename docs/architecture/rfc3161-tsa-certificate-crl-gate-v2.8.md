# PALACO INDUSTRIE v2.8 — Pinned Direct-CA TSA Certificate & Signed CRL Gate

**GO-13: DRAFT / HOLD / DENY.** No merge, deployment, release, root promotion or automatic recovery.

## Implementation

`tools/rfc3161_tsa_certificate_gate.py` introduces
`verify_pinned_tsa_certificate_and_crl`. Before running the v2.7
ECDSA-P256 CMS verification it checks independently authenticated SHA-256
pins for a TSA leaf certificate, a selected trusted self-signed CA root,
and a root-issued, signature-verified CRL.

The deliberately narrow **single-hop** profile verifies the root's
SHA-256 signature with its pinned public key, the TSA certificate's
SHA-256 signature with that root key, and the CRL signature with the
same root key. It checks issuer/subject linkage, DER reserialization,
certificate validity intervals against a caller-authenticated
evaluation timestamp, critical root CA basicConstraints and
keyCertSign/cRLSign usage, non-CA TSA, digitalSignature usage and
critically marked timeStamping-only EKU. SubjectKeyIdentifier is bound
to the CMS signer, while the certificate's SPKI is passed directly to
v2.7 for full signed-attribute and ECDSA verification.

The CRL must be supplied, correctly signed, within its lastUpdate and
nextUpdate interval, and must not list the TSA leaf serial number.
Delta and indirect CRLs are refused rather than incompletely processed.
The caller-authenticated external digest pins remain necessary:
computing the pins from the untrusted incoming files does not establish
external provenance.

## Trust boundaries

This is **not a complete RFC 5280 path validator**: it supports only
one trusted root and one directly signed leaf. It has no intermediate
chain discovery, name constraints, policy constraints, delegated CRL
signers, OCSP, freshestCRL checking, certificate transparency or
network retrieval. Trust root authenticity and anti-rollback of trust
material, freshness/completeness of published revocation state and
evaluation time are external assumptions. In particular, a signed CRL
does not by itself establish the *latest* revocation state.

The supplied evaluation time is not a trusted timestamp on the
original witness signature; it is an independently authenticated
policy input. Neither objective UTC generation time nor historic
signing-time authenticity is proven.

Even if the X.509, CRL and CMS checks pass, the return always sets
`rfc3161_validated: false`, `historical_signing_time_proven: false`,
`authorization_granted: false`, and `release_gate: HOLD`.
Do not promote this output to a release or authority decision.

## Validation

`python3 -m unittest discover -s tests -p test_rfc3161_tsa_certificate_gate.py -v`

Nine tests cover valid directly signed TSA/CRL with persistent HOLD,
wrong independent pins, revoked certificates, expiry/stale CRL,
missing TSA EKU, an untrusted CA or forged CRL, signer SKI mismatch,
wrong content imprint, boolean time and missing CRL evidence.

The dedicated workflow adds the v2.8 suite to v1.7–v2.7 regressions.
Full offline/online OCSP, revocation history consistency and broader
RFC 3161 policy remain separate gates.
