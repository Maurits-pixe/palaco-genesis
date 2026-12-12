# PALACO INDUSTRIE v2.9 — Issuer-Signed OCSP & CRL Consistency Gate

**GO-13: DRAFT / HOLD / DENY.** No merge, deployment, release, root promotion or automatic recovery.

## Implementation and verification order

`tools/rfc3161_ocsp_crl_crosscheck.py` introduces
`verify_pinned_issuer_ocsp_and_crl`. It validates the exact, separately
authenticated SHA-256 pin of the DER OCSP response. It reruns the full
v2.8 certificate, CMS signer and signed CRL verification chain before
examining the OCSP status.

The strict supported profile accepts a single, successful X.509 OCSP
BasicResponse signed **directly by the independently trusted issuing
CA**, with a responderName matching the root CA subject; delegated
OCSP signers, embedded certificates and responder-key-hash identities
are refused. The OCSP certificate identifier must exactly match a
freshly derived issuer/leaf SHA-256 OCSP request's serial number,
issuerNameHash and issuerKeyHash. The signature must validate with
the root public key (ECDSA P-256/SHA-256 or RSA >=3072/SHA-256).
The single certificate status must be GOOD, and the caller-authenticated
evaluation time must fall between thisUpdate and nextUpdate.

The prior signed, pinned CRL and OCSP must both be acceptable: OCSP
GOOD **cannot override a revoked TSA in the CRL**. An OCSP REVOKED or
UNKNOWN status fails closed. Missing, stale, malformed, untrusted or
tampered evidence is quarantined.

## Remaining trust assumptions

This module does **not** implement online OCSP retrieval, responder
delegation validation, OCSP nonce verification, signed OCSP freshness
publication logs, a complete RFC 5280 certificate path, CRL history
succession/rollback protection, or independent responder custody.
The OCSP producedAt time is not used as an independently authenticated
timestamp. Multiple signed OCSP and CRL snapshots could be stale,
equivocated or incomplete despite valid signatures and caller-provided
pins. Exact external pins are needed but are not enough to prove the
globally latest revocation state.

The policy time and external digest trust anchors must originate from
independently authenticated, rollback-resistant sources. Neither
cryptographically verified OCSP/CRL nor the v2.7 CMS signature
establishes historical timestamp authenticity without the remaining
trust and time-source controls.

The verifier always returns `rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false`, and `release_gate: HOLD`.
Positive results mean local consistency for independent review only.

## Regressions

`python3 -m unittest discover -s tests -p test_rfc3161_ocsp_crl_crosscheck.py -v`

Nine tests cover valid independent issuer-signed OCSP and CRL without
authorization; mismatched OCSP pin; REVOKED/UNKNOWN status; stale OCSP;
wrong certificate identifier or responder; forged signature; GOOD
conflicting with a revoked CRL; missing evidence and upstream CMS
mismatch. CI runs all focused suites v1.7–v2.9.

Next hardening targets: historical revocation snapshot succession,
revocation rollback resistance, and independent timestamp anchoring.
