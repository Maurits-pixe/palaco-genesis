# PALACO INDUSTRIE — RFC 3161 DER Envelope Preflight v2.5

**State:** DRAFT / GO-13 HOLD / authorization DENY.

## Implemented scope

`tools/rfc3161_envelope_preflight.py` introduces
`inspect_pinned_rfc3161_response`, a bounded, read-only intake stage for
a binary RFC 3161 `TimeStampResp`. It requires separately authenticated
exact SHA-256 pins for the entire response and its embedded token.
It parses outer DER SEQUENCE, minimal definite-length encoding,
`PKIStatusInfo` with integer granted/grantedWithMods status, and a
single CMS `ContentInfo` envelope whose contentType is signedData
(1.2.840.113549.1.7.2). It requires a [0] EXPLICIT wrapped SEQUENCE,
rejects trailing or missing bytes, unsupported PKI status extensions,
indefinite or nonminimal lengths, missing or surplus response fields,
and enforces an up-to-1-MiB input budget. The parser is deliberately
conservative and rejects some legal RFC 3161 status-extension encodings.

A parse success is **ONLY envelope syntax acceptance**. The embedded
SignedData structure is not authenticated or parsed beyond its outer
SEQUENCE. An attacker can construct a syntactically accepted, unsigned
body. This result is therefore not trustworthy temporal evidence.

## NOT implemented or claimed

- RFC 3161 TSTInfo messageImprint/nonce/policy verification
- CMS SignedData signerInfos, signatures, or signed attribute checks
- RFC 5280 X.509 certification path validation, key usage, EKU, pinning
- CRL/OCSP revocation and reliable historic timestamp source
- Signature generation time, real UTC time, signer custody, TSA consensus

The result always sets `rfc3161_validated: false`,
`historical_signing_time_proven: false`, `authorization_granted: false`,
and `release_gate: HOLD`. The external byte pins MUST be obtained and
authenticated independently; a digest calculated from the received
untrusted data is not an independent trust root.

This module is a fail-closed **preflight component**, not a full
RFC 3161 verifier. It does not replace v2.4 or establish TSA authority.

## Tests

`python3 -m unittest discover -s tests -p test_rfc3161_envelope_preflight.py -v`

Nine tests check the accepted synthetic shell without authority,
absent/mismatched pins, denied PKI status, invalid OID and missing
token, DER canonical lengths, truncation/trailing bytes, invalid status
integers, wrapper/budget violations and grantedWithMods handling.

The workflow also fixes the earlier v2.4 expectation mismatch: a changed
observation digest is refused by the v2.3 pinned-observation gate before
a later v2.4 receipt check. This is correct fail-closed behavior.

Next: full RFC 3161 CMS/TSTInfo/certificate verification backed by
independent trust material and explicit negative cryptographic fixtures.
No automatic promotion, custody, merge, or deployment is allowed.
