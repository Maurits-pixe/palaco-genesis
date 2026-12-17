# PALACO INDUSTRIE — RFC 3161 CMS/TSTInfo Structural Preflight v2.6

**GO-13: DRAFT / HOLD / DENY.** No merge, deployment, trust-root promotion or release.

## Purpose

`tools/rfc3161_tstinfo_preflight.py` extends the pinned v2.5
`TimeStampResp` DER envelope check. It requires a structurally
recognizable CMS `SignedData` outer structure with a SHA-256 digest
algorithm and an encapsulated content type of RFC 3161 TSTInfo
(`1.2.840.113549.1.9.16.1.4`). It parses a strict subset of the
encapsulated TSTInfo: version 1, nonempty policy OID, SHA-256
`messageImprint` exactly equal to an independently authenticated
expected SHA-256, canonical positive serial, UTC GeneralizedTime with
14 digits and `Z`, and an optional caller-pinned positive nonce.

The parser requires a nonempty `SignerInfos` SET, but **does not parse or
verify the CMS signerInfos or signatures**. It deliberately refuses
embedded certificate and revocation sets rather than treating them as
trusted. It rejects optional accuracy, ordering, TSA and extension
fields, and many standards-compliant encodings. This is a conservative
structural subset, not a fully compliant RFC 3161 verifier.

## Explicit non-authority

A malicious party can create synthetic DER bytes that satisfy this
parser without possessing any TSA signing key. Therefore structural
success does **not** establish signer authentication, certificate
validity, correct UTC, timestamp authority control, independent
timestamp provenance, revocation status or original signing time.

Every outcome maintains `rfc3161_validated: false`,
`cms_signature_verified: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false`, and `release_gate: HOLD`.
All expected SHA-256 pins and nonce evidence must originate from a
separately authenticated rollback-resistant channel.

## Tests

`python3 -m unittest discover -s tests -p test_rfc3161_tstinfo_preflight.py -v`

Nine new regressions test accepted but untrusted synthetic TSTInfo,
incorrect imprint, content type/digest algorithm, embedded
unverified certificates, absent signers, nonce mismatch, unsupported
GeneralizedTime, and malformed independent imprint pins.

Full CMS signerInfo signature verification, X.509 certification path
verification, TSA EKU/usage, CRL/OCSP revocation, genTime semantics,
policy selection and external timestamp provenance remain future work.
