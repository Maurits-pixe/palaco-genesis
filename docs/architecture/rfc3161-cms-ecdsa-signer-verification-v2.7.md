# PALACO INDUSTRIE — CMS ECDSA SignerInfo Verification v2.7

**GO-13: DRAFT / HOLD / DENY.** No merge, deployment, trust-root promotion, timestamp authorization or release.

## Cryptographic verification

`tools/rfc3161_cms_signer_verification.py` introduces
`verify_pinned_cms_signerinfo`, a restrictive and certificate-free
CMS SignedData signer verification step atop the existing v2.5
TimeStampResp DER and v2.6 TSTInfo/imprint preflights.

The verifier requires an **independently authenticated** SHA-256 pin
for the exact response, timestamp token and signer SPKI DER, plus a
trusted signer SubjectKeyIdentifier and expected TSTInfo messageImprint
(SHA-256 of the separately trusted content).

It accepts one CMS SignerInfo version 3 with signer SKI [0], SHA-256
digestAlgorithm, signedAttrs [0] IMPLICIT SET containing exactly the
DER-sorted contentType and messageDigest attributes. It checks both
attribute values against the encapsulated TSTInfo, reconstructs the
CMS DER SET OF encoding required for the signature input (universal
tag 0x31), requires ecdsa-with-SHA256 algorithm and verifies an
ECDSA P-256 signature using the independently pinned SubjectPublicKeyInfo.
It rejects duplicate/unknown attributes, malformed or noncanonical
ECDSA signatures, mismatched key pins, multiple signers, unsigned
attribute extensions, incompatible algorithms, invalid SKIs and
altered content.

No CMS-embedded certificates, signer trust or certificate-path data
are accepted as authoritative. This intentionally supports only a
restricted CMS encoding and algorithm profile; it is **not** a
general-purpose CMS validator.

## Remaining security gates

**Signature verified does not mean RFC 3161 valid.** The independently
supplied public key pin and SKI have not been linked to a TSA
certificate using RFC 5280 certification path validation, timeStamping
EKU, keyUsage, certificate validity, chain policy and historical
CRL/OCSP revocation evidence. Neither trustworthy genTime,
independent time sources nor final temporal authenticity is proved.

A syntactically valid generatedTime is only a field read from the
signed TSTInfo. The full RFC 3161 authorization flag stays false.

Every result has `rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false`, and `release_gate: HOLD`.
Even a positive signature result is pending independent review.

## Regression suite

`python3 -m unittest discover -s tests -p test_rfc3161_cms_signer_verification.py -v`

Nine new tests exercise valid locally generated P-256 signatures without
release, tampered signatures, mismatched digest/contentType attributes,
duplicate/missing/out-of-order attributes, wrong signer SKI, substituted
or incorrectly pinned SPKI, invalid version/signature algorithm, and
wrong TSTInfo messageImprint. The dedicated workflow now includes all
v1.7–v2.7 tests.
