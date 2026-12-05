# PALACO INDUSTRIE — Independently Pinned Timestamp Receipts v2.4

**Status: DRAFT · GO-13 HOLD · authorization DENY.**

## Scope and implementation

`tools/historical_timestamp_receipts.py` adds
`verify_timestamped_historical_observation`. Before interpreting
timestamp receipts, the verifier re-executes the full v2.3 historical
fork observation validation, including earlier independent snapshot
and witness trust verification.

The new offline format is a **custom Ed25519-signed receipt**, not
RFC 3161. Each receipt cryptographically binds exactly one independently
pinned v2.3 observation SHA-256, named timestamp authority, claimed
Unix time, and explicit nonce SHA-256. The raw receipt is strictly
canonical JSON and must match its separately authenticated, domain-
separated SHA-256 pin. A bounded list contains 2–16 receipts, at most
4096 raw bytes each.

All receipt signatures must validate using independently authenticated
Ed25519 public keys. Authorities must be distinct, use distinct signing
keys and represent at least two independently authenticated organizations.
The caller supplies independently authenticated authority validity
intervals, complete revocation lists, receipt pins and a cutoff that
must match the v2.3 cutoff. Reused nonces, duplicate/revoked authorities,
misbound statements, invalid signatures, missing pins, wrong times and
malformed/noncanonical bytes fail closed.

## Security and temporal limits

A valid result verifies signatures over claimed times, **not objective
time accuracy**. It does NOT validate RFC 3161 CMS/ASN.1 structures,
X.509 certificate chains, CRL, OCSP, timestamp policy OIDs, cryptographic
clock discipline, independent timestamp authority operations or online
provenance. Nor does it establish the historical witness signature
creation time. Accordingly every result explicitly sets
`rfc3161_validated: false` and
`historical_signing_time_proven: false`.

The positive outcome is `pending-review`; release, authorization,
custody, recovery, merge and deployment remain forbidden. External
storage must be independently authenticated and rollback resistant.
The verifier never issues its own trusted pins, TSA roots or clocks.

## Regression suite

`python3 -m unittest discover -s tests -p test_historical_timestamp_receipts.py -v`

Eight new regressions test independently signed receipts with HOLD,
pin substitutions, revoked/same-organization authorities, reused
public keys, invalid validity windows and cutoffs, tampering and
observation substitutions, size/canonical JSON limits and replayed
nonce evidence. The dedicated workflow now runs all v1.7–v2.4 tests.

**Future v2.5 boundary:** independently validate a real RFC 3161
timestamp token with trusted certificate chain and revocation evidence.
Do not classify this custom evidence as RFC 3161.
