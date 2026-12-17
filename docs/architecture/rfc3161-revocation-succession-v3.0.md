# PALACO INDUSTRIE v3.0 — Historical OCSP/CRL Revocation Succession

**Governance:** GO-13 DRAFT / HOLD / DENY; no deployment, merge, trust promotion or automatic recovery.

## Implemented

`tools/rfc3161_revocation_succession.py` performs **read-only, two-snapshot**
verification. Each snapshot independently re-runs the complete v2.9
issuer-signed OCSP, root-signed CRL, TSA certificate and CMS TSTInfo
verification. The review then enforces the same independently
authenticated root and TSA certificate identities, the same signed
content and signing context, strictly advancing caller-authenticated
evaluation times, advancing CRLNumber (RFC 5280 CRLNumber extension),
and strictly advancing CRL thisUpdate.

Previously revoked CRL serial numbers must remain revoked in the next
snapshot. Their recorded revocation timestamps cannot be rewritten.
New serial numbers may be added. In this conservative profile, even a
legitimate removeFromCRL scenario is denied until separately supported
by cryptographically verified policy evidence.

A canonical domain-separated SHA-256 transition statement binds the
old/new root and TSA digest, both CRL digests, both OCSP digests, both
CRL sequence numbers and evaluation times. The expected transition
digest MUST be authenticated *independently* of the supplied snapshots.
A digest recomputed by the verifier is not proof of external trust,
nor does it prove all intermediate snapshots were disclosed.

All prior checks must pass. Failures of either historic CRL/OCSP
checkpoint, changed roots, CRL replay, rollback, disappeared revocations,
rewritten timestamps, conflicting OCSP status or mismatched transition
anchor fail closed. Results remain pending independent review.

## Limitations and review gate

The v3.0 verifier does **not** retrieve authoritative CA histories,
prove worldwide CRL/OCSP completeness, detect omitted intermediate
snapshots, attest trusted UTC or establish an independent end-to-end
historic revocation timeline. Two locally checked snapshots, even with
an independently supplied anchor, cannot prove universal latestness,
publisher non-equivocation or independent signing custody.

Only issuer-direct OCSP, direct-root TSA chains and non-delta CRLs
from the strict v2.8/v2.9 profiles are supported. Full RFC 5280 path
building, delegated responders and extensive revocation policy require
later work.

Every result keeps `rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false` and `release_gate: HOLD`.
Do not convert this security consistency check into authorization.

## Regression tests

`python3 -m unittest discover -s tests -p test_rfc3161_revocation_succession.py -v`

Eight new regressions test valid successive pinned CRL/OCSP evidence,
CRL number downgrade/replay, CRL date regression, deleted or modified
historical revocations, wrong independent anchor, changed root or
evaluation rollback, and tampered/revoked OCSP response. The dedicated
workflow adds these to the v1.7–v2.9 security suites.
