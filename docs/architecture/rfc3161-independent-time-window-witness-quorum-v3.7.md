# PALACO INDUSTRIE v3.7 — Independent TSA Time-Anchor Witness Quorum

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, release, deployment, trust-root promotion, permission issuance or automatic recovery.

## Built

`tools/rfc3161_independent_time_window_witnesses.py` introduces a
read-only quorum over the exact independently pinned v3.6 TSA
time-policy statement. It first re-runs the complete v3.6 review,
including the v3.5 cryptographic TSA token and witness-signature-set
imprint, v3.3 historical witness registry governance, v3.2 publication
proof, v3.1 OCSP/CRL history, and the v2.9 signed CA and issuer-OCSP
checks.

The **canonical JSON** time-window statement commits to the v3.6
independent policy-time-anchor SHA-256, exact TSA policy OID,
external window start/end, authenticated TSA certificate SHA-256,
the verified historical witness-signature-set SHA-256 and the TSA
token's *claimed* genTime in Unix seconds. Its domain-separated
SHA-256 must match a **separately authenticated expected digest**.

At least two non-revoked Ed25519 witnesses with distinct verified keys
and distinct independently authenticated organizations must sign the
exact statement bytes. The verifier rejects malformed encodings,
untrusted or revoked signers, duplicate IDs and keys, reused
organizations, forged signatures, inconsistent time windows or
underlying historical trust failures.

`inspect_time_window_split_view` verifies two complete signed
statements. For the same TSA certificate, policy and historic witness
signature set, it quarantines two different externally pinned
time-policy anchor commitments as a potential **policy-publication
equivocation**. This does not mean disjoint clock intervals: two
different windows can validly overlap and contain the same token
genTime. The discrepancy is therefore evidence for human review,
not an assertion that either clock is wrong.

## Trust boundaries

Witness signatures establish that identified keys signed the
provided time-window commitment. They do **not** establish that the
witnesses are honest, independent in practice, possess authoritative
time sources, or that the TSA's claimed genTime is objectively correct.
Externally authenticated key rosters, revocation registers, witness
organizations, policy-window pins, time-anchor custody and
anti-rollback publication remain prerequisites. Supplying an
attacker-generated pin does not create independent authenticity.

This is not a trusted UTC synchronization protocol, an independent
RFC 3161 time source, proof of global transparency completeness or
proof of when the earlier historical Ed25519 witness signatures were
created. Genuine signature creation-time and historical revocation
chronology remain unresolved.

Both success and rejection preserve
`rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false` and `release_gate: HOLD`.

## Tests

`python -m unittest discover -s tests -p test_rfc3161_independent_time_window_witnesses.py -v`

Nine new regressions test the dual-organization quorum with HOLD;
incorrect independent digest; unknown and revoked signers;
duplicate witness IDs and keys; colluding organizations;
noncanonical statement and forged signatures; invalid underlying
OCSP pin; identical-head no-conflict handling; and two separately
signed different anchor commitments quarantined.

The dedicated security CI now runs all v1.7–v3.7 suites.
