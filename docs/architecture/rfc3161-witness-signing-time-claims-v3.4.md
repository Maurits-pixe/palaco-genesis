# PALACO INDUSTRIE v3.4 — Independent Witness Signing-Time Claim Evidence

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, trust-root promotion, time authorization, or automatic recovery.

## Built

`tools/rfc3161_witness_signing_time_claims.py` introduces
`verify_independent_signing_time_claim_receipts`, an offline, read-only
assessment of third-party statements that claim observation of an
already signed historical witness publication.

First, the verifier fully re-runs the governed historical v3.3
witness register transition and its complete v3.2 publication evidence
and v3.1 OCSP/CRL history. It then derives a domain-separated SHA-256
fingerprint over the **exact canonical array of both v3.2 publication
witness signatures and v3.3 historical registry-binding signatures**.
This prevents a receipt over a publication digest alone from being
mistaken for a statement about the concrete witness signature bytes.

Between two and sixteen independently pinned, canonical JSON receipts
are required. Each includes the v3.2 publication SHA-256, v3.3
historical registry-binding SHA-256, exact witness-signature-set
digest, time-authority ID, a claimed observation Unix timestamp and
unique SHA-256 nonce. Each time authority signs the domain-separated
canonical receipt fields with Ed25519. The verifier checks the exact
receipt digest against a separately authenticated SHA-256 pin,
authority public-key signature, non-revoked ID, non-reused key,
distinct nonce, claimed observation time within an independently
authenticated validity interval and at/before an independently
authenticated cutoff. At least two distinct authority organizations
must sign the claims. All evidence is bounded in size.

Failures reject an altered historical registry, publication head,
witness signature set, time-authority signature, duplicate ID/key/nonce,
revoked signer, unsuitable authority validity window, noncanonical
encoding or wrong independently pinned hash.

## What this does NOT prove

These are **custom Ed25519 observation assertions, not RFC 3161
timestamp tokens**. A valid assertion proves only that the supplied
authority public key signed a claim describing observation of the exact
signature set. It does NOT prove that the claimed time came from a
reliable UTC clock, that the signatures were actually created before
the claimed time, or that the authority genuinely observed the bytes
at that time. The historical witness signature creation time and
historic pre-revocation status therefore remain unproved.

Trusted authority keys, organization separation, revocations,
intervals, independent receipt hash pins and cutoff must all come
from external authenticated rollback-resistant custody. A digest
computed from the received evidence is not an independent trust root.
No external clock, RFC 3161 TSA, X.509, OCSP or CRL operation is
performed for these receipts. Separate earlier RFC 3161 verification
components remain incomplete.

Every positive and negative result preserves
`historical_signing_time_proven: false`,
`rfc3161_validated: false`,
`authorization_granted: false`, and `release_gate: HOLD`.
Positive results are **pending-review evidence only**.

## Regression tests

`python -m unittest discover -s tests -p test_rfc3161_witness_signing_time_claims.py -v`

Nine new tests cover two valid distinct authority signatures without
authorization; receipt pin mismatch; signature forgery; nonce/key/ID
reuse; authority revocation and same-organization collusion; altered
witness signature set and registry binding; corrupted v3.3 governance
or publication; cutoff, intervals and Boolean time rejection; and
noncanonical/missing-authority evidence.

The dedicated security workflow extends all v1.7–v3.3 suites with v3.4.
Next security steps: genuine RFC 3161 timestamp tokens over the exact
witness-signature-set digest and independent TSA policy verification,
followed by trusted historical chronology review before any release.
