# PALACO INDUSTRIE v4.3 — Independent Archive Receipt Custody & Publication Completeness Challenge

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, root promotion, issuance, trusted-time authorization or automatic recovery.

## Built

`tools/rfc3161_archive_receipt_custody_challenge.py` introduces
`verify_independent_archive_receipt_custody`, a read-only verifier
for independently signed, externally pinned **receipt-custody challenges**.
It first independently re-verifies the full v4.2 receipt history,
including all intermediate v4.1 publication manifest signatures,
v4.0 checkpoint chains and preceding governance, historical
time-witness, TSA and revocation evidence.

A canonical challenge statement binds an independently supplied
SHA-256 challenge nonce, the initial publication sequence, initial
predecessor receipt digest, genesis roster SHA-256, terminal receipt
digest and roster revision, total number of receipts, and a
domain-separated SHA-256 commitment over **every ordered pair**
(publication sequence, verified receipt SHA-256). A separately
authenticated challenge digest must match the statement bytes.

Two separately authenticated, non-revoked Ed25519 custodians from
distinct organizations must sign the exact challenge bytes.
Custodian public keys and organizations cannot overlap the keys
or organizations used by receipt archivers or v4.1 publication
witnesses. Duplicate signer IDs, key reuse, unauthorized org
overlap, changed signatures, altered nonce, receipt omissions,
reordering, rollback, changed history head and noncanonical JSON
are rejected.

`inspect_archive_receipt_custody_conflict` separately re-verifies
two custody challenge packages. It quarantines different signed
receipt sequences under a shared sequence/genesis only when the
underlying v4.2 history comparer confirms a **real independently
verified roster-history fork**. A new challenge nonce for unchanged
receipts is not a split view.

## Meaning and limitations

A positive result means the supplied keys signed a claim about a
**particular submitted receipt sequence**. It does NOT prove that
the archives actually retained bytes at a particular historical
time, that a challenge reached a real independent institution,
that every external custodian was queried, or that all globally
published receipts have been collected. The nonce's freshness and
the external challenge pin are security assumptions independently
authenticated outside this module; computing a pin from attacker-
submitted evidence is not an independent trust root.

The module is offline/read-only and does not offer remote archive
retrieval or real network challenges. A claim of comprehensive
publication completeness would require independent discovery,
archival source policy, inclusion/non-inclusion proofs and verified
freshness. These are deliberately **not** claimed as v4.3 results.

Every result preserves `rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false` and `release_gate: HOLD`.

## Regression verification

`python -m unittest discover -s tests -p test_rfc3161_archive_receipt_custody_challenge.py -v`

Nine new regressions test a correct two-organization custody quorum
with HOLD, changed challenge nonce/pin, noncanonical statements and
changed receipt history, missing/reordered receipts, revoked/
duplicated/untrusted custodians, forged signature/collusion,
cross-role key/organization reuse, competing independently
authenticated histories, and a different nonce over identical
receipts without a false fork.

The dedicated security CI runs the complete v1.7–v4.3 suite.
