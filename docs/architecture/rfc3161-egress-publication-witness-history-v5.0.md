# PALACO INDUSTRIE v5.0 — Independent Historical Publication Chain & Witness Succession Anti-Rollback

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, root promotion, issuance, trusted-time authorization or automatic recovery.

## Built

`tools/rfc3161_egress_publication_history.py` introduces a read-only verifier for **2–32 consecutive v4.9 independently signed checkpoint publication packages**, each with a historical and proposed Ed25519 witness roster transition.

For each package the complete v4.9 verification is repeated: independent public-key and organization rosters, historical and proposed two-organization witness quorums, revocations and append-only identity continuity, independent dual-archive publication signatures, and the entire underlying v4.8/v4.7 historical archive egress checkpoint and signed network trust policy history.

The v5.0 chain enforces:
- An externally authenticated **initial previous publication SHA-256** and **genesis witness-roster SHA-256**, and independently pinned **terminal publication, witness-roster and network-policy digests**, together with exact latest witness revision.
- A cryptographic previous-publication digest link for **every** step. Missing, duplicated, reordered or substituted publication records fail closed.
- The previous **proposed witness roster** must become the next **historical witness roster** byte-for-byte in the fully checked v4.9 packages. Each witness revision must advance by exactly one.
- Witness IDs, public keys, organizations and revocations inherit v4.9 append-only constraints, protecting against rollback or resurrection across the submitted history.
- Publishing archive signing keys and organizations cannot silently change mid-chain; publisher revocations must be monotonic. A future explicit, independently signed publisher-rotation policy is required for legitimate key succession.
- Each new independently verified **v4.7 egress network trust policy history** must retain the exact previous verified transition prefix; a publication can repeat the same policy history or add one consecutive verified egress transition. Shortened, rewritten or forked intermediate histories fail closed.

`inspect_historical_egress_publication_chain_split_view` separately re-verifies two complete independently pinned chains. It detects a **genuine conflicting network-policy history** only when the v4.7 underlying policy-fork comparator confirms a shared-predecessor governed fork. A different but valid witness-roster succession is flagged for review as a **witness governance conflict**, not falsely presented as proven network-policy divergence. Different archive signatures alone are not considered a policy fork. Valid identical histories and extensions do not trigger a false split-view verdict.

## Limitations and security assumptions

The verifier authenticates an exact **submitted history** relative to externally controlled, rollback-resistant pins and signer trust roots. It does **not** prove worldwide publication completeness, actual external receipt delivery or custody, independence of organizations in practice, historically authentic signing time, objective UTC, or universal RFC 3161 compliance. No external archive connections or live certificate trust-root enrollment are performed by v5.0 tests.

Witness-roster continuity is constrained to valid v4.9 consecutive succession packages; the public trust of roster keys, archive affiliations, revocations and independent anchors cannot be established merely by trusting caller-provided evidence. A valid chain is **not authority**.

All successful and failed results retain `rfc3161_validated: false`, `historical_signing_time_proven: false`, `authorization_granted: false` and `release_gate: HOLD`. This module is read-only and never activates trust policies or network egress.

## Regression verification

`python -m unittest discover -s tests -p test_rfc3161_egress_publication_history.py -v`

Nine new tests exercise two real consecutively signed historical and successor witness-roster handoffs; missing, duplicate or reordered publications; independent genesis/terminal pin rollback; witness-roster hash links and revision gaps; forged checkpoint-succession and publication signatures; revoked publishers and unauthorized signing-key substitution; independently published competing network-policy histories; distinct but still valid witness-roster successions without falsely claiming a policy fork; and identical/invalid competing histories.

The dedicated security GitHub Actions workflow runs the complete v1.7–v5.0 regression series.
