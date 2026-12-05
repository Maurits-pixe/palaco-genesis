# PALACO INDUSTRIE v3.2 — Independent Revocation Publication Witnesses

**Governance:** DRAFT / GO-13 HOLD / DENY. No merge, deployment, trust-root promotion, time authorization or recovery.

## Built

`tools/rfc3161_revocation_publication_witnesses.py` adds an offline
`verify_independent_publication_witnesses` function. It re-verifies
the full v3.1 anchored CRL/OCSP checkpoint history, then verifies a
strictly canonical JSON publication commitment containing the exact
genesis checkpoint SHA-256, terminal checkpoint SHA-256, number of
verified snapshots, and final CRL revision. The statement has a
domain-separated SHA-256 digest that MUST be independently
authenticated, not derived as an untrusted caller's own root.

Two or more independent Ed25519 witnesses must cryptographically
sign the exact canonical publication statement. Signing keys,
witness identities, organizational independence and revocation state
must originate from separately authenticated and rollback-resistant
policy inputs. Duplicate witness IDs, reused keys, revoked witnesses,
missing signers, identical organizations, altered statement bytes and
invalid signatures fail closed. No witness signature overrides a
failed underlying v3.1 history review.

`inspect_witnessed_publication_split_view` separately validates two
complete signed publication histories. If they share a genesis,
snapshot count and final CRL revision but contain different terminal
checkpoint hashes, they are quarantined as conflicting witnessed
publication heads. Identical heads or legitimate progression across
revisions are not represented as a split view.

## Security boundary

A witness signature authenticates the **supplied publication claim**,
not the absolute publication time, complete worldwide history or
availability of unsubmitted checkpoints. External signature keys,
revocations, organization controls, statement digest pins and custody
must be independently verified. An attacker-controlled pair of
witnesses or self-generated digest pins cannot produce independent
trust. The verifier does not retrieve witness logs, ensure network
availability, guarantee non-equivocation without competing evidence,
or attest a reliable UTC timestamp.

Even successful witness review sets `rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false` and `release_gate: HOLD`.
All results remain pending human review; no state is mutated.

## Test coverage

`python3 -m unittest discover -s tests -p test_rfc3161_revocation_publication_witnesses.py -v`

Nine new regressions test valid separately signed witnessed histories
with HOLD, independent pin mismatches, changed history anchors,
duplicate/reused keys, revoked/same-organization witnesses, tampered
statements/signatures, independent conflicting histories, harmless
revision progression and missing/unknown witness identity. The
dedicated CI runs v1.7–v3.2 security suites.
