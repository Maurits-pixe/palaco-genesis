# PALACO INDUSTRIE — Historical Witness Trust Evaluation v2.2

**Gate:** DRAFT / GO-13 HOLD / authorization DENY.

## Verification chain

`tools/historical_fork_witness_trust.py` introduces
`verify_historical_fork_witness_trust`. The read-only verifier requires
independently authenticated historical and current registry SHA-256 pins,
both canonical registry snapshots, a valid v2.1 Ed25519-governed monotonic
transition, and a separate externally authenticated binding digest.

The historical binding commits to the **exact v2.0 fork statement digest**,
historical trust snapshot SHA-256 and historical revision. The binding is
strictly canonical JSON with an independent, domain-separated SHA-256 pin.
The verifier then checks each fork witness signature using ONLY the
historical snapshot's public keys, organizational identity, and
revocation set. A key revoked in a later revision does not retroactively
alter the historical state. A key already revoked in the selected
historical revision fails closed.

A mismatched snapshot, rewritten or shortened trust history, invalid
governance signature, altered fork statement, unknown historical key,
revoked historical witness, invalid binding, or untrusted pin fails closed.
All successful results remain quarantined for independent review; no
fork winner is selected.

## Critical trust limitation

**A cryptographically valid signature plus a historical trust snapshot
does NOT prove the signature was made while that snapshot was current.**
The historical binding pin must originate from a separate authenticated,
rollback-resistant channel; its presence alone is not a trusted timestamp.
The module cannot infer signature creation time or external event order.

A production-grade historical validity conclusion requires an independent,
non-replayable, auditable timing or sequence attestation with historical
witness register checkpoints and a documented revocation effective-time
policy. v2.2 does not issue such proof and must not be used to claim it.
The current module demonstrates verification relative to a
caller-authenticated historical revision, not temporal authenticity.

The historical/current trust pins, complete governance trust roots and
revocation set, and fork evidence pins are caller-authenticated inputs.
No trust-store promotion, custody approval, automatic restore, merge,
deployment, public release, or authority issuance is performed.

## Regression suite

`python3 -m unittest discover -s tests -p test_historical_fork_witness_trust.py -v`

Six new test methods verify historical trust despite subsequent
revocation, denial of already-revoked historical witnesses, missing or
incorrect independent binding pins, substituted fork statements, invalid
registry revisions/revocation rollback, and malformed/noncanonical
binding evidence. The dedicated workflow now executes v1.7–v2.2.
