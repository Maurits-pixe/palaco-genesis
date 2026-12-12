# PALACO INDUSTRIE — Historical Witness Observation Evidence v2.3

**Status: DRAFT · GO-13 HOLD · authorization DENY.**

The read-only verifier `tools/historical_fork_observation_evidence.py`
rechecks the complete v2.2 historical trust and fork signature chain.
An independent canonical evidence statement commits to the historically
pinned registry SHA-256, exact historical fork binding SHA-256, full
ordered witness signature array hash and a claimed observation timestamp
in Unix seconds. This statement must match an **independently authenticated
SHA-256 evidence pin** and be signed by at least two distinct Ed25519
observers with distinct keys and authenticated organizational identities.

The observer signatures must verify under independently authenticated
public keys and revocation policy, with an independently authenticated
external cutoff. Duplicate observers/keys, a single organization, malformed
evidence, wrong digest, altered witness signatures, invalid time integer,
observation beyond the supplied cutoff, and failed historical verification
are denied. Raw observation input is capped at 4096 bytes.

## Critical limitation: observation is NOT signature creation time

A signed claim that a witness signature was observed at time T cannot
cryptographically establish its time of creation, that a clock was correct,
or that a key was uncompromised. The caller must independently verify the
observer trust roots, organization's independence, the claimed clock
and observation procedure, signature archival, cutoff validity and
anti-rollback retention. The cutoff is an input trust assumption, NOT
proof of wall-clock provenance. No RFC 3161 validation is implemented.

**A successful result explicitly returns
`historical_signing_time_proven: false`.** It means only that supplied
independent Ed25519 observers signed the exact claimed observation
evidence and the complete v2.2 historical integrity chain verified.

No registry promotion, timeline finality, canonical fork selection,
custody issuance, release, recovery, merge or deployment is granted.
All outcomes maintain GO-13 HOLD and authorization DENY.

Tests:
`python3 -m unittest discover -s tests -p test_historical_fork_observation_evidence.py -v`

The dedicated GitHub Actions workflow executes all regressions v1.7–v2.3.
