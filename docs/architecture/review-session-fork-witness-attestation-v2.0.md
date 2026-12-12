# PALACO INDUSTRIE — Independent Fork Witness Attestation v2.0

**Status:** DRAFT / GO-13 HOLD / authorization DENY.

## Verifier

`tools/review_session_fork_witnesses.py` introduces
`verify_independent_fork_witnesses(...)`, a review-only verification of
**at least two separate Ed25519 witness signatures from two distinct,
independently authenticated organizations** over the exact fork finding.

A domain-separated signed message covers the previous ledger head/count,
both successor ledger head/count pairs, both independently pinned transition
evidence hashes, schema version and explicit
`conflicting-valid-successors-quarantined` finding.

**Mandatory order:** first verify both existing local SQLite histories and
their exact pinned v1.8 succession evidence through the v1.9 fork inspector;
only a genuine divergent, verified fork proceeds to signature verification.
Check signature encoding, independently authenticated raw Ed25519 public keys,
organizational affiliation, revocation list, duplicate witness identifiers,\nreused Ed25519 public keys masquerading as distinct witnesses, and
a minimum of two distinct organizational identities.

This verifier never creates a key, witness record, trust anchor, new checkpoint,
authorization, consensus decision, custody, recovery, merge, or release.
An identical successor claim is **not** an independent witness; two different
valid successors are quarantined rather than resolved by the witnesses.

## Trust assumptions and remaining work

The caller MUST independently authenticate and preserve the source of each
public key and witness-to-organization binding, the complete revocation set,
all external SQLite head/count pins and v1.8 evidence pins. Supplying keys
from the same untrusted bundle being inspected defeats trust separation.
The verifier does not validate trust-store revision or anti-rollback,
certificate validity, witness timestamps, geographic separation,
hardware custody, multi-host completeness or global fork finality.

Cryptographic signatures attest to this exact statement only, not the
truthfulness or completeness of the externally acquired snapshots.

## Regressions

`python3 -m unittest discover -s tests -p test_review_session_fork_witnesses.py -v`

Eight methods exercise correct dual-organization signatures without release,
same-organization rejection, revoked/duplicate witnesses, invalid signatures
and missing keys, changed external fork pins, nonconflicting successors and
invalid signature types and reuse of the same signing key under two distinct\nwitness IDs. The dedicated workflow now executes all v1.7–v2.0
test files, and passing status must be confirmed from its completed run.
