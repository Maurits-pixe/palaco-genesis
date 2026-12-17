# PALACO INDUSTRIE — Witness Trust Registry Continuity v2.1

**Gate:** DRAFT / GO-13 HOLD / authorization DENY.

## Verifier

`tools/witness_trust_registry_continuity.py` verifies an exact transition
between two canonical, size-bounded witness trust registry snapshots against
**independently authenticated** domain-separated SHA-256 snapshot pins.
Registry membership binds witness IDs to unique Ed25519 public keys and
organization IDs. Revocations are sorted, unique and refer only to registered
witnesses. The new revision must advance by exactly one and cryptographically
link the old digest. Historical witness IDs, keys and organizations cannot
change or disappear. Every historic revocation must remain revoked. An
unchanged register is not a valid new transition.

A transition additionally requires two independently authenticated governance
Ed25519 signers representing **different organizations and different signing
keys**. Each signature commits to the old and new exact registry digests and
revisions, with a separate signing domain. Duplicate/revoked governors,
same-key aliases, altered signatures, missing roots, and one-organization
claims fail closed.

### Independent custody requirements

The expected old/new digest pins, the governance public keys, their
organization mappings, and the complete governor revocation set MUST come
from an independently authenticated, rollback-resistant source. Neither
this module nor its hash helpers issue trust anchors. This offline verifier
does not timestamp attestations, validate organizational independence beyond
authenticated labels, prove independent key custody, detect all other forks,
or enforce monotonic trust-store revision outside the submitted pair.

The registry transition verifier is not itself a replacement for the v2.0
fork witness signature verification or authorization guard. Callers must
re-run v2.0 against trust inputs drawn from a separately validated and pinned
registry, with an explicit historical policy for which revision applies.
No automatic promotion of successor trust material is permitted.

Success only means local cryptographic consistency for independent review.
No public release, receipt issuance, user permission, custody acceptance,
restore, merge or deployment. GO-13 HOLD / DENY.

## Validation

`python3 -m unittest discover -s tests -p test_witness_trust_registry_continuity.py -v`

Eight regression methods cover legitimate signed revocation, attempts to
unrevoke, historical key or organization rewriting, wrong independently
pinned digests and revision skips, invalid byte input/JSON, duplicate
signing keys/organizations, revoked or invalid governors and no-op updates.
The dedicated GitHub Actions workflow runs v1.7 through v2.1.
