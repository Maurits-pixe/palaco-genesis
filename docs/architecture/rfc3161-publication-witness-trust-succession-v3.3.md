# PALACO INDUSTRIE v3.3 — Historical Publication Witness Trust Succession

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, trust-root promotion, custody or recovery.

## Built

`tools/rfc3161_publication_witness_trust_succession.py` combines the
existing v2.1 Ed25519 governance-signed, independently pinned, append-only
witness trust registry transition with full v3.2 historical publication
verification. The registry snapshot from **the specified historical
revision**, not the later revision, defines the authorized witness IDs,
public keys, organizations and revocations used for historical review.

Two separately authenticated governor keys from separate organizations
must sign the v2.1 registry transition; register revisions must
increment by one, trust entries may not be rewritten or removed, and
revoked identities cannot be unrevoked. Historical register digest and
proposed digest must match external authenticated SHA-256 pins.

After v3.2 validates the pinned, fully reverified CRL/OCSP history
and its publication witness signatures, v3.3 additionally requires
two independent Ed25519 binding signatures from those same historically
authorized witnesses. Each signature covers a domain-separated,
canonical statement containing the exact v3.2 publication SHA-256,
historical trust registry SHA-256, and historical registry revision.
The statement has its own **separately authenticated SHA-256 pin**.
Reused signers, duplicates, revoked historical witnesses, changed
membership organizations, altered signatures and incorrect register
bindings fail closed.

A later revision may legitimately revoke a witness. This does **not
retroactively invalidate** evidence that the earlier policy revision
accepts. Crucially, a signed assertion and selected historic register
do **not prove when the witness actually signed**. Selection of the
historical revision and its chronological custody must be established
by independent trustworthy evidence before any timeline can be asserted.

## Explicit non-authority

No independent timestamp of witness signature creation is established,
nor global transparency completeness, issuer-independent publication
time, external policy provenance or unobserved fork detection.
Governance signers and organizations are themselves independently
supplied trust inputs; this module does not create or promote trust
roots. Positive results are local pending-review assessments only.

Every result has `rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false`, and `release_gate: HOLD`.
All database writes, merges and deployments remain blocked.

## Tests

`python3 -m unittest discover -s tests -p test_rfc3161_publication_witness_trust_succession.py -v`

Nine regressions cover valid historical approval with later revocation
and unchanged HOLD; wrong register pins; historic key/organization
substitution; bad publication-registry binding; duplicate/forged
binding signatures; retroactive revocation substitution; revoked or
colluding governors; trust registry tampering and revocation rollback;
and corrupted underlying v3.1 history.

The dedicated security CI runs the complete v1.7–v3.3 suite.
