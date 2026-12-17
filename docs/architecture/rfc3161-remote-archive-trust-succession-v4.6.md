# PALACO INDUSTRIE v4.6 — Independent Archive Trust-Roster Succession & Egress Policy Anti-Rollback

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, root promotion, issuance, trusted-time authorization or automatic recovery.

## Built

`tools/rfc3161_remote_archive_trust_succession.py` introduces a read-only
governance gate for **exactly one** v4.5 archive network trust-policy
transition. Both the historical and proposed complete v4.5 signed
policies are independently verified, including the two-organization
Ed25519 governor quorum, canonical policy statement, externally
supplied SHA-256 pin, archive IDs, HTTPS endpoints, signing keys,
organizations, TLS leaf SPKI hashes, IP allowlists and revocations.

An additional v4.6 canonical, domain-separated transition statement
commits to historical/proposed policy SHA-256 digests, exact consecutive
revision numbers, and previous transition SHA-256. Its SHA-256 is
independently pinned, and **two non-revoked, separately authenticated
governors from different organizations** must sign the exact transition
bytes. Historical and proposed governor public-key rosters, organization
identities and revocation sets must be identical; implicit governor
rotation is forbidden.

Archive **identity, organization and HTTPS endpoint must remain
unchanged** across this v4.6 transition. Public IP allowlists and TLS
SPKI pins may change only under the signed transition policy; the
resulting endpoints/addresses are rechecked with strict v4.5 public-IP
validation. Archive revocations must be monotonic. Rotating an archive
Ed25519 signing key additionally requires a v4.6 domain-separated
possession signature from **both old and new archive keys**, bound to
the entire precise transition statement and the archive ID.
Previously revoked archives cannot have their signing key rotated.
Missing, forged, duplicated or surplus rotation proofs fail closed.

The external latest revision and exact proposed policy SHA-256 must
match an independently retained authoritative snapshot. The
`inspect_archive_egress_roster_fork` function re-verifies two
separately signed transitions and flags two different valid successor
policies sharing the same historical policy/revision and previous
transition hash as a potential trust-policy fork.

## Limits

This is **one transition**, not yet a full historical chain verifier.
An externally authenticated predecessor SHA-256, latest policy pin
and revision, governor key custody, archive certificates and
revocations remain explicit trust assumptions. A compromised source
able to supply *all* pins and governance keys can still forge a
self-consistent package. The v4.6 transition check is read-only and
does not automatically enable a new IP address, authorize use of a
rotated key, run the v4.5 network client, or update any trust root.
Historical publication, actual retention, trusted UTC and complete
RFC 3161 validation are not established.

All results retain `rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false`, and `release_gate: HOLD`.

## Regression verification

`python -m unittest discover -s tests -p test_rfc3161_remote_archive_trust_succession.py -v`

Nine cases cover a two-governor signed key, TLS SPKI and public-IP
rotation; pinned head/predecessor rollback; revision gaps/no-op;
revocation rollback; archive endpoint/org substitution; missing
or forged old/new archive key possession proofs; invalid, duplicated
or forged governor signatures; two valid competing successors
quarantined; and identical successor or malformed transition
not misidentified as a fork.

The specialized GitHub Actions workflow runs all v1.7–v4.6 security
regressions. The fixture uses synthetic keys and endpoints only.
