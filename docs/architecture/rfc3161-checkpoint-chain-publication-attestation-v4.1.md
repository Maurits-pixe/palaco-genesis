# PALACO INDUSTRIE v4.1 — Independent Checkpoint Chain Publication Attestation

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, root promotion, issuance, trusted-time authorization or automatic recovery.

## Built

`tools/rfc3161_checkpoint_chain_publication_attestation.py` introduces
`verify_independent_checkpoint_chain_publication`, a read-only independent
archive witness gate for the exact submitted v4.0 historical time-roster
checkpoint chain.

The module **fully re-verifies the previous v4.0 chain** and its
v3.9 historical checkpoint signatures, consecutive roster succession,
governance and underlying time/TSA/OCSP/CRL checks. It then requires an
externally authenticated domain-separated SHA-256 digest of a canonical
publication manifest. This manifest commits to the independently pinned
genesis roster, initial predecessor checkpoint digest, terminal checkpoint,
terminal roster digest, terminal roster revision, exact checkpoint count,
and domain-separated fingerprint over the **entire ordered checkpoint
digest sequence**, preventing substitution of intermediate checkpoints.

Two independent archival organizations must sign the exact manifest
bytes with Ed25519 keys authenticated by a separately maintained,
rollback-resistant archive policy. Duplicate IDs/keys, revoked or unknown
archives, forged signatures and coincident organizations fail closed.
Unlike v3.9's historical transition witnesses, v4.1 additionally rejects
publication archive signing keys **and organizations** reused by any
governance, historical time witness or checkpoint witness in any
transition of the supplied chain.

`inspect_independent_checkpoint_chain_publication_split_view`
re-verifies two complete independently published chains and quarantines
different terminal roster digests at the **same terminal revision** and
same genesis and starting checkpoint when the existing v4.0 fork
comparison confirms their histories actually diverged. Different
valid revisions, identical terminal roster digests and unrelated
genesis contexts do not constitute a proven roster fork.

## Trust boundaries and limitations

A signed manifest proves that supplied archive public keys signed the
specified digest and chain description. It does **not** prove that an
archive is organizationally independent in practice, that the claimed
signing time is genuine UTC, that every historic checkpoint was ever
published, that all external archive custodians were contacted or that
no other fork exists. External archive public keys, organization
identities, revocation status, exact manifest pin and historical
head custody are prerequisites; deriving them from the untrusted
same chain offers no independent trust.

Quorum success is a **pending-review evidence statement**, never an
authorization or a declaration of full RFC 3161 compliance. Every
result retains `rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false` and `release_gate: HOLD`.

## Regression tests

`python -m unittest discover -s tests -p test_rfc3161_checkpoint_chain_publication_attestation.py -v`

Nine new regressions test successful dual-archive publication with HOLD,
wrong manifest pin/noncanonical encoding, truncated or tampered history,
a different valid history with substituted publication evidence,
revoked/duplicated/unknown archive identities, forged and reused keys,
organization collusion and cross-role key reuse, independently signed
conflicting same-revision histories, and identical-head/malformed
non-fork handling.

The specialized GitHub Actions workflow runs all v1.7–v4.1 suites.
