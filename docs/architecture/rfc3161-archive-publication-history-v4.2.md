# PALACO INDUSTRIE v4.2 — Independent Archive Publication History & Anti-Rollback

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, root promotion, issuance, trusted-time authorization or automatic recovery.

## Built

`tools/rfc3161_archive_publication_history.py` introduces a read-only
verifier for **2–32 consecutive independent archival publication receipts**.
Each receipt is canonical JSON with an exact monotonically increasing
publication sequence, predecessor receipt hash, exact v4.1 publication
manifest SHA-256, hash of the **original v4.1 archive signature set**,
the initial checkpoint predecessor and genesis roster anchors, terminal
roster and checkpoint digests, revision and checkpoint count.

Every receipt is independently pinned with domain-separated SHA-256.
At least two independent receipt archive identities from different
organizations must sign each exact receipt with Ed25519; their keys
must be separately authenticated and cannot duplicate or overlap
the v4.1 publication archive signing keys/organizations. Unknown or
revoked archives, duplicate keys, shared organizations, altered
signatures, noncanonical statements and missing receipt links fail closed.

The module independently re-verifies **the complete v4.1 publication
package for every receipt**, which recursively rechecks all v4.0
checkpoint links and historical trust/TSA/OCSP/CRL review. A new
publication must retain the identical genesis and initial predecessor
checkpoint. Each new checkpoint chain must either be an exact
republication of the preceding full history or a one-checkpoint
extension of its entire ordered verified history. It cannot replace
an intermediate checkpoint, regress to a shorter terminal revision,
or skip a revision without detection. Public receipt counters are
consecutive, with independently pinned initial predecessor digest
and terminal receipt digest.

`inspect_independent_archive_publication_history_split_view`
re-verifies two complete receipt histories. It quarantines valid
competing publication histories at the same sequence and common
genesis only when the v4.1 fork comparator confirms a genuine
conflicting terminal roster. Different signed receipts for the same
roster, independently renewed signatures, and valid prefix
republication are not silently called a register fork.

## Trust boundaries

The supplied receipt sequence is bounded and authenticated **only
relative to independently supplied digest pins and archive identity
policy**. It is not proof of global publication completeness,
availability or observation of all competing archive copies. A
non-compromised custody source must authenticate the initial and
terminal receipt pins, archive keys/affiliations and revocations.
No source in this module creates an external trust root.

Historical signing time, objective UTC, and full RFC 3161 validation
remain unproven. No stored record is modified. Every positive and
negative result preserves `rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false`, and `release_gate: HOLD`.

## Regression tests

`python -m unittest discover -s tests -p test_rfc3161_archive_publication_history.py -v`

Nine new regressions test two consecutively signed receipt records,
missing/reordered receipts, predecessor or ordinal rollback, terminal
anchor and receipt pin mismatch, manifest or encoding corruption,
revoked/duplicated/unknown receipt archives, forged/colluding
signers, competing independently witnessed roster publication
histories, and non-conflicting identical histories.

The dedicated security workflow extends all v1.7–v4.1 suites with
the v4.2 receipt history and anti-rollback suite.
