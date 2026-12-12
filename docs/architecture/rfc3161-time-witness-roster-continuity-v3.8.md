# PALACO INDUSTRIE v3.8 — Historical Time-Anchor Witness Roster Continuity

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, trust-root promotion, permission issuance or automatic recovery.

## Built

`tools/rfc3161_time_witness_roster_continuity.py` combines the existing
v2.1 Ed25519 governance-signed, independently pinned and append-only
witness-trust registry transition with full cryptographic re-verification
of a v3.7 witnessed TSA time-window statement. Two independent governors
from separate organizations must authenticate the exact one-revision
transition. The historical witness roster, rather than the successor
roster, controls which witness keys and organizations are acceptable
for the supplied historical evidence.

Once a window and its exact original Ed25519 signatures pass, two
historically authorized witnesses must additionally sign the
**v3.8 domain-separated, canonical roster-binding statement**.
The statement commits to the SHA-256 digest of the v3.7 signed time
window, the historical roster SHA-256, and the historical roster
revision. It has a separately provided, authenticated SHA-256 pin.
Unknown, duplicated or revoked-at-the-historical-revision witnesses,
forged signatures, reused keys, missing organization independence,
changed historical roster assignments, policy rollback and governor
signature failures deny the entire operation.

A witness's later key revocation does not automatically erase a
historical policy interpretation. **This does not prove that the
witness actually signed before revocation**: the time at which the
historic roster was selected and the original witness signature
created must still be established by external, independently trusted
chronological evidence.

`inspect_historical_time_roster_equivocation` independently
re-verifies two complete v3.8 packages and reports a potential
publication conflict when they use the exact same historical roster
digest and revision, TSA cert/policy and witness signature set, but
commit to different independently supplied time-window anchors.
Packages with different rosters or different signed subjects are
not conflated. Different but overlapping windows may be legitimate,
so a reported discrepancy is evidence for review, not proof of
malicious publication or an incorrect clock.

## Trust assumptions and limitations

External pins, governance keys, witness identities, organizational
affiliations, revocations and anti-rollback custody are not created or
authenticated by this module. The verified chain remains a restricted
TSA token/OCSP/CRL profile. Neither RFC 3161 completion, objective
UTC truth, global transparency, nor historical witness signing time
is established by a valid local checkpoint or signed timestamp claim.

Every outcome retains `rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false`, and `release_gate: HOLD`.
Only read-only forensic review is allowed.

## Regression tests

`python -m unittest discover -s tests -p test_rfc3161_time_witness_roster_continuity.py -v`

Nine cases cover successful two-organization historical quorum with
later revocation but no authorization; independently pinned register
mismatches; historical key/organization substitution; unauthorized
retroactive revocation substitution; altered binding pins/signatures;
duplicate witnesses or revoked governors; rewritten registry/window;
two valid conflicting signed anchors quarantined; and identical
anchors/malformed evidence without false-positive split view.

The specialized GitHub Actions workflow runs all v1.7–v3.8 security suites.
