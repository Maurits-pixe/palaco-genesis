# PALACO INDUSTRIE v4.9 — Independent Egress Checkpoint Publication & Historical Witness Succession

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, root promotion, issuance, trusted-time authorization or automatic recovery.

## Built

`tools/rfc3161_egress_checkpoint_publication_succession.py` adds a
read-only verifier for an independently pinned **historical checkpoint-witness
roster and one successor roster**, plus **separately authenticated
dual-archive publication of the exact v4.8 historical egress checkpoint**.

The module authenticates both canonical witness rosters using externally
authenticated SHA-256 digests and a v4.9 domain separator. Roster
revisions must increase exactly by one; the proposed roster must
commit to the preceding roster's SHA-256. Previously revoked witnesses
must remain revoked, historical witness identities must retain their
exact Ed25519 public key and organization, and new witness keys must
not duplicate existing keys.

The checkpoint is *fully reverified* through v4.8 and the complete v4.7
signed historical egress policy chain. The v4.8 verifier must receive
the **exact historical witness keys, organizations and revocations**,
not the proposed successor roster. Two independent, non-revoked historical
witnesses and two independent, non-revoked proposed witnesses must
separately sign the **same canonical, domain-separated transition
statement**, thereby binding both roster pins and revision numbers.
This is a one-step handoff, not an unrestricted authorization grant.

A canonical publication manifest commits to the exact verified v4.8
checkpoint digest, genesis and terminal egress policy SHA-256,
terminal policy revision, both historical and proposed witness-roster
digests and revisions, the canonical roster transition digest and an
independently provided **previous publication SHA-256**. An externally
authenticated SHA-256 pin must match the complete statement.

At least two independent publication archive signers from different
organizations must authenticate the exact published bytes with
Ed25519. Publication signers may not reuse any historical or proposed
checkpoint-witness key or organization, nor governance/archive
signing keys or organizations appearing in the underlying egress
history. Unknown, revoked, duplicate, forged and colluding signers
fail closed.

`inspect_historical_egress_publication_split_view` independently
reverifies two complete packages, comparing common publication
predecessor, genesis policy, historical witness roster and revision.
It quarantines a genuine conflicting signed policy history only when
the underlying v4.8 checkpoint fork verifier also confirms an
actual divergence. Different signatures or publication statements
for unchanged policies are not mislabeled as forks.

## Strict limitations

Successful verification means an independently rooted set of supplied
public keys signed specific roster and publication claims. Neither
real remote publication nor global completeness, trusted archive
custody, clock accuracy or historical key signing time is established.
Rosters, governance/organization identities, independent public-key
custody, external digest pins and rollback-resistant publication
head are **external trust prerequisites**. The module checks **one
witness-roster succession**, not a full historical succession chain.
It does not call external archives, change a trust root, authorize
network egress or promote any successor roster.

Every outcome retains `rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false` and `release_gate: HOLD`.

## Regression verification

`python -m unittest discover -s tests -p test_rfc3161_egress_checkpoint_publication_succession.py -v`

Nine cases cover a two-organization historical and successor witness
handoff plus two archive publications (HOLD), invalid pins or revisions,
unknown revocation entries and historical identity rewriting, forged
and duplicate transition signatures, checkpoint-witness roster
substitution and forged old checkpoint evidence, publication pin and
previous-head manipulation, revoked/duplicate/forged publishers,
cross-role key reuse and publisher collusion, and two independent
conflicting published policy histories with nonfork cases.

The specialized GitHub Actions workflow runs the complete v1.7–v4.9
security regressions on synthetic fixtures, not production archives.
