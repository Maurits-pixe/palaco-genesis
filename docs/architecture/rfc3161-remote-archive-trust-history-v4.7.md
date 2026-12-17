# PALACO INDUSTRIE v4.7 — Historical Archive Trust-Roster Chain & Split-View Evidence

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, root promotion, issuance, trusted-time authorization or automatic recovery.

## Built

`tools/rfc3161_remote_archive_trust_history.py` adds a read-only verifier for **2–32 consecutive v4.6 archive egress trust transitions**. Every supplied transition is fully reverified against its independent v4.5 signed policies, two distinct governor signatures and any dual-signed Ed25519 archive-key rotations.

The chain demands independently authenticated **genesis policy**, **initial previous-transition hash**, **terminal transition hash**, **terminal policy digest** and **terminal revision**. Every transition's predecessor hash must equal the preceding independently verified transition digest; its historical policy SHA-256 must equal the previous verified successor policy, and its historical revision must equal the preceding successor revision. Every v4.6 hop independently verifies policy/certificate pin/IP allowlist syntax and monotonic archive revocations.

The historical governance roster remains unchanged across every inspected transition; unapproved governor key or organization substitution is refused. The verifier tracks all archive signing keys, refuses the assignment of the same key to another archive identity, rejects simultaneous duplicate archive signing keys and duplicate archive organizations, and permanently quarantines the **reappearance of previously rotated-out archive signing keys**. This additional v4.7 key-retirement check applies even if a later archive policy transition otherwise carries authentic v4.6 dual-signed key rotation evidence.

`inspect_historical_archive_egress_chain_fork` fully re-verifies two independently pinned submitted histories and compares their common origin and history. Two different cryptographically signed **successor policies for one exact historical predecessor revision/digest** are reported as a split-view incident. Different genesis anchors, different predecessors, repeated evidence for an identical policy history, and legitimate prefix extensions are not mistaken for policy forks.

## Trust boundaries

The supplied chain may omit all preceding history before the externally authenticated genesis. A compromised source capable of replacing every external pin and governance trust root can supply a self-consistent forged history. Neither v4.7 nor any earlier module independently establishes global publication completeness, authentic UTC signing time, external archive ownership, or actual online network egress.

The verifier **does not authorize or activate** any policy revision, certificate pin, IP address, signing key or network request. It is not a trusted certificate or revocation policy-distribution service. Production deployment requires independent policy custody, end-to-end live TLS testing, and explicit release authorization that is currently denied.

Every result retains `rfc3161_validated: false`, `historical_signing_time_proven: false`, `authorization_granted: false`, `release_gate: HOLD`.

## Regression verification

`python -m unittest discover -s tests -p test_rfc3161_remote_archive_trust_history.py -v`

Nine new tests exercise a real two-transition cryptographic egress trust chain; missing, duplicated or broken transition links; independent genesis/terminal pin substitution; revision gaps and historical digest changes; forged transition and attempted revocation rollback; retired archive key resurrection **despite two valid rotation signatures**; archive key reassignment to another identity **with two valid rotation signatures**; independently governed competing successors; and same-history/invalid-history non-fork cases.

The specialized security CI runs the entire v1.7–v4.7 suite. Fixtures use synthetic external policy and archive keys. GO-13 remains DRAFT/HOLD/DENY even on test success.
