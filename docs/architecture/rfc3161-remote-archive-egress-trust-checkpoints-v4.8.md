# PALACO INDUSTRIE v4.8 — Independent Historical Egress Trust Checkpoint Attestation

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, root promotion, issuance, trusted-time authorization, or automatic recovery.

## Built

`tools/rfc3161_remote_archive_trust_checkpoints.py` adds a **read-only quorum of independently signed historical egress checkpoints** above the complete v4.7 historical archive trust-roster chain.

The verifier first replays every v4.7 transition, v4.6 independently pinned dual-governor policy succession and old/new archive key-rotation signatures, and each v4.5 governed policy with exact SPKI pins, archive identities, endpoints, organization bindings, IP allowlists and revocations.

An independently pinned, domain-separated SHA-256 digest covers a canonical v4.8 checkpoint manifest, which commits to:
- the genesis archive policy digest and initial predecessor-transition digest;
- the terminal policy digest, terminal transition digest, terminal revision and exact number of transitions;
- a SHA-256 commitment to the **entire ordered verified transition history**;
- another domain-separated SHA-256 over the **exact signed transition-governance signature sets and dual-key-rotation proofs** for every step.

At least two independent Ed25519 checkpoint witnesses from **distinct organizations** must sign the exact manifest bytes. Witness keys and organizations cannot overlap any archived or active archive signing key, nor any governance key or organization appearing in the submitted history. The verifier rejects untrusted or revoked witnesses, duplicated identities or keys, colluding organizations, forged signatures, changed manifests, missing history links and substituted independently anchored terminal policy digests.

`inspect_independent_egress_history_checkpoint_fork` independently re-verifies two complete witness packages and checks for different governed successor policies from a common historical predecessor by reusing the v4.7 verified fork comparison. Two separately signed, conflicting historical policy heads are quarantined. Different witness signatures on the same terminal policy are not silently called a policy fork.

## Trust boundaries and limitations

A positive checkpoint outcome authenticates a **submitted, externally pinned history and witness signatures**. It does **not** prove worldwide publication completeness, that all historical heads are known, or that signer clock timestamps represent objective UTC. Witness affiliations, trusted public keys, revocation status and the independent external checkpoint digest must come from separately authenticated, rollback-resistant sources; supplying all these trust anchors from one attacker-controlled package is insufficient.

This verifier does not activate a new policy, TLS certificate pin, archive key or outbound network destination. Live archive integration, external signed root enrollment and offline/online cross-source transparency remain separate requirements.

Every result preserves `rfc3161_validated: false`, `historical_signing_time_proven: false`, `authorization_granted: false`, and `release_gate: HOLD`.

## Regression verification

`python -m unittest discover -s tests -p test_rfc3161_remote_archive_trust_checkpoints.py -v`

Nine cases cover a two-organization historical checkpoint quorum that stays HOLD; wrong external checkpoint pin/noncanonical encoding; changed genesis or terminal revision; substitution of a different valid history against an old signed manifest; revoked, duplicated or untrusted witnesses; forged signatures and duplicate signing keys/organizations; archive and governor role overlap; two valid independently witnessed competing historical policy heads quarantined; and identical histories or invalid competing evidence not treated as forks.

The specialized GitHub Actions workflow runs all v1.7–v4.8 security suites.
