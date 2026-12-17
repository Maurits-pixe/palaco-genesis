# PALACO INDUSTRIE v5.1 — Independent Historical Publication Checkpoint Witnesses & Cross-Archive Consistency

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, root promotion, issuance, trusted-time authorization or automatic recovery.

## Built

`tools/rfc3161_egress_publication_cross_archive_checkpoints.py` adds a **read-only independent, externally pinned publication-history checkpoint** above the full v5.0 independently signed witness succession and egress policy publication history.

The verifier re-verifies the complete v5.0 history, including each v4.9 witness-roster transition and its old/new two-organization signatures, v4.8 signed historical egress checkpoint, the underlying v4.7 historical policy transitions and independent v4.6 transition governance, archive keys, SPKI pins, egress IP allowlists and revocations.

An independently pinned, domain-separated SHA-256 digest covers a canonical v5.1 manifest committing to:
- the genesis witness-roster SHA-256, initial predecessor publication SHA-256, genesis policy SHA-256;
- the terminal publication, witness-roster and network-policy hashes, terminal witness revision, and exact publication count;
- a SHA-256 over **every ordered verified publication digest, witness revision and checkpoint association**;
- another domain-separated SHA-256 over the **exact historical and successor witness transition signatures, checkpoint signatures and publisher signatures** of every publication in the submitted history.

At least two independent Ed25519 checkpoint auditors from distinct organizations sign the exact manifest. Their keys and organizations cannot overlap any historical or proposed witness, checkpoint publication archive signer, underlying egress governance key, or network archive signer in the complete submitted chain. Unknown, revoked, duplicate, colluding or forged auditors fail closed.

`inspect_cross_archive_publication_checkpoint_consistency` independently verifies two full signed checkpoint packages. With a matching independently authenticated origin, it flags an actual **network policy split view** only when the v5.0 comparator confirms two independently signed successor policies from a common predecessor. Two independently confirmed **competing witness succession histories** are quarantined in their **own witness conflict category**, not mislabeled as policy forks. Different signatures, different genesis histories, and a common published terminal head do not automatically constitute split-view evidence.

## Security assumptions and limitations

This module verifies a **submitted, externally pinned history** only, not the global population of archive publications or authenticated real-world receipt of the checkpoint. The independent archival checkpoint digest, audit organization affiliations, Ed25519 public keys, revocations and all earlier policy publication anchors must be authenticated and maintained separately from the evidence package. A self-consistent compromised collection is not its own trust root.

The verifier is read-only. No external archival requests, UTC trust proof, certificate or archive root promotion, release, trust-policy activation, network egress or global transparency proof occur. Every positive and negative result retains `rfc3161_validated: false`, `historical_signing_time_proven: false`, `authorization_granted: false`, and `release_gate: HOLD`.

## Regression verification

`python -m unittest discover -s tests -p test_rfc3161_egress_publication_cross_archive_checkpoints.py -v`

Nine cases cover a two-organization independently signed historical publication checkpoint; wrong digest pin and noncanonical JSON; missing/reordered publications; substituted genesis/terminal anchors; a second valid signed publication history replacing the first manifest; revoked, duplicated or unknown auditors; forged signatures, organizational collusion and cross-role key reuse; two cryptographically valid cross-archive network-policy forks quarantined; and independently valid competing witness-roster successions quarantined without false policy-fork attribution, with identical-head and malformed evidence controls.

The dedicated security GitHub Actions workflow runs all v1.7–v5.1 regressions using synthetic keys and data.
