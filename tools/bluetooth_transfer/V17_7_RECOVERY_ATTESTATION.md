# Bluetooth v17.7 — recovery attestation, quarantine retained

Two independently trusted Ed25519 reviewers attest only after complete,
nonempty pinned quarantine/vault replay and matching current local and
publication histories. Every archived external generation, head, checkpoint
and receipt must remain an exact prefix of the current publication. Current
generation must not precede any archived local or external generation.
Reviewers are separate from archive, auditor, publisher, checkpoint and
known historical local governor roles. Attestation binds both archive anchors,
current state, receipt and caller nonce; verification reruns all checks.
Conflicting former local histories remain in the archive. This is testimony
of matching supplied snapshots, not a resolution of competing constitutional
authority, an external timestamp, proof of global consensus, or a release.
No durable attestation register or external pin publication yet. Separate
snapshot checks are not a global atomic snapshot. No automatic repair.
GO-13 DRAFT/HOLD/DENY; quarantine always true.
