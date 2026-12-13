# Bluetooth v18.8 — historical recovery attestations

Two independently trusted reviewers sign recovery records binding the exact
incident archive prefix, source anchors, original recovery snapshots and
previous recovery digest. Historical verification replays the pinned incident
archive and each stored recovery snapshot, even after live sources advance.
Reviewer keys are distinct from auditors, governors, progress witnesses,
publishers and known historical local device keys, including archived forks.
Recovered histories must match and extend each covered incident's registry
and publication receipt anchors and all prior recovery anchors. No rollback
or same-state re-attestation; nonce reuse and replaced snapshots fail closed.
Archive growth is permitted; inspection reports whether recovery coverage
includes the entire current pinned incident history. Quarantine is always
retained. Recovery ledger is separate SQLite with 256 MiB global capacity,
64 MiB per snapshot and 128 record ceiling. All pins must be retained
independently. Cross-store snapshots are not distributed atomic commits.
Signed testimony is not proof of actual remediation or external custody.
Full evidence-role separation, mandatory writer gating, external publication,
hardware transport and physical WORM storage remain unimplemented.
GO-13 DRAFT/HOLD/DENY. No release or deployment.
