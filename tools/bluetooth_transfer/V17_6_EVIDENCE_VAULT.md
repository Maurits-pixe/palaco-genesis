# Bluetooth v17.6 — evidence vault and historical replay

A separate SQLite reference vault stores consistent SQLite backups of both
incident sources and the exact local signed checkpoint. Each custody record
binds SHA-256 snapshots, original quarantine record, prior vault digest and
two separately trusted Ed25519 custodians. Every append and inspection
replays the pinned quarantine chain and reconstructs each incident by
reconciling archived snapshots using v17.4/v17.5. Later live source changes
cannot substitute for the original evidence. Archive prefix coverage is
explicit; missing evidence never clears quarantine. No release API.
Snapshots are verified individually and against the signed incident, not
captured as a cross-store atomic instant. Limits: 16 MiB per snapshot,
128 MiB vault, 1024 records; storage exhaustion fails closed.
Historical trust configuration and independent vault/quarantine anchors
must be supplied separately. External publication testimony does not contain
all external fork events, so those cannot be independently replayed.
No WORM hardware, physical custody, remote service, recovery certificate
or automatic remediation. GO-13 DRAFT/HOLD/DENY.
