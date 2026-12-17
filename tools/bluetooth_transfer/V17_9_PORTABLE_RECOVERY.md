# Bluetooth v17.9 — portable recovery evidence

Bounded ZIP_STORED container with exact member allowlist, signed canonical
manifest, SHA-256 per member, two exporter signatures and independent
bundle/head/count pins. Each historical recovery entry carries local,
publication, quarantine and evidence-vault SQLite backups plus checkpoint.
The receiver uses independently supplied trust roots and reconstructs the
v17.8 ledger in a private temporary directory; no live source is required.
Two separate recipient keys can issue a nonce-bound receipt after full replay;
receipt verification repeats replay. Known local historical governor roles
are excluded from both portable quorums. No global organizational
independence, encryption, persistent recipient custody, or remote publication
is proven. Limits: eight historical entries, 256 MiB container, 128 MiB vault
per entry, 16 MiB other SQLite snapshots. Larger histories require a future
segmented protocol; never silently truncate. Snapshots are separate backups
validated against signed evidence, not a simultaneous cross-store snapshot.
GO-13 DRAFT/HOLD/DENY; quarantine retained.
