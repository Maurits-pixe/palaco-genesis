# Bluetooth v20.5 — tribunal evidence vault

One vault entry per tribunal checkpoint, starting at checkpoint one.
Four bounded SQLite backup snapshots preserve original witness and publisher
transition documents, the signed stop receipt and the entire tribunal prefix.
Each entry requires an independent two-custodian signature, exact prior vault
and tribunal anchors, and a full offline replay of the captured copies.
Later entries must preserve the preceding tribunal checkpoint, even when
the source histories fork. Earlier snapshots remain stored. A delayed capture
of a historical checkpoint is not supported unless its exact snapshots remain.

Witness/publisher snapshots each 4 MiB, stop snapshot 1 MiB, tribunal snapshot
16 MiB; maximum 256 entries subject to the 320 MiB global database limit.
The bounded backups are sequential, not a distributed atomic snapshot;
their independently verified checkpoint and source tips must agree.
Offline verification requires independently trusted genesis rosters, policy,
vault head/count and signing roles. No live source DB reads are necessary.
Local runtime ciphertext, incident stores and admission publication history
are not included. Historical tribunal claims are not proof of compromise.

Two distinct recovery reviewers can sign an evidence-only assessment of a
quarantined archived checkpoint, binding an exact proposal digest and nonce.
All archived source signing roles and custodians/tribunal are excluded from
the reviewer quorum. Assessment does not approve proposal semantics, rotate
keys, restore databases or remove quarantine. The assessment is returned as
signed bytes; a durable assessment ledger and independent publication remain
future work. No global legacy API freeze or independent external custody.
GO-13: seven external conditions OPEN. DRAFT/HOLD/DENY. No merge or deployment.
