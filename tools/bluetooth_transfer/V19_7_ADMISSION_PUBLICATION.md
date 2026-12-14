# Bluetooth v19.7 — independent admission publication

Separate SQLite reference journal preserves the exact governor-signed
admission events with chained two-publisher receipts. Publisher keys are
distinct from the admission governors and configured dossier signing roles.
Publish fully replays local event history and checks the anchored stored
header, ciphertext and receipt hashes before publishing exactly the next
event. Independent published replay reconstructs recipient admission,
permanent revocations, reservations, progress digests and completions.
It verifies testimony, not the underlying ciphertext or physical custody.
Reconciliation detects a signed divergent prefix or publication ahead;
pending local events can be published in order. A lost receipt can be
retrieved read-only for exactly one independently expected event and
prior receipt anchor, with matching local prefix. No fork selection.
66,560 event ceiling and 320 MiB global publication store; full replay
per event is expensive, and database capacity may constrain the event cap.
Independent receipt and local event pins remain required. Real external
key custody and network transport, publisher separation from historical
device keys, durable incident records, and cross-registry enforcement are
not established. Older v19.6 APIs can still write without publication.
No distributed transaction, global replay prevention, or physical BLE.
All seven external GO-13 conditions remain open. DRAFT/HOLD/DENY.
