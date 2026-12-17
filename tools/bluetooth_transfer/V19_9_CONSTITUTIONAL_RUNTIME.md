# Bluetooth v19.9 — migrated runtime enforcement

Migration validates the exact old admission schema, matching publication
and empty independently pinned conflict archive. A signed migration marker
binds the legacy prefix, publication tip, incident policy and new schema.
The old public writers reject the migrated schema; their common row replay
is reused only after a new exact-schema check. Existing legacy sessions
remain historical evidence, not retroactively gated reservations.

Each new ADMIT, REVOKE, RESERVE, SEGMENT and COMPLETE requires matching
publication, empty verified conflict archive, independent event/migration/
runtime proof pins and governor signatures. A separate signed proof binds
the event and its predecessor publication receipt, with a continuous proof
chain. Both records and data commit in one local transaction. Incident
and publication read locks remain open through the commit. The new
publication API replays migrated state before signing the next receipt.
Conflict archival preserves the signed event chains, not runtime proof
bytes or ciphertext. No incident is automatically resolved.

The previous publication must be complete before every mutation, including
revocation: emergency revocation requires a separate fail-closed operational
procedure, not supplied here. No lost runtime/publication pin recovery
API yet. Historical receipt decryption remains available only through
a future migrated inspection route. Independent pin custody, external
service, protection against direct SQL or separate legacy databases,
physical BLE, performance and distributed atomicity are not established.
All seven external GO-13 conditions remain open. DRAFT/HOLD/DENY.
