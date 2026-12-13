# Bluetooth v19.6 — recipient admission and anchored session custody

A new single SQLite registry binds one independently trusted dossier policy.
Two separate governors sign every recipient admission/revocation, reservation,
segment and completion event. The registry rejects reused header/transfer ID
and bundle-digest/nonce pair, permanently rejects re-admission of revoked
recipient X25519 pins, and requires an active recipient for every write.
Reservation checks possession of the recipient private key through the
v19.5 receiver path; admission itself is trusted governor testimony.
All source rows and event digests are replayed against independent head/count
pins; each segment/receipt and its signed event commit atomically. Historical
completed receipts can still be fully verified after revocation. Other
sessions' ciphertext and receipts are hash-checked, not decrypted.
The 320 MiB database and 66560-event ceiling are global per registry.
Full replay per mutation is expensive. This is not a distributed registry:
another database or old v19.5 standalone API can still accept a session.
Legacy v19.5 writes fail on the new schema only. Independent pin custody
and recovery after commit-before-pin-publication remain external obligations.
Governor role separation covers dossier signing rosters, not all historical
device roles. Static recipient key compromise still exposes past transfers.
No actual BLE, global runtime gate or GO-13 release. HOLD/DENY.
