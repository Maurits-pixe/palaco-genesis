# Bluetooth v19.5 — encrypted constitutional dossier transport

The v19.4 dossier is fully replayed before encryption. Two exporter keys
sign a distinct transport header binding the bundle pin, source anchors,
nonce, geometry, recipient roster, independently pinned recipient X25519
public key and fresh ephemeral sender X25519 key. HKDF-SHA256 derives an
AES-256-GCM key using the signed header digest and fresh transfer ID.
Each segment authenticates its index and header. The recipient stores only
ciphertext in the transfer database, accepts identical duplicates and can
resume out of order. Completion requires full dossier replay and two
recipient Ed25519 signatures; receipt and segments remain in SQLite.
Inspection independently pins the receipt and replays all ciphertext.
Reuses v18.0 geometry and database primitives, not its public trust API.
Maximum bundle 256 MiB, database 320 MiB, segment size 4 KiB to 1 MiB.
The X25519 pin must be independently associated with the recipient;
no enrollment or revocation protocol is provided. A fresh header prevents
cross-session ciphertext substitution, not replay of an entire valid session
into another database. No independent progress anchor or global replay cache.
Static recipient key compromise can expose past transfers. Plaintext still
exists in memory and v19.4 temporary replay files; no secure erasure.
No physical BLE, external custody, global runtime gate or GO-13 release.
All seven external conditions remain OPEN; HOLD/DENY.
