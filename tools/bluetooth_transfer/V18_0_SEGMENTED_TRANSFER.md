# Bluetooth v18.0 — encrypted segmented evidence transport

Two exporters sign exact transfer geometry, fresh random transfer ID,
bundle digest, ledger anchor and recipient IDs. Independently pinned
header and bundle are required. HKDF-SHA256 derives an AES-256-GCM key
from an externally established random 32-byte secret and transfer context.
Segment index is a unique nonce within that transfer key; associated data
binds header digest and index. Do not reuse a transfer ID for different
plaintext; create always generates a new ID. SQLite holds ciphertext only,
supports out-of-order arrival, idempotent identical duplicates and resume.
Completion atomically stores a two-recipient receipt after all segments,
whole-bundle digest and v17.9 replay pass. Independent receipt pin required
for read-only inspection. No automatic authorization, release or plaintext
installation. Limits: 4 KiB–1 MiB segments, 256 MiB bundle, 320 MiB database.
Assembly currently uses memory and v17.9 uses temporary plaintext scratch;
no memory zeroization or secure deletion guarantee. No key exchange,
hardware BLE transport, external storage, protection from deletion of
unpinned partial progress, or physical crash certification. HOLD/DENY.
