# Bluetooth v19.8 — durable admission conflicts and publication gate

The new guarded reservation API requires exact independent incident,
local admission and publication head/count anchors. It replays the
incident archive and denies every nonempty archive; then it verifies
the full signed publication history and local stored ciphertext hashes.
The two histories must match exactly. Incident and publication reads
remain open through the local writer commit. Recipient activation and
one-time reservation are checked in that same local transaction.
The resulting signed reservation still needs independent publication.

Conflicting histories and publication-ahead are archived as exact
length-prefixed signed event and receipt chains, with two distinct
incident auditors and an independently retained archive tip. Historical
replay checks signatures, recipient state transitions and both tips.
No fork is selected or discarded. Local pending publication alone is
not an incident. The archive is testimony, not a backup of ciphertext.
128 incidents, 64 MiB per chain, 320 MiB global store. Larger histories
can be denied without durable archival. All reads and writes fail closed
on mismatched pins; independent pin freshness and custody are required.

The gate applies only to this new reservation API. v19.6 standalone
writers and separate databases remain possible; no global or distributed
transaction, no automatic incident resolution, no mandatory gate for
segments or completion, and no real remote service. The existing
reservation event does not itself attest which API was used. Full replay
cost and physical BLE validation remain open. GO-13 DRAFT/HOLD/DENY.
