# Bluetooth v20.4 — dual-lineage checkpoint tribunal

A distinct two-key tribunal signs a durable checkpoint history bound to
the v20.3 dual lineage context and independently pinned tribunal identity.
Each append fully replays the pinned witness and publisher registers and
published stop testimony, with source read locks held through commit.
It stores exact ordered tip sequences and their signed digests.
It detects an incompatible or shortened historical prefix and a missing
or changed previously observed stop receipt. A signed report digest can
also record a suspected compromise; it is not proof of compromise.
Each quarantine is permanent in this journal. No fork selection, forced
quorum replacement or release. New guarded writes require exact matching
latest checkpoint and no published stop, plus all existing v20.3 checks.
A previously valid receipt that is independently missing can be recorded
only if the current v20.3 source view itself verifies with the new pin.
Otherwise verification fails closed without a new incident.

Historical inspection verifies tribunal testimony and ordered anchor
sequences, not original transition signatures without the source stores.
Historical source signatures are verified at capture. Separate journal
pins must be retained independently; no external service or distributed
transaction, no automatic restoration or global legacy API freeze.
No authority to recover a compromised quorum; separate constitutional
recovery procedure remains required. Max 256 checkpoints, 16 MiB store.
v20.3 targeted 17/17 passed; v20.4 pending. All seven GO-13 conditions
remain OPEN. DRAFT/HOLD/DENY. No merge or deployment.
