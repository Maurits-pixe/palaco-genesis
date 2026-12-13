# Bluetooth v18.9 — independent recovery publication

Separate reference SQLite journal retains exact signed recovery attestations
and chained two-publisher receipts. Every publication validates the pinned
incident archive and full local recovery history, requiring complete current
incident coverage and an exact published prefix. Independent receipt pins
are required; a lost receipt can be recovered read-only for exactly one
successor with an independently expected recovery digest and matching local
and incident evidence. Conflicting histories and publication-ahead are
classified without clearing quarantine. Historical publishers are checked
against known device roles in incident and local recovery snapshots.
External-only attestations are signed testimony, not full source replay.
No external service, physical independent custody or distributed atomicity
is proven. Earlier writers remain available; mandatory continuity applies
to this publication API only. No global quarantine enforcement or release.
Full replay remains expensive and capacity is bounded by the original
128-record recovery limit and 256 MiB journal limit.
GO-13 DRAFT/HOLD/DENY.
