# Bluetooth v17.3 — durable mixed registry and legacy schema freeze

One SQLite transaction verifies the independently pinned v17.1 base, creates
the mixed tables and binds the freeze marker to the base checkpoint and
bridge digest. The unchanged strict legacy schema guard denies v17.1 writes
and reads after migration. The old row reader and v17.2 mixed replay are
factored into internal helpers; their public entry points retain validation.
Two base checkpoint witnesses sign exact mixed heads and generations.
Each append replays the full base and mixed extension before and after the
insert under BEGIN IMMEDIATE. Failures before commit roll back. New pins
must be independently retained; signing a candidate is not publication.
No OS-level writer isolation, external CAS, physical crash certification,
witness rotation or automatic deployment. Direct database tampering remains
possible; external pins detect changed history, not collusive replacement.
The previous historical CI command timed out; its exact module selection
is retained and partitioned into 16 deterministic shards. Focused jobs remain.
GO-13 DRAFT/HOLD/DENY.
