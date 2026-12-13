# Bluetooth v19.1 — durable constitutional master ledger

A separate SQLite reference journal stores exact council-signed v19.0
checkpoints and linked receipts signed by two independent finality keys.
The finality roster is checked against every prior constitutional role and
known current and historical device identities by a second full source replay.
Every append verifies all prior records against independently supplied
head/count pins and all six current verified source histories. Checkpoints
must advance monotonically and link the exact prior checkpoint. New entries
must match the current supplied source anchors; historical entries may remain
valid prefixes after source advancement. One transaction inserts and replays
the new receipt. Reads report whether the latest record covers current state.
Maximum 4096 records and 256 MiB; full replay is conservative, not optimized.
The two source replays are sequential, not a distributed atomic snapshot;
matching authenticated histories are required. The source stores are not
held locked through the master commit. Historical checkpoints are signed
testimony checked against current prefixes, not stored historical snapshots.
Finality here is evidence custody only, not consensus finality, authorization
or proof of real external independent custody. External pin publication,
mandatory global writer enforcement and hardware testing remain outstanding.
GO-13 DRAFT/HOLD/DENY. No merge or deployment.
