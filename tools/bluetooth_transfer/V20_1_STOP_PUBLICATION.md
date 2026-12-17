# Bluetooth v20.1 — independent emergency stop publication

Separate singleton SQLite reference journal preserves the exact v20.0
two-witness stop and a two-publisher receipt bound to the migration,
event and runtime pins. Publisher roles are disjoint from configured
dossier, admission, incident and emergency signers. Fixed historical
rosters are required; key succession/rotation is not implemented.
Publication checks the entire stopped local state. External-only replay
verifies signed testimony, not physical custody. Read-only recovery
requires the independently expected stop digest. No unfreeze operation.
A guarded dispatcher checks an independently pinned stop journal before
every v19.9 mutation or publication and holds the read transaction through
the nested operation. A published stop blocks the guarded API even on a
restored local database. A missing or mismatched journal fails closed.
The older v19.9 APIs still bypass this extra gate. The gap between local
stop and external publication is not a distributed transaction. No
network service or protection against simultaneous rollback of all stores
and trusted pins. Actual key custody, historical signer succession,
deployment enforcement and physical BLE validation remain open.
All seven external GO-13 conditions remain OPEN. DRAFT/HOLD/DENY.
