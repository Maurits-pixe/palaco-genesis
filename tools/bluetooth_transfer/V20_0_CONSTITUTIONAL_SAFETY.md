# Bluetooth v20.0 — constitutional safety consolidation (DRAFT)

A distinct two-witness emergency quorum can permanently freeze the exact
verified v19.9 local store, independently of incident and publication
availability. The stop marker binds the migration, runtime and event pins
and a reason digest. Adding the marker changes the exact schema, so v19.9
writers and publication reject it. No unfreeze route. This is a whole-store
stop, not a recipient revocation event or a network-wide kill switch.
A verified current local anchor is required; corrupt or unknown local
state cannot be signed as a valid stop. Rollback detection requires
independently retained stop and runtime pins. Direct SQL, older copies
and unrelated stores are not globally prevented.

Read-only recovery returns an exact single committed runtime or publication
successor with an independently supplied expected event digest and prior
pin; it never advances external pins. The local runtime proof chain and
stored row hashes are replayed. A publication receipt also needs the full
published prefix and compatible local history. Historical receipt inspection
replays the exact dossier and checks recipient signatures after migration,
revocation or stop. Local historical inspection does not establish current
publication or incident freshness. The old runtime proof parser is reused
only after the new exact schema check. Independent emergency signer
enrollment and durable external custody are not implemented.

## GO-13 release-candidate dossier — draft only
Baseline v19.6: 70/70 Bluetooth jobs and 4/4 workflows successful.
v19.7 targeted 15/15 passed. v19.8/v19.9 targeted validation pending at
drafting; v20.0 unvalidated. Seven external conditions remain OPEN:
independent key custody; external anchor custody; physical BLE tests;
mandatory deployed runtime gate; independent security/performance review;
operational recovery/revocation; explicit GO-13 authorization.
No merge, installation, deployment or release. DRAFT/HOLD/DENY.
