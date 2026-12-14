# Bluetooth v20.2 — historical emergency witness succession

A separate pinned SQLite witness register binds a trusted genesis quorum,
migration digest, registry identity and publication policy. Each transition
requires both outgoing and incoming two-key Ed25519 signatures. Both new
keys must be fresh; no previously used witness key can return. Historical
rosters remain available for signature verification, never for new stops
through this API. Publishers remain fixed. The new dispatcher checks the
entire pinned succession history and the stop journal before writing.
A previously published stop is verified with its original historical
quorum and blocks the new dispatcher even after rotation and local rollback.
Rotation requires a verified local state and matching published stop if
stopped; an unpublished local stop must be published before rotation.
No unfreeze or replacement of a published stop. 128 transitions, 4 MiB.
Independent current roster, migration and stop pins are required. No
external custody, compromised-quorum recovery, publisher rotation,
or enforcement against callers using older v20.0/v20.1 APIs or direct SQL.
The separate read transactions do not establish distributed atomicity.
Historical key separation is against configured signing roles, not every
historical device key. Seven external GO-13 conditions remain OPEN.
DRAFT/HOLD/DENY. No merge or deployment.
