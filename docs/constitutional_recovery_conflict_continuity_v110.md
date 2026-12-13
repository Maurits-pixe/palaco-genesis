# Constitutional Persistent Conflict Continuity Reconstruction — v11.0 DRAFT

GO-13: HOLD / DENY. No merge, deployment, winner selection or operational authority.

The ledger uses v10.9's verified two-branch comparison for every observation. An external
origin binds the prior recovery origin, recovery policy and pinned observer roster.
Each canonical observation binds the previous head/count, complete comparison,
cumulative conflict flag, and unanimous domain-separated Ed25519 signatures.
SHA-256 chain, unique challenge and branch pair, SQLite BEGIN IMMEDIATE and FULL
synchronous commits; 8 observations, each at most 128 KiB. Historical replay requires
the original pinned recovery ledgers and vault views for each observation. Missing or
modified evidence, stale external count/head, invalid signatures and schema changes deny.
IDENTICAL or PREFIX observations cannot erase a previous fork. All results remain HOLD.

The externally retained current head/count must come from an independent trusted
source. The API does not provide external publication, physical custody independence,
global freshness, system-level writer fencing or crash-power-loss validation. A restored
database plus restored external anchors may evade rollback checks. The fixed observer
roster is checked against the declared roles in each verified history. It proves declared
key/role separation, not organizational independence. Historical evidence must remain
available under the supplied pinned descriptors; this is not self-contained archival custody.
The observation order is ledger order, not a proof of real-world event times.
