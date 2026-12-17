# Bluetooth v16.7 — separate anchor CAS reference store

GO-13 DRAFT/HOLD/DENY. The reference store is a second SQLite database, not
a deployed service. A separately trusted Ed25519 issuer signs each exact
v16.6 intent digest, nonce, ledger/service ID, old/new head/count and prior
receipt digest. The local v16.6 committed successor is fully reverified
under the anchor store write transaction. BEGIN IMMEDIATE serializes local
CAS writers; unique intent and nonce constraints deny repeats. The full
signed receipt chain is verified before and after append. A receipt is
returned only after COMMIT. Read-only recovery requires separately retained
new head/count and receipt digest, and never derives trust from the store.
The caller must retain these pins outside both databases. No atomicity
across the two stores, remote availability, hardware isolation, independent
observation of new pins or organizational independence is established.
A local snapshot can change after verification; production needs a protected
immutable evidence source and authenticated remote CAS transport.
Unit tests mock nested local replay; real integration separately exercises
the original v16.5/v16.6 signed history. No merge or deployment.
