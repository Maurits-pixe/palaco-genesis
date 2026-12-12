# v16.6 signed anchor intent and interrupted commit recovery

Two Ed25519 witnesses separate from direct source roles sign ledger identity,
prior head/count, exact next event digest/count and nonce domains. The intent
has an externally retained digest. Recovery uses a single read-only SQLite
snapshot and replays all source evidence before classifying. A committed
candidate with an old external anchor awaits an independent CAS; an observed
new anchor with missing local history is denied. Conflicting anchors are denied.
No external CAS service is implemented: external observations must come from
a protected source, and no local code updates it. No hardware/remote custody
or cross-store atomicity claim. GO-13 HOLD/DENY. Focused v16.1-5 CI is sharded
after timeouts; the monolithic suite retains all tests with a longer limit.
Isolated tests mock nested replay only; separate real integration job required.
