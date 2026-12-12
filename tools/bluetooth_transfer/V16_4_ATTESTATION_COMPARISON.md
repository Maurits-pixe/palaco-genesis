# Bluetooth v16.4 — independently signed attestation register comparison

GO-13 DRAFT / HOLD / DENY. Two distinct Ed25519 auditors sign the ordered
v16.3 comparison after full replay of both v16.2 archives. The external
proof SHA-256 pin, source pins, original source evidence, trusted auditor
roster and nonce are required again at verification. Top-level source
archivist and recipient keys cannot act as the v16.4 auditors. Canonical
serialized body comparison rejects JSON boolean/integer substitution.
This is a forensic statement, not an authority or custody proof. No
active register writes, trust advancement, deployment or installation.
The separate CI job covers real signed fixture archives. No assertion
of CI success until the exact commit run completes. Distinct keys do not
prove independent people or hardware; nested historical roles are not
subject to this new top-level separation check.
