# Bluetooth v19.3 — constitutional split-view evidence

Separate incident journal preserves exact signed local and published
constitutional chains, both independent tip anchors and common prefix.
Two additional auditors sign the evidence. Append performs v19.2 source
replay and a separate auditor source check. Historical inspection verifies
the stored chains and incident signatures without requiring live source
histories to remain at the incident state. External-only evidence is signed
testimony, not full source replay. No fork selection or quarantine release.
128 incident records, 64 MiB per chain, 256 MiB global archive.
Independent incident head/count custody is mandatory. Archive verification
does not establish physical independence, or historical device separation
beyond the available source checks at capture. No mandatory legacy gate.

## GO-13 readiness dossier (draft, not authorization)

Baseline: v19.1 commit ab262e43d08905cfaa44eb53d27bd4e54493ab4f:
4/4 workflows, 65/65 Bluetooth jobs passed. v19.2 targeted test job passed
15/15; complete Bluetooth workflow pending at drafting. v19.3 tests pending.
External conditions still open:
- Real independently administered key custody and signer independence.
- External immutable anchor storage, publication transport and recovery drill.
- Windows/Android physical BLE transport, pairing and interruption tests.
- Mandatory deployment/runtime enforcement of the current route.
- Independent security review, performance and bounded resource validation.
- Operational revocation, incident handling, backup/restore and key rotation.
- Explicit constitutional GO-13 authorization, exact release candidate and
  independent final CI evidence.
No condition is satisfied merely by a passing reference-model test.
GO-13 DRAFT/HOLD/DENY. No merge, installation or deployment.
