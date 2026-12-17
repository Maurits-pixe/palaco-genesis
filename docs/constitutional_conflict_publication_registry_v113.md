# Constitutional Monotonic Conflict Archive Publication Registry — v11.3 DRAFT

GO-13 HOLD/DENY. No merge, release, operational authority or winner selection.

The registry binds an independently pinned v11.0 origin and a fixed registry
witness roster. Each new event requires complete v11.2 intent/receipt validation,
both exact copies, v11.1 historical replay and a separate unanimous Ed25519
registry attestation. The verifier extracts the exact v11.0 event digests from
the verified archive. Each publication must strictly extend the entire previous
historical prefix. Same-history republication, divergent history, decreasing count,
reused challenges and loss of cumulative conflict state are rejected.
The register chains canonical signed events with SHA-256 and compares externally
retained head/count. SQLite BEGIN IMMEDIATE and FULL synchronous commits,
exact schema checks and INSERT/REPLACE/UPDATE/DELETE fences protect local writes.
At most eight publications, each metadata envelope at most 64 KiB.

Detached comparison of two independently verified and signed candidate successors
from the same current register state reports FORK, IDENTICAL_HISTORY or PREFIX.
Different publication claims alone do not prove a historical fork. This comparison
does not persist incident evidence or choose a winner. Each historical audit needs
the corresponding complete publication journals, archives, external pins and
rosters. No independent remote service, actual freshness, physical storage
independence, global rollback prevention or runtime quarantine enforcement is
claimed. The source archives and journals must remain protected from external
writers. A restored register plus restored external anchors can evade rollback
checks. The independent evidence pin does not itself constitute external publication.
All results remain HOLD. No real power loss validation is provided.
