# Constitutional Durable Conflict Archive Publication & Recovery — v11.2 DRAFT

GO-13 HOLD/DENY. No operational authorization, deployment or release.

A single-publication SQLite journal stores the exact v11.1 archive bytes and a
sealed signed intent before writing either archive. The caller retains independent
intent, archive and historical head/count anchors. The publisher quorum is
separate from custody and all verified historical roles. It signs the intent and
completion using separate domains. Recovery replays the archived v11.0 evidence,
checks the intent and external anchors, and exclusively creates missing copies.
An existing differing or partial copy is never overwritten. Both exact copies are
rechecked and fsynced before preparing a candidate receipt. Finalization checks
the independent receipt pin and signatures and appends a singleton completion.
Read-only audit requires both copies, the external receipt pin and full replay.
An interrupted completion may be audited using the independently retained receipt.
SQL triggers reject UPDATE, DELETE and duplicate INSERT/REPLACE.

This is a local POSIX prototype with one publication per journal, bounded by the
v11.1 archive limits and 64 KiB metadata. The journal stores a third copy for
recovery. Distinct directories are not proof of distinct physical custodians.
Filesystem writes and SQLite commits are not a cross-device transaction. A
partial file must be handled by an authorized operator; the module never removes
or replaces it. Existing copies must remain protected from concurrent external
writers. No live external publication, trusted time, cross-publication monotonic
generation chain, global rollback protection or real power-loss test is provided.
The signed receipt attests the exact publication intent; it does not prove a remote
service received it. Restoring journal and all independent anchors together may
evade rollback detection. All successful results remain HOLD.
