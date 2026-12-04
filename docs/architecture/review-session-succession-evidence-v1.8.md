# PALACO INDUSTRIE — Independently Pinned Session Succession Evidence v1.8

Status: DRAFT · GO-13 HOLD · authorization DENY.

## Contract

`tools/review_session_succession_evidence.py` adds independent,
read-only evidence review on top of the v1.7 two-database
append-only succession verifier.

`verify_pinned_review_session_succession_evidence` requires:
- two separately authenticated SHA-256 head and record-count pairs;
- an exact canonical UTF-8 JSON evidence document (max 4096 bytes);
- an independently authenticated SHA-256 evidence commitment.

A domain-separated SHA-256 commitment binds the evidence to the exact
old/new heads, old/new record counts and the strictly positive increment.
The raw JSON must be byte-for-byte identical to canonical encoding and
must contain only the six named schema fields. Reordered or duplicate
keys, extra authority fields, alternate scalar types, encoding changes,
an untrusted/missing pin or an altered transition fail closed.
Even with valid evidence, both local ledgers must pass v1.7's
full-history checks and strict prefix extension.

The `local_succession_evidence_commitment` helper is a **local,
untrusted digest calculation**, not a pin issuance service. Its
output MUST NOT be independently considered authenticated when computed
from the received evidence or the same untrusted databases.

## Trust boundaries

No trusted timestamp, witness signature, source authentication,
anti-rollback storage, canonical-fork selection, multi-host conflict
resolution, session uniqueness across hosts, physical custody,
recovery, merge or deployment. The owner must provide independently
authenticated rollback-resistant evidence pins and both snapshot pins.

The verifier never mutates SQLite, creates external anchors or authorizes
review. Successful outputs remain pending-review and HOLD / DENY.

## Regressions

`python3 -m unittest discover -s tests -p test_review_session_succession_evidence.py -v`

Six test methods cover valid pinned review, missing/wrong pin, forged
transition under a locally recalculated evidence hash, noncanonical
and duplicate-key evidence, invalid byte limits/UTF-8, and corrupted
underlying SQLite history. A successful CI workflow is not by itself
proof that this particular test file was executed.
