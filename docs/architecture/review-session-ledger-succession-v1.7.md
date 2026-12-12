# PALACO INDUSTRIE — Review Session Ledger Succession v1.7

Status: DRAFT / GO-13 HOLD / authorization DENY.

## Scope

`tools/review_session_ledger_succession.py` implements
`verify_review_session_ledger_succession(previous_db, previous_head,
previous_count, proposed_db, proposed_head, proposed_count)`.

The verifier opens **two distinct existing SQLite files in read-only mode**,
with a consistent read transaction per file. It checks SQLite integrity,
the exact expected register columns, strict ordered sequence numbers, unique
session IDs, SHA-256 event links and the terminal head/count of **both**
snapshots against **separately authenticated** external values. It requires
the entire earlier row sequence to remain identical and the proposed sequence
to be strictly longer. It rejects missing files, identical file paths,
rewritten prefixes, invalid pins, corrupted chains and non-advancing history.
It never creates either database or writes to a session register.

## Security and operating limits

The two external head/count pairs must be authenticated and retained in
rollback-resistant custody **independently of these databases**. Recomputing
them from the submitted snapshots is not a trusted check. The module
compares local snapshots; it does not authenticate external pin origin,
create witnesses, sign evidence, select a canonical branch, prevent forks
across different hosts, prove a global single-use property or guarantee
that the two filesystem snapshots were acquired simultaneously.
Path and file acquisition trust remains the caller's responsibility.

Results are consistency evidence for independent review only.
No authority, receipt issuance, physical custody, automatic recovery,
merge, deployment, release or public exposure is permitted.

## Validation

`python3 -m unittest discover -s tests -p test_review_session_ledger_succession.py -v`

Five regression methods cover legitimate append-only extension, fully
rehashed historical rewrite, unchanged/shorter ledgers, invalid external
pins, and same-file/missing-file/corrupt-chain denial. CI is authoritative
only once its results have completed successfully; never infer PASS from
the presence of commits alone.
