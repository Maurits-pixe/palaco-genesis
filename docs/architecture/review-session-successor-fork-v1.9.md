# PALACO INDUSTRIE — Session Successor Fork Inspection v1.9

**Gate:** DRAFT / GO-13 HOLD / authorization DENY.

`tools/review_session_fork_inspection.py` compares **two separately pinned
proposed successors** against the **same externally authenticated predecessor**.
Each transition must pass the complete v1.8 canonical evidence digest check
and the v1.7 full local SQLite hash-chain/prefix consistency checks.

- Two valid extensions with **different head/count checkpoints** are
  **conflicting successors** and remain quarantined. No fork winner selected.
- Two matching valid head/count pairs are **duplicate claims**, not two
  independent witnesses or proof that no other branch exists.
- Any invalid predecessor, evidence pin, altered history, nonexistent file,
  or overlapping snapshot path is denied.
- All successful inspection results still preserve HOLD and deny authorization.

External head/count pairs and evidence hashes MUST be independently
authenticated and retained in rollback-resistant custody. The verifier
does not authenticate origins, guarantee independent host custody, prevent
TOCTOU changes across the three sequential read transactions, prove
globally complete fork discovery or provide consensus/finality.

Tests: `python3 -m unittest discover -s tests -p test_review_session_fork_inspection.py -v`.
The dedicated GitHub Actions workflow runs v1.7, v1.8 and v1.9 tests.
No automatic recovery, custody transfer, trust promotion, merge, or release.
