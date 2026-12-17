# Bluetooth v18.6 — reference progress publication

A separate SQLite publication journal retains each exact signed v18.5
delta with a two-publisher receipt linked to the preceding receipt.
Independent receipt and local registry/progress pins are required.
Publish replays the full committed local state and published prefix,
and commits only the next unpublished delta. An interrupted local
commit can therefore be reconciled and subsequently published in order.
A lost receipt can be read back only for a supplied prior receipt pin
and independently expected delta digest, with exactly one successor.
Recovery does not advance external trust or recreate local ciphertext.
Reconciliation detects publication-ahead and conflicting progress chains.
Those classifications are observations, not durable quarantine records.
Publisher keys are distinct from registry governors, progress witnesses
and known historical device keys; full evidence-role separation is not
established. Separate SQLite stores are not a distributed transaction
or proof of real external custody. Publication pins require independent
retention. Older v18.5 writers remain available and can accumulate a
pending suffix. Full history replay remains expensive; no performance
improvement or physical Bluetooth/network integration is claimed.
GO-13 DRAFT/HOLD/DENY. No release or deployment.
