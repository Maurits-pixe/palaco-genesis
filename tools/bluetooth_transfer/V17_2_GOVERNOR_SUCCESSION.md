# Bluetooth v17.2 — governor succession and mixed history

A read-only bridge to one independently pinned v17.1 SQLite snapshot.
The bridge digest binds registry identity, checkpoint digest, generation
and head. Mixed extension events are sequential and independently pinned
by exact final digest and generation. Rotations require signatures from
the union of the old and new two-key quorums; a retained member signs
once. Removed governors and base checkpoint witnesses cannot be admitted.
Endpoint events after rotation require the then-current quorum, preserving
retired TLS pins and unique nonces from the entire base and extension.
The caller independently retains the base checkpoint and extension head.
The existing v17.1 writer is unchanged; freeze of old writers, durable
mixed extension storage, witness rotation and independent checkpoint
publication are not implemented. No live endpoint or authority activation.
GO-13 DRAFT/HOLD/DENY.
