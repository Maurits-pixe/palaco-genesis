# Constitutional Independent Conflict Evidence Custody — v11.1 DRAFT

GO-13: HOLD / DENY. No merge, deployment, winner selection or operational authority.

The new archive captures all v11.0 replay inputs, including the conflict ledger,
prior custody vaults, both branch ledgers and every referenced vault. Portable
logical names replace filesystem paths; all original signed claims and bytes remain.
The verifier reconstructs them in a temporary directory, invokes full v11.0
historical replay, and checks declared custodian identities, keys and organizations
against every historical branch role. A complete independently pinned Ed25519
custody quorum signs the archive digest, manifest, exact ledger head/count,
cumulative conflict flag and challenge. Two byte-identical copies in distinct
directories and distinct inodes are required for an affirmative custody audit.
The archive is limited to 512 files, 8 MiB each, 32 MiB source bytes and a 66 MiB
canonical envelope. SQLite sidecars, source aliases and noncanonical bytes deny.

The original source files need not survive a successful archive audit. The
independent expected archive digest, expected head/count, roster pin, challenge
and signatures must survive. No external publication, physical separation,
global freshness or operational quarantine enforcement is claimed. This is a
POSIX local prototype (exclusive files, fsync of file and parent directory).
Two separate archive writes are not a cross-device atomic transaction: a failure
may leave one or two unconfirmed files; no automatic overwrite or success receipt.
The caller must independently verify both copies and preserve the signed claim.
The capture checks each file for stable identity and bytes, and then verifies
the entire reconstructed history; it does not prove a simultaneous filesystem
snapshot or guard against a privileged administrator replacing all trust anchors.
