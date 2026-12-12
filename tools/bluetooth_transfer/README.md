## PALACO Bluetooth v16.3 — independently replayed received attestation register comparison (DRAFT / HOLD)

`witness_publication_archive_receipt_attestation_history_compare_v163.py` compares **two complete, independently anchored v16.2 portable attestation-register histories**. Each source must provide its separately retained original ZIP and SQLite SHA-256 values, historical external head/count, original signed v16.0 attestation sources, trusted v16.1 archivists and two independent v16.2 recipient-signature keys. Both entire original v16.2 packages are independently reverified **before** any conclusion, including all v16.1 records and nested original v16.0 → v15.8 → v15.7 historical evidence. The verifier then compares **the exact ordered signed SQLite records**, including their canonical binary event payloads, and distinguishes `MATCHING_VERIFIED_ATTESTATION_REGISTERS`, `VERIFIED_ATTESTATION_REGISTER_PREFIX_EXTENSION` and `CONFLICTING_VERIFIED_ATTESTATION_REGISTER_SUCCESSORS`. Two different legitimate signed handoff receipts over the same original SQLite history do not create a fork. A genuine pair of different signed first events after the separately pinned empty ZERO genesis is treated as a verified *local* conflicting successor. The regression module `test_witness_publication_archive_receipt_attestation_history_compare_v163.py` adds 12 tests including matching, prefix and signed fork cases and negative external source-anchor checks.

**Trust boundary:** This is a read-only forensic historical comparison, not global publication consensus, proof of malicious activity, confirmation of physical receipt, automatic fork resolution, credential revocation, release or authority to advance a trust root. Original archive/database SHA-256 and historical head/count must have been externally retained by a separate trusted authority; hashes recomputed from received content are not independent trust anchors. Original active SQLite registers are never overwritten or installed. **GO-13 DRAFT / HOLD / DENY.** No merge or deployment.

## PALACO Bluetooth v16.2 — portable dual-recipient signed attestation history (DRAFT / HOLD)

`witness_publication_archive_receipt_attestation_history_handoff_v162.py` exports the **exact original v16.1 signed proof-ledger attestation register** as a deterministic, bounded ZIP containing the canonical manifest, original SQLite database bytes and **two independent Ed25519 recipient signatures** over that same manifest digest. The manifest binds an independently retained external v16.1 historical head/count, original SQLite SHA-256, exact recipient IDs, nonce and HOLD/DENY. Export refuses uncertain SQLite `-journal`, `-wal`, or `-shm` sidecars before opening the source, replays **all** historical original v16.0 signed attestations and their complete independently anchored v15.8/v15.7/v15.6 nested source evidence via the v16.1 verifier, and checks that original SQLite bytes remain unchanged.

`verify_handoff` requires **externally retained independent SHA-256 pins** of the whole ZIP and the original SQLite database, exact independently retained head/count, complete original v16.0 attestation source records, separate trusted v16.1 register archivists, and two original trusted transfer recipients. It validates canonical bounded ZIP contents with an exact membership whitelist and both original recipient signatures, reconstructs the SQLite snapshot only in a temporary directory, then replays the *entire* received historical attestation register and all original signed source evidence. It rejects forged receipts, missing/added or changed files, changed high-water anchors, untrusted public keys and missing original proof histories. Regression suite: `test_witness_publication_archive_receipt_attestation_history_handoff_v162.py` (20 methods, including genuine signed roundtrip, hot journal rejection, independent pin mismatch and original evidence replacement).

**Trust boundary:** Offline signed receipts are evidence of signatures, not proof of actual transfer/delivery, remote publication or independent custody. SHA-256 values recomputed from received content are not independently retained trust anchors. This is a forensic export candidate, not distributed consensus, branch adjudication, approval, key revocation, release or authority to merge. **GO-13 DRAFT / HOLD / DENY.** No deployment or merge.

## PALACO Bluetooth v16.1 — signed proof-ledger attestation registry (DRAFT / HOLD)

**Nonce-domain isolation (v15.7/v16.1 hardening):** The original v15.6/v16.0 signed proof has its own nonce, independently verified as part of the original signature. Each later SQLite ledger event has a separately chosen nonce. They must **not** be required to match; their distinct signatures, SHA-256 proof binding and independent ledger anti-replay uniqueness preserve their domains. A regression explicitly verifies this difference. This fixes a false-denial path found before final Bluetooth CI completion.


`witness_publication_archive_receipt_proof_ledger_attestation_registry_v161.py` introduces a dedicated local SQLite append-only register for original **v16.0 independently pinned, dual-auditor signed proof-ledger comparison attestations**. Every record must be reproducible from the complete original v16.0 attestation with its separately retained independent SHA-256 pin, **both complete original v15.8 portable proof-ledger archives**, external ZIP/SQLite SHA-256 pins, exact historic heads/counts and independent auditor keys. Creation, append and inspection rerun the original v16.0 verifier, which independently replays **both v15.8 → v15.7 → v15.6 and all nested signed evidence**. Two *additional*, separately trusted Ed25519 registry archivists sign the original comparison-attestation digest, canonical unordered pair of original archive hashes, shared history classification, exact sequence, independent prior event digest, nonce, and permanent **HOLD / DENY**.

`append` starts SQLite `BEGIN IMMEDIATE`, replays every existing signed record against the separately retained external prior **head/count** and the full independent original evidence for each, and atomically adds one new record. Unique constraints on proof SHA-256, canonical unordered archive pair, nonce and row digest prevent identical comparison replays, reversed source pairs and local racing writes. `inspect` rejects omitted/modified historical events, invalid signatures, changed original sources, rolled-back independent heads, forged indexes and missing source evidence. Regression suite: `test_witness_publication_archive_receipt_proof_ledger_attestation_registry_v161.py` (18 methods including genuine signed conflicting histories, concurrency, missing originals, forged signatures and stale anchors).

**Trust boundary:** This is a local forensic archive, not globally immutable consensus, independently witnessed publication, proof of actual remote delivery or automatic conflict adjudication. Self-calculated original hashes never substitute for independently retained external head/count and SHA-256 pins. No release, merge, production rollout, credential revocation or trust-root activation. **GO-13 DRAFT / HOLD / DENY.**

## PALACO Bluetooth v16.0 — dual-auditor signed proof-ledger comparison attestation (DRAFT / HOLD)

`witness_publication_archive_receipt_comparison_proof_ledger_attestation_v160.py` creates a **canonical Ed25519 attestation by two independently trusted auditors** over the exact read-only comparison of **two received v15.8 portable proof-ledger archives**. Both original v15.8 archives are independently reverified in full through v15.9, v15.7 and the nested signed history, including original ZIP and SQLite SHA-256 pins, original high-water heads/counts and recipient signatures, **before** an attestation can be signed. The signed statement binds both *ordered* original ZIP hashes, database digests, independently pinned historical head/count, common predecessor digest and shared event count, verified classification (**matching**, **verified prefix extension**, or **conflicting verified signed successors**), nonce, both auditor identities and permanent HOLD/DENY. A verifier must provide a **separately independently retained SHA-256 pin of the entire comparison attestation**, both original complete source archives, original nested evidence and trusted auditor public keys. Verification reruns both original entire history proofs and independently validates the two signatures; a difference in handoff receipts alone is not a historical fork.

`test_witness_publication_archive_receipt_comparison_proof_ledger_attestation_v160.py` defines 20 regressions, including valid cryptographically signed opposing first events, valid matching and prefix extension, source-order binding, wrong original ZIP/SQLite/high-water pins, altered shared predecessor, forged or missing auditor signatures, noncanonical signed statements and wrong nonce.

**Trust boundary:** This is a cryptographically replayable forensic claim, not external global consensus, physical delivery, proof of malicious activity or authority to choose a fork, revoke a key, merge, deploy or publish. Externally retained trust anchors may never be substituted by self-calculated SHA-256 values from the same untrusted received source. **GO-13 DRAFT / HOLD / DENY.** No release or merge.

## PALACO Bluetooth v15.9 — independently replayed comparison of two received proof ledgers (DRAFT / HOLD)

`witness_publication_archive_receipt_comparison_proof_ledger_compare_v159.py` compares **two independently sourced v15.8 portable comparison-proof ledger handoffs**. Each input must provide the separately retained original ZIP and SQLite SHA-256 pins, exact externally retained v15.7 head/count, original v15.6 signed comparison-history proofs, their independently trusted archivists and the two independently signed v15.8 recipient acknowledgements. **Both complete v15.8 received archives are reverified independently** through their full v15.7 → v15.6 → v15.4 → v15.3 and nested signed source histories before comparison. The authenticated SQLite source member is materialized in a disposable temporary read-only SQLite connection. The comparator compares **exact ordered signed event records including canonical binary payloads**, not merely asserted head values, and classifies `MATCHING_VERIFIED_COMPARISON_PROOF_LEDGERS`, `VERIFIED_COMPARISON_PROOF_LEDGER_PREFIX_EXTENSION`, or `CONFLICTING_VERIFIED_COMPARISON_PROOF_LEDGER_SUCCESSORS` after the same cryptographically verified record prefix. Divergent valid first events share the explicitly pinned empty `ZERO` genesis. Different legitimate signed ZIP receipts over the same original proof ledger do **not** create a fork. The regression file `test_witness_publication_archive_receipt_comparison_proof_ledger_compare_v159.py` includes independently signed genuinely conflicting first events, valid prefix/matching cases and negative source-pin/custodian tests.

**Trust boundary:** This is a read-only comparison of independently provided forensic evidence. It does not show real physical delivery, external publication, malicious activity, globally authoritative conflict resolution, or permission to advance any trust root. Independently retained high-water anchors cannot be replaced with digests calculated from received untrusted files. Neither original active SQLite register is overwritten or installed. **GO-13 DRAFT / HOLD / DENY.** No merge or deployment.

## PALACO Bluetooth v15.8 — dual-recipient portable comparison-proof ledger history (DRAFT / HOLD)

`witness_publication_archive_receipt_comparison_proof_handoff_v158.py` exports the **exact original v15.7 SQLite comparison-proof register** as a bounded deterministic uncompressed ZIP with canonical manifest and **two independently signed Ed25519 recipient acknowledgements**. The manifest binds independently retained v15.7 high-water head/count, original database SHA-256, two recipient identities, unique transfer nonce and unconditional HOLD/DENY. Before export the module rejects unsettled SQLite journal, WAL and SHM sidecars, fully replays every original v15.6 dual-auditor comparison-history proof and their separately pinned v15.4 → v15.3 → v15.2 → v15.0 and nested historical incident evidence, and ensures the SQLite file is unchanged during its inspection.

`verify_handoff` requires **externally retained independent SHA-256 pins** of the complete received ZIP and original SQLite database, exact independently retained head/count, all original v15.6 comparison-proof source evidence, the original v15.7 ledger archivist keys and both independently trusted recipient keys. It enforces an exact member whitelist and bounded uncompressed ZIP sizes, verifies the canonical manifest and both original recipient signatures, then replays the *entire* received SQLite archive through v15.7 against original independent historical evidence in an isolated temporary directory. Missing or modified members, forged recipient receipts, wrong external anchors and absent original source histories fail closed; an active register is never overwritten or installed. Regression suite: `test_witness_publication_archive_receipt_comparison_proof_handoff_v158.py` (20 methods, including signed roundtrip, journal denial, wrong external anchors and tampered original sources).

**Trust boundary:** Offline Ed25519 acknowledgement signatures do **not** prove actual physical delivery or remote custody, and independently retained pins cannot be replaced with digests calculated from received untrusted payloads. This is a forensic export candidate, not immutable global consensus, automatic conflict resolution, trust activation, key revocation, release or authority to merge. **GO-13 DRAFT / HOLD / DENY.** No deployment or merge.

## PALACO Bluetooth v15.7 — independently replayed comparison-history proof ledger (DRAFT / HOLD)

`witness_publication_archive_receipt_comparison_history_proof_ledger_v157.py` introduces a dedicated local SQLite append-only register for the **v15.6 dual-auditor signed, independently pinned comparison-history proofs**. Each record requires the original v15.6 signed proof, its separately retained original SHA-256 pin, **both original v15.4 portable comparison-register archives**, their independent ZIP/SQLite SHA-256 pins, exact historical high-water head/count and the original v15.6 auditors. Before creation, append or inspection, the v15.6 verifier replays **both entire v15.4 histories and all nested v15.3 → v15.2 → v15.0 → v14.9 evidence**, checking their original signatures and independently supplied historical source pins. Two *additional* separately trusted Ed25519 registry archivists sign a canonical record binding the original comparison proof SHA-256, canonical unordered pair of original received ZIP hashes, historical heads and shared-prefix classification, previous register digest, sequence, nonce, and permanent **HOLD / DENY**.

`append` uses SQLite `BEGIN IMMEDIATE` for serialized local writes and independently replays **every earlier comparison proof** against external prior head/count and all separate original source evidence before writing exactly one new signed event. SQL uniqueness rejects reused original proofs, reordered archive pairs, nonces, digests or racing commits. `inspect` checks the complete original evidence, signed archive sequence and external high-water digest/count; a locally computed or SQLite-stored pin never substitutes for an independently retained external anchor. The regressions in `test_witness_publication_archive_receipt_comparison_history_proof_ledger_v157.py` include signed positive history, tampered original pins, forged archivists, truncation, duplicate proof, and competing SQLite writers.

**Trust boundary:** This is local forensic history only, not a remotely witnessed publication, distributed consensus, physical custody or permission to authorize release, merge, revoke trust roots or resolve historical conflicts. All original evidence and external pins must remain independently retained. **GO-13 DRAFT / HOLD / DENY**, no merge or deployment.

## PALACO Bluetooth v15.6 — independently pinned dual-auditor comparison-history proof (DRAFT / HOLD)

`witness_publication_archive_receipt_comparison_history_proof_v156.py` creates a **canonical dual-Ed25519-auditor signed comparison proof** for two independently sourced v15.4 portable comparison-register handoffs. Issuance **first independently replays BOTH complete original v15.4 received archives through the v15.5 verifier**, including the exact signed v15.3 register rows, both original recipient acknowledgements, original v15.2 → v15.0 → v14.9 and nested checkpoint incident evidence, and separately retained ZIP/database SHA-256 and historical head/count pins. The signed proof binds each ordered original ZIP digest, source SQLite SHA-256, independently pinned historical head/count, common-prefix head/count, exactly validated classification (matching, strict prefix extension or signed conflicting successors), unique nonce and permanent HOLD/DENY. Exactly two different independently trusted comparison auditors sign the identical canonical statement. Verification requires **a separately retained independent SHA-256 pin for the complete signed proof**, two trusted auditor public keys and all original source evidence; it repeats the full v15.5 replay before checking the two Ed25519 signatures. Regression suite: `test_witness_publication_archive_receipt_comparison_history_proof_v156.py` (20 tests including genuine signed fork, matching/prefix classifications, forged or missing auditors, changed original database pins and noncanonical proof records).

**Trust boundary:** This is a read-only signed forensic claim about independently supplied complete histories, not proof of actual remote delivery, global publication, malicious activity or authority to choose between conflicting views, revoke a key or release software. Independently retained SHA-256 pins and historic high-water values must come from an external approved trust domain, not merely be recomputed from received content. **GO-13 DRAFT / HOLD / DENY.** No merge or deployment.

## PALACO Bluetooth v15.5 — two independently replayed received comparison histories (DRAFT / HOLD)

`witness_publication_archive_receipt_comparison_history_compare_v155.py` requires **two distinct independently supplied complete v15.4 portable comparison-register handoffs**, separately externally anchored original ZIP SHA-256, source SQLite SHA-256 and exact historical ledger high-water head/count for each, plus both original Ed25519 receipt keys, full v15.3 comparison archives, and the original v15.2 → v15.0 → v14.9 and nested checkpoint incident evidence. **Both complete v15.4 archives are independently reverified** before any historical conclusion. Each authenticated original SQLite database is copied into a temporary read-only SQLite instance; the comparator then reads the exact ordered signed register rows, including canonical payload bytes, to distinguish **MATCHING_VERIFIED_COMPARISON_HISTORIES**, **VERIFIED_COMPARISON_HISTORY_PREFIX_EXTENSION**, and **CONFLICTING_VERIFIED_COMPARISON_HISTORY_SUCCESSORS** after the same cryptographically verified predecessor (including divergence from the independently pinned empty ZERO genesis). Alternative legitimate v15.4 recipient handoff signatures over the same original history are **not a fork**. Missing independent ZIP/database/head pins, incomplete nested original evidence, invalid signatures and replaced/rolled-back histories fail closed. Regression suite: `test_witness_publication_archive_receipt_comparison_history_compare_v155.py`, including a genuine pair of different signed first events.

**Trust boundary:** This is a read-only comparison of independently provided and cryptographically verified forensic evidence, not proof of global publication, malicious action, physical delivery, external consensus or any permission to pick a winning branch or activate a trust root. A locally recomputed digest never replaces an independently published high-water anchor. No original SQLite register is overwritten. **GO-13 DRAFT / HOLD / DENY.** No merge or deployment.

## PALACO Bluetooth v15.4 — portable, dual-recipient signed comparison history (DRAFT / HOLD)

`witness_publication_archive_receipt_comparison_history_handoff_v154.py` exports the **exact original v15.3 SQLite comparison attestation ledger** in a deterministic bounded ZIP with a canonical manifest and **two independently signed Ed25519 recipient acknowledgements**. The manifest binds the independently retained historical v15.3 head/count, database SHA-256, exact recipient identities and transfer nonce, always with HOLD/DENY. Before export, the module refuses SQLite `-journal`, `-wal` or `-shm` sidecars, independently replays **all** historical v15.3 comparisons and their original v15.2 → v15.0 → v14.9 and nested checkpoint incident evidence, and ensures the SQLite snapshot bytes did not change during inspection. No missing or unverified history can be silently omitted.

`verify_handoff` requires **externally retained independent SHA-256 pins** for the *entire ZIP* and *original SQLite database*, exact externally retained head/count, complete original v15.2 comparison sources, both original archive recipient trust registers and separate trusted comparison ledger archivists. The verifier checks the ZIP's exact member whitelist and bounded uncompressed sizes, canonical manifest and **both original recipient signatures**, writes the received SQLite database exclusively into a temporary directory, and replays its complete history through v15.3 against the independent source evidence. Unexpected/changed members, missing receipt signatures, wrong external anchors or source material fail closed; an active register is never installed or overwritten. The full regression file is `test_witness_publication_archive_receipt_comparison_history_handoff_v154.py`.

**Trust boundary:** Offline signed receipts are evidence of signatures, not proof of actual remote delivery or custody. SHA-256 values computed from the same untrusted ZIP on receipt are not independently published external anchors. A successful forensic replay cannot advance a trust root, authorize incident resolution, release or production deployment. **GO-13 DRAFT / HOLD / DENY.** No merge or deployment.

## PALACO Bluetooth v15.3 — independently replayed signed comparison attestation history (DRAFT / HOLD)

`witness_publication_archive_receipt_checkpoint_fork_comparison_ledger_v153.py` introduces a dedicated local SQLite append-only register for original **v15.2 dual-comparison-auditor signed incident register comparison proofs**. Every registration independently replays BOTH original v15.0 portable incident registers, their original two recipient signatures, their v14.9 → v14.8 → v14.6 nested signed sources and separately retained ZIP/database SHA-256 pins through the original v15.2 verifier. Exactly two independently trusted **ledger archivists** additionally sign the original comparison proof digest, exact historical classification, both terminal heads, common-prefix head/count, canonical **unordered pair of original received ZIP hashes**, unique registration nonce, monotonic sequence, prior archive head and unconditional HOLD/DENY. The unordered pair prevents re-registering the same comparison simply by reversing the two archive inputs; the original comparison remains order-sensitive and retains both original source roots.

`append` starts SQLite `BEGIN IMMEDIATE`, verifies **all** existing historical comparison attestations against separately supplied complete originals and an **independently retained prior head/count**, then atomically writes exactly one canonical signed archive record. SQL uniqueness rejects reused original comparison proofs, received archive pairs, nonces, event digests and racing sequence updates. `inspect` replays each original v15.2 comparison attestation, cryptographic ledger signatures and exact indexed prior links, and rejects truncated, changed, repeated or rolled-back local histories against external high-water head/count. Regression suite: `test_witness_publication_archive_receipt_checkpoint_fork_comparison_ledger_v153.py` (18 methods including a positive genuine independently replayed signed fork comparison, simultaneous writers and anti-rollback).

**Trust boundary:** This is a local reference archive, not globally immutable consensus, external publication or remote custody. The complete original v15.2 comparison proof, original v15.0 archives, historical nested source material, independently retained external SHA-256/high-water pins and independently trusted keys remain **mandatory** for later validation. A local SQLite commit never automatically advances any independent high-water anchor. No automatic decision about fork culpability, key revocation, release or production deployment. **GO-13 DRAFT / HOLD / DENY**, no merge.

## PALACO Bluetooth v15.2 — dual-auditor signed incident register comparison attestation (DRAFT / HOLD)

`witness_publication_archive_receipt_checkpoint_fork_comparison_proof_v152.py` requires **two independently sourced, SHA-256-pinned original v15.0 portable incident registers**, each including exact separately pinned source SQLite database, historical ledger head/count, original incident histories, external trust anchors and two trusted Ed25519 recipient public keys. Issuance **first independently replays BOTH original archives** through the v15.1 comparator and the complete v14.9 → v14.8 → v14.6 history chain, then binds the original ZIP and SQLite SHA-256 digests, exact terminal head/count per register, shared prefix head/count, exact validated classification (matching, prefix extension or conflicting verified successors) and independently supplied nonce in a canonical record. Exactly **two distinct independently trusted comparison auditors** sign the same record using Ed25519. The verifier requires **an independently retained SHA-256 pin for the entire signed comparison proof**, the two auditor public keys and all original evidence, then repeats the complete historical replay and verifies both original signatures. Different valid offline receipt manifests over identical underlying incident histories remain `MATCHING_VERIFIED_INCIDENT_REGISTERS`; a real signed divergent successor is reported as a historical conflict. Regressions: `test_witness_publication_archive_receipt_checkpoint_fork_comparison_proof_v152.py` (18 methods covering genuine signed conflicts, matching and prefix classifications, tampered original pins, forged/missing auditors and noncanonical evidence).

**Trust boundary:** Locally computed hashes and signatures cannot establish that an independently retained pin was actually published, that an archive was physically delivered or that a conflict is globally authoritative or malicious. A comparison is an independently replayable forensic claim, never an authorization, registry replacement, automatic key revocation, release or production deployment. **GO-13 DRAFT / HOLD / DENY.** No merge or deployment.

## PALACO Bluetooth v15.1 — two independently replayed received incident registers (DRAFT / HOLD)

`witness_publication_archive_receipt_checkpoint_fork_handoff_compare_v151.py` compares **two independently received v15.0 portable incident-register handoffs**. Each input must supply a separately retained **full ZIP SHA-256 pin, SQLite database SHA-256 pin, exact historic head/count**, all originally pinned v14.9 → v14.8 → v14.6 signed incident histories and the two trusted v15.0 recipient keys. **Both complete v15.0 handoffs are reverified independently** (both recipient signatures, canonical manifest, full v14.9 signed incident register and nested fork evidence) before comparison. The verifier then extracts only the previously authenticated SQLite member into a disposable temporary read-only SQLite copy and compares **exact ordered signed event records**, including their binary canonical payloads and index fields, rather than accepting a manifest's claim of continuity.

The read-only classification distinguishes `MATCHING_VERIFIED_INCIDENT_REGISTERS`, `VERIFIED_INCIDENT_REGISTER_PREFIX_EXTENSION`, and `CONFLICTING_VERIFIED_INCIDENT_REGISTER_SUCCESSORS` after the same cryptographically verified record prefix. Different valid offline handoff receipts over the same original history are **not** a fork. The first different event, including divergent valid first events after the empty `ZERO` genesis, produces a local **conflicting verified history** finding. A verified conflict does **not** prove global equivocation, malicious action, external publication or real delivery. Missing independent pins, incorrect original receipts, truncated histories, altered original SQLite files or absent nested source evidence fail closed. Tests: `test_witness_publication_archive_receipt_checkpoint_fork_handoff_compare_v151.py`, including a real two-valid-branch positive case.

**Trust boundary:** Every independent pin must have been externally retained by a separately trusted party; calling `digest` on untrusted archive bytes at verification time does not create independent trust. The comparator does not install received archives, write active database state, publish any incident, authorize key revocation or resolve forks. **GO-13 DRAFT / HOLD / DENY.** No merge or deployment.

## PALACO Bluetooth v15.0 — dual-acknowledged portable checkpoint-fork incident archive (DRAFT / HOLD)

`witness_publication_archive_receipt_checkpoint_fork_handoff_v150.py` exports the **complete v14.9 independently replayed fork-incident register** into a deterministic, uncompressed bounded ZIP containing the **exact original SQLite database bytes**, canonical manifest and **two independently signed Ed25519 recipient acknowledgements**. The manifest binds the independent registry high-water head/count, original database SHA-256, a unique transfer nonce, both trusted recipient identities and unconditional HOLD/DENY. Export replays every original v14.8 signed fork incident and **both original signed v14.6 checkpoint histories**, including externally anchored v14.5-v14.1 source evidence, before constructing the signed transfer candidate. Before any SQLite access it rejects suspicious journal/WAL/SHM sidecars, and it checks that the original SQLite file bytes remain unchanged during export.

`verify_handoff` requires **externally retained, separately sourced SHA-256 pins** of the whole ZIP and the original SQLite database, **independently retained registry head/count**, complete original signed incident-source histories and separately trusted registry archivist and recipient keys. It checks the ZIP's exact whitelist of files, canonical manifest and **both independent recipient signatures**, replays the received SQLite database in a **temporary directory** against the entire original independently pinned v14.9 incident history, and refuses modified or missing evidence, changed high-water values, extra archive members, wrong keys or signatures. The original source register is never overwritten, imported into active service, or granted authority. Regressions: `test_witness_publication_archive_receipt_checkpoint_fork_handoff_v150.py`.

**Important limitation:** An offline Ed25519 acknowledgement is a signed candidate receipt, **not** proof of physical delivery, remote publication, independent human custody, cross-register consistency or a quorum of distributed services. The separately retained independent SHA-256 pins and originals are required; a digest merely calculated at export/import time does not establish trust. The archive is a forensic transfer candidate, never a release, key revocation, conflict adjudication, approval, or trust activation. **GO-13 DRAFT / HOLD / DENY.** No merge or deployment.

## PALACO Bluetooth v14.9 — signed independently replayed fork incident archive (DRAFT / HOLD)

`witness_publication_archive_receipt_checkpoint_fork_incident_ledger_v149.py` introduces a dedicated local SQLite append-only register for original independently pinned **v14.8 dual-forensic-witness signed incident proofs**. Every registration must reverify **both complete original v14.6 succession histories** (including v14.5 signed checkpoints, nested v14.4-v14.1 source evidence, externally sourced high-water and snapshot pins) and cryptographically validate both original v14.8 incident witness signatures. Exactly two independently trusted **ledger archivists** separately sign a canonical record binding the original incident digest, the normalized **unordered pair of actual conflicting successor heads**, their independently verified shared predecessor, unique nonce, sequence, prior archive head and perpetual HOLD/DENY. A pair of valid fork successors cannot be registered twice merely by swapping their order. The original signed incident SHA-256 must be retained independently outside the local register.

`append` starts SQLite `BEGIN IMMEDIATE`, replays all preceding original incidents against separately sourced history, trusted keys and **externally retained prior head/count**, then inserts one signed event atomically. Unique SQL constraints reject duplicate incident digests, conflicting successor pairs, nonces, event digests and race-induced duplicate sequences. `inspect` verifies every earlier original signed fork incident and archive signer, secondary index and previous hash link, and checks the exact **independently retained high-water digest and count**, failing closed on rollback, truncation, changed history, forged signatures or missing original evidence. Regression suite: `test_witness_publication_archive_receipt_checkpoint_fork_incident_ledger_v149.py`, including simultaneous competing writers and deliberate corruption.

**Trust boundary:** This is a local reference archive, not an immutable external ledger, publication monitor, physical receipt, consensus proof, revocation authority or release gate. It cannot safely verify independently unless complete original v14.8/v14.6 source evidence, keys and external pins are retained separately. The return value after a local commit **requires an independent external high-water anchor**. Recording a historical fork is a forensic finding, not proof of malicious intent or permission to merge, publish, activate trust or revoke keys. **GO-13 DRAFT / HOLD / DENY**, no deployment.

## PALACO Bluetooth v14.8 — dual-witness signed incident for independently verified checkpoint forks (DRAFT / HOLD)

`witness_publication_archive_receipt_checkpoint_fork_incident_v148.py` creates a **two-independent-Ed25519-forensic-witness signed incident evidence** only after **BOTH original v14.6 succession histories** are independently reverified by the v14.7 fork comparator. Each original branch must retain its independent SHA-256 succession pin, entire original v14.5 checkpoint history, nested v14.4 → v14.3 → v14.2 → v14.1 source evidence, historical SQLite snapshots and external high-water trust anchors. Issuance **fails closed** unless classification is `CONFLICTING_VERIFIED_CHECKPOINT_SUCCESSORS` with a provably identical original genesis and exact shared predecessor. Matching succession histories, differing valid witness signatures over identical source checkpoints, simple common-prefix extensions, untrusted or missing signatures and incomparable roots **cannot** produce an incident.

The canonical signed incident binds both independently pinned succession digests, exact shared predecessor head/count/database SHA-256, both conflicting original successor and checkpoint digests, both terminal heads/counts, common genesis, unique incident nonce and perpetual **HOLD / DENY**. `verify_incident` requires a separately retained **independent SHA-256 pin for the complete signed incident**, both independently trusted Ed25519 forensic witness public keys and all original source evidence; it independently replays both complete histories before accepting either signature. Regression suite: `test_witness_publication_archive_receipt_checkpoint_fork_incident_v148.py`, including a positive genuine cryptographically signed two-branch fork and negative signature/source tampering.

**Trust boundary:** A cryptographically verified fork is an observation about two independent evidence histories, not proof of malicious intent, authoritative global publication, physical delivery, external consensus or a right to revoke keys, release software, activate trust or merge code. Both independent history pins and the incident SHA-256 must be retained outside the source material by an approved independent trust domain. GO-13 **DRAFT / HOLD / DENY**. No merge or deployment.

## PALACO Bluetooth v14.7 — independently replayed two-step checkpoint lineage and conflict comparison (DRAFT / HOLD)

`witness_publication_archive_receipt_checkpoint_lineage_compare_v147.py` requires **two independently pinned original v14.6 succession proofs**, each with its complete independently sourced v14.5 checkpoint history, all original signed v14.4 handoffs, archived SQLite snapshots, original v14.3 receipts, historical high-water SHA-256 pins, and two independently trusted v14.6 witness keys. Both independent histories are **fully reverified** before comparison. When exact genesis head, count and database hash differ, the histories are **incomparable**, never silently pronounced a malicious split view. When genesis matches, an exact checkpoint-by-checkpoint comparison distinguishes: fully matching histories (including different valid witness attestations), a valid common-prefix extension, and **conflicting independently verified checkpoint successors** branching after the same cryptographically verified predecessor. Fork findings are read-only observations, not proof of malicious publication or authorization. The suite `test_witness_publication_archive_receipt_checkpoint_lineage_compare_v147.py` constructs **actual two-checkpoint successions and two different valid second successors** from the same first pinned checkpoint, then tests signed fork classification, missing original branches, tampered signed witnesses, external terminal mismatch and no source mutation.

**Trust boundary:** Independent high-water and archival SHA-256 pins must be retained in separate trust domains; a locally computed digest does not establish a trusted publication point. Both fork branches can be cryptographically valid without either being a trustworthy currently published global head. Conflict reports are for human forensic review only. **GO-13 DRAFT / HOLD / DENY**, no merge, public release, or deployment.

## PALACO Bluetooth v14.6 — independently pinned dual-witness checkpoint succession (DRAFT / HOLD)

`witness_publication_archive_receipt_recovery_handoff_succession_v146.py` compiles a bounded complete sequence of **original verified v14.5 checkpoint transfers**. It requires separately externally retained SHA-256 pins and exact previous/next head/count/database SHA-256 values for **every** checkpoint, the complete original v14.4 → v14.3 → v14.2 → v14.1 source evidence, and separate independently retained origin and terminal high-water anchors. Every step fully reruns v14.5 cryptographic verification, including both originally signed recipient receipts, entire historical v14.4 histories and exact SQLite source-snapshot pins. Each step must preserve the prior step's exact next head/count/database hash as its previous values and advance the logical registration count by exactly one. Repeated, missing, reordered or mismatched checkpoints fail closed. Two distinct independently trusted Ed25519 **succession witnesses** sign a canonical record containing the exact verified original checkpoint fingerprints, full origin/terminal anchors and HOLD/DENY. Independent verification recomputes the entire chain from original evidence, verifies both witness signatures and requires a separately retained **external SHA-256 pin for the complete signed succession proof**. Regression suite: `test_witness_publication_archive_receipt_recovery_handoff_succession_v146.py`.

**Trust boundary:** This is a read-only compilation of independently sourced complete historical signatures; it does not itself protect or distribute external high-water pins, create a remote trust root, confirm physical custody or permission to authorize deployment. A digest computed from the same untrusted payload must never be treated as an independent anchor. The current regression fixture covers one positive transfer and negative continuity/rollback cases; multi-step positive evidence remains subject to future testing. GO-13 **DRAFT / HOLD / DENY**, no merge or deployment.

## PALACO Bluetooth v14.5 — two-recipient independently pinned recovery registry checkpoint transfer (DRAFT / HOLD)

`witness_publication_archive_receipt_recovery_handoff_checkpoint_v145.py` introduces a canonical **dual-Ed25519-recipient signed** checkpoint transfer between **two distinct historical v14.4 recovery-handoff registry snapshots**. It requires separately externally retained SHA-256 pins for **both original SQLite database bytes**, the **prior and next independently pinned registry head/count**, complete independently sourced v14.3 portable recovery archives for every historical row and the original trusted v14.4 registry archivist public keys. Before issuing or verifying any checkpoint, it **fully replays BOTH v14.4 histories independently**, checks canonical event signatures, original offline recipient receipt signatures and all nested v14.2 → v14.1 source evidence, then opens both separately pinned SQLite snapshots read-only and requires the new ordered rows to preserve the **entire old registry prefix exactly**, followed by **exactly one** new correctly signed event with the pinned previous head. Unknown SQLite sidecars or changed source files fail closed. Two separately trusted handoff recipients sign the exact prior/next heads, counts, snapshot digests, newly added event digest and unique nonce. Verification additionally requires an **independently retained checkpoint SHA-256**, both recipient public keys and an exact match to the original source histories.

This stage provides **candidate offline signed checkpoint acknowledgements only**. It cannot prove remote delivery, human custody, offline consensus, an externally updated high-water pin or a distributed cross-registry CAS. It does not merge snapshots, overwrite active registers, issue authorization, roll out software or advance any trust root. Regression suite: `test_witness_publication_archive_receipt_recovery_handoff_checkpoint_v145.py`. **GO-13 DRAFT / HOLD / DENY.**

## PALACO Bluetooth v14.4 — independently replayed recovery handoff register (DRAFT / HOLD)

`witness_publication_archive_receipt_recovery_handoff_registry_v144.py` introduces a dedicated local SQLite append-only register of **complete historical v14.3 portable recovery archives**. Each canonical event binds the exact **independently pinned SHA-256 of one v14.3 ZIP**, its externally retained v14.2 historical head/count, two original Ed25519 recipient identities, a unique registration nonce, monotonic sequence and previous register receipt digest, and perpetual HOLD/DENY. Exactly two independently trusted **registry archivists** sign every event; they are **different from** the two v14.3 recipient acknowledgement signers. Registration calls the original v14.3 verifier, which rechecks every member of the portable archive, both original recipient signatures, independently retained source snapshot pins and the complete original v14.2 → v14.1 → v14.0 evidence chain. A register event cannot substitute for or self-validate the archive it references.

`append` starts SQLite `BEGIN IMMEDIATE`, verifies the **complete preceding signed registry** against the separately sourced historic ZIPs and **independently pinned previous head/count**, validates the new complete archive and two archivist signatures, then inserts exactly one event. Database uniqueness constraints reject duplicated ZIP digests, registration nonces, event digests and racing sequence updates. `inspect` verifies every original v14.3 archive and every signed v14.4 event, checks all previous hash links and indexed digests, and refuses truncated, altered, reordered or rolled-back history. Regression suite: `test_witness_publication_archive_receipt_recovery_handoff_registry_v144.py`, including two concurrent writers.

**Trust boundary:** This register only stores signed references to transferable archives. The original complete ZIP bytes, independent historical SHA-256 pins, exact historical snapshots and trusted signer keys must remain available outside the database for future independent verification. Local SQLite serializability is not remote consensus or atomic external high-water advancement. Offline acknowledgements do not establish physical arrival or independent human custody. No trust-root activation, automatic rollout, publication or merge. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v14.3 — portable, dual-recipient signed recovery history handoff (DRAFT / HOLD)

`witness_publication_archive_receipt_recovery_handoff_v143.py` exports the **complete v14.2 SQLite recovery history** and the **exact original historical comparison-ledger SQLite snapshots** as a deterministic, uncompressed bounded ZIP. Its canonical manifest binds the independent original recovery head/count, archive ledger digest, every source snapshot digest, recipient identity set, explicit nonce, and HOLD/DENY. Exactly two distinct Ed25519 recipients sign separate **candidate offline acknowledgement receipts** over the identical manifest digest. Exports must first reverify the full independently anchored v14.2 → v14.1 → v14.0 → v13.9 → v13.8 original source chain and the signed recovery history. No prior history is silently omitted.

`verify_handoff` requires an **independently retained SHA-256 of the entire ZIP**, exact independently anchored recovery head/count, separately retained **SHA-256 of every historical source snapshot**, independent original source metadata and independently trusted historical archive signers and two recipient public keys. It checks every ZIP member, rejects unexpected/duplicated members, validates manifest and both cryptographic recipient signatures, reconstructs all source SQLite snapshots under a temporary directory, and independently replays the **complete recovery register** without writing to the original archive. Altered or omitted snapshots/receipts, unexpected files, changed roots, wrong keys and duplicate recipients fail closed. Regression suite: `test_witness_publication_archive_receipt_recovery_handoff_v143.py`.

**Critical limitation:** Signing an offline acknowledgement does not prove physical arrival, remote delivery, independent human custody, or external witness consensus. No external pin is modified. A computed ZIP digest is **not** an independent anchor unless separately persisted in an approved trust domain. A successful import verifier is a read-only finding, not permission to activate trust or install a received ledger over an existing one. GO-13 **DRAFT / HOLD / DENY**, no merge or deployment.

## PALACO Bluetooth v14.2 — signed independent recovery history and rollback detection (DRAFT / HOLD)

`witness_publication_archive_receipt_recovery_history_v142.py` introduces a dedicated, local append-only SQLite recovery assessment history. Each canonical assessment binds an independently pinned **original v14.1 dual-auditor recovery ticket**, its original candidate receipt, original predecessor, the SHA-256 of the **exact historical SQLite source snapshot**, read-only recovery classification (`PREPARED_NOT_COMMITTED_NO_RETRY` or `EXACT_CANDIDATE_COMMITTED_NO_REISSUE`), its source-observed head/count, a unique history nonce, strict previous event digest and monotonically increasing sequence. Two **independently trusted Ed25519 recovery archivists** sign each assessment. Verification replays the original v14.1 independent ticket, all its signed source evidence and the exact independently pinned SQLite snapshot; a historical path without retained source bytes/pin does **not** establish trust. The append operation starts SQLite `BEGIN IMMEDIATE`, replays all preceding recovery assessments under externally supplied high-water head/count and separate immutable source snapshots, then writes exactly one signed assessment atomically. Unique constraints on ticket digest, candidate digest, nonce, event digest and sequence block double registration and competing local writers. A read-only `inspect` API independently replays **all** historic signed assessments and fails closed on rollback, source substitution, changed snapshots, missing rows, forged signatures or divergent externally pinned heads. Tests: `test_witness_publication_archive_receipt_recovery_history_v142.py`.

**Limitations:** Historical SQLite snapshot source files must be archived immutably in a separate trust domain, including independently retained SHA-256 pins; a path, local digest calculated during appending, or SQLite commit is not an external protected anchor. A recovery classification is **not** permission to retry a candidate, automatically update external trust or reissue anything; the module never repairs a hot journal or changes the historical comparison receipt ledger. Local `BEGIN IMMEDIATE` is not a distributed compare-and-swap, physical custody proof or authorization. **GO-13 HOLD / authorization DENY**, Draft only. No merge or deployment.

## PALACO Bluetooth v14.1 — signed read-only interrupted-commit assessment (DRAFT / HOLD)

`witness_publication_archive_receipt_comparison_recovery_v141.py` adds a **two-independent-auditor signed recovery ticket** binding the exact original preverified v13.9 receipt digest, independently anchored v14.0 predecessor head and count, expected next sequence, original nonce, ordered report-pair digest, and perpetual HOLD/DENY. The ticket digest itself must have been **independently retained outside the database**, and independently trusted auditor public keys must verify both Ed25519 signatures. Ticket verification rechecks both original v13.7 signer reports through the existing v13.9 signature and independent-pin chain before any classification.

`inspect_recovery` examines a **single read-only SQLite snapshot** under `PRAGMA query_only=ON`, with no new receipt issuance. It checks the complete original history and both custodians. Only two outcomes are acceptable: `PREPARED_NOT_COMMITTED_NO_RETRY` when the database still matches the exact independently pinned predecessor count/head, or `EXACT_CANDIDATE_COMMITTED_NO_REISSUE` when it contains **exactly one** new committed receipt matching the original signed candidate and its fully reverified new head. Missing rows, altered signed receipts, unexpected extra entries, divergent roots, untrusted auditors, and unsettled `-journal` / `-wal` / `-shm` SQLite sidecars fail closed and require separate forensic handling. Both successful classifications remain read-only findings, **not an instruction to retry or automatically advance an external pin**. Tests: `test_witness_publication_archive_receipt_comparison_recovery_v141.py`.

**Trust boundary:** This is snapshot inspection, not a fully atomic external high-water CAS, a remote recovery service, distributed consensus or proof of physical custodians. It intentionally does not repair hot journals, replay failed transactions, silently initialize missing databases, issue new receipts, authorize approval, merge or deploy. A snapshot can change after inspection; callers must preserve their external trust anchors and maintain separate authorization. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v14.0 — locally durable witnessed-comparison receipt ledger (DRAFT / HOLD)

`witness_publication_archive_receipt_comparison_ledger_v140.py` stores only original canonical v13.9 two-custodian signed historical-comparison receipts in a dedicated local SQLite append-only reference ledger with strict sequence, predecessor digest, receipt digest, nonce, ordered report-pair digest and original signed payload. `initialize` creates a fresh reference database without overwriting existing history. `append` starts `BEGIN IMMEDIATE`, replays the **entire** prior ledger against separately supplied historical original source descriptors, exact **independently pinned prior head and count**, both independently trusted Ed25519 custodians and all nested v13.8 → v13.7 evidence; it checks the exact new receipt for expected sequence, predecessor, nonce, source pair and both custody signatures, then atomically inserts one row. SQLite constraints reject duplicate receipt hashes, nonces, report pairs and sequence races. The caller must separately pin the new head/count in an **independent external trust domain**, because the local commit by itself has no external authority. `inspect` independently replays the entire reference SQLite state and verifies exact head/count, original receipts, all source evidence, indexes and historical hashes; deleted, forged, reordered or truncated data fail closed. No existing ledger is silently initialized or overwritten. Regression suite: `test_witness_publication_archive_receipt_comparison_ledger_v140.py`.

**Important limitation:** A local SQLite `BEGIN IMMEDIATE` transaction provides local serialized writes and crash-durable rollback boundaries under the chosen SQLite settings. It is not a distributed/remote compare-and-swap, signed remote publication, proof of two physically independent custodians, a certified append-only storage medium or a transaction atomically spanning external pinned high-water anchors. Source histories and trusted custodian keys must remain independently sourced. No merge, release, trust-root activation or production deployment. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v13.9 — witnessed signed historical comparison receipts (DRAFT / HOLD)

`witness_publication_archive_receipt_comparison_receipts_v139.py` introduces a canonical, **dual-Ed25519-custodian signed receipt** for each independently reverified v13.8 historical signer comparison. The exact ordered original report SHA-256 digests, independently replayed comparison classification and digest, exact source indices, explicit nonce, monotonic receipt sequence, previous signed receipt SHA-256 and **HOLD / DENY** are signed by two distinct, independently trusted archive custodians. A receiver must provide an **independently retained SHA-256 pin for the current receipt**, independently sourced original evidence for **both** complete v13.7 signer reports, and both custodian public keys; each verification reruns the original complete evidence chains instead of trusting self-declared result dictionaries.

`replay_receipts` verifies every earlier receipt and both of its original signed source histories, enforces sequential predecessor hashes, no repeated nonces, no duplicate ordered report pairs, and requires a separately retained **independent high-water head and count**. Missing, modified, rolled-back or reordered receipts fail closed. Comparison classifications remain read-only observations, never release approvals. Regression suite: `test_witness_publication_archive_receipt_comparison_receipts_v139.py`.

**Trust boundary:** The local replay function is not itself a durable external register, protected CAS, distributed consistency witness, proof of two remote physical custodians, or an online split-view detector. It verifies high-water evidence only when independently sourced. Receipt signing does not confer authority on the original historical report signers, and cannot activate trust, merge, publish, or deploy. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v13.8 — independently replayed historical signer comparison (DRAFT / HOLD)

`witness_publication_archive_receipt_signer_compare_v138.py` introduces a read-only comparison across **two independently verified complete v13.7 historical signer reports**. For **each side independently**, the comparator requires the exact original signed report bytes, an externally retained pinned report digest, the original v13.5 and v13.6 signed evidence and separately retained pins, the full v13.2 historical governance ZIP, independent governance roots, original source graph and all v13.6 → v13.5 → v13.4 → v13.2 → v13.1 → v13.0 replay inputs. Raw unverified report dictionaries, forged report signatures, missing historical signers, stale pins or missing source metadata are rejected **before** comparison. It classifies matching byte-identical verified reports, **matching original signatures with different valid governance attestation signatures**, genuinely divergent but fully verified signer views, and incomparable distinct externally pinned history roots. A changed report digest by itself is **not** a split view because two independently valid governor attestations can cover the same original evidence. Regression suite: `test_witness_publication_archive_receipt_signer_compare_v138.py`.

**Important limitation:** A divergence classification is not automatically proof of malicious equivocation: exact common historical predecessors and external publication context must be checked separately before assigning responsibility or claiming a split-view incident. Different independently pinned governance roots are **incomparable**, not silently merged into a consensus. This read-only comparison cannot advance a trust root, create a physical custody receipt, issue authorization, merge or deploy. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v13.7 — independently pinned complete historical actual-signer report (DRAFT / HOLD)

`witness_publication_archive_receipt_signer_report_v137.py` combines the verified v13.5 actual **v12.7 checkpoint and v12.8 receipt** Ed25519 signatures with the verified v13.6 actual **old/new governor signatures on both original v12.4 transition claims** into one strictly closed, canonical and dual-governor signed signer report. Each row binds the exact role and key identity, original checkpoint/claim SHA-256 and **actual original signature SHA-256**, distinguishing historic custody evidence from governor transition evidence. The report binds source index, v13.2 root digest and individually retained v13.5 and v13.6 source hashes. Independent verification checks external independent pins for **all three** manifests, the full original v13.6 → v13.5 → v13.4 → v13.2 (including v13.1/v13.0) cryptographic proof chain, the active governance attestators at the exact logical sequence, and two distinct Ed25519 signatures over the canonical closed report. No omission, duplicate role signer, substitution, stale external high-water or untrusted attestor can yield a valid report. Regression suite: `test_witness_publication_archive_receipt_signer_report_v137.py`.

**Verification and authority boundary:** This is a read-only compilation of the **three explicit historical evidence formats** verified by v13.5/v13.6; it is not a generic auditor, checkpoint-witness or archive-manager parser, an external timestamp, a remote physical custody receipt or a delegation of governance authority. The signing of a *candidate* report is not equivalent to independent verification. Its calculated local digest is not an external pin. Public governance roots, independent high-water hashes, original trusted evidence and separate custody guarantees are still mandatory. **GO-13 HOLD / authorization DENY**, Draft only. No merge, external write, release or production deployment.

## PALACO Bluetooth v13.6 — actual old/new v12.4 transition governor signature participation (DRAFT / HOLD)

`witness_publication_archive_receipt_epoch_governor_signatures_v136.py` extends the **actual-signature** (not merely authorized-roster membership) proof from v13.5 to the precisely specified **original v12.4 witness-epoch transition checkpoint format**. For each v12.6 historical split-view conflict record, it separately verifies **both original competing signed v12.4 claims**, all independently pinned before/after v12.2 succession snapshots, full canonical transition fields and each original old and new governor's Ed25519 signature with the exact original public key in the recorded transition. A canonical v13.6 **dual-governor signed** participation manifest binds the v13.2 governance bundle SHA-256, independently pinned v13.5 participation manifest SHA-256, archive source index and SHA-256, every real signed claim digest, old/new governor identity and the SHA-256 of every actual signature. Its verifier demands a **separately independently pinned v13.6 SHA-256**, verifies the original v13.5 complete history/actual checkpoint receipt participation first, then replays each original v12.4 transition and checks both active-epoch governance attestor signatures. Missing, forged, substituted or duplicated claims, old/new governor keys, actual signatures or external pins fail closed. Regression suite: `test_witness_publication_archive_receipt_epoch_governor_signatures_v136.py`.

**Independent authority boundary:** Original v12.4 old/new governor trust comes from separately independently approved v12.4 transition sources and historical keys; the two v13.6 manifest attestors are checked against the independently pinned v13.2 governance timeline. These are **different roles**; v13.6 does not silently migrate or self-authorize original v12.4 governors into v13.2. This module covers **only the exact v12.4 old/new Ed25519 signature fields** and the earlier v13.5 actual v12.7/12.8 proof formats. It does NOT claim all checkpoint witnesses, archive managers or succession auditors without their separately verified original signed formats. There is no physical custody proof, remote consensus, external protected-pin advancement, release, merge, or deployment. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v13.5 — actual historical checkpoint and receipt signature participation (DRAFT / HOLD)

`witness_publication_archive_receipt_actual_signatures_v135.py` extends the complete v13.4 two-role public-key roster check with evidence that the **original v12.7 conflict archive checkpoint** and **v12.8 archive succession event** were actually signed by their required Ed25519 custodians. It rechecks both original signed formats: exact canonical v12.7 checkpoint signing body and distinct signatures; original v12.8 SQLite succession payload, row digest, sequence, predecessor and checkpoint binding, plus both original canonical signed receipts. A new canonical, **dual-governor signed** historical participation inventory binds the v13.2 bundle digest, independently pinned v13.4 complete-role coverage digest, exact source index and checkpoint digest, every proven role/key identity, and a SHA-256 digest of each *actual signature*. Its verifier requires a **separately independently pinned participation digest**, full v13.4 role-certificate coverage, every independently pinned v13.3 certificate, active governance signers in the correct historic epoch, and complete nested original evidence replay. Replacing a roster without a corresponding real historical signature, changing a receipt payload, omitting a signer or supplying the wrong historic source fails closed. Regression suite: `test_witness_publication_archive_receipt_actual_signatures_v135.py`.

**Precise scope:** This is cryptographic evidence of real participation in **two precisely specified v12.7/v12.8 original record formats**, not proof that every historical key signed all unrelated events, nor coverage of older checkpoint witnesses, archive managers or auditors whose exact evidence formats have not been independently parsed. Governance epoch numbers are logical sequence numbers, not external time attestations. It does not activate roles, issue authority, provide remote durable custody, independently update high-water pins or authorize release. External pins and original trusted governance rosters must be independently sourced. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v13.4 — complete historical custody-role roster coverage (DRAFT / HOLD)

`witness_publication_archive_receipt_role_coverage_v134.py` introduces a canonical, **dual-governor signed, independently pinned** closed inventory of **every public key** present in both explicitly supported historical v12.8 proof roles: `checkpoint_custodians` and `receipt_custodians`. The inventory binds the exact v13.2 bundle digest, source checkpoint digest, original checkpoint sequence, each role/key identity and **the SHA-256 of a separate v13.3 governance-to-proof-role certificate for every listed identity**. The verifier rejects omitted or extraneous role keys, duplicated/repurposed certificates, source substitutions, untrusted or epoch-inactive signing governors and missing/mismatched **independent per-certificate pins**; it checks both governor signatures over the full inventory and verifies every original v13.3 certificate against the independently rooted historical governance chronology and same original nested evidence source graph. The original source evidence still undergoes complete nested v13.2 → v13.1 → v13.0 replay. Tests: `test_witness_publication_archive_receipt_role_coverage_v134.py`.

**Precise scope:** This is full coverage of the listed **trusted public-key rosters**, not evidence that every roster key personally signed each historical receipt. Currently supported roles are only those two v12.8 source fields; checkpoint witnesses, older auditors, and other PALACO modules require explicit format-specific parsers and signatures before they can be claimed as covered. The manifest's signer keys and its locally calculated digest are **not independent trust anchors**. Governance approval verifies role/key consistency only: it does not grant authorization, revise historic evidence, write external pins, prove physical custody, release, merge, or deploy. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v13.3 — independently pinned governance-to-historical-proof-role binding (DRAFT / HOLD)

`witness_publication_archive_receipt_governance_role_binding_v133.py` adds a **read-only, independently pinned, dual-governor signed proof-role certificate**. It ties the exact canonical SHA-256 digest of a v13.2 governance ZIP, the separately trusted governance genesis and full transition head, the strict historical checkpoint sequence and its index in the original v12.8 proof source graph, the original signed checkpoint SHA-256, the selected `checkpoint_custodians` or `receipt_custodians` proof-role name and the **actual public Ed25519 key identity present in that role of that historical source**. Only two distinct governance keys active at **that exact logical evidence sequence** can approve the binding. The verifier first independently replays the complete v13.2 → v13.1 → v13.0 history under the original externally supplied pins, then independently replays the governance transitions from the pinned genesis and checks both governor signatures over the role certificate. The exact role-certificate SHA-256 must itself have been pinned separately. A key introduced in a later governance epoch cannot retroactively attest an earlier historical checkpoint; revoked or unknown governors cannot approve roles for future epochs. The original source descriptor must be **the same evidence graph used by nested historic verification**, not a second attacker-selected replacement. Tests: `test_witness_publication_archive_receipt_governance_role_binding_v133.py`.

**Important limitation:** The v13.3 certificate covers two explicit v12.8 historical roles, not every signer type used anywhere in PALACO. Extending role coverage requires explicit parsing and independent role-specific verification for each further evidence format. Logical sequence numbers are not independently authenticated timestamps. An approved role binding verifies governance-to-key consistency; it cannot grant execution rights, advance remote trust anchors, validate physical custody, make an untrusted public key independently trusted, or authorize deployment. Neither the signed role certificate nor its locally calculated digest is an independent trust root. Public trust roots, original evidence and externally retained high-water pins remain mandatory. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v13.2 — portable independently rooted governance key epochs (DRAFT / HOLD)

`witness_publication_archive_receipt_governance_bundle_v132.py` extends the portable v13.1 signed snapshot ZIP with a canonical independent genesis **public** Ed25519 governance roster and a sequence of fully signed governance transitions. Each transition binds the exact SHA-256 predecessor digest, increasing logical epoch activation sequence, added public keys, permanently revoked key identities, and signatures from two distinct qualifying governor identities: one from the prior active trusted roster and one in the successor active roster. Historical replay reconstructs the exact active key roster for any requested checkpoint sequence. Past evidence retains its original-era public key while revoked public keys are excluded from all later sequences. Reuse of revoked key identities, missing or reordered transition records, stale roots, forged signatures, repeated epochs and unapproved old/new signers fail closed. The outer deterministic ZIP separately binds the entire original v13.1 ZIP digest, genesis and transition-chain digests/count, nonce, HOLD/DENY and two distinct Ed25519 custodians. Independent verification checks every externally supplied immutable root/high-water pin, every transition and the full inner v13.1 historical evidence chain. Tests: `test_witness_publication_archive_receipt_governance_bundle_v132.py`.

**Critical trust boundary:** The embedded genesis public roster is informative, NOT an autonomous authority; the recipient must independently trust exactly that genesis roster and its digest, historical transition head and count, both outer custody keys, inner v13.1 trust material and original source descriptors. Epoch numbers are logical sequence numbers, not verified clock timestamps. The module does not automatically assign its resolved governance keys to the separate v13.1 historical proof roles; those roles remain independently approved inputs to the nested verifier. Key revocation is enforced within this explicit governance timeline only. No private signing keys, automatic trust activation, external durable CAS, remote quorum proof, release, merge, or deployment. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v13.1 — portable historical SQLite snapshot evidence (DRAFT / HOLD)

`witness_publication_archive_receipt_historic_snapshots_v131.py` wraps the already independently pinned v13.0 signed transferable ZIP in another deterministic, uncompressed transport ZIP containing **every SQLite Path reachable in the original historical source-evidence graph**. Filenames are deterministic, normalized `snapshots/NNNNNN.sqlite`; sender absolute file paths are not embedded. A v13.1 canonical dual-Ed25519-custodian inventory binds the exact v13.0 ZIP digest, nonce, **every** historical SQLite snapshot SHA-256 and length, signer IDs and GO-13 HOLD/DENY. On receipt, each extracted snapshot must match an **independently retained per-file SHA-256 pin**, the entire ZIP must match an independent v13.1 digest and the inner v13.0 ZIP must match an independent v13.0 digest. The receiver reconstructs temporary read-only reference paths (it does **not** need the original sender-side SQLite files), verifies both historical custodial signatures, and then calls the unmodified v13.0 verifier against **the received snapshots** and original v12.9/v12.8 signed source evidence. Directory traversal, extra/missing snapshots, changed bytes, duplicate paths and unapproved source replacements are rejected. Regression suite: `test_witness_publication_archive_receipt_historic_snapshots_v131.py`.

**Trust boundary:** This package includes the original historical SQLite file *bytes* required for replay, but it does not independently supply or authorize all historical Ed25519 public keys, reviewer/key-rotation governance decisions, source non-SQLite signed metadata and custody approvals. Those must be supplied in the trusted original source descriptors, and independently verified external high-water digest pins must remain outside the ZIP. A computed or self-supplied pin is not external trust. Neither a portable ZIP nor two valid custodial signatures prove separate durable physical custody, remote consensus, successful outside CAS or absence of hidden split views. The module performs no network writes, key activation, release, merge, or deployment. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v13.0 — dual-signed transferable evidence bundle (DRAFT / HOLD)

`witness_publication_archive_receipt_transfer_bundle_v130.py` creates a **deterministic, bounded, uncompressed ZIP evidence package** containing the original, dual-custodian-signed v12.9 `manifest-v129.json`, its required `succession.sqlite` and every original `checkpoint-NNNNNN.json`, **plus both original signed v12.4 conflict claims** per historical v12.6 conflict source under `history/NNNNNN/NNNNNN-claim-[a|b].json`. A separate canonical v13.0 transport inventory signs **every exact member name, byte size and SHA-256**, original v12.9 manifest digest, explicit nonce, HOLD/DENY with two distinct Ed25519 custodians. ZIP entry names, total/member size, duplicate entries and unsupported compression are checked; exact original source bytes are compared before any inner verification. The independent receiver must supply a separately pinned ZIP digest and original v12.9 manifest digest, trusted transport and v12.9 custody keys, independently pinned original v12.8 succession head/count and the original historical source records. Verification then replays v12.9 using the **received** original SQLite file (never an assumed sender-side live file) and all still-trusted historic evidence. Regression suite: `test_witness_publication_archive_receipt_transfer_bundle_v130.py`.

**Important distinction:** The ZIP carries the selected signed claims and conflict archive checkpoints, but is **not yet fully self-contained for offline trust reconstruction**: deeper historic SQLite snapshots, key rosters, old governance approvals and independent external pins must still be provided separately and verified. Neither transport receipt nor a ZIP generated SHA-256 constitutes external durability, a physical custody receipt, a trusted remote CAS or automatic release. ZIPs contain no private keys. No network activity, external anchor writes, trust activation, merge, distribution or deployment. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v12.9 — complete, independently pinned, dual-custodian conflict archive manifest (DRAFT / HOLD)

`witness_publication_archive_receipt_conflict_archive_manifest_v129.py` creates a canonical dual Ed25519-signed inventory manifest only after full historical replay of the v12.8 conflict-archive checkpoint succession journal against independently pinned history head and record count. The required complete file set is precisely `succession.sqlite` plus one exact original signed `checkpoint-NNNNNN.json` for every independently verified historical v12.7 checkpoint (no omitted, extra, or substituted files). The manifest cryptographically binds **every file's canonical name, exact byte length and SHA-256**, checkpoint count, latest independently pinned succession journal head, latest v12.7 checkpoint digest, distinct independently trusted custodian identities, nonce, HOLD/DENY. Verification rechecks the present original journal bytes, all historical sources and the two independent signatures against an **externally independently retained manifest SHA-256**. Archive-copy comparison is **only a utility for two previously independently verified manifest results**, not proof from arbitrary supplied dictionaries or unseen external replicas. Regression suite: `test_witness_publication_archive_receipt_conflict_archive_manifest_v129.py`.

**Trust boundaries:** Strict complete-set enforcement covers the specified v12.8 succession SQLite file and source checkpoints only; deeper historical supporting evidence is independently replayed and MUST remain separately available. An off-device archive with stronger custody guarantees must additionally package those underlying signed v12.4–v12.6 source histories and historical keys and independently anchor their own manifests. A local manifest and even two valid custodial signatures cannot establish real physical custody, remote durable commit, external quorum consensus, or absence of hidden split views. The local calculated manifest SHA-256 must not self-promote to the required independent pin. No archive release, recovery, remote writes, trust activation, merge or deployment. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v12.8 — dual-custodian conflict archive checkpoint succession (DRAFT / HOLD)

`witness_publication_archive_receipt_conflict_archive_succession_v128.py` adds a local, create-once, SQLite `BEGIN IMMEDIATE` reference journal for **successive, independently verified, two-custodian-signed v12.7 conflict archive checkpoints**. Each canonical append binds its ordinal, SHA-256 journal predecessor, signed checkpoint digest, immediately previous checkpoint digest, original conflict-journal high-water digest and **strictly increasing cumulative conflict count**. Two separate independently trusted Ed25519 custodians sign exactly the same new checkpoint and journal predecessor. Every historical checkpoint is revalidated against its **own independently retained v12.6 conflict journal snapshot**, complete original signed conflict evidence, original independently trusted checkpoint custodian roster and external high-water digest, including all historical predecessor links. Expected current succession count and head must be independently pinned; incomplete or altered source evidence, duplicate custodians, conflicting predecessor checkpoints, non-advancing succession and stale pins are refused. Regression suite: `test_witness_publication_archive_receipt_conflict_archive_succession_v128.py`.

**Independent trust limit:** The local SQL transaction is not atomic with external pinned custody and does not prove remote CAS, physical off-device storage or remote witness independence. Original checkpoint signers and historic custody keys must be externally trusted. The returned local next head is **not** an independently authorized trust anchor. No automatic archive restoration, key activation, publication, remote persistence, release or production deployment. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v12.7 — independently pinned dual-custodian conflict archive checkpoint (DRAFT / HOLD)

`witness_publication_archive_receipt_conflict_archive_v127.py` creates a **deny-only canonical checkpoint** of the complete v12.6 split-view conflict history. It requires the separately pinned conflict-journal high-water digest and exact expected record count, original separately sourced signed v12.4 conflict evidence and protected witness keys, a nonce, the independently retained previous checkpoint digest, and **two different Ed25519 custodians** signing the same checkpoint body. Verification replays the *entire* original conflict history and both original conflicting claims before accepting either signature. It independently checks the entire checkpoint digest, expected head and count, prior checkpoint binding, complete signing roster and exact HOLD/DENY. Missing or altered historic evidence, changed original signed claims, missing custodian signatures, wrong nonce, rollback and old pin substitution fail closed. Regression suite: `test_witness_publication_archive_receipt_conflict_archive_v127.py`.

The optional `compare_independently_verified_claims` is **a comparison utility only**: inputs must already be verified against their own independent external pins and original source histories with `verify_checkpoint`. It cannot authenticate an arbitrary result dictionary or prove physical retention; a forged return dictionary is NOT evidence. Mismatching verified journal heads at the same predecessor and sequence are reported as conflicting, never resolved or authorized. Signed checkpoint bytes and the digest calculated locally are not proof of an independently protected external high-water pin. There is no automatic pin advancement, external storage transaction, key activation, release, merge, or deployment. **GO-13 HOLD / authorization DENY**.

## PALACO Bluetooth v12.6 — independently witnessed split-view conflict journal (DRAFT / HOLD)

`witness_publication_archive_receipt_split_view_journal_v126.py` adds a local create-once, SQLite `BEGIN IMMEDIATE` append-only reference journal for **two original, distinct, independently reverified and cryptographically signed v12.4 transition checkpoint claims** that share the same predecessor. For every submitted pair the verifier replays both source snapshots and historic Ed25519 evidence, checks canonical sorted claim digests, requires two distinct independently trusted custodian receipts covering the exact conflicting pair and current SHA-256 journal predecessor, and refuses duplicate pairs even if the two claims are reversed. Historical replay requires an independently retained high-water digest, exact expected entry count and **separately sourced** original claim material, trusted public keys, witness approvals and snapshot evidence. Bad signatures, identical/unverified claims, missing custody receipts, historical substitution, deletion, tampered journal records, stale independent pins and competing local writes fail closed. Regression suite: `test_witness_publication_archive_receipt_split_view_journal_v126.py`.

**Important:** Only conflicting views actually **supplied** to the verifier are detectable. Neither signatures nor a single local database prove that two independent custodians physically retained evidence, that a secret competing view does not exist, or that an external pin update is durable. Custodian rosters and external high-water pins must originate outside the mutable local journal. The module does not publish claims, resolve conflicts, authorize recovery, advance remote state, activate keys or deploy. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v12.5 — independently witnessed epoch-transition checkpoint journal (DRAFT / HOLD)

`witness_publication_archive_receipt_transition_journal_v125.py` introduces a create-once, local SQLite `BEGIN IMMEDIATE` reference journal for independently verified v12.4 dual-governor signed epoch-transition checkpoints. Each entry binds its ordinal, SHA-256 predecessor digest, exact signed transition digest, old/new succession heads, old/new witness registry digests, original sequence boundary and **two distinct independently trusted Ed25519 receipt signatures**. Before append and throughout historical replay, the verifier checks each original signed transition against **both separately pinned before/after v12.2 succession snapshots**, historical evidence, original governor keys, and independent source pins. Exact journal high-water head, expected entry count, independent historical evidence and witness-roster snapshots are required to discover truncation, replay, altered signatures, competing local writes and historical substitution. A `inspect_split_view` helper compares two separately verified signed claims sharing one predecessor and reports identical vs conflicting claims, if both are supplied. Tests: `test_witness_publication_archive_receipt_transition_journal_v125.py`.

**Independent evidence and limits:** This is a local reference register, **not** a remote transparency service, anti-equivocation quorum, externally protected storage or physical-custody proof. Missing/unseen split views cannot be detected. Supplying the local journal's own hashes, witnesses or snapshots as their allegedly independent trust roots invalidates the security claim. A signed acknowledgement is not proof of durable off-device persistence. Local writes cannot atomically update external protected pins; no automatic recovery, trust activation, release, merge, or deployment is implemented. **GO-13 HOLD / authorization DENY**.

## PALACO Bluetooth v12.4 — dual-governor witness-epoch transition checkpoint (DRAFT / HOLD)

`witness_publication_archive_receipt_epoch_transition_v124.py` introduces a canonical, **dual Ed25519-signed, read-only** transition checkpoint that binds one actual v12.3 succession append to the approved v12.2 witness-roster epoch transition. The verifier takes two separately retained SQLite snapshots (before/after), their **independently pinned** heads and expected epoch registry digests, exact original historical evidence and individually approved prior/new governor public keys. It fully replays **both** snapshot histories, verifies that the after snapshot extends the before head by exactly one event, and binds original and successor v12.0 checkpoint digests, new signed dual-governor transition digest, challenge nonce and GO-13 HOLD/DENY. Both governor signatures are domain-separated by the v12.4 checkpoint version. An independently retained hash of the complete signed transition checkpoint is mandatory during verification. Regression suite: `test_witness_publication_archive_receipt_epoch_transition_v124.py`.

**Trust and durability limitations:** Independent source snapshots, trusted historical keys and supplied high-water digests must actually be protected outside the local journal. The transition evidence verifies a local chain of signatures and distinct governance identities, **not an atomic or durable remote anchor update**, exclusive external authorship, external consensus, real-world timestamps or physical custody. The verifier does not mutate SQLite, activate a roster, advance an external pin or authorize deployment. A concurrent change in the local snapshot inputs or external storage requires a fresh independent review; never self-promote a locally calculated digest. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v12.3 — transactional witness-epoch checkpoint succession (DRAFT / HOLD)

`witness_publication_archive_receipt_checkpoint_epoch_write_v123.py` adds a **local** SQLite `BEGIN IMMEDIATE` writer for one new v12.1 checkpoint-succession event. Before appending, it requires independently pinned prior succession head, exact prior sequence count and historic witness-epoch registry digest, plus an **independently approved** proposed next registry digest. Historical checkpoint evidence is replayed with each originally valid Ed25519 witness roster via v12.2, and the proposed next epoch must be an exact prefix-preserving extension of the old one (or the same witness roster at one higher expected sequence count). Any signed two-governor witness transition must begin exactly at the first new checkpoint sequence. The new checkpoint is reverified against its original historical recovery-journal evidence and the unchanged original start-anchor context; two distinct fresh witness receipts must verify against the new effective, separately approved roster. Duplicate/forked successors, altered original checkpoints, mismatched roster approvals, stale independent pins and non-advancing recovery counts fail closed.

**No cross-store transaction:** The SQLite write and external independent pin advancement cannot be made atomic by this module. The returned local next head and epoch digest are **candidates**, not trusted pins or approval to activate a new key. Independently trusted public keys, historical evidence and explicit out-of-band approval remain necessary; a failed external pin update requires quarantine and separately authorized recovery, not silent local rewriting. No physical custody guarantee, remote durable CAS, automatic key activation, release authority or deployment. Test suite: `test_witness_publication_archive_receipt_checkpoint_epoch_write_v123.py`. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v12.2 — historic checkpoint-witness trust epochs (DRAFT / HOLD)

`witness_publication_archive_receipt_checkpoint_witness_epochs_v122.py` introduces a read-only verifier that replays each original v12.1 checkpoint-succession entry against the **Ed25519 witness roster valid for that historical sequence**, not the newest roster. The caller supplies complete original signed witness receipts, independently trusted historical public keys, epoch boundaries, explicit retired/added key sets, and the original **dual-governor signed** v11.4 roster transitions. A separately protected registry high-water digest binds exact epoch order, logical revision, first sequence, roster SHA-256 digest, transition digest and independently expected total number of succession entries. Each historical v12.0 checkpoint is revalidated against its own read-only v11.9 recovery-journal snapshot and original evidence; subsequent checkpoints must preserve the initial independently pinned anchor and strictly advance the cumulative recovery attempt count. Missing or rearranged epochs, altered or missing historical entries, unauthorized or forged key substitutions, unapproved governor changes, stale pins and retired signatures in successor epochs fail closed. Regression suite: `test_witness_publication_archive_receipt_checkpoint_witness_epochs_v122.py`.

**Important restrictions:** Epoch boundaries are logical sequence numbers, not authenticated real-world time. The verifier does **not** make an external epoch digest trustworthy just by calculating it, automatically revoke or activate keys, rewrite old evidence, provide independent physical custody, prove remote durability, or execute external compare-and-swap. Historic trusted public keys, independent governor approvals, original evidence and externally retained registry and journal pins MUST remain available from separately protected sources. The existing v12.1 writer remains single-roster; actual multi-epoch activation/write support is deliberately not included. **GO-13 HOLD / authorization DENY**, no merge, public release or production deployment.

## PALACO Bluetooth v12.1 — independently witnessed recovery-checkpoint succession (DRAFT / HOLD)

`witness_publication_archive_receipt_checkpoint_succession_v121.py` adds a create-once, local SQLite `BEGIN IMMEDIATE` reference journal for successive v12.0 signed recovery checkpoints. Each entry binds its ordinal, preceding event digest, original checkpoint digest, immediately preceding checkpoint digest, cumulative recovery attempt count, and **two distinct independently trusted Ed25519 witness receipts**. Every historical checkpoint is reverified using its **own independently retained, read-only v11.9 journal snapshot**, independent original signed evidence, trusted checkpoint witness public key and independently retained source journal head. Cumulative checkpoints must share the same original independent anchor tuple and strictly increase the number of verified recovery attempts. A separately retained succession journal head **and exact expected entry count** detect deletion, truncation and rollback, while exact predecessor binding detects missing or conflicting successors. Regression suite: `test_witness_publication_archive_receipt_checkpoint_succession_v121.py`.

**Independent trust limits:** Witness rosters, source snapshots, per-attempt signed evidence and the expected succession high-water head/count MUST come from separate trusted custody, not merely from the local database under inspection. Two signed receipts do not prove physical off-device storage, cross-view consensus or durable external anchor advancement. An attacker controlling all external pins can replace the full history. Key revocation and historical witness-roster epochs are **not implemented in v12.1**; never substitute new trust keys for historic witnesses. No automatic external CAS, repair, archive publication, key activation, release authority or deployment. All results remain **GO-13 HOLD / authorization DENY**.

## PALACO Bluetooth v12.0 — independently signed complete recovery-history checkpoint (DRAFT / HOLD)

`witness_publication_archive_receipt_anchor_checkpoint_v120.py` creates a canonical Ed25519-signed checkpoint over the **entire independently replayed** v11.9 recovery-attempt journal. The checkpoint binds the journal's independently retained high-water digest, exact number of attempts, separately pinned initial external-anchor tuple, last inspected external-anchor tuple (head, registry and cycle count), preceding checkpoint digest, signer identity and perpetual HOLD/DENY. Independent verification replays all underlying signed v11.8 evidence with the independently supplied per-attempt reviewer/observer keys, pinned review/intent/observation digests and readbacks; it rejects missing, modified, reordered or conflicting recovery events and mismatched checkpoint chains. Replaying a locally edited database against an old independently pinned head fails closed. Regression suite: `test_witness_publication_archive_receipt_anchor_checkpoint_v120.py`.

**Trust boundary:** Independent checkpoint verifier keys, externally retained current and preceding checkpoint digests, source journal head, and original signed evidence must all be sourced independently. A newly computed digest is not a trusted external pin by itself. Neither a local checkpoint signature nor a signed readback is proof of external CAS execution or long-term persistence. This module does not write or reconcile anchor stores, issue release authority, turn on new signers, or deploy anything. A true cross-store durable checkpoint requires a separately authorized, non-attacker-controlled service. **GO-13 HOLD / authorization DENY**, Draft only.

## PALACO Bluetooth v11.9 — independently pinned anchor-recovery attempt journal (DRAFT / HOLD)

`witness_publication_archive_receipt_anchor_journal_v119.py` adds a create-once, local SQLite `BEGIN IMMEDIATE` append-only reference journal for v11.8 signed anchor readback evidence. Each attempt binds the original separately pinned v11.7 review digest, two-reviewer signed intent, observer signed readback, unique attempt nonce, old/new external anchor head, old/new registry digest, exact consecutive cycle counts, previous journal digest and a SHA-256 event digest. The caller must provide a **separately trusted immutable ordered list of per-attempt evidence and observed readbacks**, independently pinned initial external-anchor tuple and independently retained journal head. Every append replays the full history and verifies original Ed25519 signatures and exact old-to-new predecessor continuity while the writer lock is held. Duplicate intent/observation hashes and nonces, stale/reused or conflicting external anchor transitions, missing or tampered historical events and changed independent evidence fail closed. Regression suite: `test_witness_publication_archive_receipt_anchor_journal_v119.py`.

**Important trust boundaries:** A proof list supplied from the same compromised local journal is not independent. The separately pinned v11.7 review must first be verified against its source journal and historical trust context with `verify_review`; the v11.8 signature verification in this reference is not a substitute for that source verification. The independent readback values must genuinely originate from a protected external storage read; copying signed testimony into the expected-readback arguments is not independent corroboration. A successful local append does not atomically advance a protected off-device journal pin or prove an actual durable CAS. This tool **does not execute recovery, activate keys, modify remote anchors, or issue authority**. All results remain **GO-13 HOLD / authorization DENY**. No merge or deployment.

## PALACO Bluetooth v11.8 — dual-approved external-anchor CAS evidence (DRAFT / HOLD)

`witness_publication_archive_receipt_anchor_cas_v118.py` introduces a **deny-only proof format**, not an external-anchor writer. Starting with an independently reviewed, separately pinned v11.7 `ONE_LOCAL_COMMIT_PENDING_EXTERNAL_ANCHOR` report, two different externally trusted Ed25519 reviewers sign the same fresh nonce, old/new heads, old/new registry digests and exact one-cycle transition. An independent anchor-store observer signs the same approved operation plus the claimed post-write readback tuple. Verification requires independent reviewer keys, independent observer key, pinned review/intent/observation digests and an **independently obtained readback** equal to the exact approved new tuple. The module refuses stale/replayed nonces, duplicate or untrusted reviewers, mismatched digest pins, altered signatures and an observation of the previous anchor. Test suite: `test_witness_publication_archive_receipt_anchor_cas_v118.py`.

**Critical limitations:** This module never executes CAS, persists an external anchor, proves that a claimed observation was made by an actual trusted storage service, guarantees future durability, or makes multiple independent storage systems atomic. The supplied v11.7 review must already have been independently and fully verified using `verify_review` before an approver signs it; an attacker-provided review plus attacker-chosen pin is NOT an independent trust root. Caller-provided independently read values require an actual protected out-of-band read; passing the values from the signed observation itself provides no independent evidence. Production deployment, trust-root activation, recovery execution and release authority remain forbidden. **GO-13 HOLD / authorization DENY.**

## PALACO Bluetooth v11.7 — independently reviewed external-anchor divergence (DRAFT / HOLD)

`witness_publication_archive_receipt_anchor_review_v117.py` provides a **read-only, deny-only** examination of the failure window after a v11.6 SQLite append and before the *separate* high-water-anchor store is advanced. The caller supplies the independently retained previous journal head and cycle count, independently pinned old epoch-registry digest, separately approved next registry digest, historical trust roster and original archive pin. The verifier accepts exactly two shapes: (1) the local journal still equals the pinned previous head and old registry, or (2) exactly one additional local event whose predecessor equals that independently pinned head, with an append-only, signed-and-approved epoch-registry successor. It replays every historical Ed25519 custody signature and SHA-256 journal link. An independent Ed25519 reviewer signs a fresh external challenge and the exact local candidate, archive root and old/new registry digests; a separate verifier recomputes all checks against the current files and requires the independently retained review digest and reviewer key.

**No writeback or implicit authorization:** `ONE_LOCAL_COMMIT_PENDING_EXTERNAL_ANCHOR` is a *quarantined candidate*, not a command, authorization, approval to promote a local digest, or proof of independent persistence. Divergent histories, multiple unanchored commits, stale trust registers, missing historical events, altered original archive or old reviewer evidence are denied. A verified review still returns **HOLD / DENY**. Synchronizing the external high-water store requires a separately designed, independently authorized and durable protocol; there is no automated recovery, trust-root activation, physical-custody proof or cross-store atomic transaction. Local checks can race with external data changes and are not an atomic multi-store snapshot. Regression tests: `test_witness_publication_archive_receipt_anchor_review_v117.py`.

## PALACO Bluetooth v11.6 — guarded epoch-aware inspection append (DRAFT / HOLD)

`witness_publication_archive_receipt_epoch_write_v116.py` introduces a bounded SQLite `BEGIN IMMEDIATE` write path for one new v11.3 inspection cycle using the historically approved per-epoch custodian public keys from v11.5. The caller must independently supply the current pinned journal head, old epoch-registry digest, separately approved next epoch-registry digest, the archive head, and the complete old/new registry snapshots. Before writing, it checks that the proposed epoch list is an **append-only successor** of the old list (or identical for an unchanged epoch), verifies every dual-governor signed rotation and requires any new epoch to start at the next cycle. Both v11.2 custody receipts for the new cycle must verify against the active new epoch. Under the writer lock it verifies the complete old journal against its independently pinned head and historical rosters, then inserts exactly one new cycle. Duplicate cycles/challenges, stale pins, unexpectedly altered rosters and malformed transitions fail closed. Regression suite: `test_witness_publication_archive_receipt_epoch_write_v116.py`.

**External transaction boundary:** Local SQLite commit and off-database advancement of the independently pinned journal head/epoch registry are **not atomic**. If the external anchor is not durably advanced after commit, a later operation will correctly fail closed until an independently authorized recovery process reconciles them. Neither a proposed registry digest nor a returned new journal head establishes external authority simply because it was calculated locally. Do not auto-trust a generated pin, activate a signer or silently repair divergence. No secure clock, hardware keys, physical custody or persistent availability. **GO-13 HOLD / authorization DENY**, no merge or deployment.

## PALACO Bluetooth v11.5 — independently pinned historical custody key epochs (DRAFT / HOLD)

`witness_publication_archive_receipt_epochs_v115.py` provides a **read-only** verifier for a v11.3 inspection journal whose custody signing roster changes over time. The caller supplies epoch boundaries, *independently trusted historical Ed25519 public keys*, old/new governor keys, exact dual-governor signed v11.4 transition bytes and their independently pinned digests. A separately retained epoch-registry SHA-256 binds exact revision/order, start cycle, custodian-roster digest, transition digest and expected total cycle count. Each original cycle is replayed with **its own epoch's trusted historical roster**, not the newest key set. Journal continuity, independently pinned high-water head, v11.1 archive root and every v11.2 custody signature are reverified. Fail closed on missing epochs, changing roster mid-epoch, reordered cycle boundaries, unauthorized or missing dual-governor transitions, signature failures, stale register pins and archive tampering.

**Boundary:** A proposed epoch registry digest is not trusted simply because the supplied data hashes correctly: its expected digest must come from an external, separately protected source. The historical keys and government authorizations must likewise be sourced independently. V11.5 does **not** activate or persist key rotation, rewrite v11.3 append semantics, automatically revoke keys, or provide a trusted clock, physical custody or persistent availability. The v11.3 write path remains intentionally single-roster; multi-epoch journal creation is exercised only through an isolated fixture in `test_witness_publication_archive_receipt_epochs_v115.py`. Epoch transitions indicate policy-defined trust periods, not verified historical timestamps. **GO-13 HOLD / authorization DENY**, no merge or deployment.

## PALACO Bluetooth v11.4 — pinned inspection checkpoint + independently authorized roster succession (DRAFT / HOLD)

`witness_publication_archive_receipt_checkpoint_v114.py` adds a canonical Ed25519-signed checkpoint over the completely reverified v11.3 custody journal, exact archive history head, archive root SHA-256, logical inspection count, pinned custody-roster digest/revision, and preceding checkpoint digest. Verification REQUIRES an independently trusted witness key, an externally pinned current checkpoint digest, an independently retained predecessor checkpoint digest, independently supplied current journal and archive heads, and the trusted custodian roster. This reference does **not** persist or advance external pins.

The same module provides separately digest-pinned, **dual-governor signed** custody roster transitions: an externally trusted prior governor AND independently approved successor governor must sign the exact old and new key roster digests, revision and complete added/retired key-ID sets. Revision rollback, unexpected key changes, missing revocations, duplicate governor identity and signature substitution fail closed. Roster transitions remain **approval evidence**, NOT self-authorizing trust changes. Do not select either governor from untrusted transition bytes.

**Important epoch restriction:** v11.3 currently replays historical custody receipts against the caller's provided roster. Rotating out a signer before archived cycles have epoch-specific historic trust snapshots would make those cycles unverifiable. V11.4 does **not** automatically activate a successor roster or rewrite old receipts; a future historical-roster verifier with externally pinned epoch transitions is required before actual activation. Nor do linked checkpoint digests independently guarantee anti-rollback unless their values are anchored outside attacker-controlled storage. No trusted clock, physical custody, remote durability, automatic revocation, merge, or release authority. **GO-13 HOLD / authorization DENY.** Tests: `test_witness_publication_archive_receipt_checkpoint_v114.py`.

## PALACO Bluetooth v11.3 — chained local custody inspection journal (DRAFT / HOLD)

`witness_publication_archive_receipt_custody_journal_v113.py` introduces a create-once, local SQLite inspection-cycle journal. Each sequential cycle binds an independently supplied 256-bit challenge, both original v11.2 Ed25519 custody receipts, the v11.1 manifest digest, the externally pinned v10.9 receipt-history head, the exact cycle ordinal and the SHA-256 digest of its immediate predecessor. Every append performs a complete historical replay inside a SQLite `BEGIN IMMEDIATE` transaction before extending the chain. Replay revalidates the v11.1 export and all historical custody receipts against independently trusted signer rosters and the **current archive bytes**. The caller must independently retain the journal high-water digest and (when applicable) expected cycle count. Capacity: 10,000 logical inspection cycles. Regressions: `test_witness_publication_archive_receipt_custody_journal_v113.py`.

**Independent schedule limitation:** Cycle numbers are logical sequence numbers, not authenticated timestamps. Passing an expected cycle count can demonstrate omitted *expected ordinal cycles*, but cannot prove a missed real-world hour/day or uninterrupted custody. No secure clock, external append-only store, hardware-held keys, physical custody, remote availability or durability guarantee is implemented. An attacker controlling the separate trusted head/roster can rewrite history. File access is checked during verification, not guaranteed later. **GO-13 HOLD / authorization DENY**, no merge, publication or production rollout.

## PALACO Bluetooth v11.2 — challenge-bound local custody inspection (DRAFT / HOLD)

`witness_publication_archive_receipt_custody_v112.py` requires two distinct independently trusted Ed25519 custodians to sign a fresh, **externally provided** 256-bit challenge, v11.1 signed manifest digest, externally pinned history head and exact ordered file sizes + SHA-256 digests. Both custody receipts are independently verified against current files and the **entire** v11.1/v10.9/v10.8 receipt history. It fails closed for missing/extra/tampered files, signature substitution, duplicate or untrusted custodians, and stale challenge. Tests: `test_witness_publication_archive_receipt_custody_v112.py`.

**Critical limitation:** Signatures demonstrate a local inspection claim bound to bytes at the time of signing. They do **not** attest to an independent physical device, guarantee continuous or future availability, establish trusted time, or verify hardware custody. Externally pinned trust anchors, fresh challenges and trustworthy key provisioning are essential; CI-generated keys are only test fixtures. Offline reference only; **GO-13 HOLD / authorization DENY**, no merge or production rollout.

## PALACO Bluetooth v11.1 — signed segmented historical receipt export (DRAFT / HOLD)

`witness_publication_archive_receipt_segmented_v111.py` exports the complete v10.9 signed intake-receipt journal into create-once, canonically encoded, SHA-256 chained segments of at most 32 events. The Ed25519-signed root manifest binds the ordered inventory, exact segment SHA-256 digests, independently retained journal head, count and exporter identity. Verification requires an independently supplied exporter public key, externally pinned history head and historical recipient-key roster; it rejects gaps, duplicate/reordered or extra segments and altered receipt bytes. It reconstructs a fresh SQLite journal and replays *all* original v10.8 Ed25519 signatures through the existing v10.9 verifier. Size limits: at most 10,000 events, at most 1 MiB per segment and 128 KiB for the root manifest. Export and verification are bounded reference operations, not streaming or hardware custody. Negative regressions live in `test_witness_publication_archive_receipt_segmented_v111.py` and are wired into the Linux Bluetooth workflow.

**Trust limitations:** The external history pin, exporter trust key and historical recipient roster MUST be provisioned independently of the export directory. An attacker controlling all those trust sources can re-sign fabricated histories. No independent physical custody, remote durability, original archive retention, production authorization or Bluetooth transfer is established. The root signature and local filesystem rename do not prove physical availability or cross-device atomic custody. All successful results remain **HOLD / DENY**; **GO-13 HOLD** forbids merge and deployment.

# PALACO Bluetooth Offline Transfer — v11.0 DRAFT / HOLD

## v11.0 Signed, independently verifiable full v10.9 receipt-history export

- `witness_publication_archive_receipt_export_v110.py` creates a **create-once signed archival directory** with every original canonical v10.9 receipt-lineage event, each preserving exact original **v10.8 Ed25519 receiver-signed receipt bytes**. A separate export Ed25519 key signs the canonical manifest binding complete ordered filenames, SHA-256 per event, event count and externally retained v10.9 history high-water SHA-256.
- Independent verification requires an **externally retained v10.9 history head**, an independently trusted exporter's Ed25519 public key and all historical receipt-recipient public keys. It authenticates the manifest signature, exact complete file set and canonical hashes, reconstructs the journal in **fresh in-memory SQLite**, then replays all historical Ed25519 signatures, sequence/predecessor/event digests and duplicate/conflicting register checks. Missing, added, modified, symlinked and re-signed truncated archives are refused against the pinned head.
- The reference export supports **at most 32 events (16,384 bytes per event, 8192-byte manifest)**. `test_witness_publication_archive_receipt_export_v110.py` adds **19 positive/negative regressions**, covering zero/one/two historical entries, forged historical receipt signatures despite recomputed SHA-256, stale independent history head, wrong exporter/historical signer, altered inventory and omitted earlier events.
- **Trust limitations:** an export of signed historical receipt commitments does **not** contain all original v10.7 or earlier archived files or prove independent durable off-device custody. No BLE transfer, protected external high-water service, cross-system atomic storage, race-free filesystem snapshots, independent remote archival custody or production authorization is implemented. Historical public keys and external pins must actually remain independently controlled.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v10.9 SHA-256-linked history of v10.8 receiver-signed archive acknowledgments

- `witness_publication_archive_receipt_lineage_v109.py` creates a **create-once SHA-256-linked SQLite journal** retaining the exact original canonical **v10.8 Ed25519 receiver-signed acknowledgment bytes**, individually binding the verified v10.7 export-history head, complete original manifest SHA-256, ordered whole-inventory digest, receiving and exporting signer identities, unique nonce, event sequence and previous event digest.
- `append` first independently verifies the current **complete v10.7 signed export archive** and its registered v10.8 receiving receipt. Inside `BEGIN IMMEDIATE`, it fully replays all preceding original receiver signatures and hash links against a **separately retained, caller-pinned previous history head** and trusted historical receiver public-key roster. Duplicate nonces, exported historical heads and manifest hashes, forged signatures, missing events and forked or rolled-back history are rejected. `inspect` repeats all historical checks and matches the externally retained latest head.
- `test_witness_publication_archive_receipt_lineage_v109.py` adds **19 positive/negative regressions**, including two different signed receipt archives, stale externally pinned history, forged historical Ed25519 signature despite recalculated local hashes, altered inventory, untrusted signer roster, missing records, tampered original intake receipt, removed archive evidence and rollback after database restoration.
- **Trust limitations:** the linked journal preserves original signed **receipt commitments**, not actual original v10.7 archived files, nor independent durable receipt custody. External high-water hash and trusted signer keys must actually be managed outside the mutable local machine. This reference does not implement BLE transport, external protected checkpoints, cross-system atomic storage, independent remote archival custody or production authorization.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v10.8 Independently verified receiver-signed exact v10.7 receipt-history archive intake

- `witness_publication_archive_receipt_intake_v108.py` independently reconstructs the **entire v10.7 signed export** against a caller's separately retained history high-water SHA-256, trusted Ed25519 archive exporter and the pinned roster of all historic receipt-signing public keys. It then signs an exact canonical **Ed25519 receiver acknowledgment** binding nonce, original signed manifest SHA-256, complete ordered file-inventory SHA-256, history head, record count, archive exporter and receiver public-key identities, and **HOLD/DENY**.
- A create-once local SQLite register enforces uniqueness of nonce, source history digest and manifest digest under `BEGIN IMMEDIATE`. Repeat receipt of the same chain is refused even with another nonce or re-signed archive manifest. Readback revalidates the original archive contents and the recipient signature rather than trusting stored receipt fields.
- `test_witness_publication_archive_receipt_intake_v108.py` adds **20 positive/negative regressions**, including successful signing/readback, duplicate and alternative nonces, wrong exporter/receiver public keys, stale external high-water digest, missing historic recipient roster, forged receiving signature, missing/extra/tampered archive files, and modified stored receipts/inventory/receiver identity.
- **Trust limitations:** an intake acknowledgment proves the cryptographic history commitments and locally observed signed receipt, **not** independent durable remote custody or continued availability of original archive bytes. There is no actual BLE transport, external high-water checkpoint service, independently durable off-device storage, race-free filesystem snapshots, cross-database atomic delivery or production release authority.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v10.7 Independently verifiable signed export of the complete v10.6 archive-receipt history

- `witness_publication_archive_receipt_export_v107.py` creates a **create-once signed archival directory** with every original canonical v10.6 journal event containing the exact unmodified **v10.5 Ed25519 receiver-signed receipt bytes**. An independent export signer signs a canonical manifest binding the ordered filename inventory, SHA-256 per event, event count and externally retained high-water digest.
- An independent verifier needs only the export directory, a **separately preserved v10.6 history head**, an independently trusted exporter Ed25519 public key and all historical receipt-recipient public keys. It authenticates the manifest signature, exact complete file set and canonical hashes, reconstructs the full history in **fresh in-memory SQLite**, and re-verifies all historical Ed25519 receiving signatures, sequence/predecessor/event digests and duplicate/conflicting register checks. Removed, added, modified, symlinked or re-signed truncated archives are rejected against the independent pinned head.
- `test_witness_publication_archive_receipt_export_v107.py` adds **19 positive/negative regressions**, including zero/one/two historic receipts, replaced export signer and historical recipient roster, forged original receipt signature even with recalculated SHA-256, stale external high-water, altered manifest inventory and omitted earlier records. Linux Bluetooth CI runs them.
- **Trust limitations:** an export of signed historical receipt commitments does NOT contain all original underlying v10.4 or earlier archived files or prove independent durable off-device custody. No BLE transfer, protected external high-water service, cross-system atomic storage, race-free filesystem snapshots, independent remote storage or production authorization is implemented. Historical public keys and external pins must actually remain independently controlled.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v10.6 SHA-256-linked history of v10.5 receiver-signed archive acknowledgments

- `witness_publication_archive_lineage_history_v106.py` creates a **create-once, SHA-256-linked SQLite journal** retaining the exact original canonical v10.5 Ed25519 receiver-signed acknowledgment bytes for the independently verified v10.4 archive export. Every event binds the v10.4 history head, exact manifest SHA-256, full ordered inventory digest, export signer, receiving signer, nonce, event sequence and previous event digest.
- `append` independently verifies the current **complete v10.4 history export** and its stored v10.5 receipt before entering a SQLite `BEGIN IMMEDIATE` transaction. It replays the **entire preceding journal** against a separately retained previous head and pinned receiver public-key roster. Duplicate nonces, archive history and manifest digests, missing or reordered history and forged original Ed25519 signatures are rejected. `inspect` repeats all historical checks and fails closed on rollback against an independent pinned head.
- `test_witness_publication_archive_lineage_history_v106.py` adds **19 positive/negative regressions**, including two successive distinct archives, manipulated historical signatures even after recomputing local hashes, a restored database, missing early events, altered receipt commitments, stale external pin, substituted receiver roster and missing original export files. Bluetooth Linux CI runs the suite.
- **Trust limitations:** historical receipt commitments do NOT retain the original v10.4 archive files or prove independent remote durable custody. The external SHA-256 history pin and trust-key roster must be genuinely preserved independently; joint rollback of both the journal and the external pin is not prevented. This reference lacks BLE file transport, external independent checkpoint service, crash-safe cross-system atomic storage and production authorization.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v10.5 Receiver-signed exact v10.4 archive-lineage export intake

- `witness_publication_archive_lineage_intake_v105.py` independently verifies the **complete v10.4 signed archive-lineage export** against a caller's separately retained high-water SHA-256, independently pinned export signer and historical receiving Ed25519 keys. The receiving party signs an exact canonical acknowledgment binding nonce, manifest SHA-256, ordered whole-file inventory SHA-256, event count, independently pinned history head, exporter and receiver public-key identities, **HOLD/DENY**.
- A create-once SQLite intake register uses `BEGIN IMMEDIATE` and unique nonce, history-head and manifest-hash constraints; repeat receipt of the same chain is refused even with a new nonce and newly signed export manifest. Stored receipts are rechecked against the entire original export, not just stored metadata.
- `test_witness_publication_archive_lineage_intake_v105.py` adds **20 positive and negative regressions** for valid intake/readback, duplicate and alternative nonces, wrong exporter/receiver public keys, stale independently retained head, missing historic roster, forged receiving signature, missing/added/modified archive files, and modified stored receipts/inventory/receiver identity.
- **Trust boundaries:** a signed receipt proves the signed commitments and verified local reference, **not** independent durable remote custody or continued availability of original archive bytes. There is no actual BLE transport, external high-water storage, independently durable custody, race-free filesystem snapshot, atomic cross-device transfer or production authority. External trust keys and high-water marks must be genuinely preserved independently.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v10.4 Signed full v10.3 receipt-intake history export and independent replay

- `witness_publication_receipt_archive_export_v104.py` creates a **create-once signed archival directory** with every original canonical v10.3 receipt-intake history event and the embedded unmodified **v10.2 Ed25519 receiver-signed receipt bytes**. A separate export Ed25519 key signs the canonical manifest, binding the complete ordered filename inventory, SHA-256 per event, event count and externally retained v10.3 history head.
- Independent inspection requires an **externally retained history SHA-256**, a separately trusted exporter's Ed25519 public key and a roster of all historic receipt recipients. It validates the complete signed manifest and exact file set, builds a fresh **in-memory SQLite journal**, then replays all historical Ed25519 receiving signatures, sequence numbers, predecessor hashes, canonical event hashes and uniqueness checks. Missing, added, tampered, symlinked and re-signed truncated archives are refused.
- The reference archive is bounded to **32 historical records, 16,384 bytes per record and an 8192-byte manifest**. `test_witness_publication_receipt_archive_export_v104.py` adds **19 positive/negative regressions**, including zero/one/two historical entries, wrong exporter/recipient key, forged historic receiver signature even with recalculated SHA-256, stale independent pin, changed signed inventory and missing earlier events.
- **Critical trust limitation:** this is a transport-independent archival verification prototype. It exports signed receipt commitments, NOT original v10.1 or earlier source archive bytes. No independently durable remote storage, protected external high-water service, actual BLE transfer, race-free filesystem snapshots, crash-safe cross-system atomic receipt or production authorization is implemented. External trust anchors must genuinely be retained independently.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v10.3 Full history of v10.2 receiver-signed archive receipts, independently pinned rollback detection

- `witness_publication_receipt_archive_lineage_v103.py` adds a **create-once, SHA-256-linked SQLite journal** retaining the exact original canonical v10.2 Ed25519 receiver-signed receipt bytes. Each event binds the v10.1 archive-history high-water SHA-256, full manifest SHA-256, ordered inventory digest, trusted export and receiver identities, nonce, event sequence and predecessor event digest. Every historical read replays **every** receiver signature, canonical event, predecessor/hash link and uniqueness constraint against an **independently retained latest journal SHA-256** and pinned public-key roster.
- Before a new append, the implementation independently verifies the **complete v10.1 signed receipt-history archive** and its registered v10.2 receiving acknowledgment. Under SQLite `BEGIN IMMEDIATE` the full existing intake history is reverified against the externally retained previous head. Duplicate nonces, archive history and manifest digests, altered historic signatures, missing events, forked or rolled-back history are rejected.
- `test_witness_publication_receipt_archive_lineage_v103.py` adds **19 positive/negative regressions**, including two successive distinct archives, wrong or stale independently pinned head, removed or mutated events, forged historic Ed25519 signatures despite recomputed local hashes, untrusted recipient keys, altered source register, missing original archive file and database restoration. Linux Bluetooth CI runs them.
- **Trust limits:** the journal retains signed receipt commitments, NOT original v10.1 export bytes or earlier source files. Historical signature verification does not prove that independent remote custody exists. The external journal pin and signing-key roster must actually be managed independently. This reference does not implement a protected external checkpoint service, BLE file transfer, remote persistence, cross-database atomic handoff, or publication authorization.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v10.2 Receiver-signed exact v10.1 receipt-history archive intake

- `witness_publication_receipt_archive_intake_v102.py` independently reconstructs and verifies the **entire v10.1 signed archive** against an externally retained latest history SHA-256, independently pinned archive-exporter public key and all historical receipt-signing public keys. It then creates a canonical **Ed25519 receiver-signed receipt** binding an explicit nonce, exact signed manifest-file SHA-256, complete ordered file inventory SHA-256, historical chain head, record count, archive exporter and receiver public-key identities and **HOLD/DENY**.
- A create-once local SQLite register with `BEGIN IMMEDIATE` and UNIQUE nonce, history-head and manifest-digest controls prevents duplicate, competing and replayed receipts, **including re-signed archives with different nonces but the same independently pinned history head**. Every stored-receipt readback rechecks the full original archive and designated receiver signature.
- `test_witness_publication_receipt_archive_intake_v102.py` adds **20 positive and negative regression cases** for valid intake and readback, duplicate and alternative nonces, wrong exporter/receiver public keys, stale external high-water digest, missing historical recipient roster, forged signed acknowledgment, missing/extra/tampered archive files, and modified stored receipts/inventory/receiver identity.
- **Trust limitations:** this local reference does not implement BLE transport, external high-water storage, independently durable off-device custody, race-free filesystem snapshots, cross-database atomic handoff, or authority to publish. v10.1 contains original historical **signed receipt commitments**, not all prior underlying source files. A valid receipt cannot prove an independent custodian still possesses those original files.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v10.1 Signed complete v10.0 receipt-history export and independently pinned verification

- `witness_publication_receipt_history_export_v101.py` creates a **create-once signed archival directory** with the exact canonical v10.0 receipt-history events. Every event retains the original unmodified **v9.9 Ed25519 receiver-signed receipt bytes**. A separate export Ed25519 identity signs a canonical manifest binding the complete ordered list of filenames, SHA-256 per event, event count and externally retained latest v10.0 history SHA-256.
- Independent inspection checks the **externally retained high-water digest**, a separately trusted exporter public key and all historical receipt-recipient public keys. It checks signed manifest and exact file set, recreates the history in **fresh in-memory SQLite**, and fully replays all historical Ed25519 recipient signatures, sequence numbers, predecessor hashes, canonical event hashes and replay/uniqueness rules. Missing, added, modified, symlinked and re-signed truncated exports fail closed.
- The reference export is bounded to **32 historical records, 16,384 bytes per record and an 8192-byte manifest**. `test_witness_publication_receipt_history_export_v101.py` adds **19 positive/negative regressions**, including zero/one/two historical entries, forged signature despite recalculated SHA-256, stale external high-water, wrong exporter/recipient key, changed signed inventory and missing earlier events.
- **Critical trust boundary:** these archives contain signed receipt commitments but NOT the full original v9.8 or earlier export files. No claim is made of independent durable custody, verified remote storage, protected external high-water service, real Bluetooth file transport, crash-safe cross-system atomic storage or race-free filesystem snapshots. Externally pinned trust anchors and keys must be genuinely preserved independently.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v10.0 Full v9.9 receiver-signed receipt history with independent rollback verification

- `witness_publication_receipt_history_lineage_v100.py` introduces a **create-once, SHA-256-linked SQLite journal** containing each exact canonical v9.9 Ed25519 receiver-signed receipt in its original bytes. Every event binds the exact signed v9.8 history-export manifest SHA-256, canonical inventory digest, separately retained source high-water SHA-256, source exporter, recipient, unique nonce, event sequence and previous event digest.
- `append` first independently verifies the **complete current v9.8 receipt-history export** and the source v9.9 receipt register. Under SQLite `BEGIN IMMEDIATE`, it fully replays all preceding receiver signatures and hash links against the **independently retained expected journal head** before extending the history. Duplicate nonce, source-history head and export manifest are rejected. `inspect` rechecks **every historical Ed25519 recipient signature** and canonical event, detects missing/reordered/forked events, and rejects rollback against the independent head.
- `test_witness_publication_receipt_history_lineage_v100.py` adds **19 positive/negative regressions**, including two successive distinct source archives, changed original receipts, forged historical signatures even after recomputing local hashes, altered inventory, untrusted recipient roster, missing records, stale caller-pinned head and restored local database. Bluetooth Linux CI runs these tests.
- **Critical trust boundary:** these history entries retain **signed receipt commitments**, NOT the complete underlying v9.8 archive bytes. Historical re-verification proves signature and hash integrity, not continuing remote file custody. External high-water marks and trusted signing keys must actually be managed out of band. There is no hardware-backed external checkpoint service, BLE file transfer, independent durable custody, crash-safe cross-system atomic transaction or approval for production release.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v9.9 Receiver-signed exact v9.8 receipt-history archive intake

- `witness_publication_receipt_history_intake_v99.py` first independently replays the **complete v9.8 signed v9.7 receipt-history export** against an independently retained SHA-256 chain head, pinned exporter's public key and all historical receipt signers. Its recipient-signed canonical Ed25519 receipt binds an explicit nonce, exact signed manifest-file SHA-256, canonical SHA-256 inventory of **every** historical record, historic high-water digest, count, exporter and recipient identities and **HOLD/DENY**.
- A create-once local SQLite intake register uses `BEGIN IMMEDIATE` and UNIQUE constraints for nonce, historic high-water digest and manifest digest. A new nonce or a newly signed exporter manifest cannot bypass history-level duplicate denial. Readback revalidates the full original export and signed receiver receipt.
- `test_witness_publication_receipt_history_intake_v99.py` provides **20 regression cases** covering correct signed receipt and readback, duplicate and alternative nonces, substituted exporter and receiver keys, stale history anchor, missing historic roster, forged signed acknowledgment, missing, added or modified original records, and tampering with stored receipt, inventory or receiver.
- **Trust boundaries:** this is a local reference intake. Neither real Bluetooth transmission, independently controlled durable remote storage, atomic cross-device transfer, protected external high-water management nor race-free filesystem snapshots are implemented. The original signed history records commit to past evidence; they do not prove an independent custodian still possesses original v9.5 archive bytes. A compromised external pin defeats local rollback detection.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v9.8 Signed full v9.7 export-receipt history archive with independent verifier

- `witness_publication_archive_receipt_export_v98.py` creates a **create-once signed history-export directory** with every original canonical v9.7 receipt-history event (including unaltered original v9.6 Ed25519 receiver-signed receipt bytes), an ordered file inventory, each SHA-256, event count and externally retained history SHA-256. A distinct, independently trusted exporter identity signs the entire manifest.
- The verifier requires **the independently retained latest history SHA-256**, a separately trusted exporter public key and a pinned roster of all historic receipt recipients. It verifies the manifest signature, exact complete file set and canonical hashes, reconstructs the original history in **fresh in-memory SQLite**, then replays **all** historic Ed25519 receipt signatures, sequence/predecessor/event digests and duplicate/conflicting registration rules. A re-signed shortened inventory cannot satisfy an independently retained high-water digest.
- Reference export supports **up to 32 history records of 16,384 bytes each**, with an 8192-byte manifest limit. `test_witness_publication_archive_receipt_export_v98.py` adds **19 positive/negative regressions** covering 0/1/2 records, missing or extra files, symlinks, incorrect external anchors/exporter or recipient keys, forged original receiver signatures with recomputed hashes, re-signed truncation, changed inventory and stale source checkpoints. Linux Bluetooth CI runs the suite.
- **Trust boundary:** signed receipt continuity is not proof of actual off-device delivery, durable independent custody or continued availability of original v9.5 archive bytes. Protected external high-water retention, independent signer trust, atomic cross-system commits, race-free filesystem snapshots, BLE transport and production release authority are not implemented.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, public release, installation, publication or deployment.


## v9.7 Full v9.6 receiver-signed intake-export receipt history and rollback checks

- `witness_publication_archive_intake_lineage_v97.py` introduces a **create-once, SHA-256-linked SQLite history** for the exact original canonical v9.6 Ed25519 receiver-signed receipt bytes. Each event binds the export-history head, whole manifest SHA-256, canonical inventory SHA-256, export signer, unique nonce, receiving signer, event sequence and previous event digest.
- `append` first independently rechecks the **complete current v9.5 intake-history export** and the source v9.6 registered signed receipt, then under SQLite `BEGIN IMMEDIATE` fully replays all preceding receipts against a caller-supplied **independently retained latest journal SHA-256**. Competing or repeated nonce, history head and manifest SHA-256 are refused. Each `inspect` rechecks **every historical Ed25519 recipient signature**, canonical bytes, strict sequence, predecessor digest, event hash and independent recipient-key roster, and rejects rollback/forks/missing history.
- `test_witness_publication_archive_intake_lineage_v97.py` adds **19 positive/negative regressions**, including two successive distinct original signed receipts, duplicate intake, stale independent pins, restored database, deleted earlier event, forged recipient signature or altered inventory even with recomputed hashes, untrusted key roster, changed source register and missing original export file. The Bluetooth Linux workflow runs them.
- **Trust limits:** the history preserves **signed receipt commitments**, not all v9.5 original export files. Historical replay alone cannot establish that an independently operated custodian durably retains any files. External high-water marks and public keys must be genuinely preserved independently; joint rollback of both the local journal and the independent pin defeats this check. Source and history journals are not a cross-database atomic transaction. No BLE transfer, protected external anchoring service, production authorization or public deployment is implemented.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v9.6 Receiver-signed exact v9.5 archive-intake export with replay rejection

- `witness_publication_archive_intake_v96.py` independently verifies the **entire v9.5 signed archive-intake history export** against a caller-retained latest SHA-256, independently pinned exporter key and historical recipient roster. The receiving party creates a canonical Ed25519 signature binding the exact export-manifest SHA-256, SHA-256 of the entire ordered file inventory, latest chain head, event count, nonce, exporter and receiver public-key identities. All outcomes remain **HOLD/DENY**.
- A create-once local SQLite register uses `BEGIN IMMEDIATE` and uniqueness on nonce, independently pinned history head and exact manifest hash. A repeat receipt for the same history is refused **even under a different nonce and a newly re-signed manifest**. Every readback rechecks the full original export and receiver signature, not just stored metadata.
- `test_witness_publication_archive_intake_v96.py` adds **20 regression cases** covering correct receipt and readback, duplicate and alternate nonces, replaced signer, wrong external history anchor, missing trust roster, forged signature, missing/extra/altered original files and tampered stored receipt/inventory or receiver. Linux Bluetooth CI runs them.
- **Trust limitations:** this local reference receipt **does not** prove that an independently operated remote system retained any files. The v9.5 export contains v9.4 signed receipt commitments but not original v9.2 archive files or v8.3 original source archives. Neither actual Bluetooth transfer nor independently controlled durable storage, external high-water service, cross-system atomic transactions or race-free filesystem snapshots are implemented; independent keys and high-water marks must be genuinely preserved out of band.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v9.5 Signed complete archive-intake history export and independent replay

- `witness_publication_archive_export_v95.py` creates a **create-once signed export directory** containing every original canonical v9.4 intake-history event, including its **unaltered original v9.3 Ed25519 receiver-signed archive receipt**. A separate export identity signs the canonical manifest with exact ordered filenames, SHA-256 for each event, count and the caller's independently retained latest journal SHA-256.
- Independent verification requires an **externally pinned history head**, an **independently trusted exporter public key**, and a pinned roster of historic receiving public keys. The receiver checks the exact file set, signed manifest, SHA-256 inventory, event order and sizes; reconstructs a **fresh in-memory SQLite history**; and replays **all** historic Ed25519 receiver signatures, sequence numbers, predecessor hashes and duplicate/conflicting receipt constraints.
- Bounded reference: **32 exported records**, each up to **16,384 bytes**. `test_witness_publication_archive_export_v95.py` adds **19 positive/negative regressions**, including zero/one/two events, missing/extra file, symlink, invalid manifest or historical receiver signature with recomputed hashes, re-signed truncation attempt, altered signed inventory and stale external head. The Bluetooth Linux workflow runs them.
- **Limitations:** the export contains original **receipt commitments**, not all v9.2 archive bytes or historic v8.3 original source files. A valid verified receipt does **not** prove continued independent physical custody. The signed export does not implement a protected external high-water service, real Bluetooth transmission, production release, atomic cross-system commits, or race-free hardware durable file publication; externally pinned keys and high-watermarks must be truly independent.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v9.4 Complete signed archive-intake history and independently pinned rollback checks

- `witness_publication_archive_lineage_v94.py` adds a **create-once SQLite SHA-256-linked journal** recording each exact original v9.3 Ed25519-signed archive receipt as canonical base64, its specific receiver and exporter public-key identities, archive-history high-water SHA-256, full inventory and manifest SHA-256, unique nonce and previous journal digest. Every historical read replays **all** stored Ed25519 receiver signatures and chain links against a caller-supplied, independently retained latest journal SHA-256 and independently pinned recipient roster.
- Before a new append, the implementation independently verifies the entire **current v9.2 archive** and the source v9.3 receipt register (including all historic recipient signatures contained in the archive), then uses SQLite `BEGIN IMMEDIATE` to recheck the complete prior receipt history against the external high-water digest. Duplicate nonces, archive histories and manifests, manipulated historical receipts, missing/reordered events, forked or rolled-back registers and changed recipient keys are rejected.
- `test_witness_publication_archive_lineage_v94.py` adds **19 positive/negative regressions**, including two successive distinct archives, wrong or stale external head, incomplete history, recomputed hash after forged recipient signature, altered signed inventory, wrong recipient key, source register manipulation and full local database restoration. The Bluetooth Linux CI workflow runs these tests.
- **Critical limitations:** this local history preserves original **signed receipt commitments**, not all v9.2 original archive bytes. Historical signature verification does not prove continued independent physical storage. External high-water pins and signing keys must genuinely be managed independently; simultaneous rollback of both defeats this check. There is no cross-database atomic commit, actual BLE transfer, protected external anchoring service or permission to release.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v9.3 Receiver-signed exact v9.2 archive intake with replay denial

- `witness_publication_receipt_intake_v93.py` first independently verifies the **complete v9.2 signed receipt-history archive** against an externally retained latest SHA-256, independently pinned archive-exporter public key and all historical recipient public keys. The receiving party then signs an exact canonical commitment binding a caller nonce, manifest-file SHA-256, ordered whole-file inventory SHA-256, archive history head, record count, archive exporter and designated receiver identity, with immutable **HOLD/DENY**.
- A create-once SQLite reference register uses `BEGIN IMMEDIATE` and uniqueness on nonce, independently pinned history SHA-256 and exact signed-manifest SHA-256. A second intake for the same history is denied even under a different nonce, newly generated export signature or changed recipient. Readback revalidates the full archive and original receiver signature, not merely the stored digest.
- `test_witness_publication_receipt_intake_v93.py` adds **20 positive and negative regression tests** for full intake, registered readback, duplicate nonce, new nonce on same history, re-signed archive conflict, forged receiver signature, untrusted exporter or receiving key, wrong historical receiver roster, stale external high-water digest and modified/missing/extra original archive files or stored register fields.
- **Limits:** this is a local reference intake, not proof of durable independent storage or external acknowledgement; no real Bluetooth transfer, remote archival custody or protected external high-water service has been implemented. Two filesystem reads during verification are not an atomic filesystem snapshot, and the local register does not itself prevent rollback if the separate high-water anchor is compromised. It contains original *receipt-history commitments*, not historic v8.9 full dossiers or v8.3 original source archives.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v9.2 Signed receipt-history export and complete independent recipient replay

- `witness_publication_receipt_archive_v92.py` creates a **create-once export folder** containing the exact original canonical v9.1 journal events, each of which embeds its **unaltered original v9.0 Ed25519 receiver-signed receipt bytes**. A separate export signing key signs a canonical manifest binding the complete ordered file inventory, SHA-256 per event and the independently supplied journal head.
- A receiver supplies its **independently retained latest journal SHA-256**, a separately trusted exporter public key, and a pinned roster of all historic receiver signing keys. It checks the signed manifest and exact file set, reconstructs the journal into **fresh in-memory SQLite**, and replays **all** historic Ed25519 receiver signatures, sequence numbers, previous digest links and duplicate/conflicting receipt constraints.
- The reference archive is limited to **32 journal events**, each at most 16384 bytes. It rejects missing/extra records, symlink entries, noncanonical JSON, forged signatures even with recomputed hashes, wrong public keys, stale history anchors and a re-signed truncated inventory.
- `test_witness_publication_receipt_archive_v92.py` adds **19 positive/negative regressions**, including zero/one/two historical entries, deletion of an earlier event, forged receiver signatures, changed inventory, signed-manifest truncation attacks and source rollback. Linux Bluetooth CI runs the suite.
- **Critical limitations:** the export contains the original *receiver receipt commitments*, not the full original v8.9 dossier files or v8.3 source archives. Cryptographic replay does **not** establish continuing availability at independently operated storage. External high-water pins and public keys must be independently managed; the reference does not implement tamper-proof storage, remote custody, atomic cross-system commits, race-free filesystem snapshots, BLE transport, or deployment authorization.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v9.1 Full receiver-signed export receipt history with external rollback protection

- `witness_publication_receipt_lineage_v91.py` adds a **create-once, SHA-256-linked SQLite receipt journal** that preserves the exact v9.0 Ed25519-signed receipt bytes for every accepted export, along with each receipt's history head, signed manifest SHA-256, canonical file inventory SHA-256, exporter identity, recipient identity, nonce and previous journal hash.
- Each `append` first independently rechecks the **complete current v8.9 dossier-history export** and the registered v9.0 receipt, using the caller-pinned historical sender/receiver/anchor keys, manifest exporter and receiving public key. Under `BEGIN IMMEDIATE`, it fully replays all historical receipt signatures against an **independently retained expected journal digest**, then refuses duplicate nonces, export-history hashes or manifest hashes before committing the new event.
- Each `inspect` verifies every previous event's canonical bytes and sequence, hash linkage, replay uniqueness and **Ed25519 receiver signature** against an independently pinned public-key roster. Missing, changed or reordered history and a mismatched independently supplied latest digest fail closed. Every result remains **HOLD / DENY**.
- `test_witness_publication_receipt_lineage_v91.py` contributes **19 tests**, covering two distinct receipt histories, tampered signed inventories, forged historical receiver signatures even after recomputing the journal digest, deleted earlier events, stale anchors, wrong recipient keys, modified source register, missing original files and database restoration.
- **Critical limits:** historical replay confirms prior signed *receipt commitments*, but does not re-open all original v8.9 export bundles or guarantee their continuing remote availability. Signing keys and the external high-water digest must actually be independently retained; restoring both the database and that external reference together defeats this local check. The source receipt register and journal are **not a cross-database atomic transaction**. This reference neither transfers files over Bluetooth nor proves separate remote custody, production readiness or release authority.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or production deployment.


## v9.0 Independently signed full dossier export reception

- `witness_publication_receipt_v90.py` independently validates the *entire* v8.9 signed dossier-history export before constructing an Ed25519 receiver receipt. The receipt binds a caller-provided unique nonce, exact SHA-256 of signed export manifest bytes, complete canonical original dossier-file inventory SHA-256, independently supplied history high-water SHA-256, event count, independently pinned exporter identity and a separately pinned recipient identity. All decisions remain **HOLD/DENY**.
- A create-once local SQLite register uses `BEGIN IMMEDIATE` and uniqueness on nonce, history high-water digest and manifest digest. A second receipt for the same history is refused **even under a different nonce and a newly signed exporter manifest**. Recorded receipts are reverified with the current exact export and all historical sender/receiver/three-anchor-witness signatures whenever inspected.
- `test_witness_publication_receipt_v90.py` adds **19 positive/negative regressions**, including sender/exporter replacement, changed receipt nonce, untrusted recipient, forged receiver signature, altered original dossier file or manifest, missing/extra file, symlink, changed stored inventory or receiver, and competing new exporter manifest over the same independently pinned history. The Bluetooth Linux CI workflow runs them.
- **Trust boundaries:** this is a local reference intake and **does not** deliver files over real Bluetooth, prove a remote party obtained or durably stored them, or perform a cross-system transaction. The dossier history export itself does not include v8.3 original source archives. Receipt verification reads files after prior verification; the resulting signature is not a race-free filesystem snapshot. Real remote custody, independently retained high-water references, protected signing keys, and crash-safe delivery remain separate work.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, installation, public release, publication or deployment.


## v8.9 Signed complete publication-dossier history export and independent receiver replay

- `witness_publication_export_v89.py` creates a **signed, create-once export folder** with an exact canonical Ed25519 manifest and every original v8.8 publication-dossier history event in ordered `dossier-NNNNNN.json` files, each named and SHA-256-bound in the manifest. The reference export is intentionally limited to **32 records of at most 8192 bytes each**.
- Prior to export, the entire local v8.8 history is replayed under a consistent database snapshot against a caller-supplied, **independently retained latest history digest**, independent base checkpoint (sequence/previous/head) and pinned signer rosters. The output manifest itself is signed by a separately designated exporter key; creation uses an isolated staging folder and does not overwrite an existing export.
- A receiver separately supplies its trusted exporter public key, independent high-water history digest, base anchor and sender/receiver/three-anchor-witness public keys. It checks the signed manifest, exact file set and byte hashes, rebuilds a **fresh in-memory SQLite history**, then reruns every v8.8 Ed25519 sender/receiver signature and all historical 2-of-3 anchor attestations, including any conflicting third witness. Re-signed or reordered evidence is not accepted without independently pinned matching history continuity.
- `test_witness_publication_export_v89.py` adds **19 regressions** including zero/one/two-event history, missing/extra files, invalid signatures, wrong external pins, untrusted signers, symlinks, attempt to hide missing events by re-signing the manifest, and changed historic sender signature with recomputed file and outer-manifest hashes. The Bluetooth Linux CI workflow executes this suite.
- **Limits:** this bundle contains the original *dossier history records*, not the historic v8.3 original archives. It does not prove real independent publication or retention by external custodians. Exporter and reviewer keys in CI are simulated, and no independent high-water service or BLE transport is implemented. The isolated folder rename does not by itself guarantee crash-safe hardware persistence, race-free source and destination custody, or an atomic cross-system commit. A compromised external pin together with local history can defeat rollback detection.
- **GO-13 HOLD / authorization DENY**; Draft only. No merge, public release, installation, publication or deployment.


## v8.8 Complete signed publication dossier lineage and independently pinned rollback check

- `witness_publication_lineage_v88.py` builds a **create-once local SQLite SHA-256-linked journal** for historical v8.7 sender-signed publication handoff packets and receiver-signed acknowledgements. It preserves each packet and acknowledgement's **exact canonical signed bytes** alongside the original external anchor sequence, predecessor, successor, nonce and signer identities.
- The caller pins the **starting anchor sequence / predecessor / digest**, a separate **latest dossier-history SHA-256**, and independent sender, receiver and three-key anchor reviewer rosters. Each full replay verifies every historical 2-of-3 ANCHORED and PENDING attestation (including a conflicting third), the sender signature and exact receiver-acknowledgement binding. Successive entries must link predecessor-to-successor without missing sequence steps, duplicate nonces or conflicting hashes.
- `append` first validates the source v8.7 dossier against the **current complete v8.5 custody journal** and then uses `BEGIN IMMEDIATE` plus full previous history replay to reject stale external pins and competing or replayed publication transfers. The history read is purely observational: no external anchor publication.
- `test_witness_publication_lineage_v88.py` contributes 20 regression cases, covering two sequential dossiers, stale pins, restored database, deleted earlier event, changed embedded signatures with recomputed hashes, untrusted historic identities, conflicting third signed anchor attestation and changed source custody journal. Linux Bluetooth CI executes the suite.
- **Limitations:** historical replay proves exact signed dossier continuity, **not continued presence of original v8.3 archive bytes** or that an external custodian actually accepted a publication. Caller-supplied pins and rosters must genuinely originate from independent protected storage; simultaneous rollback of all local records and external pins is not detected. The source register and this history journal are not atomically committed together. This module offers no real Bluetooth transport, permission, merge or release authority.
- **GO-13 HOLD / authorization DENY**; Draft PR only. No merge, installation, publication or deployment.


## v8.7 Dual-signed, receiver-bound pending anchor publication dossier

- `witness_publication_dossier_v87.py` verifies the complete v8.5 historical custody journal via the v8.6 external-anchor succession verifier; only **exactly one pending successor** to a separately pinned external checkpoint can be handed off.
- The signed sender dossier binds its unique nonce, external checkpoint sequence / predecessor / SHA-256, pending successor sequence / digest, **every canonical anchored and pending 2-of-3 Ed25519 vote** (including any third vote), sender public-key identity, designated receiver public-key identity and immutable HOLD/DENY. The receiver separately signs a canonical acknowledgement of the **exact SHA-256 of the signed sender packet**.
- A local create-once SQLite receipt register uses `BEGIN IMMEDIATE` and uniqueness on nonce, anchored predecessor hash and pending successor hash. Repeated attempts under a different nonce, mismatched sender/receiver identities, altered acknowledgement, conflicting witness signatures, and changes to the original historical journal are denied. Readback rechecks packet, receiver acknowledgement, all witness votes and the entire historic journal.
- `test_witness_publication_dossier_v87.py` adds **21 regression cases** including valid handoffs, duplicate/alternate nonce, swapped identities, modified recipient signature, conflicting third witness and replay of an old acknowledgement.
- **Safety limits:** this is a simulated, local evidence handoff, **not a publication action or an independently acknowledged external anchor**. Anchors and 3-key rosters in CI are ephemeral; quorum signatures alone do not prove separate organizations or off-device custody. The local register is not independently rollback-anchored and does not implement a real BLE transport or crash-safe cross-system commit. A valid dossier remains `PENDING_PUBLICATION_HANDOFF` with HOLD/DENY.
- **GO-13 HOLD / authorization DENY**; Draft PR only. No merge, production installation, publication, release or deployment.


## v8.6 External high-water anchor succession and interrupted-publication review

- `witness_external_anchor_v86.py` independently compares the complete local v8.5 archive-custody receipt lineage against an **externally supplied anchor sequence, latest SHA-256 and previous SHA-256**. The externally supplied anchor itself needs at least two matching Ed25519 attestations from a separately pinned 3-key roster, and all provided signatures—including a third conflicting one—are verified.
- `ANCHORED` is returned only for exact sequence/hash agreement and **no pending successor votes**. A local journal exactly **one event ahead** may return `PENDING_EXTERNAL_PUBLICATION` only if its final event points to the separately pinned anchor and two distinct custodians sign the exact pending sequence, previous hash and proposed new hash. Two or more unpublished transitions, missing events, forged signatures, wrong pins, duplicate signers and conflicting votes fail closed.
- `test_witness_external_anchor_v86.py` adds 19 positive/negative regressions including genesis, completed and pending succession, second-generation transition, missing quorum, conflicting third signer, modified historical receipt journal and denial of authority escalation. These tests run in Bluetooth Linux CI.
- **Important:** a signed `ANCHORED` claim is **not proof of independent external publication**. The expected anchor sequence and hashes must genuinely be obtained from an independent, protected system; the three Ed25519 keys are ephemeral simulated CI identities and attestations alone do not prove independent storage. This module performs no write, re-anchoring, recovery or publication and makes no authority decision. A compromise of both the external anchor and local ledger still defeats rollback detection.
- **GO-13 HOLD / authorization DENY**; Draft PR only. No merge, installation, public release, or deployment.


## v8.5 Hash-linked historical archive custody attestations

- `witness_archive_custody_lineage_v85.py` adds a local create-once SQLite custody-history ledger. Each record binds the exact historical v8.4 quorum receipt bytes, the 3-key independently pinned roster, archive nonce, original archive/manifest/inventory SHA-256 commitments and the previous receipt-lineage hash.
- `append` first independently verifies **the complete original v8.3 archive**, original historical receipt keys, and every supplied v8.4 custodian signature from the source register. Under `BEGIN IMMEDIATE` it then replays all previous events and signatures, checks a **separately retained expected high-water SHA-256**, and rejects duplicate nonce, archive head or signed manifest hash.
- Every `inspect` replays the **complete** receipt history and verifies all signed 2-of-3 quorums, including a conflicting third signer, against the separately supplied trusted public key roster. Missing records, signatures, altered predecessor links, forged receipt bytes and wrong external anchors fail closed.
- `test_witness_archive_custody_lineage_v85.py` contributes 18 tests, including multiple historical archives, third-custodian equivocation, replay, source alteration, missing earlier entry, forged historical signature, stale pin and whole-database restoration. Linux Bluetooth CI executes them.
- **Critical limitations:** the lineage journal retains signed custody receipts and their digest commitments but **does not replicate the original archive files**. Reading its historical entries validates the signatures and chain links, not renewed remote availability of every archived original. The reference does not enforce actual independent custody, compare-and-swap publication to an external anchoring service, crash-safe cross-system synchronization, trusted time, physical write-once protection or real BLE transfer. If both local history and the supposedly independent high-watermark are rolled back, this module cannot detect it.
- **GO-13 HOLD / authorization DENY**; Draft PR only. No merge, installation, public release or deployment.


## v8.4 Archive custody quorum and conflict detection

- `witness_archive_custody_v84.py` verifies the entire v8.3 full-original archive against a separately supplied lineage high-water digest and pinned archive/exporter/transfer/recipient signing keys, then computes a canonical SHA-256 digest of **all original archive file names and exact file bytes**.
- A custody receipt is separately signed with Ed25519 by a pre-pinned custodian, binding a unique nonce, lineage digest, signed archive manifest SHA-256, complete inventory SHA-256, archive count and immutable **HOLD/DENY**. Two distinct signers out of a separately pinned 3-key roster are mandatory; **all supplied receipts** must agree, including the third (a conflicting signed witness vetoes).
- A create-once local SQLite intake register uses `BEGIN IMMEDIATE` and uniqueness constraints on nonce, lineage high-water digest, and signed archive manifest digest. Readback re-verifies the complete archive plus the saved quorum signatures; replay, substituted archive files, duplicate signers and competing receipt records fail closed.
- `test_witness_archive_custody_v84.py` adds 17 negative/positive regression cases. The Bluetooth Linux CI workflow includes them.
- **Trust limitations:** three signing keys created in the same CI run are *not* independently operated storage/custody. This does not copy data to independently managed machines, prove persistent remote availability, perform a cross-system atomic transfer, guarantee race-free file snapshots, anchor the register to an independent anti-rollback service, or implement real Bluetooth transport. The recipient's signing process, local storage, and external high-water pin must be secured independently.
- **GO-13 HOLD / authorization DENY.** Draft PR only. No merge, production installation, public release or deployment.


## v8.3 Complete original transfer bundle archival and independent history replay

- `witness_complete_archive_v83.py` creates a local **create-once archive** containing each original v8.0 transfer bundle (signed manifest plus every original entry byte), its corresponding v8.2 signed receipt lineage event, and one signed canonical top-level archive manifest. Archive export is intentionally bounded to **8 full historical receipts**, each containing up to **32 original handoff entries**.
- Archive creation first verifies the entire source v8.2 receiver lineage with caller-pinned recipients and an **externally supplied latest lineage digest**. It then verifies each original v8.0 manifest, full file inventory, all embedded sender/receiver signatures and the distinct recipient's signed receipt, before copying exact bytes into a private staging folder and atomically renaming that folder into its final location.
- `inspect` verifies the archive-signing key pinned outside the archive, checks every exact file and directory, requires the external lineage high-watermark, fully verifies each original v8.0 bundle and signed receipt, reconstructs the entire v8.2 receipt lineage into an **in-memory SQLite audit database**, and replays every historical receipt signature and hash link. Missing original documents, unexpected files, modified evidence, unknown keys and wrong anchors are denied.
- `test_witness_complete_archive_v83.py` adds 16 regressions for single and multiple archived original bundles, missing or modified originals, incomplete history, invalid archive signature, stale external lineage anchor, unexpected directories, overwrite and changed source evidence.
- **Critical limitations:** all three layers are local reference storage. The archive is not physically write-once, independently retained off-device, or anchored by an external service. The manifest signature does not guarantee completeness if the caller's external lineage head is compromised. Copy and source verification across directories are not a cross-system atomic transaction; symlink/TOCTOU hardening and remote custodian verification need separate review before any production use. Nothing authorizes execution or transport.
- **GO-13 HOLD / authorization DENY**. Draft PR only. No merge, installation, public release or deployment.


## v8.2 Full signed receiver-receipt lineage with separately anchored high-watermark

- `witness_receipt_lineage_v82.py` adds a local create-once, SHA-256-linked SQLite **receiver receipt journal**. Each event commits to the prior event hash, the exact v8.1 signed receiver receipt bytes, its nonce, manifest digest, inventory digest, target v7.9 lineage digest, recipient identity, and immutable HOLD/DENY policy.
- The append operation verifies the source v8.1 receipt register **and the entire original bundle** against independently pinned exporter, sender, historic receiver and new recipient keys, then replays all prior journal signatures under `BEGIN IMMEDIATE` before inserting. The new journal also verifies the embedded signature again before committing.
- Every read validates the full historical sequence and every historical Ed25519 receiver signature using a separately pinned roster. Missing or reordered events, changed receipt bytes, invalid canonical JSON, duplicate nonce/manifest/target digest, unknown keys, and mismatches with the **independently retained latest journal digest** fail closed.
- `test_witness_receipt_lineage_v82.py` adds 18 positive and negative cases, including two receipt histories, replay, stale pins, changed historical signature with a recomputed event hash, removed middle event, broken links, changed source receipts and missing bundle files.
- **Limitations:** The journal retains signed receipts and hash commitments, **not the original bundle bytes**. Original bundle contents are independently checked when an entry is appended, but cannot be revalidated from this journal alone later unless independently archived. The journal does not publish or authenticate the external high-watermark itself; simultaneous rollback of both the database and that reference remains possible. No off-device custody, trusted remote signer, crash-safe cross-system commit, or real BLE transport.
- GO-13 HOLD / authorization DENY; Draft PR only. No merge, public release, installation or deployment.


## v8.1 Independently signed full-bundle recipient receipt and anti-replay intake

- `witness_bundle_receipt_v81.py` first validates the entire signed v8.0 export manifest, its exact file set and all historical sender/receiver signatures against caller-pinned external trust keys and lineage head. Only then can the designated receiver sign its nonce, **exact manifest byte SHA-256**, canonical inventory SHA-256, entry count, independently pinned lineage digest, recipient identity, and immutable HOLD/DENY.
- The receiver's public signing key MUST be pinned outside the bundle. Canonical Ed25519 signatures are verified again upon local receipt registration and readback. A dedicated SQLite `BEGIN IMMEDIATE` receipt register rejects duplicate nonces, duplicate manifest byte hashes, and **duplicate target lineage heads even if the nonce or manifest changes**.
- `test_witness_bundle_receipt_v81.py` adds 16 positive/negative tests covering nonce replay, alternate-nonce duplicate bundles, untrusted recipient key, altered signatures, noncanonical receipts, missing or extra manifest files, signed replacement inventory, changed stored records, and a stale independently supplied chain head.
- **Limitations:** these are reference local signatures and storage, not a real independent/off-device receiver or BLE transport. The journal and this local register are not cross-system atomic. A valid receipt does not publish the evidence to independent custody, and restoring the DB together with all supposedly independent high-watermarks remains undetectable here.
- All outcomes remain **HOLD / DENY**; GO-13 HOLD; Draft PR only. No merge, production installation, public release, or deployment.


## v8.0 Independently verifiable full-lineage export manifest

- `witness_manifest_v80.py` prepares a **signed canonical transfer manifest** for the complete previously verified v7.9 handoff lineage (bounded reference export of at most 32 events). It lists exact SHA-256 byte digests for `entry-NNNNNN.json` and records the separately pinned exporter's Ed25519 identity, total entry count, final lineage SHA-256, and immutable `HOLD/DENY`.
- The receiver requires the expected **latest lineage digest from outside the received bundle**, independently pinned manifest exporter key, and independently pinned sender/receiver signer rosters. It checks the signature, exact file set, no symlinks, hash of every byte, ordered sequence, then reconstructs all entries into a **temporary in-memory SQLite audit database** and reruns the complete v7.9 cryptographic lineage verifier. No supplied SQLite database is ever trusted as receiver state.
- `test_witness_manifest_v80.py` adds 13 positive/negative tests, including empty/two-event exports, bad manifest keys and signatures, missing/extra/symlinked files, changed record bytes, duplicated JSON keys and an exporter-signed bundle with an invalid embedded receiver acknowledgement. The Bluetooth Linux CI runs them.
- **Trust limits:** exporter keys in CI are ephemeral. The transfer is **not** a hardware Bluetooth implementation, authentic independently retained external checkpoint, certified multi-party witness custody, production archive, atomic cross-system transfer, or a reason to lift GO-13. The exported bytes and the external high-water mark must be independently secured. Simultaneous rollback of all external pins and the local history remains outside this control.
- **GO-13 HOLD / authorization DENY**; Draft only. No merge, installation, publication or deployment.


## v7.9 Signed recovery handoff lineage and independent high-water verification

- `witness_handoff_lineage_v79.py` adds a new local create-once SQLite **handoff lineage journal**. Each entry commits to the precise v7.8 sender proposal and receiver acknowledgement bytes, a distinct handoff ID and target journal digest, and the SHA-256 of the previous lineage entry.
- The writer first verifies the existing v7.8 handoff register and both signatures with **caller-pinned sender/receiver keys**. It then replays the entire earlier lineage under a single `BEGIN IMMEDIATE` transaction before appending. Duplicate handoff IDs or target digests are denied.
- Every read replays all historical dual-signatures against separately supplied pinned key rosters; sequence gaps, modified receipts, mismatched hashes, invalid canonical JSON, unknown signers, forks and replays fail closed. A caller-supplied **independently retained latest journal SHA-256** must match the last event.
- `test_witness_handoff_lineage_v79.py` adds 18 tests, including consecutive handoffs, restored SQLite file, removed earlier entry, forged acknowledgement, altered event digest and stale external anchors. The Linux Bluetooth CI workflow executes them.
- **Limits:** this is a separate local audit of *previously recorded* v7.8 handoffs; it does not re-contact independent publishers, provide a cross-database atomic commit, prevent simultaneous rollback of the local lineage and externally pinned digest, provide real BLE transport, or prove separate operators and storage systems. External anchor publication and durable off-device custody are not implemented. All outcomes remain **HOLD/DENY**.
- GO-13 HOLD / authorization DENY; Draft PR only. No merge, public release, installation or deployment.


## v7.8 Dual-signed, receiver-bound recovery handoff

- `witness_handoff_v78.py` accepts only a **fully verified v7.7 pending publication** record. The sender signs a strict canonical envelope binding the unique handoff ID, actual journal ordinal and checkpoint generation, independently reported previous/latest journal SHA-256, sender public-key identity, receiver public-key identity, and immutable HOLD/DENY.
- The specifically designated receiver signs a second acknowledgement of the **exact SHA-256 bytes** of that proposal. Independently caller-pinned sender and receiver keys must differ. The receiver cannot acknowledge as another identity and an acknowledgement cannot be reused with a replacement proposal.
- A local SQLite **create-once handoff register** uses `BEGIN IMMEDIATE`, a unique handoff ID and **unique target journal digest** so the same recovery target cannot be recorded twice under a new ID. A read-side verifier rechecks both signatures, exact byte hashes and policy.
- `test_witness_handoff_v78.py` adds 15 positive and negative regressions for wrong identity, altered acknowledgement, replay, alternate ID, conflicting third publisher, already-anchored journal, modified registration, and unsafe overwrite. Bluetooth Linux CI includes the module.
- **Limits:** These are local verifiable *claims*, not an actual handoff over BLE, independent off-device receipt, multi-party consensus, atomic cross-system storage, or durable external high-water publication. SQLite integrity does not alone prevent a whole-file rollback. Even a valid handoff returns HOLD/DENY, **never recovery authorization**.
- GO-13 HOLD / authorization DENY. Draft only. No merge, production installation, publication or deployment.


## v7.7 Read-only recovery review for interrupted journal publication

- `witness_publication_v77.py` reconciles the complete locally verified **v7.6 custody journal** with a caller-provided, independently retained external journal digest. If equal, status is `ANCHORED`, otherwise only a **single pending journal entry** is eligible for further review.
- A pending entry requires at least **two distinct Ed25519 signatures from a separately pinned 3-publisher roster** binding the exact journal ordinal, checkpoint generation, predecessor SHA-256, proposed latest SHA-256, and immutable HOLD/DENY. All supplied signatures are inspected, including a conflicting third publisher, which triggers DENY.
- `test_witness_publication_v77.py` adds 15 regression cases for successful pending/anchored recognition, stale or forked external anchors, one-vs-two unconfirmed generations, duplicate/unknown signers, conflicting third acknowledgements, historical mutation, and malformed signatures/JSON.
- **No actual recovery operation is performed**. An acknowledged pending entry remains `PENDING_EXTERNAL_PUBLICATION` with HOLD/DENY, and publication must be performed by an independent authorized service not implemented here. The external digest must be genuinely independently held: simultaneous rollback of that digest and the local journal remains outside this reference control.
- All publisher keys are disposable CI fixtures; simulated parties are not independently operated systems. No trusted time, multi-device durability, production authority, or working BLE transport.
- **GO-13 HOLD / authorization DENY. Draft PR only. No merge, publication, installation or deployment.**


## v7.6 Local custody receipt succession journal and crash-recovery evidence

- `witness_custody_journal_v76.py` records the full **verified v7.5 custody receipt set** in a local SQLite journal using `BEGIN IMMEDIATE`, `synchronous=FULL` and SHA-256-linked records. Each record binds journal ordinal, checkpoint generation, predecessor and successor digest, historical chain state, and **exact receipt bytes** from all available custodians.
- Every read revalidates all journal links and original Ed25519 custody signatures using separately pinned public keys. Duplicate records, missing generations, changed receipts, conflicting predecessor heads, invalid signatures, and stale externally supplied journal digest **fail closed**.
- `test_witness_custody_journal_v76.py` includes two-generation succession and negative regressions for altered or missing records, replay, insufficient custody and incorrect trust anchors.
- A crash after local journal commit but before publication of the externally retained latest journal digest leaves a deliberate **HOLD/DENY** gap. The module **does not** automatically recover or publish the missing external digest. Caller must independently verify and reconcile the external anchor; local SQLite and three local directories are not actual independent custody.
- This journal is supplemental to v7.3 full signed checkpoint lineage and the v7.4/v7.5 verifier; it is neither a production durable multi-site ledger nor proof of independent custodians. No BLE hardware and no release authority.
- GO-13 HOLD / authorization DENY. No merge, production installation, publication or deployment.


## v7.5 Isolated custody receipts and conflict-aware recovery

- `witness_custody_store_v75.py` models three separately named custody directory roots. Receipts are written once with `xb` and `fsync`; each must use the canonical signed JSON representation. Independent Ed25519 public-key pins are mandatory.
- The receiving scanner accounts for **every available receipt** across all three roots, rejects duplicate custodians, substituted/unknown keys, symlinks, missing roots, extra files and conflicting head acknowledgements. Even a third signed conflicting receipt vetoes the apparent 2-of-3 quorum. At least two distinct valid signers must match the **same** precise checkpoint generation, predecessor, successor and signed chain head.
- `test_witness_custody_store_v75.py` covers completed and partial custody, full quorum, conflicting third witness, duplicate identity, tampering, stale anchor and missing/unsafe storage. CI runs the regression suite.
- The receiver returns `PENDING_EXTERNAL_PUBLICATION` with **HOLD/DENY** only. It does not publish or update an external high-watermark, prove independent remote storage, repair a history, release a hold, or perform real Bluetooth transfers.
- **Critical limits:** three directories on one machine are NOT independent custodians; explicit off-device operators, trust configuration, durable retention, anti-equivocation anchoring and crash-safe cross-system commit remain unresolved. All signatures in CI use disposable keys.
- GO-13 HOLD / authorization DENY; Draft PR only. No merge, publication, installation or deployment.


## v7.4 Read-only reconciliation after interrupted checkpoint publication

- `witness_recovery_v74.py` replays the **entire** cryptographically signed v7.3 checkpoint chain and compares its current head against an independently supplied latest external digest. If both match, it returns `ANCHORED` with `HOLD/DENY`.
- If the external digest is **exactly one generation behind**, the module requires at least **two distinct Ed25519 signatures from a separately pinned three-key custodian roster**. Each custody receipt commits to the precise previous and successor SHA-256, generation, sequence, head, root ID and immutable `HOLD/DENY`. It returns `PENDING_EXTERNAL_PUBLICATION` with `HOLD/DENY`, **not permission to publish**.
- Wrong or conflicting head acknowledgements, unknown/duplicate signers, missing historical events, mutated signatures, unrecognized external forks, and more than one unpublished generation **fail closed**. `test_witness_recovery_v74.py` adds 16 positive/negative cases; the Linux Bluetooth CI suite includes them.
- **Important limitations:** The caller independently supplies trusted checkpoint signer, custodian roster and external anchor. The code does **not** actually persist independent acknowledgements, publish an external anchor, repair history, recover after arbitrary interruption, prove remote independence, or provide true BLE transport. Two custodians implemented in the same CI runner are not independent parties. The status `ANCHORED` means equality with a caller-supplied reference, not proof that an independent service actually published it. A joint rollback of database and its supposedly independent reference is not detectable here.
- **GO-13 HOLD / authorization DENY. Draft only. No merge, installation, public release or deployment.**


## v7.3 Signed checkpoint history over multiple generations

- `witness_multigeneration_v73.py` adds a new (non-migrating) **multi-generation** local SQLite reference register. The create-once genesis checkpoint is independently Ed25519-signed and checked against a caller-pinned genesis SHA-256.
- Each successor cryptographically signs its explicit generation number, predecessor's exact serialized SHA-256, increasing chain sequence, unchanged root identity, new head, signer ID and immutable HOLD/DENY. `inspect` **replays every historical signature and link** from genesis, requires contiguous generations, and compares the final hash to a separately trusted **latest high-watermark** supplied by the caller.
- `advance` runs full replay and conditional append under a single `BEGIN IMMEDIATE` transaction. A competing writer, stale external high-watermark, duplicate generation, missing intermediate event, mutated historical signature, or changed predecessor link fails closed.
- `test_witness_multigeneration_v73.py` exercises three genuine signed generations and negative regressions for missing middle generation, historical tampering, restored SQLite file, root/key substitution, non-advancing sequence and replay.
- **No automatic external high-watermark publication occurs.** After a successful local append the returned latest digest must be independently committed before any new read can be accepted. A crash between those actions can leave a legitimate but unanchored local head, which the verifier deliberately DENIES. A hostile rollback of both the local DB and external high-watermark remains undetectable by this module; durable anti-equivocation, independent key custody and true BLE hardware are not implemented.
- **GO-13 HOLD / authorization DENY. Draft only; no merge, public release, installation or deployment.**


## v7.2 Atomic local checkpoint register and conditional succession

- `witness_register_v72.py` creates a **create-once SQLite reference register** using an independently pinned Ed25519 signer and initial checkpoint digest. `BEGIN IMMEDIATE`, a singleton high-water row, a one-step immutable transition record and a conditional update prevent locally competing checkpoint successors from both committing.
- Replayed, forked or stale v7.1 successors are denied. A receiver must supply the independently retained latest digest when reading the register, otherwise a whole-file rollback cannot be detected. The register checks the transition digest, record count, policy invariants and exact current head.
- `test_witness_register_v72.py` covers atomic advance, replay, competing successors, unknown signer, stale external anchors, removed or corrupted transitions, symlinks, unsigned successors, and simulated whole-file database rollback.
- **Limitations:** the register supports **one** transition from a signed v7.0 checkpoint to a v7.1 successor. SQLite local atomicity is not independent external custody or a durable multi-generation transparency ledger. Authentic atomic publication of the newest externally held digest is NOT implemented. A compromised actor capable of restoring BOTH the register and the independent digest can defeat anti-rollback.
- DRAFT / GO-13 HOLD / authorization DENY; no merge, publication, installation or deployment.


## v7.1 Signed checkpoint succession with independently pinned latest digest

- `witness_succession_v71.py` binds a new Ed25519-signed checkpoint to the SHA-256 of a separately signed predecessor, enforces increasing chain sequence, stable genesis root, changed head, and exact HOLD/DENY. The receiver checks the **independently retained latest successor SHA-256** before replaying the complete historical v6.9 archive.
- A maliciously replayed older *valid signed* successor fails if its hash differs from the external latest digest. Neither the trusted signer nor the external high-water digest may be obtained solely from the transferred bundle.
- `test_witness_succession_v71.py` exercises genuine two-entry signed SQLite history, witness quorum and custody verification, along with negative substitutions and rollback cases.
- **Trust limitations:** this is a single-transition verification envelope (generation 1), NOT a persistent multi-generation register, trusted timestamp, independent storage service, automated durable write, or distributed anti-equivocation guarantee. Authentic, atomic publication of the latest digest remains outside this module; no claim of rollback protection applies if the external digest itself is rolled back.
- GO-13 HOLD / authorization DENY; no merge, public release, installation or deployment.


## v7.0 Signed independent receiver checkpoint (verification-only)

- `witness_checkpoint_v70.py` verifies an Ed25519 signature from a separately pinned checkpoint authority, then uses the verified `sequence/head/root_id` as the exact anti-rollback reference for the complete v6.9 SQLite historical handoff.
- The checkpoint file must reside **outside** the received bundle; missing files, bad signatures, substituted signing keys, duplicate JSON keys, mismatched historical heads and unsigned/mutated checkpoints DENY.
- `test_witness_checkpoint_v70.py` tests signed round-trips and nine valid/adversarial paths through the receiver.
- Checkpoint creation is test/reference tooling only. The receiver cannot sign a new trusted checkpoint or automatically advance its high-watermark; signer ownership and durable retention MUST be established independently. This is not a trusted timestamp, globally fresh checkpoint, real BLE link, or GitHub cryptographic attestation.
- GO-13 HOLD / authorization DENY; no merge, release, production installation or deployment.


Scope: local, transport-independent evidence verification for Citadel/MUNDO. No BLE hardware or production authority.

## v6.9 Transfer of historical chain and externally pinned rollback check

- `witness_history_v69.py` extends the v6.8 four-artifact handoff with a consistent SQLite backup of the signed history and both received witness channels. An exact SHA-256 history index binds the file contents, sequence, head, root identity and HOLD/DENY.
- The receiving verifier replays **all** signed incidents and key rotations from the SQLite ledger using a **separately supplied Ed25519 root**, compares the real ledger head against the transferred v6.6 archived manifest, checks **both** witness-channel signatures against an externally pinned 3-key roster, and verifies the v6.8 2-of-3 custody quorum.
- A **separately retained, exact** trusted checkpoint must match the received chain head. A missing or older checkpoint, truncated ledger, wrong root, altered witness, missing file or extra bundle component fails closed. Exact equality means a legitimate newer archive requires a separately established checkpoint advance; this is a conservative verification-only design, not a monotonic checkpoint update protocol.
- `test_witness_history_v69.py` adds positive and negative tests to the Linux Bluetooth CI suite.
- Current format supports exactly two received witness channels with a third explicitly absent; other quorum layouts are rejected, not silently ignored.
- **Limitations:** no real independent off-device key custody, no globally trusted time, no signed GitHub attestation, no atomic durable remote anti-rollback register, no real BLE transport. External trust inputs are caller responsibilities; this code does not elevate any HOLD/DENY outcome.
- **GO-13 HOLD / authorization DENY. Draft only. No merge, publication, installation or deployment.**


Scope: exchange **Citadel** and **MUNDO** export bytes directly between devices without a cloud dependency. This directory contains an executable **transport-independent framing reference**, not a Bluetooth driver or a functioning paired-device app.

## v6.8 Portable evidence handoff and read-only GitHub workflow comparison (DRAFT / HOLD)

- `witness_handoff_v68.py` creates a create-once evidence bundle with
  fixed filenames: actual verified v6.6 manifest, original incident JSON,
  and two signed verifier custody receipts. A strict index records exact
  file lengths and SHA-256 digests plus the observed checkout SHA and run ID.
  The receiver rejects missing or extra files, symlinks, tampering, wrong
  run/commit claims, swapped receipt identities, and insufficient signatures
  against a **caller-pinned 2-of-3 Ed25519 custody roster**.
- `github_run_provenance_v68.py` independently reads the Actions run via
  **read-only GitHub REST API over HTTPS**, comparing repository, run ID,
  attempt, event and the run head SHA against the reported checkout SHA
  or PR event head SHA. The workflow grants only `actions: read` and
  `contents: read`; token is never printed. Absent API access or mismatched
  metadata fails the Windows CI job. Local fixture regressions cover
  mismatched run, attempt, repository, event, head commit, etc.
- The disposable Windows SCM-fault test feeds real C# incident bytes into
  the portable bundle smoke; Linux CI runs both new regression modules.
- **Limits:** GitHub's HTTPS API response is external metadata evidence,
  **not a signed, independently authenticated provenance attestation**.
  The checkout SHA on pull-request workflows can refer to a synthetic
  merge commit while the API run head SHA refers to the PR head. This
  standalone handoff does not carry the source SQLite ledger or channel
  receipt collection, so it does **not** separately re-verify their
  historical continuity. Custody signers remain ephemeral and local
  to CI; no remote archive handoff, hardware attestation or actual BLE.
- GO-13 HOLD / authorization DENY; Draft PR; no merge, public release,
  production installation or deployment.

## v6.8 Portable evidence handoff and receipt binding (DRAFT / HOLD)

- `witness_handoff_v68.py` packages four exact, fixed-name evidence files:
  original incident JSON, frozen archive manifest, and two distinct Ed25519
  custody receipts. A create-once `index.json` binds the length and SHA-256
  of **every byte** and the observed checkout SHA/run ID to HOLD/DENY.
  Unrecognized or missing files, symlinks and replaced contents are rejected.
- A separate receiving verifier checks strict index JSON, full file list,
  lengths, digests, original C# incident shape and signatures from **two
  distinct members of a caller-pinned three-custodian public-key roster**.
  The actual disposable Windows SCM fault proof is used in its CI smoke
  alongside the Linux regression suite.
- `test_witness_handoff_v68.py` covers wrong commit/run, missing incident or
  receipt, substituted/duplicate custody, unexpected files, modified digest,
  changed length, altered manifest, invalid roster and duplicate JSON fields.
- **Unproven:** this self-contained handoff does *not* prove that GitHub
  independently attested checkout/run values; those fields are still
  observed CI claims. The v6.8 standalone handoff does not carry the SQLite
  ledger or witness channel files and therefore **does not independently
  revalidate multi-entry ledger continuity**. Custodian keys are ephemeral
  test keys rather than externally governed identities. No signed C#
  producer incident, HSM, remote archival custody or real BLE transport.
- GO-13 HOLD / authorization DENY; Draft PR; no merge, production install,
  deployment or publication.

## v6.7 CI quorum archive custody receipts and provenance binding (DRAFT / HOLD)

- `witness_custody_v67.py` signs the **exact SHA-256 bytes of the frozen
  v6.6 archive manifest** together with the checkout SHA from
  `GITHUB_SHA`, workflow run ID from `GITHUB_RUN_ID`, custody identity
  and fixed HOLD/DENY. The verifier requires two distinct signatures from
  a caller-supplied roster of three pinned Ed25519 public keys.
- `test_witness_custody_v67.py` rejects incomplete quorum, missing or
  swapped receipts, duplicate signers, changed manifest bytes, substituted
  checkout SHA or run ID, unpinned keys and invalid authorization claims.
  The hosted Windows SCM-fault CI also exercises the binding with its
  actual runtime environment variables and test incident evidence.
- **Trust boundary:** the checkout SHA and run ID are observed environment
  values, **not independently fetched or cryptographically attested
  GitHub workflow provenance**. On a PR workflow the checkout SHA may be
  a synthetic merge commit, not the source-branch head. The custodian
  keys remain separate *ephemeral keypairs in one CI runner*, not
  independently operated archival services or off-machine storage.
  These are signed verifier custody acknowledgements, not C# producer
  signatures, independent run receipts or a release authorization.
- GO-13 HOLD / authorization DENY. No merge, installation or deployment.

## v6.6 Local witness delivery channels and frozen quorum archive (DRAFT / HOLD)

- `witness_archive_v66.py` simulates three separately named **local
  delivery directories**, one per pinned Ed25519 witness. A create-once,
  fsynced JSON manifest binds the ledger sequence, head and root to the
  three witness IDs, channel states and SHA-256 of every received signed
  checkpoint. Each supplied signed checkpoint is cryptographically
  verified against the unchanged chain and pinned public key.
- A final archive accepts exactly two or three valid matching receipts.
  One explicit `absent` channel is permitted at 2/3; an unresolved
  `pending` channel, a missing declared receipt, an unlisted late
  delivery, conflicting signature, changed manifest or incomplete
  roster fails closed. The archive is **frozen**: a late receipt requires
  a new explicitly reviewed archive, never silent mutation.
- `test_witness_archive_v66.py` tests valid 2/3 and 3/3, one witness,
  pending/missing/late deliveries, signed split-view, changed receipt,
  manifest tampering, swapped key roster and prohibited overwrite.
  GitHub CI executes the simulation on the actual Windows SCM fault
  record as well as the Linux regression suite.
- **Crucial limitation:** these are separate *paths on one ephemeral CI
  machine*, NOT three real network delivery channels or independently
  operated archival custodians. The manifest is locally immutable by
  file-creation semantics, NOT externally authenticated, timestamped or
  rollback-resistant. A privileged local attacker can replace the
  manifest, data and roots. No external archiving, HSM, BLE or
  production authority has been established.
- GO-13 HOLD / authorization DENY; Draft PR; no merge, publication,
  production installation or deployment.

## v6.5 CI 2-of-3 witness quorum and conflicting-checkpoint refusal (DRAFT / HOLD)

- `witness_quorum_v65.py` requires a caller-pinned roster of exactly
  **three distinct Ed25519 public keys**. At least two separately signed,
  matching ledger checkpoints must be provided. A single witness is never
  sufficient; duplicate identities, unknown signers, missing files and
  invalid signatures are rejected.
- If a **validly signed conflicting checkpoint** is observed from any
  included witness, verification fails closed **even when two agreeing
  checkpoints otherwise form a numerical quorum**. The verifier does not
  silently ignore divergent, malformed or unexpected signed evidence.
- `test_witness_quorum_v65.py` tests 2-of-3 success, 1-of-3 refusal,
  duplicate endorser/path, unknown witness, signature tampering, signed
  split-view, absent files, wrong or incomplete pinned key roster, and a
  missing ledger. GitHub CI runs this suite on Linux and exercises the
  quorum against the actual disposable Windows SCM incident.
- **Limits:** the three witnesses are separate *ephemeral CI key pairs*,
  not three operationally independent organizations, machines or
  custodians. Their keys and receipts are under one CI execution's
  control. Two compromised approved witnesses can still create a false
  quorum if the trust roots/ledger are also compromised; unseen
  conflicting receipts cannot be detected. No remote availability,
  durable custody, trusted timestamps, hardware protection or
  production-ready Byzantine consensus is claimed.
- GO-13 HOLD / authorization DENY; PR Draft only; no merge, production
  installation, deployment or publication.

## v6.4 Independent CI checkpoint witness verification (DRAFT / HOLD)

- `witness_anchor_v64.py` creates a **separate Ed25519 witness
  signature** over a snapshot comprising the verified SQLite ledger
  sequence, hash-chain head, original witness-root ID and fixed HOLD/DENY.
  Its verifier accepts the trusted witness PUBLIC key as a separate input;
  it never derives authority from a key embedded in the mutable database
  or checkpoint. The signed checkpoint is exclusively created and fsynced.
- `test_witness_anchor_v64.py` covers valid verification, a substituted
  trusted witness key, tampered or missing checkpoint, untrusted signatures,
  repeated JSON keys, non-overwritable checkpoint and joint tampering.
  The real Windows SCM-fault CI case also runs a three-entry chain and
  then rewrites **both ledger and checkpoint** without the witness private
  key; verification must fail.
- **Security boundary:** the independent key is still an *ephemeral CI
  fixture*, not a PALACO-approved trust authority, an externally hosted
  witness, TPM-backed identity, protected long-term key store, trusted
  timestamp or persistent off-machine checkpoint. This demonstration
  rejects joint data tampering only while the externally supplied witness
  PUBLIC key remains trustworthy. An attacker controlling both key
  provisioning and the data can forge a fresh history.
- Evidence producer remains unsigned. No hardware BLE, rollback attestation,
  authorization or production release is claimed.
- GO-13 HOLD / authorization DENY; Draft PR, no merge or deployment.

## v6.3 CI witness root pin, key rotation and multi-entry continuity (DRAFT / HOLD)

- `witness_continuity_v63.py` validates a **caller-supplied pinned
  Ed25519 root public key** rather than deriving trust from the
  ledger itself. A signing-key change is represented by an explicit
  `rotate` event signed by the previously active key. Entries always
  bind their sequence, previous hash, active signer ID and fixed HOLD/DENY.
- The SQLite ledger now supports multiple incident and rotation events,
  unique incident hashes, contiguous sequence checks and hash-chain
  validation. Tests reject wrong roots, stale signing keys, repeated
  incidents, missing intermediate events and modified rotation records.
- The external checkpoint is supplied **by the test caller** and contains
  the expected sequence/head/root identity. A truncated ledger is refused
  relative to that independently retained checkpoint. The test invokes
  this continuity check against the actual SCM-fault evidence, using
  synthetic additional evidence encodings for distinct test events.
- **Trust limitations:** the CI root is ephemeral, not externally audited,
  hardware-protected or independently pinned by PALACO production
  governance. Local checkpoint files can be replaced alongside the
  ledger; jointly replacing the DB, public key and checkpoint defeats
  this model. Rotation does not authenticate the original unsigned C#
  incident. This demonstrates deterministic CI chain verification, **not**
  persistent externally anchored rollback resistance.
- GO-13 HOLD / authorization DENY. Draft PR only; no merge, publication,
  production installation or deployment.

## v6.2 Ephemeral Ed25519 verifier receipt and SQLite replay chain (DRAFT / HOLD)

- `witness_scm_ci_incident.py` re-verifies the original C# SCM worker
  fault incident via the strict Python parser, then issues a **signed
  verifier receipt** under a freshly generated in-memory Ed25519 key.
  The receipt binds incident SHA-256, sequence 1, genesis predecessor,
  fixed HOLD/DENY and an entry hash. A separate public-key file allows
  verification and negative signature-key substitution tests.
- The witness saves one entry in a SQLite database with unique incident
  and entry hashes; a read-only verifier checks the signed receipt,
  contiguous sequence and previous-hash link. Existing DB, receipt or
  public key files cause admission to fail closed; no silent overwrite.
  A duplicate `attest` invocation must be rejected.
- `test_witness_scm_ci_incident.py` covers tampering, missing files,
  replacement public keys, receipt mutations, deleted entries and broken
  hash chains. GitHub Actions runs the tests under Python and validates
  the actual Windows SCM fault record with the independent witness,
  including refusal of a duplicate.
- **Trust limitation:** the verifier generates its own disposable signing
  key. It does **not** authenticate the C# producer or provide an
  independently pinned trust root. This is a *single-entry,
  run-local* SQLite ledger; deleting the ledger and key can reset replay
  history, and no hardware-backed monotonic counter or external
  witness has been established. Signed verifier receipts are **not**
  signed producer incidents, trusted timestamps, durable global
  anti-rollback guarantees or release authority.
- GO-13 HOLD / authorization DENY, Draft PR only; no production
  installation, publication, deployment or merge.

## v6.1 Independent CI incident validation and local replay rejection (DRAFT / HOLD)

- `verify_scm_ci_incident.py` independently checks incident evidence
  produced by the Windows C# SCM fault handler. It requires valid UTF-8,
  strict JSON with no duplicate, missing or unknown fields, exact
  `WORKER_FAULTED` / HOLD / DENY semantics, and the expected SHA-256 value.
- The separate Python verifier creates one exclusive, flushed local receipt
  file. Re-reading the same incident against that receipt is refused. This
  is a **local replay gate**, not a persistent or independently witnessed
  global replay ledger; deleting the receipt resets the gate.
- `test_verify_scm_ci_incident.py` covers missing evidence, duplicate JSON
  fields, missing fields, altered authorization, false signature claims,
  mismatched checksums, malformed UTF-8, oversized data and replay. The
  Windows SCM fault test checks the original incident using the separate
  Python implementation, rejects its replay and deletes the temporary
  receipt, incident and test service on completion.
- **Security limitation:** SHA-256 without a protected signing key cannot
  authenticate a producer. `independent_signature=false` remains explicit.
  This is not independent attestation, a trusted timestamp or a durable
  incident registry. No release authority, hardware TPM, BLE transfer or
  production installation is enabled.
- GO-13 HOLD / authorization DENY. PR remains Draft; no merge, publication,
  deployment or release.

## v6.0 Disposable SCM worker fault injection and incident checksum (DRAFT / HOLD)

- `--service-ci-fault` is an intentionally destructive, **test-only**
  Windows SCM mode. It requires a local temporary `palaco-ci-fault.marker`
  and the existing SCM service SID startup check. The diagnostic worker
  throws a synthetic exception after SCM starts; the supervisor emits the
  fixed `WORKER_FAULTED` incident and requests SCM stop without restart.
- `WindowsCiIncidentEvidence.cs` records the fixed non-sensitive fields
  `PALACO-BT-CI-INCIDENT-V1`, `WORKER_FAULTED`, HOLD and DENY,
  `independent_signature=false`, and a SHA-256 checksum computed over
  canonical values. The file is created exclusively and flushed to disk.
  **This checksum is NOT an authenticating signature, independent audit
  evidence, an attestation, or an authorization proof.**
- `test_scm_worker_fault.ps1` refuses non-GitHub-hosted runners,
  creates a temporary **manual-start** LocalSystem SCM service with
  `sidtype unrestricted` and explicit `failure actions=none`, checks
  Running -> Stopped after the actual worker exception, verifies that no
  automatic restart occurs, and verifies all incident fields and checksum.
  Both service and marker/evidence files are deleted in `finally`.
- The Windows CI job runs this fault injection only **after** all earlier
  Windows build, isolation, IPC and normal SCM lifecycle checks.
- **Limitations:** no external signature, trusted timestamp, independent
  incident receipt, TPM, hardware rollback defense, Android KeyMint or BLE
  transfer. This is a hosted CI test, not a production installation.
- GO-13 HOLD / authorization DENY. PR Draft; no merge, production install,
  deployment, publication or authority grant.

## v5.9 Windows worker exit supervision and incident categorization (DRAFT / HOLD)

- `WindowsWorkerSupervisor.cs` observes the diagnostic worker task. When
  a task completes unexpectedly or faults without a requested shutdown, it
  raises a fixed incident code (`WORKER_EXIT_UNEXPECTED` or
  `WORKER_FAULTED`). Deliberate cancellation produces no incident.
- `PalacoDiagnosticService.OnStart` attaches the monitor to the listener
  task. On an unexpected exit, the service records only a fixed
  `PALACO-BT-SERVICE-INCIDENT:<code>:HOLD:DENY` diagnostic line and
  requests SCM stop. Failure to request stop terminates the process rather
  than leaving a dead worker advertised as healthy. **No automatic
  worker restart, service restart, checkpoint issuance or authorization.**
- `--supervisor-self-test` checks unexpected successful completion, task
  fault and deliberate cancellation, including single-incident semantics,
  on the Windows runner. This is a deterministic unit-level proof, **not**
  an injected crash of a live SCM worker.
- **Limitations:** the incident line is not an independent, persistent or
  cryptographically signed incident ledger. SCM stop-on-fault is not yet
  verified by injecting actual worker faults under an installed service.
  Tests cannot establish continuous production supervision, TPM custody,
  hardware-backed rollback resistance or Bluetooth LE transport.
- GO-13 HOLD / authorization DENY. PR stays Draft; no merge, production
  installation, deployment or publication.

## v5.8 SCM runtime health and non-System client isolation (DRAFT / HOLD)

- `WindowsScmClientDenialTest.cs` performs an actual named-pipe connection
  attempt **while the diagnostic SCM service runs under LocalSystem**.
  The Windows CI runner's non-System token must receive Windows
  `ACCESS_DENIED`. An absent endpoint, timeout or generic I/O error is
  **inconclusive and fails the test**; simply receiving the fixed HOLD/DENY
  reply is not sufficient for this isolation test.
- The temporary hosted-runner SCM test observes that the configured diagnostic
  named pipe exists, the SCM process ID remains stable and the service remains
  Running before attempting cross-account access. It repeats these checks for
  two start/stop cycles, then deletes the test service in `finally`.
- The new `--ipc-scm-client-denial-test` command is a test-only probe with
  no BLE, TPM, import or authorization capability. The service still grants
  no release authority and never modifies checkpoints.
- **Limits:** this checks service process and pipe presence only at specific
  instants, not continuous supervision, client-role authorization, hardware
  attestation or production reliability. SCM service and LocalSystem pipe
  isolation are verified only on disposable GitHub-hosted Windows runners.
- GO-13 HOLD / authorization DENY; no merge, production install, deployment
  or publication.

## v5.7 Ephemeral Windows SCM service SID and lifecycle test (DRAFT / HOLD)

- `PalacoDiagnosticService.OnStart` now synchronously refuses SCM startup
  without the expected service SID **or** a successfully constructed protected
  diagnostic pipe. This is a startup preflight, not attestation.
- `windows_native_host/test_scm_lifecycle.ps1` uses a **disposable hosted
  Windows CI runner** to create the existing deny-only executable as a
  *manual-start*, LocalSystem SCM service with `sidtype unrestricted`.
  It checks two start/stop cycles, process identity presence and manual
  startup mode, then deletes the temporary service in `finally`.
- The Windows CI job runs the SCM test only after earlier build, ACL,
  named-pipe and cross-account tests. No production installation, service
  persistence, automatic startup or merge is authorized.
- **Important limitation:** SCM status alone cannot prove the internal worker
  remains healthy or that client-role rules are sufficient; the current
  protected pipe is account-only (LocalSystem) and no unprivileged user-facing
  path is enabled. No real TPM, hardware rollback, Android device or BLE test.
- **GO-13 HOLD / authorization DENY** remain mandatory.

## v5.6 Real Windows cross-account named-pipe rejection (DRAFT / HOLD)

- `windows_native_host/WindowsCrossAccountTest.cs` uses Windows
  `LogonUserW` to obtain an actual token for a **different local Windows
  account**. It attempts to open the same protected diagnostic pipe under
  that impersonated token. **A successful connection fails the test** even
  if the service would only answer HOLD/DENY.
- `test_cross_account.ps1` creates a temporary non-admin local account
  on a disposable GitHub-hosted Windows runner, generates a random password
  and passes the temporary credentials to the test process through environment
  variables. Its `finally` block deletes the account and clears the
  variables. No credential value is printed or committed.
- The same-account baseline before and after the negative access attempt
  still must receive fixed HOLD/DENY. The dedicated Windows CI step is
  separate from all the existing local integration, process and ACL tests.
- **Limits:** ephemeral GitHub-hosted Windows account isolation only.
  This is not a test of an installed SCM service, the specific service
  SID, a production multi-account deployment, hardware TPM, BLE transfer,
  or rollback resistance. No PALACO installation or release occurs.
- **GO-13 HOLD / authorization DENY.** PR remains Draft, no merge,
  production installation, publication or deployment.

## v5.5 Windows separate-client process and ACL negative-path audit (DRAFT / HOLD)

- `WindowsPipeProcessTest.cs` now starts a **separate diagnostic client executable process** in addition to the separate host process. The client uses `--ipc-child-client-test` exclusively for Windows CI and checks the fixed HOLD/DENY response. Both processes still run under the **same Windows account**.
- `WindowsPipeAclAudit.cs` checks that the diagnostic pipe ACL is protected and contains precisely one explicit account-SID allow rule with read/write but without permissions to change security or create pipe instances. It rejects broad FullControl, world access, inherited permissions and multiple rules.
- `WindowsPipeSecurity.cs` now fails closed if the constructed ACL does not satisfy this restrictive audit; `--self-test` runs negative ACL regressions. Existing Windows CI build, IPC integration and interrupted/restarted separate-process tests remain enabled.
- **No live second-account or lower-privilege client rejection has been proven.** Same-account SID matching, local DACL review and process separation cannot establish unique caller roles or privileged SCM service authorization. No physical TPM, rollback, Android KeyMint or BLE hardware proof is provided.
- **GO-13 HOLD / authorization DENY**; PR stays Draft; no merge, installation, publication or deployment.

## v5.4 Windows diagnostic IPC separate-process resilience (DRAFT / HOLD)

- `windows_native_host/WindowsPipeProcessTest.cs` launches the existing deny-only
  `--serve` diagnostic executable as a separate Windows process. The test
  connects with a same-account `NamedPipeClientStream`, abandons an incomplete
  framed request, waits beyond the host's five-second read deadline, and checks
  that valid requests after each interruption still receive only **HOLD/DENY**.
- The host process is terminated by the CI harness and started anew; the
  post-restart request must also receive only **HOLD/DENY**. Child process
  cleanup runs even if a test scenario fails.
- `--ipc-process-test` is a Windows-only, CI-specific mode and is invoked by
  the existing `windows-latest` workflow. It must never install or
  auto-start a Windows service; process spawning is isolated to the test mode.
- The separate-process test uses the **same Windows account** for host and
  client. It does not establish cross-account isolation, service-SID
  provisioning, independent token authority, TPM guarantees, hardware
  rollback resistance or working BLE transfers.
- All outcomes remain **GO-13 HOLD / authorization DENY**. No merge,
  installation, deployment, publication or automatic import.

## v5.3 Windows local named-pipe integration on CI

- `windows_native_host/WindowsPipeIntegrationTest.cs` starts the actual
  Windows diagnostic listener in-process on a Windows runner and connects a
  same-account client through `NamedPipeClientStream`. It checks a valid
  inspection gets only fixed **HOLD/DENY**, that an unsupported operation and
  an oversized length prefix are rejected without a response, and that a
  subsequent fresh connection is still denied.
- `--ipc-integration-test` runs this bounded Windows-only exercise; the
  dedicated `windows-latest` CI job executes it after building and the
  existing self-test.
- **Not covered:** a service installed by SCM, distinct Windows users,
  actual dedicated client roles, privilege boundaries, service restarts,
  hostile parallel processes, TPM devices, real BLE transport or Android.
  Same-account diagnostics do not imply production caller authorization.
  Windows token impersonation is attempted **after reading only the bounded
  raw frame** (maximum 1,024 bytes), and **before JSON interpretation or
  responses**: the pipe's impersonation context depends on receiving client
  traffic first. The Windows test client explicitly requests impersonation.
  All execution and publication remain **GO-13 HOLD / DENY**.

## v5.2 Windows client token and service-SID verification gates

- `windows_native_host/WindowsClientIdentityGate.cs`: the pipe server calls
  `RunAsClient` to inspect the OS-impersonated client identity and compares its
  account SID with the process-account SID; missing impersonation or mismatch
  is rejected **before** request parsing. No JSON claim can substitute for
  a Windows token. Negative-path SID matching self-checks are included.
- SCM `OnStart` now refuses startup unless the process token includes the
  expected `NT SERVICE\\PALACO-BT-Diagnostic-HOLD` service SID. This does not
  install, configure or prove provisioning of a service SID on any machine.
- This remains a **same-account diagnostic boundary**, not a dedicated
  client-role authorization policy or service-endpoint attestation. A
  same-account process can still meet the SID check; service identity
  verification at the client end, precise client role authorization, the
  named-pipe ACL, and actual SCM installation must be independently reviewed.
- No physical Windows or TPM test is run. The interface is still
  inspection-only, with all accepted requests answering **HOLD / DENY**.
  No merge, installation, BLE transfer or deployment is authorized.

## v5.1 Explicit Windows account SID pipe ACL (DRAFT / HOLD)

- `windows_native_host/WindowsPipeSecurity.cs` creates the diagnostic named
  pipe with an explicitly protected `PipeSecurity` DACL containing an
  allow rule for the **current process account SID** only. The former
  `CurrentUserOnly` flag is replaced, because .NET forbids supplying both
  an explicit `PipeSecurity` and that flag.
- `Program.cs` uses this factory and Windows `--self-test` checks that the
  restricted pipe can be created. `System.IO.Pipes.AccessControl` is
  is used through the .NET Windows-targeted framework API; no separate
  NuGet package is declared.
- **Not service-SID authorization**: the process-account SID is potentially
  shared with other processes (especially when running as LocalSystem).
  Access via the account SID does NOT authenticate an IPC peer, verify caller
  tokens, distinguish a dedicated PALACO Windows Service SID or stop
  same-user spoofing. Do not treat this DACL as sufficient for production.
- The host remains a deny-only diagnostic prototype. It has no TPM driver,
  hardware-backed replay defense, BLE link, installation procedure or
  production permission. Every successful inspection response remains
  **HOLD / DENY**.

## v5.0 Windows SCM service-host prototype (not installed)

- `windows_native_host/PalacoDiagnosticService.cs` provides a Windows
  `ServiceBase` lifecycle (`OnStart`, `OnStop`, `OnShutdown`), launched
  only by explicit `--service` mode. It reuses the existing fixed-HOLD/DENY
  inspection-only pipe handler, with cancellation on stop.
- The .NET 8 project now depends on `System.ServiceProcess.ServiceController`.
  Windows CI builds the service-capable executable and runs only the existing
  non-hardware `--self-test` checks. No service installation or elevation
  occurs in CI.
- **Critical boundary**: an SCM-compatible code path does not establish an
  installed/running service, a reviewed service SID, hardened pipe ACLs,
  authenticated IPC callers, TPM key custody, rollback protection or real BLE.
  `PipeOptions.CurrentUserOnly` currently isolates to the process account;
  under a service account this is not a user-facing IPC authorization solution.
  A dedicated Windows service SID, explicit DACLs, token checking, hardened
  install/upgrade policy, endpoint identity verification and physical tests
  are required before external clients can be admitted.
- Never install or start this draft on a production machine. Every successful
  diagnostic reply remains fixed **GO-13 HOLD / authorization DENY**.

## v4.9 Windows-only named-pipe diagnostic host (prototype)

- `windows_native_host/Palaco.Bluetooth.NativeHost.csproj` and `Program.cs` add a .NET 8 Windows-only console executable with a local named-pipe listener, `PipeOptions.CurrentUserOnly` and a 1,024-byte request cap. It parses inspection-only field shapes; the reply is always a fixed **HOLD/DENY**.
- No key material, filesystem mutation, BLE traffic, TPM access, credentials or authorization actions are implemented. The host cannot perform an import, checkpoint advance or recovery.
- A `windows-latest` GitHub Actions job builds it and runs offline parser/denial self-checks without accessing hardware.
- **Critical**: this is **not** an installed Windows Service, privileged process, authenticated cross-user RPC endpoint or production security boundary. `CurrentUserOnly` restricts user-session pipe access but does not establish service authenticity, verify caller authorization or provide hardware-backed anti-rollback. The parser's accepted JSON is not authentication; an accepted request still receives DENY.
- Future implementation requires Windows Service Control Manager integration, service SID configuration, explicit named-pipe ACL review, token impersonation/verification with minimal rights, independently verified TPM attestation and physical-device tests.

## v4.8 Windows privileged-service admission evidence inventory

- `windows_service_admission.py` correlates existing Windows IPC/native diagnostic data with an eight-control external review inventory covering service SID, named-pipe DACL, OS caller token verification, impersonation boundary, binary integrity, least privilege, session replay protection and TPM trust root.
- `test_windows_service_admission.py` adds 20 regression scenarios and is part of Bluetooth CI.
- No actual service executable, named-pipe transport, Windows token authentication, TPM operations or physical-device tests are included. Reports describing external review claims are **not authenticated evidence** or operational capabilities.
- All results remain **GO-13 HOLD / authorization DENY**, including complete externally asserted reviews.
- A native Windows implementation must establish its own privilege boundary, verify peer tokens, reject untrusted clients, and undergo independent TPM/rollback testing before any security assurance claim.

## v4.7 Windows IPC/native probe correlation (diagnostic only)

- `windows_native_correlation.py` binds a strictly decoded v4.6 inspection frame to the
  expected device identity and a separately supplied native probe snapshot.
- It compares namespace, device binding, generation and a 32-byte challenge
  across both inputs; mismatch remains HOLD/DENY. Even a fully correlated
  result **does not** verify IPC caller identity, native service provenance,
  TPM attestation, nonexportable keys or replay resistance.
- `test_windows_native_correlation.py` adds 20 regression scenarios covering
  cross-device/cross-generation substitution, wrong nonces, empty response
  digests, malformed frames and unconditional HOLD for apparently matching claims.
- An actual privileged Windows service, authenticated named-pipe transport,
  OS token verification, hardware attestation and durable replay ledger are
  **not implemented**. These remain mandatory before security claims.
- **GO-13 HOLD / authorization DENY**; no merge, deploy or automatic import.

## v4.6 Windows IPC inspection-only framing

- `windows_native_ipc_contract.py`: bounded (1024-byte maximum), canonical ASCII JSON inspection request with strict field set, 32-byte namespace, device binding and challenge, and positive generation.
- Rejects duplicate/unknown fields, unsupported operations, invalid identifiers, oversized frames and noncanonical serialization.
- `test_windows_native_ipc_contract.py`: 20 negative/roundtrip regressions wired into Bluetooth CI.
- This is **not a named-pipe server**, secure channel, caller identity verification, TPM attestation or replay defense. It processes no secrets and grants no authority. Freshness, IPC authentication, authorization, hardware custody and rollback proof remain independent native-service duties.
- **GO-13 HOLD / authorization DENY**; no merge, deployment, imports or automatic recovery.

## v4.5 Windows diagnostic intake boundary

- `windows_native_intake.py` accepts a strictly shaped Windows TPM identity,
  32-byte challenge and response digest with explicit expected-device binding.
  Its report uses a domain-separated SHA-256 diagnostic fingerprint.
- `test_windows_native_intake.py` adds 16 fail-closed regression tests
  covering wrong-device, challenge mismatch, cross-platform confusion,
  malformed probes, zero response and unconditional HOLD.
- **This is not a Windows service, authenticated IPC, TPM quote verification,
  hardware attestation, rollback-resistant storage, or BLE delivery.**
  Caller-provided challenges, identities and response digests can be forged.
  All diagnostic output is **HOLD / DENY**. It cannot unlock, mutate, import,
  release credentials or authorize deployments.
- A future native Windows service must use a separately assessed privileged
  trust boundary, measured service identity, authenticated local IPC, external
  trust-root verification and genuine physical-device rollback tests.

## Safety boundary

1. A sending device prepares an explicit resource export. Only `citadel` and `mundo` kinds are accepted. No credentials, private identity keys, signing keys, bearer tokens or execution authority should be included in an export.
2. Sender creates a fresh cryptographically random 16-byte transfer ID (32 lowercase hexadecimal characters); never reuse IDs. The adapter communicates a canonical offer, bounded to 1 MiB of data and 16 KiB per chunk.
3. The receiving user reviews the resource, sender identity, size and purpose, then explicitly consents. The receiver accepts `identity_verified=True` only from a **separate authenticated device-identity verifier**; the Bluetooth device name, MAC address and radio pairing alone are insufficient.
4. Transfer all chunks in order. The receiver rejects missing, modified, reordered, duplicated or oversized content, using a domain-separated SHA-256 integrity digest. **SHA-256 is not sender authentication or encryption.**
5. Successful reassembly returns **untrusted export bytes only**. Import requires separate schema validation, provenance/signature checks, Citadel authorization gates and user confirmation. Do not execute, publish, sync, mutate records, issue credentials or activate Citadels/MUNDO automatically.
6. Transfer sessions reject duplicates, missing frames, unexpected lengths and disconnections, and never resume automatically. An incomplete, canceled or failed transfer does not mark the ID complete; a retry must use a fresh transfer ID and a newly authenticated and approved session. The default in-memory transfer-ID replay set is lost on process restart; use the optional DurableReceiver for a local persistent receipt registry. Production must additionally protect its SQLite file against deletion, rollback, symlink swaps and filesystem tampering, authenticate the offer/digest, and define trusted-time freshness.
7. No claims of secure confidentiality: BLE link protection varies by pairing mode and platform. Production transfer must add application-layer authenticated encryption, key agreement with authenticated peer binding and device-specific secure key storage. Do not send sensitive exports before these exist.

## Protocol and testing

- `protocol.py`: offer, strict canonical JSON metadata, 16 KiB chunker, fail-closed receiver, replay guard.
- `session.py`: incremental, fail-closed session with ordered frames, explicit cancel and disconnect handling. On failure it discards retained frames; restarting requires a fresh transfer ID.
- `ble_frames.py`: BLE-GATT-value framing reference with a 7-byte header, protocol version, chunk and fragment indices, final flag, configurable bounded value size (8–512 bytes) and strict sequential reassembly. It is not a BLE radio driver, encrypted channel, authenticated link, retransmission protocol or complete transfer flow.
- `ble_sender.py`: stop-and-wait sender (at most one chunk's packets queued), caller-triggered bounded retransmission on timeout and a receiver wrapper that re-ACKs only the immediately previous, byte-identical packet without duplicate ingestion. ACKs are unauthenticated control hints; this is NOT a secure radio adapter.
- `native_platform_readiness.py`: Windows-first native hardware integration readiness evidence **inventory**, with explicit identity, capability checks and referenced external review outcomes. It produces canonical SHA-256-fingerprinted diagnostic records always marked HOLD/DENY; even all externally claimed passes do NOT authenticate hardware or authorize release. Includes Android KeyMint profile for parity. No real TPM/KeyMint implementation.
- `test_native_platform_readiness.py`: 20 negative/positive diagnostic checks for missing or failed evidence, identity mismatch, invalid references, SHA-256 changes and unconditional HOLD even for fully populated claims.
- `native_policy_review_session.py`: complete HOLD-only composition of challenged native policy/issuer pins, publisher key rotation gate, signed incident policy distribution and incident reviewer verification. Re-attests both pins around each reviewer action; any failure latches HOLD. This is not a native driver or a production trust root and has no authorizing or writing methods.
- `test_native_policy_review_session.py`: 20 end-to-end synthetic tests exercising Windows/Android identities, valid signed HOLD evidence, revocation, replay, device swapping and native/transport failures. All native signing keys in tests are ephemeral software keys.
- `native_policy_custody.py`: explicit Windows TPM / Android KeyMint **integration contract**, requiring a separately pinned Ed25519 native attestation key, native-provisioned platform/device identity and freshly challenged coherent pair of incident-policy and publisher-key revision+digest pins. Fail-closed sticky HOLD on mismatch, stale challenge, changed pin or outage. Read-only pin views feed existing policy gates; this Python module does NOT implement TPM/KeyMint, attest secure hardware, or enforce protected monotonicity.
- `test_native_policy_custody.py`: 20 synthetic tests with ephemeral software key, checking platform/device/generation binding, nonce replay, issuer+policy changes, signature failures and sticky HOLD.
- `publisher_rotation_gate.py`: opt-in policy-publisher key rotation gate with a **separately protected** monotonic publisher revision+canonical digest pin. Verifies the issuer allowlist and revoked flags before/after each signed-policy read. Old instances latch HOLD on rotation, fresh instances require matching protected issuer registry and pin; the incident-reviewer gate STILL separately requires its own protected *incident policy* pin. All external protected providers are protocol dependencies, not implemented native hardware.
- `test_publisher_rotation_gate.py`: 20 synthetic tests for signer rotation, old-key revocation, stale pins, issuer-source outages, key tampering, version races, reviewer-gate integration and explicit fake dual-store rollback bypass.
- `signed_policy_distribution.py`: read-only Ed25519 verified incident-policy distribution adapter requiring independently pinned publisher public keys. Canonical policy revision, exact content digest and issuer ID are domain-bound in the publisher signature; `VerifiedSignedPolicySource` supplies the versioned review gate while its separate protected `PolicyPin` still blocks replay of old signed policies. No publisher private keys, native trusted key enrollment, protected revocation or real monotonic hardware are provided.
- `test_signed_policy_distribution.py`: 20 synthetic tests for forged policy edits, signer swaps, time/policy gate integration, revision replay, signed updates, and an explicit unprotected dual-policy-and-pin rollback bypass.
- `versioned_incident_policy.py`: optional fail-closed live policy source with external monotonic revision+canonical digest pin, rejecting changed/revoked roles or stale versions on every signer/reviewer decision. A mismatch permanently denies within that gate instance; a new instance must compare against the independently protected current pin. The external protected source and pin are protocols only, no hardware or authenticated native implementation.
- `test_versioned_incident_policy.py`: 20 in-memory fake-policy regressions for revision bump, revocation, outdated sources, outages, role/clock checks and explicit dual-store rollback bypass.
- `incident_reviewer_registry.py`: opt-in **externally provisioned** role/validity/revocation policy for signed HOLD evidence. Immutable in-process snapshot separates incident evidence signers from inspection-only reviewers; requires a separately trusted clock and pinned public keys. Snapshot changes do NOT propagate revocations automatically; secure policy distribution and hardware provisioning remain unimplemented. It never authorizes repair, recovery, import or release.
- `test_incident_reviewer_registry.py`: 22 regression tests for signer/reviewer separation, key revocation, expiration, clock failure, wrong signatures, nonce mismatches and stale snapshot constraints.
- `signed_fencing_incident.py`: Ed25519 verification for HOLD-only incident reports, with an exact reviewer-supplied 32-byte challenge, canonical report bytes, signer ID and independently pinned 32-byte public key. Provides only detached signature attachment/verification: private-key storage, protected provisioning, revocation, signed identity/role policy and hardware attestation are NOT implemented. A signature proves only signing-key possession, not truth of the incident source.
- `test_signed_fencing_incident.py`: 16 synthetic tests using ephemeral Ed25519 keys, nonce replay rejection, signer substitution, signature tampering and perpetual HOLD/DENY on valid signatures.
- `fencing_incident_evidence.py`: read-only incident evidence for SQLite vs independent witness, with canonical JSON and domain-separated SHA-256 fingerprint. Captures scope, fencing epoch, HOLD flags, checkpoint count/content roots and witness revision; status is match, mismatch, changed_during_read or unavailable. Every report sets HOLD + authorization DENY, including matches; no repair or unhold action. Fingerprint is NOT a signature or trusted provenance.
- `test_fencing_incident_evidence.py`: 16 synthetic tests for split commits, incident tampering, racing snapshots, outages, deterministic canonicalization and unchanged source stores.
- `file_witness_fixture.py`: explicitly UNTRUSTED file-backed JSON witness test fixture (atomic rename and fsync, no protected monotonicity or cross-process trusted CAS). Never install in production.
- `witness_crash_probe.py`: test-only child process that terminates immediately after the witness write, before the SQLite transaction.
- `test_witnessed_sqlite_crash.py`: 9 subprocess crash/persistence/HOLD regressions, including witness-first partial CAS/incident commits and a deliberate dual-unprotected-store rollback bypass.
- `witnessed_sqlite_fencing.py`: opt-in integration requiring an independent monotonic and protected witness of full SQLite fencing state: 32-byte namespace, witness revision, fence epoch, incident HOLD, count and content root. Checks all fields on initial opening, reads, CAS updates and incident latch. Witness advances first: a non-atomic split-commit leads to HOLD and never auto-repairs. This code supplies no real protected witness backend.
- `test_witnessed_sqlite_fencing.py`: 26 integration tests with mutable fake witness and real SQLite file, checking checkpoint rollback, same-count substitution, direct-SQL incident erasure, epoch tampering, uncertain writes and fake dual-store rollback limitation.
- `fencing_process_probe.py`: local-only subprocess driver for test isolation, process crashes and SQLite lock contention; not a user or production administrative interface.
- `test_sqlite_fencing_multiprocess.py`: 14 actual independent-Python-process regressions for stale CAS conflict, committed/uncommitted process crashes, incident persistence and lock contention. Includes a direct-SQL tampering counterexample. These are cooperative local SQLite tests, not native hardware security.
- `sqlite_fencing_reference.py`: **real SQLite-backed development reference** for the native fencing protocol. A single-row SQLite transaction with BEGIN IMMEDIATE performs epoch/incident/checkpoint compare-and-advance atomically for cooperating clients on the same database file; `latch_incident` atomically increments the epoch and persists HOLD. Supports explicit new vs existing registry and refuses silent recreation or wrong namespace. The database is NOT trusted against attacker modification, removal, copy or rollback; this is NOT TPM, KeyMint or production authorization.
- `test_sqlite_fencing_reference.py`: 22 file-backed tests for concurrent connections, restart persistence, incident epoch revocation, stale CAS, corrupted records and an explicit unprotected SQLite rollback counterexample.
- `native_fencing_gate.py`: optional privileged native atomic-fencing service contract requiring a single transactional snapshot with namespace, fencing epoch, incident HOLD status and checkpoint content. The `FencedChallengeAnchor` rejects revoked epochs, active incidents, stale CAS inputs, invalid transitions and uncertain native writes. Cross-process atomicity and secure persistence MUST be implemented by the native service; Python cannot enforce them.
- `test_native_fencing_gate.py`: 22 synthetic regressions including competing writes, revocation just before CAS, stale epochs, uncertain acknowledgements and an intentionally vulnerable fake-backend rollback case.
- `durable_hold_gate.py`: optional native protected-incident-store interface with 32-byte namespace binding, monotonic incident sequence, sticky HOLD after checkpoint failure, and denial on reopening when incident HOLD is recorded. Uses a native `read` and `latch` contract; no reset or automatic recovery method. A missing or untrustworthy store denies access. The store itself is NOT implemented and software cannot guarantee true persistence if incident latching fails or a backend is compromised.
- `test_durable_hold_gate.py`: 30 synthetic incident-store outage, incident-race, malformed-checkpoint, serialized-thread, restart denial, uncertain write, namespace and fake-backend rollback tests.
- `independent_checkpoint_witness.py`: optional independent protected witness for native challenge checkpoint states, using a namespace-scoped monotonic revision and full content root. Every read compares native and witness checkpoints; on write, the protected witness must advance first, followed by native state. Nonatomic cross-store failures remain HOLD; no auto-repair. The independently protected witness backend is NOT provided.
- `test_independent_checkpoint_witness.py`: 24 synthetic regressions including sticky-HOLD, restart bypass limitations, native-only rollback, consumed-bit reactivation, missing witness, mismatched namespaces, concurrency-like faults, uncertain writes and a documented both-fakes-rollback limitation.
- `attested_native_checkpoint.py`: optional nonce-bound Ed25519 verification of a privileged native service's platform identity and checkpoint snapshot. Each read uses a fresh 256-bit challenge and verifies an independently pinned signing key, 32-byte namespace, device binding, platform, generation, count, and root. Writes require freshly attested matching before/after states. Does not provide TPM/KeyMint hardware key custody or actual anti-rollback.
- `test_attested_native_checkpoint.py`: 20 regressions with genuine ephemeral Ed25519 keys and an untrusted software-only fake native signer, including tamper, wrong device, replayed challenge, CAS failures and validly signed rollback demonstration.
- `platform_checkpoint_bridge.py`: distinct Windows TPM and Android KeyMint privileged native service bindings. Checks a provisioned immutable platform, 32-byte device binding, namespace and generation before and after native operations. Uses the existing scope-bound CAS checkpoint adapter. This is an integration contract ONLY, not actual TPM, WinRT, Android KeyMint or StrongBox calls, device attestation or real rollback protection.
- `test_platform_checkpoint_bridge.py`: 20 synthetic platform mismatch, device/namespace/generation swap, outage, partial write and fake-backend rollback scenarios.
- `native_checkpoint_scope.py`: explicit 32-byte storage namespace bound to a privileged native checkpoint backend. Verifies namespace and checkpoint contents on read, checks CAS preconditions and confirms post-write contents; rejects switched namespaces, failed writes and unconfirmed results. Contract only, not hardware attestation or rollback-resistant storage.
- `test_native_checkpoint_scope.py`: 18 synthetic namespace, checkpoint transition, backend outage and tamper tests. Includes a deliberate demonstration that a fake backend can still be rolled back.
- `test_anchored_review_intake.py`: 16 real Ed25519 integration regressions for the explicitly selected anchored challenge ledger, no silent legacy fallback, consumed-state rollback, expiry, concurrent submissions and uncertain checkpoint advancement.
- `anchored_challenges.py`: opt-in single-database challenge writer with canonical SHA-256 commitment of the complete ledger, including token, evidence hash, reviewer, timestamps and consumption state. Compares each transaction against an independently trusted `(count, root)` anchor, commits an external CAS checkpoint while holding SQLite `BEGIN IMMEDIATE`, and fails closed on mismatches or uncertain updates. SQLite and the anchor cannot commit atomically; failures require supervised HOLD. This does not create real secure external storage or protect against arbitrary uncooperative DB writes.
- `test_anchored_challenges.py`: 20 synthetic tamper, rollback, concurrency and checkpoint-fault regressions; the fake anchor is deliberately not secure.
- `review_intake.py`: includes the separate `AnchoredRecoveryReviewIntake` composition for an explicitly supplied independently protected challenge anchor; never selects the unanchored ledger when this constructor is used. Legacy `RecoveryReviewIntake` remains for compatibility and MUST NOT be used for security-sensitive native production.
- `review_intake.py`: offline HOLD-only end-to-end integration of root-signed reviewer policy, externally anchored root/revision state, real Ed25519 reviewer signature checks, and SQLite one-time challenge consumption. It intentionally contains no repair/import/approval methods.
- `test_review_intake.py`: 20 end-to-end tests with genuine ephemeral root/reviewer keys, expiry, replay, concurrency, key revocation, policy changes and anchor changes during signature verification.
- `protected_policy_gate.py`: external trusted root/revision **snapshot** interface and a fail-closed wrapper around real Ed25519 policy/reviewer verification. Re-reads the privileged anchor for every reviewer verification and DENIES if the root or revision differs, or the anchor is missing. Does not store or authenticate the anchor itself.
- `test_protected_policy_gate.py`: 18 synthetic tests for root rotation, version change, missing anchor and explicit rollback limitation.
- `signed_reviewer_policy.py`: load a canonical offline reviewer roster **only after** verifying a genuine Ed25519 signature by an independently pinned root public key and checking that the signed policy version equals a trusted externally anchored revision. Signed revocation/rotation and validity windows feed the real Ed25519 reviewer verifier. The root key, expected revision and clock MUST be supplied from protected native sources; no such storage or enrollment exists here.
- `test_signed_reviewer_policy.py`: genuine signed test fixtures for revocation, version rollback, key rotation, modified rosters and canonical representation.
- `ed25519_review_verifier.py`: genuine Ed25519 signature validation via the `cryptography` package, using an explicit snapshot of trusted reviewer public keys with required `recovery_reviewer` role, nonrevoked status and trusted UTC validity window. The native trusted service must provision and protect keys, revocation evidence and clock independently; none are fetched from BLE or user-controlled input.
- `test_ed25519_review_verifier.py`: 24 tests using ephemeral Ed25519 keypairs, tampering, revocation, role, expiry and registry validation.
- `review_challenges.py`: opt-in SQLite-backed 256-bit random challenge issuance with short trusted-UTC expiry, reviewer/evidence binding and atomic one-shot consumption after externally verified reviewer submission. The SQLite file is not anti-rollback or tamper-proof; a protected native storage boundary and trusted clock remain required.
- `test_review_challenges.py`: 20 synthetic expiration, replay, concurrent-submit, identity/evidence binding and registry-failure tests.
- `signed_review_gate.py`: HOLD-only review-intake contract binding exact canonical recovery evidence to a fresh challenge and a reviewer key identifier; requires trusted external signature, role and revocation verification, with no signing keys, trusted verifier or repair authority provided.
- `test_signed_review_gate.py`: 20 negative and positive synthetic review gate scenarios using a deliberately non-cryptographic fake verifier.
- `recovery_evidence.py`: immutable canonical JSON diagnostic envelopes with domain-separated SHA-256 checksums. The envelope exposes only status, bounded counters and root hashes; the decision is always HOLD, even for MATCH. A checksum detects incidental changes but is not a signature or cryptographically authenticated provenance.
- `test_recovery_evidence.py`: 20 regression cases for stable evidence, altered decisions, mismatched status, read-only behavior and no plaintext payload leakage.
- `serialized_receipts.py`: opt-in `SerializedContentReceiver` with SQLite `BEGIN IMMEDIATE` to serialize cooperating writers across processes on the SAME local database. Checks the content checkpoint inside the lock; validates data, inserts the receipt, advances the trusted external checkpoint, then commits SQLite before returning bytes. Cross-store atomicity is NOT achievable here: anchor-ahead crash failures require manual HOLD, and a test double cannot enforce trust. No automatic recovery.
- `test_serialized_receipts.py`: concurrent same/different IDs, partial checkpoint commit, insertion failures, tamper and fail-closed regressions.
- `recovery_inspection.py`: strictly read-only SQLite recovery diagnostic, classifies MATCH / DATABASE_AHEAD / ANCHOR_AHEAD / CONTENT_MISMATCH / UNAVAILABLE. It does not initialize databases, change receipt rows, advance anchors, authorize imports, or resolve a HOLD. Native app must keep transfers blocked until independently reviewed evidence supports recovery.
- `test_recovery_inspection.py`: 20 synthetic read-only diagnostics, tamper detection and fail-closed tests.
- `receipt_integrity.py`: optional SHA-256 content commitment of all completed receipt IDs and payload hashes in canonical order, checked against an independent trusted `(count, root)` anchor. A matching count alone is insufficient; same-count row substitution and changed hashes are detected when the external root is genuinely protected. Single-writer prototype only; no actual secure anchor included.
- `test_receipt_integrity.py`: 19 synthetic tamper, rollback, mismatch and interrupted-checkpoint regression cases.
- `replay_checkpoint.py`: optional external monotonic counter admission contract. It compares an independently protected receipt count with SQLite's row count, and refuses to return newly received bytes unless the database receipt and counter advancement both complete. The reference supplies **no** trusted hardware counter. A crash between the two stores will deliberately cause HOLD until authorized recovery.
- `test_replay_checkpoint.py`: synthetic external-counter tests for rollback, mismatches and storage faults, including a test demonstrating that same-count record substitution remains undetectable.
- `durable_replay.py`: opt-in SQLite-backed durable completed-transfer registry. Unique transfer IDs are claimed atomically after payload validation and before returning bytes. It rejects duplicate completed IDs after restarts, missing/corrupted databases during a running process, and registry capacity exhaustion (100,000 entries). It requires an absolute path in an existing trusted local directory. It is not encrypted, tamper-evident, rollback-resistant or a replacement for authenticated sender identity.
- `test_durable_replay.py`: persistence, duplicate prevention, schema corruption, validation, and commit-failure regressions.
- `send_watchdog.py`: caller-polled stop-and-wait sender ACK deadline (default 5s), bounded retry and total deadline (default 600s), with fail-closed monotonic clock validation. No actual timers, radio, identity or encryption.
- `test_send_watchdog.py`: 19 synthetic ACK deadline and clock regression cases.
- `receive_watchdog.py`: caller-driven monotonic idle and total deadlines, fail-closed clock checks, no automatic resumption. The native adapter MUST call `poll()` from a reliable scheduler even when no notifications arrive. Duplicate frames do not count as progress. Timeouts do not supply identity or revocation evidence.
- `test_receive_watchdog.py`: 20 deterministic deadline and clock-failure regression cases.
- `native_adapter_contract.py`: one-shot native receive-controller interface: begin, GATT notification, complete, disconnect, permission_revoked, abort; explicit IDLE / RECEIVING / RECEIVED_UNTRUSTED / ABORTED state model. It is an integration harness and contains NO radio implementation.
- `test_native_adapter_contract.py`: 17 mocked lifecycle test cases including cancellation, invalid binding, corruption and replay.
- `transport_gate.py`: fail-closed native-adapter admission contract requiring independently verified, authenticated, encrypted peer context and a bound offer. Mock boolean evidence is NOT cryptographic proof. No connection, keys or encryption are implemented.
- `test_transport_gate.py`: synthetic positive/negative admission-gate checks.
- `test_protocol.py`, `test_session.py`, `test_ble_frames.py`, and `test_ble_sender.py`: Python standard-library regression suites; no Bluetooth hardware required.

Run from this directory:

```sh
python -m unittest -v test_protocol.py test_session.py test_ble_frames.py test_ble_sender.py test_transport_gate.py test_native_adapter_contract.py test_receive_watchdog.py test_send_watchdog.py test_durable_replay.py test_replay_checkpoint.py test_receipt_integrity.py test_recovery_inspection.py test_serialized_receipts.py test_recovery_evidence.py test_signed_review_gate.py test_review_challenges.py test_ed25519_review_verifier.py test_signed_reviewer_policy.py test_protected_policy_gate.py test_review_intake.py test_anchored_challenges.py test_anchored_review_intake.py test_native_checkpoint_scope.py test_platform_checkpoint_bridge.py test_attested_native_checkpoint.py test_independent_checkpoint_witness.py test_durable_hold_gate.py test_native_fencing_gate.py test_sqlite_fencing_reference.py test_sqlite_fencing_multiprocess.py test_witnessed_sqlite_fencing.py test_witnessed_sqlite_crash.py test_fencing_incident_evidence.py test_signed_fencing_incident.py test_incident_reviewer_registry.py test_versioned_incident_policy.py test_signed_policy_distribution.py test_publisher_rotation_gate.py test_native_policy_custody.py test_native_policy_review_session.py test_native_platform_readiness.py
```

### Device integration plan

- **Windows/Android native adapter:** BLE GATT service with a versioned service UUID, verified negotiated GATT application-value size, transport-specific ACK/retransmission policy, backpressure and cancel support. The framed bytes MUST remain within the negotiated value limit; BLE ATT MTU itself is not the same thing as the usable GATT value size. Keep the adapter outside the trusted core.
- **Browser:** Web Bluetooth can act as a BLE GATT client in supported secure-context browsers, but cannot be assumed to provide a browser-to-browser generic file-transfer server. Browser support and platform permissions must be checked; provide native-app or QR/local-file export fallback.
- **iOS:** requires a platform-specific Core Bluetooth implementation and relevant platform permissions. No claim of background operation.
- **Offline:** never require an internet server to send or verify framed bytes. External identity/revocation evidence must be locally available and within its specified freshness policy; unknown evidence => HOLD.
- **Interoperability:** add real-device tests for disconnect/reconnect, peer impersonation, forged metadata, MTU changes, permission denial, battery exhaustion, duplicate packets, power loss and encryption handshake before release.

**Integration rule:** Never accept `VerifiedTransportEvidence` built from a JSON request, app UI field, radio-visible name, or unauthenticated callback. These flags must be produced only by a dedicated, verified native security adapter. The digest only establishes offer equality; it is not a MAC, a signature, or an identity proof. For live hardware, bind the peer public key, transport key, session nonce, and offer to an authenticated handshake, and require explicit user confirmation.

**Native integration gate:** A production Windows WinRT or Android BluetoothGatt adapter must independently authenticate the peer and session, establish application-layer encryption, securely bind the exact offer and user consent, and feed the resulting verified evidence only via trusted code. The current controller has no hardware access and can be bypassed by forged evidence if exposed to an untrusted caller. Do not ship until this trust boundary is enforced with device tests.

**Timeout policy:** Default idle timeout 15 seconds and total timeout 600 seconds; accepted bounds are idle 1–120 seconds and total 1–3600 seconds. The watchdog requires an external trusted monotonic clock; it does not schedule timers itself. Never use wall-clock time for elapsed-time policy and never treat this as a trusted timestamp or revocation check.

**Send timer contract:** The native adapter writes the frame returned by `start()`, schedules monotonic `poll()` even in radio silence, sends frames returned by `poll()` on timeout, and writes the next frame returned by `acknowledge()` only after receipt of an independently authenticated ACK. The reference does not actually authenticate an ACK or send bytes over Bluetooth. Invalid clocks and elapsed deadlines cancel the session.

**Serialized writer policy:** `SerializedContentReceiver` is a separate opt-in single-database writer contract for cooperating processes. It acquires a SQLite RESERVED writer lock (`BEGIN IMMEDIATE`) before comparing the trusted content root and inserting a new validated receipt. It advances the independently protected anchor before the SQLite transaction commits; under a crash or uncertain anchor write, checkpoint/DB divergence yields HOLD. No automatic repair and no import authorization. A second process that bypasses this contract, DB-file replacement, or an untrusted external anchor remains outside the guarantee. The older `ContentAnchoredReceiver` remains a single-writer reference and is not automatically upgraded.

**Review challenge storage:** The privileged native service must own the newly created registry and trust its UTC clock. A challenge is 32 bytes from `secrets.token_bytes`, expires after 300 seconds by default (configurable 1–3600 seconds), and is linked to a reviewer key ID plus the recovery evidence fingerprint. On valid externally verified intake, a SQLite write lock serializes single-use consumption even across cooperating processes. It does not prevent replays after malicious DB rollback or clock rollback; production requires independently anchored anti-rollback state, trusted time, authenticated reviewer credentials and an operational key-revocation process. No automatic recovery is possible.

**Native platform acceptance evidence (v4.4):** `inspect_native_readiness` produces a strict Windows-first (Android-capable) inventory of eight independently reviewed hardware security criteria: privileged service identity, hardware device binding, nonexportable keys, independent monotonic pin, restart rollback test, atomic CAS, replay/tamper rejection and trusted root provisioning. The resulting diagnostic is always HOLD/DENY and is not cryptographic verification of the input claims. Real native integration, hardware tests and protected proof collection remain unimplemented.

**Native policy-to-review composition (v4.3):** `NativePolicyReviewSession` wires a challenged native two-pin reader to the signed issuer-key/incident-policy pipeline, with pre/post observations and sticky fail-closed HOLD. Both platforms are simulated in integration tests, NOT exercised on real devices. Even a valid signed incident provides only evidence verification and reviewer inspection eligibility, never unlock, recovery, import or deploy. True antirollback and publisher custody still require privileged native services.

**Native policy custody boundary (v4.2):** `AttestedNativePolicyPins` checks a challenged, Ed25519-signed observation of Windows/Android native identity plus BOTH monotonic policy pins. Two read-only pin views can be plugged into the incident-reviewer and publisher rotation gates. Changed identity or pins cause a sticky per-instance HOLD; no auto-enrollment, pin advancement or recovery. A pinned software key can generate the same valid-looking signature: secure hardware custody and antirollback must be independently proven by privileged platform integration, which is not supplied.

**Publisher key rotation (v4.1):** `RotationPinnedPolicySource` adds a separate protected publisher-key policy registry with monotonic revision+digest pin and explicit revoked flags. It rechecks the publisher policy around each signature verification. Rotated publisher sets invalidate existing instances; a new instance only recognizes active publishers in the currently pinned set. Hardware-backed native publisher custody, authenticated revocation distribution and genuine anti-rollback pin are NOT implemented, and a mutable fake source plus mutable fake pin can both be rolled back. This remains HOLD-only and cannot authorize imports or release.

**Ed25519-signed policy transport (v4.0):** `VerifiedSignedPolicySource` verifies signed canonical snapshots on every read using separately installed policy-publisher public keys. The reviewer gate still requires the independent monotonic revision+digest pin; **signed data alone is replayable**. Real publisher enrollment, protected signing keys, attested time, native policy store and secure pin/rollback enforcement are NOT implemented. The tests use temporary keys and mutable local fakes. A new signed policy permits only HOLD-only incident review, not import, unlock, recovery, execution or publication.

**Monotonic incident policy pin (v3.9):** `VersionedIncidentReviewerGate` rechecks a protected policy source against a separately provisioned monotonic `(revision, canonical SHA-256 digest)` pin before every signature or inspection eligibility check; it latches local HOLD on mismatches or outages. A new policy revision invalidates prior instances; only a newly constructed instance with matching protected inputs can continue HOLD-only inspection. These external protected services are NOT supplied. An attacker who can roll back both fake policy and fake pin can fool a new instance, explicitly tested. No durable native policy store, secure clock, trusted distribution or recovery authority.

**Reviewer/signer policy gate (v3.8):** `IncidentReviewerRegistry` enforces pinned public keys, strict signer/reviewer roles, revoked flags and trusted-clock validity windows. Valid incident signatures are verifiable only under the incident-signer role, and reviewer eligibility is inspection-only with HOLD/DENY. This is a frozen snapshot: revoking a key in a policy registry requires secure distribution of an updated version; pre-existing instances do not automatically learn about the revocation. Real secure key custody, native clock and protected monotonic policy versions are not supplied.

**Signed incident review (v3.7):** The optional signed-envelope verifier accepts a detached Ed25519 signature bound to the exact canonical HOLD-only incident evidence, signer identity and 32-byte nonce supplied independently by the reviewer. It checks against an independently pinned public key. This is not signer enrollment, role authorization, hardware-backed attestation, trusted provenance, recovery or release approval. The nonce needs a genuinely fresh, reviewer-controlled source and must not come from a BLE peer or the signing service. All reports preserve HOLD/DENY.

**Read-only incident evidence (v3.6):** `inspect_fencing_incident` double-reads local SQLite and external witness snapshots for reviewer-facing diagnostics without writing either store. It emits canonical HOLD-only data with a SHA-256 fingerprint; `verify_fencing_incident_evidence` checks canonical consistency and hash only. This does not prove the source is independent, securely stored, accurate, or signed; the report never confers import, recovery, unlock or execution authority. Concurrent changes and unavailable stores remain HOLD.

**Cross-process witness crash injection (v3.5):** A new untrusted file-backed witness fixture and subprocess crash probe test the exact interruption window after witness update but before SQLite commit. Reopening with a full protected witness would deny the mismatched state; tests verify that the current coordinator denies this state with the development fixture. This fixture only persists JSON using file replacement and fsync; it is NOT independently secured or protected from malicious edits, and a dual-store rollback remains undetectable. No repair/authorization is added.

**Witnessed transition hardening (v3.4):** The optional witness/SQLite coordinator now rejects count jumps, same-state writes, mismatched epochs, held incidents and foreign namespaces **before advancing the external witness**, avoiding preventable split-commit incidents caused by invalid requests. A process-local RLock serializes calls on the same coordinator instance. It does not serialize separate instances/processes or make the witness+SQLite write atomic: a crash between commits still requires HOLD and offline review. Regression tests include invalid-transition no-witness-write guarantees, local concurrency and interrupted writes.

**Witness-bound SQLite fencing (v3.3):** `WitnessedFencingService` composes the SQLite development service with a separately pinned external `(namespace,revision,epoch,HOLD,count,root)` witness. A fresh instance denies when a protected witness and local database disagree, including after incident tampering or rollback. External witness writes precede SQLite, so failures can leave intentional HOLD and require authorized manual reconciliation. The included fake witness is not secure; resetting BOTH the local DB and fake witness can erase all evidence. No trusted native witness hardware/API, cross-store atomic commit, production device security or automatic repair exists. The wrapper is opt-in and does not replace production trust boundaries.

**Actual cross-process tests (v3.2):** The SQLite reference is now exercised by separate Python interpreter processes, not just threads. Tests check one-winner CAS, crash before/after commit, lock contention, durable SQLite incident visibility, and intentionally demonstrate that direct SQL can erase the unprotected HOLD row. No native device verification, TPM/KeyMint, protected persistence, peer authentication or secure hardware. The regression subprocess probe must never be installed as a privileged application command.

**SQLite fencing development reference (v3.1):** An executable `SQLiteFencingReference` now implements the same atomic fencing API over a real file-backed SQLite database, including incident latching and epoch invalidation. It is useful for integration and concurrency regression tests, but SQLite is *not* a protected native backend: a caller with file access can roll back the entire database, rewrite HOLD or replace the file. It is not an authorized security service and MUST NOT be used to satisfy hardware anti-rollback or trusted-root requirements. Real TPM/KeyMint and external witness integration remain required.

**Native atomic fencing (v3.0):** A separate optional `FencedChallengeAnchor` requires privileged native `read` and `compare_and_advance` methods. The native side must check the fence epoch, protected incident HOLD and exact checkpoint CAS **atomically** across every process sharing the namespace, then durably commit the new state. The Python wrapper detects changed/held epochs and refuses uncertain writes but does not supply the atomic service, hardware monotonicity, durable incident backend or genuine anti-rollback. A compromised fake service may return to an old state and fool a brand-new instance; explicit regression confirms this limitation. This is not silently integrated with the legacy review intake.

**HOLD concurrency hardening (v2.9):** The opt-in durable incident gate now uses a process-local reentrant lock to serialize calls on that exact instance, validates checkpoint tuple shape and count/root transition before forwarding writes, and rechecks the incident status after reads and writes. A concurrent external HOLD detected during an operation denies further local use. This is NOT an atomic native cross-process fencing protocol: a remote/native incident can still race with a privileged checkpoint write, and there is no cryptographic secure clock, protected hardware incident store or signed fencing lease. Native integration MUST provide such serialization/fencing and trustworthy durable incident latching.

**Restart incident HOLD (v2.8):** `DurableHoldChallengeAnchor` is an opt-in wrapper for a checkpoint anchor plus an independently protected, monotonic and sticky incident register. It checks the register before/after operations and latches HOLD on a failed native checkpoint read/write. A later instance refuses to open if the incident bit is protected and remains set. It cannot persist a marker when the incident service itself is down; the running instance still fails closed, but a restart guarantee requires a real native protected store with verified availability, durability and recovery rules. The mock store can be rolled back and is not secure. No automatic clearing or authorization is implemented.

**Sticky incident HOLD (v2.7):** The `WitnessedChallengeAnchor` now latches a fail-closed HOLD in the current object after a failed read, inconsistent checkpoint or uncertain witness/native write. A later apparent match cannot silently clear that instance's latch; read and advance remain denied. This is **not persisted across process restarts** and does not stop a caller from constructing a new object against matching but compromised stores. Native production MUST add a separate tamper-resistant durable incident latch and explicit authorized recovery. Never interpret an in-memory latch alone as protection against rollback or restart bypass.

**Independent monotonic witness:** `WitnessedChallengeAnchor` composes an already verified native checkpoint anchor (including signed snapshots if used) with an independently owned `(namespace,revision,count,root)` checkpoint witness. A content-root change without a count increase must still increment the witness revision. The witness is advanced before the native store; a crash between stores causes intentional HOLD, without automatic rollback. The contract is only effective when the second service has genuinely independent and protected monotonic storage. The included fake witness is mutable and a same-attacker rollback of BOTH stores is explicitly shown to evade detection. An external trustworthy backend and audited crash recovery are not implemented. This optional wrapper can be passed to `AnchoredRecoveryReviewIntake` by trusted native code.

**Signed native checkpoint snapshots:** `bind_attested_native_checkpoint` requires a separate, **independently provisioned** Ed25519 public key for the native checkpoint signer. It requests a new random challenge per read and verifies the signature across exact device identity and checkpoint state. This detects forged replies or stale replayed attestations if the native signer key is protected and the challenge remains unpredictable. Crucially, a compromised signer or unprotected native storage can sign a rolled-back state; this is not hardware/device attestation, secure monotonic storage, rollback proof, native Bluetooth, or a deployed Windows/Android driver. Key enrollment and trust anchoring are not implemented. Never accept the public key from the same untrusted response being verified.

**Windows / Android native service contract:** The Windows TPM path requires a privileged TPM-backed native service that can authenticate device identity and implement atomic scope-bound monotonic checkpoint CAS. Windows DPAPI or ordinary encryption at rest alone does not provide anti-rollback. The Android path requires an independently audited KeyMint/StrongBox integration with proven rollback-resistant state semantics; merely storing a key in Android Keystore does not prove a monotonic counter or atomic CAS. These backend services and secure provisioning are NOT in this repository. The Python interface checks claimed native identity but cannot authenticate claims sourced from a compromised service. Never expose these bridge constructors to untrusted UI or peer parameters.

**Native checkpoint binding:** `ScopeBoundChallengeAnchor` implements the existing `(count, root)` anchor protocol by relying on an externally privileged native backend that reports an immutable 32-byte storage namespace, current count, and content root. The adapter validates an explicit expected namespace and rechecks state after a CAS write. Native backend security (atomic scope-bound CAS, integrity, trusted provisioning and true anti-rollback storage) is NOT implemented; a local fake may be reset to a prior checkpoint and pass. The 32-byte namespace is a binding identifier, NOT a secret or authentication credential. This is an optional adapter that can be passed to `AnchoredRecoveryReviewIntake` by trusted native code, not a default driver.

**Anchored intake integration:** `AnchoredRecoveryReviewIntake` requires an explicit `(count, SHA-256 root)` ledger anchor, checks the root-signed Ed25519 reviewer policy, and uses the anchored SQLite challenge ledger for both issuance and submission. It does not fall back to the unanchored ledger if the anchor is missing or offline. All success is HOLD_REVIEWABLE. The older `RecoveryReviewIntake` still exists only as a compatibility reference. This is not secure hardware storage, and cross-store commits may leave HOLD following power loss.

**Anchored challenge ledger:** `AnchoredChallengeLedger` is an opt-in alternative to the original SQLite challenge registry. It binds all existing rows including consumed-state to an external protected compare-and-advance `(count, SHA-256 root)` checkpoint and rejects record replacement, reactivation and rollback relative to that state. This still does NOT provide protected hardware anchoring, atomic cross-store commits, safe automatic crash recovery, or trusted key provisioning. On partial failure the registry remains HOLD. The integrated `RecoveryReviewIntake` continues using its existing registry unless explicitly adapted by privileged native code; it has not been silently upgraded.

**Integrated review intake:** `RecoveryReviewIntake` composes existing signing, key-policy, external anchor and replay gates. For new ledgers, registry creation is an explicit opt-in; default reopening refuses missing registries. Submission returns `HOLD_REVIEWABLE` only, never recovery authorization. The anchor is now rechecked before AND after reviewer signature verification; this rejects observable mid-verification rotation but is not an atomic native security lease. All test keys are ephemeral, and the test anchor is mutable and unprotected. Real independent protected root/revision state, anti-rollback challenge storage and native secure key custody remain necessary.

**Protected anchor integration:** `AnchoredReviewVerifier` accepts an external atomic `(root_public_key, revision)` reader and rejects root/revision changes between loading a policy and checking each reviewer signature. It cannot authenticate the reader or prevent its rollback. A fake that reverts to a previous pair passes again; only native protected monotonic storage with secure provisioning can close this gap. Existing trusted clocks, protected challenge registry and runtime revocation updates also remain external obligations. An anchor mismatch never triggers recovery or approval.

**Root-signed reviewer policy:** The root public key must be pinned outside attacker-writable policy data. The external trusted revision must advance when a new signed policy is authorized; otherwise older signed policies can remain acceptable. The loader compares exact versions but cannot itself provide a trusted revision, root-key lifecycle, anti-rollback hardware or secure signing authority. Never allow a request, website, BLE peer or user-supplied file to select the root or trusted revision. This reference provides no user authority beyond HOLD_REVIEWABLE.

**Ed25519 verification:** This optional module uses an audited external library (`cryptography>=44,<49` in CI) rather than custom cryptography. It verifies genuine Ed25519 signatures over the existing domain-bound challenge + canonical recovery report. The keys supplied to its constructor MUST come from a separate privileged, integrity-protected reviewer registry; accepting public keys from a submitted report is never allowed. This module does not enroll identities, distribute revocations, establish trusted UTC, issue secure hardware-backed keys, or prevent rollback of reviewer policy. Passing verification only produces HOLD_REVIEWABLE, never data-release authority.

**Signed review limitation:** `assess_review_submission` delegates the signature, key trust, reviewer authority, challenge freshness and revocation check to an external trusted verifier. The Ed25519 verifier supplies actual signature checking and a local key-policy snapshot when explicitly used. The existing older tests use an insecure SHA-256 equality stand-in and MUST NOT be reused in native production. Secure source-of-trust provisioning and clock attestation remain unimplemented. The only possible success is `HOLD_REVIEWABLE`: this does not repair registers, reset checkpoints, release data or authorize imports. Native integration must implement genuine cryptographic signature verification, trusted reviewer roles and replay-resistant challenge issuance.

**Recovery evidence:** `inspect_evidence(path, anchor)` creates a deterministic JSON report with fingerprint for human review. It does not sign or publish the report, grant authorization or repair anything. The only generated decision is HOLD. Validating a checksum is NOT validating author identity. Protected signing and reviewer workflow must be built separately.

**Recovery inspection:** `inspect_checkpoint(path, anchor)` opens SQLite in read-only mode and compares its computed content root with a separately trusted anchor. It returns counts, roots and a classification; a MATCH is diagnostic only, and all other statuses remain HOLD. It deliberately exposes no repair, rollback, replay reset, import, or execution operation. Never auto-advance an anchor or rewrite receipts to force MATCH; human review and independently protected provenance are mandatory.

**Content checkpoint policy:** `ContentAnchoredReceiver` derives a domain-separated SHA-256 commitment across the complete, canonically ordered SQLite receipt set and checks it against an external trusted `(count, root)` pair. The included `FakeAnchor` exists only in unit tests. The digest is not authenticated by itself; without a separately protected anchor an attacker can rewrite both files. This variant is explicitly single-writer, and SQLite + external anchor do not share an atomic transaction: interrupted or competing writes must fail closed and require supervised recovery. It is not a working secure element, mobile keystore integration or cryptographic signature system.

**External checkpoint policy:** `AnchoredDurableReceiver` requires an OS- or hardware-protected monotonic counter implementing `read()` and irreversible compare-and-advance `advance(expected, new_value)`. The included tests use an in-memory fake counter **only**. The counter is not available in this repository. An independent secure native component must own the counter; never accept it from a website, device name, JSON payload, or untrusted file. An equal row count does NOT prove the receipt rows are unchanged. For production, require a cryptographically authenticated digest/append-only accumulator or trusted ledger anchored with the counter. No automatic reconciliation or rollback is permitted after a mismatch.

**Persistent replay security:** DurableReceiver persists only completed transfer IDs and digest metadata, never transfer payload bytes. SQLite PRIMARY KEY provides atomic replay rejection between processes using the same file, but an attacker able to delete or roll back the database can defeat its history. Keep the file under OS-managed private storage, back it with a protected monotonic ledger or hardware-backed anti-rollback mechanism for higher assurance, and do not treat this prototype as tamper-proof. The database is not migrated or automatically pruned; capacity exhaustion fails closed.

**Known limitations:** Frame headers are not authenticated. There is a local stop-and-wait ACK/retry reference but no authenticated ACK, timer implementation, BLE stack, encryption, cryptographic peer binding or live radio API. Only an immediate identical prior frame can be re-ACKed; delayed or out-of-window packets abort. The caller drives timeouts and MUST use authenticated, encrypted peer transport before relying on ACKs. The in-process buffers are not a secure secret-erasure primitive. The bridge requires an approved session and rejects sizes inconsistent with its validated offer; production integration must additionally authenticate the offer itself. Automated Python stdlib checks are configured in `.github/workflows/bluetooth-transfer-tests.yml`; check their actual GitHub Actions run status before claiming PASS.

**Status:** DRAFT / GO-13 HOLD / authorization DENY. No merge, deploy, website publishing or hardware verification is performed by this change.
