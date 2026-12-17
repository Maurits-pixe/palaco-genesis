# Sampling Handoff Receipt Ledger v0.1 — DRAFT · GO-13 HOLD

`tools/sampling_handoff_receipt_ledger.py` integrates the strict
`sampling_succession_evidence_handoff.verify_receipt` gate with a
transactional SQLite receipt ledger. Under `BEGIN IMMEDIATE`, the
complete existing SHA-256 hash chain and separate nonce index are
revalidated before the complete signed handoff history is independently
reverified. One transaction writes the receipt fingerprint and the
nonce index together. Rejected signatures and replayed nonces cannot
become successful receipt records.

Each event binds the recipient ID, verified recipient signing key,
package SHA-256, signed receipt evidence SHA-256, consumed nonce,
monotonic sequence and prior event hash under a domain-separated hash.
Receipts from the same key about the same package cannot be issued
twice even with a different nonce. Read-only `inspect` verifies the
hashes, the nonce index, continuous sequence and separately pinned
head hash and minimum receipt count.

**Threat boundary:** SQLite is local mutable storage, not an
independent immutable archive. The caller MUST provide up-to-date,
separately authenticated head/count pins before every append and
review, and must retain those anchors durably. For cross-device
replay protection a separately administered shared nonce authority
is still necessary. The module records receipt digests, NOT source
files and not proof of off-device storage, legal independence or
physical delivery. No signer private keys are used and no remote
requests are issued.

All positive outcomes remain `pending-review`, with
`release_gate=HOLD`, authorization DENY and no merge, deployment
or automatic restoration.

Test: `python3 -m unittest discover -s tests -p 'test_sampling_handoff_receipt_ledger.py' -v`.

## Post-write integrity hardening (2026-11-23)

After writing both tables inside the same `BEGIN IMMEDIATE` transaction,
the ledger rescans the entire receipt chain and nonce index **before commit**.
If the expected sequence, new head, nonce binding, or chain integrity is
missing, the transaction is explicitly rolled back and the receipt is denied.
Negative regression tests install SQLite triggers that delete inserted nonces
or corrupt event hashes and verify no receipt rows survive. This detects
some forms of in-transaction tampering; it does not make local SQLite
storage tamper-proof or replace independently authenticated external pins.

## Bounded nonce-index integrity scan (2026-11-24)

Both the receipt history and its nonce index are read with a strict
`MAX_RECORDS + 1` query limit. An index exceeding `MAX_RECORDS`
fails closed before the index set is materialized. The full expected
nonce/sequence mapping must still exactly match the bounded receipt
chain. Regression tests cover an extraneous nonce and an oversized
index on both read-only inspection and subsequent registration.

This provides a bounded database read; it is **not** a storage-size quota,
external nonce authority, or protection from every SQLite resource
exhaustion vector. GO-13 remains HOLD and all authorization is denied.

## Individuele read-only ontvangstinspectie (2026-11-24)

`inspect_entry(db, expected_head, minimum_receipts, sequence)`
opens SQLite in read-only mode and verifies the **entire** local receipt
chain plus nonce index within one database read transaction before exposing
the requested record metadata. Both an independently authenticated exact
head hash and minimum entry count are mandatory. Nonexistent or invalid
sequence numbers, chain manipulation and rollback fail closed.

The response provides the recipient, signing-key identifier, package hash,
receipt nonce, receipt digest, previous event hash and event hash for
independent forensic comparison. It does **not** expose source documents,
validate off-device delivery, grant storage custody or authorize anything.
All successful lookups remain `pending-review`, `HOLD`, and DENY.

## Signed evidence re-verification (2026-11-24)

`verify_entry_evidence(db, package, receipt, trust, expected_head,
minimum_receipts, sequence)` first verifies the entire read-only local
chain, nonce index and separately trusted head/count pin, then performs
fresh Ed25519 receipt signature, package history, witness eligibility and
recipient revocation checks through the strict handoff verifier. Only if
the signed receipt's digest, recipient, key, package digest and nonce
match the indexed row does it return a positive **pending-review** result.

The externally managed `used_nonces` policy must be supplied as an
evidence-verification snapshot that does not incorrectly treat the
receipt currently under examination as a *new* replay attempt; the
ledger itself already requires that nonce to be present. The caller
must independently authenticate the trust roots and pins. Validation
is read-only and is not a certificate of delivery, possession or legal
independence. All authorization remains DENY and release GO-13 HOLD.

## Atomic rollback on nonce insert failure (2026-11-24)

The two-table receipt registration transaction now explicitly calls
`rollback()` when the second insert raises `sqlite3.IntegrityError`.
Without that step, returning normally from a Python SQLite connection
context manager could commit the first receipt row even though writing
the nonce index failed. A negative regression test injects an aborting
nonce-table trigger, rejects the attempted handoff and confirms **both**
tables remain empty with the genesis head unchanged.

This protects the local atomicity contract for that failure path; it
does not provide external immutability, a distributed transaction
protocol, or delivery/custody proof. GO-13 remains HOLD, authorization DENY.

## SQLite schema-drift guard (2026-11-24)

Before scanning the receipt hash chain or nonce index, the ledger
compares the two expected SQLite table definitions against the
definitions retained in `sqlite_master`. It denies unexpected
columns, missing constraints or altered table definitions. Checks run
on both registration and read-only inspection. Regression tests cover
a preexisting receipt table missing its unique key/package constraint,
and an added column after a valid anchored receipt is recorded.

This local schema check is an integrity gate, not a defense against
an attacker who controls the database and execution environment.
Independent authenticated head/count pins remain required; all
outcomes preserve GO-13 HOLD and authorization DENY.

## Recheck after evidence verification (2026-11-24)

The read-only `verify_entry_evidence` path now repeats the pinned full-ledger
and nonce-index inspection **after** cryptographic receipt verification.
The verified entry must be identical to its initial snapshot. A mutated
event hash, removed nonce, missing record, or changed trusted head between
the two inspections results in `handoff-entry-changed-during-verification`,
with all authorization denied. Two negative tests inject exactly these
mutations while receipt verification is executing.

This narrows a time-of-check/time-of-use window but does **not** provide
a continuous lock across databases or remote sources: another change may
occur after the final inspection. The caller must retain authenticated
external pins and enforce custody decisions independently. GO-13 HOLD.

## SQLite structural and reference integrity (2026-11-24)

The common ledger scan now requires SQLite `PRAGMA quick_check(1)`
to report `ok` and `PRAGMA foreign_key_check` to return no violations,
after the schema contract has been validated and before checking the
SHA-256 event chain. Both read-only inspection and transaction-bound
registration fail closed on storage corruption or orphaned nonce links.
Regression tests cover clean storage, a deliberately orphaned nonce
reference, and a simulated failing storage integrity check.

A `quick_check(1)` is limited diagnostic coverage, **not** a complete
filesystem, hardware, or independent archive integrity guarantee.
The existing chain, external pins, nonces, signed evidence and release
controls remain mandatory. Authorization DENY, GO-13 HOLD.

## Active SQLite foreign-key enforcement (2026-11-24)

Registration now explicitly enables `PRAGMA foreign_keys=ON` on each
new writer connection **before** `BEGIN IMMEDIATE`, then checks that
SQLite reports enforcement as enabled. A missing capability is denied
before any table write. The existing read-only foreign-key check remains
in place to detect damage already present on disk.

A negative regression test installs a trigger that attempts to add a
nonce pointing to a nonexistent receipt during an otherwise valid
registration. The foreign-key violation must abort the transaction;
both tables must remain empty and the genesis head unchanged. This
enforces local referential integrity at write time but does not make
SQLite immutable or replace authenticated external ledger anchors.
GO-13 HOLD and authorization DENY remain mandatory.

## Full SQLite index and constraint validation (2026-11-24)

Storage validation now uses `PRAGMA integrity_check(1)`, replacing
`quick_check(1)` in the shared ledger scan. Unlike the faster check,
the full integrity check also examines UNIQUE constraints and index/table
consistency. The argument `1` limits diagnostic output to the first
error; it does not limit the internal integrity work performed.
`PRAGMA foreign_key_check`, schema validation, nonce-index comparison,
the SHA-256 chain and independently authenticated head/count pins remain
mandatory.

New regressions assert use of `integrity_check(1)` and fail-closed
behavior for a deliberately CHECK-violating row. The stronger SQLite
check may increase inspection and registration latency; it cannot
establish external immutability, physical delivery or custody. Every
positive outcome remains pending-review and GO-13 HOLD.

## Read-only review manifest export (2026-11-24)

`export_review_manifest(db, expected_head, minimum_receipts)` opens a
read-only SQLite transaction, rechecks the complete ledger chain, schema,
indexes and nonce bindings, and enforces the independent head/count pin.
It returns a bounded ordered list of receipt metadata, the head hash,
record count, and a domain-separated SHA-256 commitment over canonical
JSON. The export is for independent comparison and may be stored
externally by a reviewer, but **is not signed or externally anchored by
this module**. It does not include original delivery content or private
signing material.

A missing store, untrusted head, historical rollback or altered record
fails closed. Manifest integrity proves only agreement with the supplied
authenticated anchor at the time of the SQLite read transaction.
Revalidation against independently retained anchors remains necessary;
export does not confer custody, possession or authority. GO-13 HOLD.

## Independent offline review-manifest verification (2026-11-24)

`verify_review_manifest(manifest, expected_manifest_sha256,
expected_head, minimum_receipts)` is database-independent and
network-free. It requires separately authenticated expected manifest
SHA-256, exact ledger head and minimum receipt count. Strict schema
checks reject extra fields, incorrect value types and oversized
records. It recomputes each domain-separated event hash, validates
contiguous sequence and prior-hash linkage, rejects nonce reuse and
duplicate recipient-key/package bindings, and checks the canonical
manifest commitment. Five regressions cover valid offline verification,
entry manipulation, pin mismatch/rollback, replay and schema drift.

A successful result is **pending-review**, not signature verification
of the original receipt or independent custody attestation. The
caller must authenticate the three pins through a separate trust
process. This verifier does not connect to SQLite, sign anything,
grant access or change GO-13 HOLD / authorization DENY.

## Offline append-only manifest succession (2026-11-24)

`verify_manifest_succession(previous_manifest, previous_sha256,
previous_head, current_manifest, current_sha256, current_head,
minimum_previous_receipts)` verifies each manifest independently,
using separately authenticated full-manifest SHA-256 and exact ledger
head pins. It then requires the complete prior entry list to be the
exact prefix of the current list. Equal snapshots are allowed but
explicitly reported as having no new receipts; a genuine extension
must link its first appended record to the previous head.

This detects rewritten prior entries, truncated histories, incorrect
independent pins and invalid new hash-chain links. Regression tests
exercise equal snapshots, genuine append-only growth, rewritten history,
pin mismatches and rollback. Constructed fixtures represent *ledger
consistency*, not newly issued signed receipts.

The verifier performs no database access, writes, signing or network
operations. External pin authenticity and receipt-signature validation
remain separate responsibilities. Every positive result is
`pending-review`; GO-13 HOLD and authorization DENY remain in effect.

## Offline append-only delta proof (2026-11-24)

`create_review_delta` verifies two fully pinned manifests, then produces
a compact `0.1.0` delta containing only appended receipt entries,
prior/current receipt counts and prior/current ledger heads, protected
by a domain-separated SHA-256 digest. `verify_review_delta` accepts the
independently authenticated *previous manifest*, its digest/head, the
delta and independently authenticated delta digest/current head. It
reconstructs the current history offline and reuses the strict manifest
and succession verifiers. Count mismatches, unknown fields, modified
delta data, invalid hash links and replayed nonce/key-package pairs
are denied. A zero-length append is allowed but grants no authority.

This reduces transport size but does not authenticate the original
receipt signatures or establish actual delivery, possession or legal
custody. Neither the delta digest nor the head pins are signed by this
module. Reviewers must authenticate and durably retain pins through
a separate trust channel; all positive results remain pending-review,
GO-13 HOLD and authorization DENY.

## Strict independently pinned delta review (2026-11-24)

`verify_review_delta_with_manifest_pin` adds a mandatory, independently
authenticated **current full-manifest SHA-256** to the existing offline
delta verification. First it revalidates the prior manifest, delta digest,
head pins, reconstructed complete chain, sequence and replay uniqueness.
It then requires the computed current-manifest digest to equal the
separately authenticated expected manifest digest. Missing, malformed
or mismatched current-manifest pins fail closed. Three negative/positive
test cases cover correct pins, missing/incorrect pins and propagation
of broken-chain failures.

An independent digest is meaningful only if the caller has obtained and
authenticated it through a distinct trust channel; deriving the expected
pin from the received delta would defeat the additional trust boundary.
The older verifier is retained for backward compatibility and remains
review-only. Neither verifier establishes handoff delivery, custody,
signature validity of original receipts or authorization.
GO-13 HOLD, authorization DENY.

## Offline competing-delta fork assessment (2026-11-24)

`assess_review_delta_fork` verifies two proposed delta branches
individually against their own independently authenticated delta
SHA-256, current manifest SHA-256 and current ledger heads, sharing one
separately authenticated previous manifest and its pins. Only after
both branches validate does the assessment compare their appended
entry sequences. Divergent entries at the same sequence indicate
a split-view/fork incident and return `fork_detected=True`, state
`quarantined`, and no authorization. Identical branches or one
branch that is an exact prefix of the other are reported as
nonconflicting **pending-review** outcomes; neither is promoted
to canonical status.

Four regressions cover independently valid divergent histories,
identical histories, a mismatched right-hand manifest pin, and valid
prefix extension. External anchors remain caller-supplied and must
be authenticated independently. A fork assessment does not establish
physical custody, independent archiving, or permission to reconcile
a conflict automatically. GO-13 HOLD / authorization DENY.

## Deterministic fork conflict evidence (2026-11-24)

For two individually valid, independently pinned delta histories that
diverge at the same receipt position, the fork assessor now returns a
strictly informational `fork_evidence` object. It records the earliest
conflicting sequence, both event hashes, previous head and manifest
commitment, both delta SHA-256 commitments, both current manifest
commitments, and both branch heads. The canonical JSON object is hashed
with the domain-separated prefix
`PALACO-SAMPLING-HANDOFF-FORK-EVIDENCE-V1\x00`.
Reviewers can independently recompute this evidence commitment.
Regression assertions cover the divergence index, independent pins,
commitment recomputation, and absence of evidence on identical branches.

The evidence is **not** a signed independent witness statement and is
not an instruction to merge, select a branch or release quarantine.
Conflict outcomes remain `state=quarantined` and
`authorization_granted=False`. External authentication and durable
custody remain separate obligations; GO-13 HOLD stays enforced.

## Independent offline fork-evidence reverification (2026-11-24)

`verify_review_fork_evidence` takes the independently authenticated
prior-manifest and two competing delta pin sets, along with the recorded
fork-evidence object and a separately authenticated fork-evidence
SHA-256 commitment. It fully re-verifies both delta branches, recomputes
the earliest divergence, compares the entire evidence record against
the freshly derived result, and checks the domain-separated commitment.
No SQLite database or network access is required.

Four regressions exercise successful independent offline reverification,
tampered evidence, missing or incorrect evidence pins, corrupted branch
anchors, and the case where branches no longer conflict. Invalid inputs
return explicit failure without selecting a canonical branch.

Even a successfully reverified conflict stays `quarantined`,
`authorization_granted=False`, and `release_gate=HOLD`. This is an
integrity check against authenticated external pins, **not** an external
witness signature or independent custody certificate. GO-13 HOLD remains.

## Fail-closed delta scalar validation (2026-11-25)

The offline delta verifier now validates each appended receipt entry
**before** constructing or hashing any canonical delta JSON. Every
sequence must be an exact integer equal to its expected contiguous
position, recipient identifiers must match the existing bounded
identifier grammar, and every digest/key/nonce field must be a
properly formatted SHA-256-size hexadecimal string. Nested values,
booleans in sequence slots, oversized strings and non-contiguous
sequences are rejected with `invalid-review-delta-entry`.

The change reduces wasted serialization and untrusted-input exposure
for malformed delta records while preserving domain-separated hashes
and all independent pin checks. Two regression methods include multiple
hostile scalar and sequence cases and assert that invalid inputs are
rejected **before** the delta hash function can run. This is not a
streaming byte limit on serialized untrusted network payloads; upstream
transport/parsing limits remain necessary. GO-13 HOLD, authorization DENY.

## Bounded untrusted delta JSON decoding (2026-11-25)

The new `verify_review_delta_json` entry point accepts *bytes only*,
requires a nonempty payload at most 8 MiB, decodes strict UTF-8, rejects
duplicate object keys at every nesting level, and rejects non-finite
JSON constants, invalid syntax and excessive nesting before invoking
the existing pinned offline delta verifier. JSON parsing occurs only
after the byte-size/type gate. The original programmatic dictionary
verifier remains supported, but callers accepting externally transmitted
JSON bytes should use this bounded decoding entry point.

Four new regression methods cover valid byte payloads, byte-size/type
limits without entering the parser, duplicate keys at the root and
inside receipt entries, malformed UTF-8 and non-finite constants.
This check bounds the **received serialized document**, not overall
process memory, the size of trusted previous manifests, or transport
buffering upstream. Separate size limits are still needed at the HTTP,
file and message acquisition layers. No pin issuance, permission,
delivery or custody is implied. GO-13 HOLD / authorization DENY.

## Strict numeric JSON-token boundary (2026-11-26)

The byte-bounded `verify_review_delta_json` entry point now installs
explicit JSON numeric parsing callbacks. Integer tokens longer than ten
decimal characters are rejected **before** conversion into Python
integers. Floating-point and exponent-form numeric tokens are always
rejected because the review-delta schema defines only integer sequence
and count fields. Existing strict UTF-8, duplicate-key, non-finite
constant, 8 MiB size, shape and independent-pin checks remain in force.

Three regression methods cover decimal/exponent notation, oversized
integer tokens, and bounded-but-out-of-schema integer values. The
ten-character integer-token cap prevents disproportionately expensive
integer parsing; the existing structural validator continues to enforce
the much tighter permitted count and sequence ranges. JSON acquisition
layers must still impose their own byte limits. No authorization,
custody, merge or release authority follows; GO-13 HOLD remains.

## Strict JSON delta verification with separate manifest anchor (2026-11-26)

The new `verify_review_delta_json_with_manifest_pin` entry point
applies the exact same bytes-only, 8 MiB size, UTF-8, duplicate-key and
numeric-token restrictions as the basic JSON intake route. After bounded
decoding it calls the strict offline delta verifier and **requires** an
independently authenticated expected full current-manifest SHA-256.
A missing or mismatched manifest anchor fails closed. The strict route
must not derive its expected manifest pin from the received delta.

Both JSON entry points now reuse one shared decoder to prevent security
policy divergence. Four new regression tests cover a valid pinned
offline payload, absent/incorrect manifest pins, duplicate keys or an
oversized request before hashing, and an invalid delta hash. No signing,
custody attestation, automatic branch selection, authorization or
deployment is performed; GO-13 remains HOLD / DENY.

## Independently pinned manifest anchor history (2026-11-26)

`verify_review_anchor_history(manifests, authenticated_anchors,
expected_latest_head, minimum_latest_receipts)` verifies a sequence of
one to 64 offline receipt manifests. Every position requires an
**independently authenticated** pin containing its exact receipt
count, ledger head and full manifest SHA-256. The verifier validates
each complete manifest against its pin, enforces nondecreasing counts,
requires an append-only continuation for growth, and rejects
conflicting manifests for the same count. Finally, it checks the
caller-authenticated latest head and minimum receipt floor. Replayed
identical checkpoints may be included without granting authority.

Five regressions cover successful growth, a rollback to a prior
checkpoint, a corrupted independent manifest pin, same-count
split-view equivocation, and invalid or excessive anchor lists.

This module **does not create, authenticate, distribute, persist or sign
the external pins**. They must be separately retained and verified,
with protection against source compromise and rollback. Receiving a
self-consistent list of attacker-supplied pins cannot establish trust.
A positive result stays pending-review; no custody, signing,
merge, deployment, recovery or release is authorized. GO-13 HOLD.

## Exact terminal independent anchor enforcement (2026-11-26)

`verify_review_anchor_history_with_latest_pin` strengthens the bounded
multi-checkpoint verifier by requiring a **separately authenticated exact
terminal anchor**. The expected terminal receipt count, ledger head and
full-manifest SHA-256 must all match the last validated checkpoint.
A pinned higher count rejects an older replayed history; a conflicting
manifest commitment is rejected even when the previous verifier can
validate the history against its own provided anchor list. Missing,
malformed or authority-bearing extra fields in the expected pin fail
closed. Four regressions cover successful offline review, older-checkpoint
replay, a mismatched full-manifest digest, and malformed terminal pins.

Neither function can decide which anchor is latest if an attacker
controls the external trust channel. Independent anti-rollback storage,
authenticated distribution, and human governance remain separate.
The function never creates or updates a trusted pin. Positive outcomes
remain pending-review with GO-13 HOLD / authorization DENY.

## Explicit independently pinned checkpoint advancement (2026-11-26)

`verify_review_anchor_advance(previous_manifest, previous_anchor,
proposed_manifest, proposed_anchor, expected_new_anchor)` verifies a
proposed replacement for an independently pinned historical checkpoint.
The prior checkpoint must first validate on its own. The proposed
checkpoint must then pass the exact-terminal-pin and append-only
history checks with a separately authenticated expected new anchor.
A successful *advance* additionally requires **strictly more receipt
records**; repeating an identical valid checkpoint is not progress.

Five regressions cover a valid offline append-only advance, rejection
of a replayed identical anchor, rollback to a shorter history, a wrong
independently authenticated new manifest digest, and a fully rehashed
but rewritten historical prefix.

The caller, not this module, must independently authenticate and
durably retain the old and new pins. There is no mutation of the
trusted-pin source and no automatic selection or promotion of a
candidate. Passing this check establishes consistency only, not
receipt signature authenticity, custody or authority. Every positive
outcome remains pending-review; GO-13 HOLD / authorization DENY.

## Independently reverified anchor advancement audit evidence (2026-11-26)

`build_review_anchor_advance_evidence` first requires an independently
pinned, strictly growing and append-only transition between the old and
proposed manifest. It then derives a deterministic, domain-separated
SHA-256 audit commitment over the exact old and new anchor triples,
added receipt count, first new sequence and event hash, and final event
hash. This record contains only review metadata; it never creates,
replaces or signs trusted anchors.

`verify_review_anchor_advance_evidence` independently re-runs the
transition validation, reconstructs the complete audit evidence, and
compares its contents and digest to an independently authenticated
expected evidence SHA-256. Missing external pins, changed evidence,
stale transitions and invalid trusted anchors fail closed. Three
regression methods cover valid offline reconstruction and hash
recalculation, tampered evidence/pins, and non-advancing or incorrectly
anchored transitions.

The SHA-256 record is not a trusted timestamp, witness signature,
proof of physical delivery, custody certificate or promotion approval.
Independent retention and authentication of its expected digest are
required. Every positive outcome is pending-review and preserves
GO-13 HOLD / authorization DENY.

## Complete offline anchor-advance evidence chain (2026-11-29)

`verify_review_anchor_advance_evidence_chain` requires between 2 and
64 consecutive authenticated manifest checkpoints, exactly one audit
evidence record and separately authenticated evidence SHA-256 for
**every** transition, plus an independently authenticated final anchor.
It first revalidates the complete append-only manifest history against
the exact final anchor, then independently replays each strict-growth
advance and reconstructs the associated domain-separated audit proof.
A missing evidence step, modified proof/digest, stale terminal anchor
or identical checkpoint presented as a new advance fails closed.
Five regressions cover valid offline verification and these four
negative boundaries.

The verifier does not authenticate the supplied external pins itself,
store evidence, establish signatures, choose a canonical fork, approve
custody or authorize release. A successful result means only that
the fully supplied evidence history is internally consistent with
the independently authenticated inputs. GO-13 remains HOLD / DENY.

## Canonical JSON type integrity for anchor audit evidence (2026-11-29)

The independent audit-evidence verifier compares canonical JSON
representations instead of Python dictionary equality. Python considers
`True == 1` and `2.0 == 2`, despite those values having distinct
JSON representations; therefore equality alone could accept an altered
evidence object without validating the exact committed data types.
Canonical comparison now rejects boolean/integer or floating-point/integer
substitutions, including inside nested previous/current anchor records.
Non-finite values and non-serializable objects fail closed.

Three new regressions cover scalar substitutions, nested type confusion,
non-finite numbers and propagation through the complete transition-chain
verifier. Domain-separated evidence commitments and independent external
pins remain mandatory. A positive review is not a signed receipt,
custody proof, authorization or permission for deployment. GO-13 HOLD.

## Strict bounded JSON intake for anchor audit evidence (2026-11-29)

External audit-evidence bytes can now enter through
`verify_review_anchor_advance_evidence_json` (one advance) or
`verify_review_anchor_advance_evidence_json_chain` (complete series).
Each incoming evidence object must be a nonempty `bytes` payload of
at most **64 KiB**, decoded with strict UTF-8, duplicate-key detection
at every nesting depth, bounded integer tokens and rejection of
floating-point, exponent-form and non-finite numeric values. A
noncanonical or malformed source is rejected before the independently
pinned evidence verifier runs. A complete series requires exactly one
JSON evidence payload and externally authenticated expected evidence
digest per transition, with no missing or surplus steps.

Five regression methods cover valid offline review, oversize and
non-byte input before JSON parsing, duplicate root/nested keys,
ambiguous numeric values, invalid encoding, missing chain steps and
mismatched digest anchors.

Transport, file acquisition and trusted-manifest input paths must
still impose their own independent limits. The 64 KiB limit applies
per raw evidence document, not to total network traffic or trusted
manifest data. The external expected hashes and anchor triples still
require independent authentication and retention. A successful
review grants no custody, issuance, authorization, recovery or release.
GO-13 remains DRAFT / HOLD / DENY.

## Aggregate evidence-chain input budget (2026-11-29)

`verify_review_anchor_advance_evidence_json_chain` now enforces a
**1 MiB aggregate raw-byte budget**, in addition to the existing
**64 KiB per-document budget** and the maximum of 63 evidence
transitions. The verifier checks the type and length of every raw
evidence document, and the accumulated total size, **before decoding
any document**. Fail-closed responses identify an invalid individual
transition or a chain-wide budget violation.

Four regressions cover a series of individually admissible 64 KiB
documents whose combined size exceeds 1 MiB, invalid later-stage
record types, oversized later-stage records, and a valid short
series. Negative preflight tests explicitly assert that no JSON
parsing occurs.

This budget applies to raw audit-evidence inputs only, not to
authenticated manifest snapshots, network-layer buffering or
other independent trust inputs. Resource limits are still required
at acquisition and transport boundaries. No release authorization,
pin issuance, custody transfer, merge or deployment is granted.
GO-13 remains DRAFT / HOLD / DENY.

## Aggregate manifest-history verification work budget (2026-11-29)

The offline `verify_review_anchor_history` verifier now performs an
initial shape and aggregate-work preflight over all snapshots **before
any manifest hashing or chain verification**. The bounded history still
accepts at most 64 checkpoints, with each manifest individually
limited to 10,000 receipt records. A new cross-snapshot budget permits
at most **100,000 total receipt-entry occurrences** when summed across
all submitted snapshots. This counts repeated prefix entries each
time they appear in a snapshot, matching repeated verification work.
Oversized histories fail with
`review-anchor-history-total-entries-limit`. Invalid counts, entry
containers and manifest shapes fail with
`invalid-review-anchor-manifest-shape`.

Four regression tests cover aggregate overflow before hashing, malformed
later snapshots before hashing, propagation through a complete
advance-evidence chain, and retention of a valid small history.

This is a workload bound on already-decoded in-memory manifests, not a
wire-byte limit, a memory allocator cap, or authentication of the
independent pins. The caller must still impose acquisition/transport
limits and verify that all external anchors come from trusted sources.
The bound deliberately rejects certain previously syntactically valid
large histories; they must be reviewed in smaller independently pinned
segments. GO-13 stays DRAFT / HOLD / DENY.

## Bounded raw JSON manifest history intake (2026-11-29)

The new `verify_review_anchor_history_json_with_latest_pin`
entry point accepts a list of **raw manifest bytes**, independent
authenticated anchors, and the exact expected terminal anchor.
It performs a complete preflight of all incoming raw documents before
decoding the first one: exact bytes type, nonempty payload, **8 MiB
maximum per document**, **32 MiB maximum across all documents**, at
most 64 checkpoints, and a one-to-one alignment of snapshots and
external anchor pins. Once size checks pass, strict UTF-8 JSON decoding
rejects duplicate keys at every depth, non-finite numbers, floating
point/exponent notation and integer tokens longer than ten characters.
It then invokes the existing pinned history and aggregate receipt-work
verification, maintaining all append-only, anti-rollback and terminal
SHA-256 checks.

Five regression methods cover a valid offline chain, an invalid later
document type with no earlier parsing, aggregate oversize with no
parsing, ambiguous JSON tokens, and a mismatched independent
terminal anchor.

The raw byte limits do not bound allocation in caller transport or
file acquisition code. A separate verified origin for the supplied
anchors and external input-size enforcement remain necessary.
Successfully matching externally authenticated anchors grants no
receipt signing, custody or authorization. GO-13 DRAFT / HOLD / DENY.

## Combined raw manifest and evidence intake (2026-11-29)

`verify_review_anchor_complete_json_bundle` provides a single
offline read-only review entry point for raw manifest JSON bytes
**and** the corresponding raw audit-evidence JSON bytes. It verifies
the one-to-one manifest/anchor alignment and exactly one independently
pinned evidence record per adjacent manifest transition. It preflights
**both complete input streams before parsing any JSON**: 8 MiB per
manifest and 32 MiB aggregate manifest bytes; 64 KiB per evidence
record and 1 MiB aggregate evidence bytes; 2–64 manifests, with
exactly one fewer audit records. Only after all preflight checks pass
does it use strict UTF-8 JSON decoding (no duplicate keys, ambiguous
numbers, non-finite constants or oversized integer tokens) and the
existing strict offline transition-chain verifier.

Five regressions cover successful offline review with no database,
a malformed evidence item discovered before manifest parsing,
oversized later manifest rejection before evidence parsing, a
mismatched independent transition digest, and duplicate manifest
fields. Cryptographic consistency is still conditional on the caller
having separately authenticated the anchors and evidence hash pins.
This module does not authenticate their origin, acquire network input,
sign receipts, select forks or authorize custody, merge or release.
GO-13 remains DRAFT / HOLD / DENY.

## Independently pinned complete raw bundle commitment (2026-11-29)

`verify_review_anchor_complete_json_bundle_with_pin` requires a
**separately authenticated expected SHA-256 commitment for the full ordered
bundle** before parsing any manifest or audit-evidence JSON. The
domain-separated commitment covers ordered SHA-256 hashes of the exact
raw manifest bytes, the independently authenticated manifest anchor
records, ordered SHA-256 hashes of the raw audit-evidence bytes, their
independently authenticated expected digests, and the exact latest
anchor. Changes to whitespace in raw payloads, order, or pin metadata
are intentionally detectable.

The verifier first enforces the existing 8 MiB individual and 32 MiB
aggregate raw manifest limits, and 64 KiB individual and 1 MiB aggregate
raw audit-evidence limits. Only after this preflight does it compute
the ordered commitment, compare it with the caller-supplied pin,
and invoke the full strict JSON bundle verifier. Five regressions
exercise successful offline review, modified raw evidence, reordered
manifest bytes, missing independent commitment and malformed inputs
rejected before hashing.

The `_complete_bundle_commitment` helper calculates a **local digest
only**. It cannot provide an independent authenticated expected value
to its own verifier. That pin must arrive through a separate
authenticated and rollback-resistant review channel. This is not a
witness signature or a custody certificate, and it never enables
release, automatic trust promotion, merge or deployment. GO-13 HOLD.

## Independent review-session context binding (2026-11-30)

`verify_review_anchor_complete_json_bundle_for_session` adds a
separate domain-separated SHA-256 commitment tying an already
independently pinned complete raw bundle to the exact review context:
a 64-character lowercase hexadecimal review session identifier,
reviewer public-key SHA-256 fingerprint and review-scope SHA-256.
The caller must separately authenticate all three context fields,
the expected complete bundle hash and the expected session commitment.
An incorrect or missing context field, extra authority-bearing field,
changed reviewer, changed scope, or different session id fails closed
before bundle JSON decoding.

Five regression methods cover valid offline verification; attempted
cross-session reuse before parsing; reviewer and scope substitution;
missing, incorrectly typed or additional context fields; and a
mismatched complete bundle pin.

This design establishes **context integrity** against independently
trusted inputs, not session uniqueness, reviewer-signature authenticity
or one-time consumption. A stateless verifier cannot prevent replay
inside the same session. The owner of the trusted review-session
register must ensure independently issued unpredictable session IDs,
anti-rollback persistence, expiration and nonce/single-use tracking.
The verification result remains pending-review and grants no custody,
automatic promotion, release, merge or deployment. GO-13 HOLD / DENY.

## Local atomic review-session replay register (2026-11-30)

`initialize_review_session_use_register(db)` explicitly initializes a
persistent **local** SQLite register of review-session uses. After a
complete, independently pinned bundle has passed the session-bound
verifier, `record_review_session_use(db, expected_previous_head,
expected_previous_count, review_context, expected_session_commitment_sha256)`
can atomically record that session's use. The function opens an
`BEGIN IMMEDIATE` transaction, checks SQLite integrity, reconstructs
and validates its domain-separated SHA-256 event chain, checks the
caller-authenticated previous head and exact count, and rejects any
previously used session ID through both the validated history and
a database UNIQUE constraint. A successful append returns the new
head/count for independent archival; it **does not** issue a signed
anchor, automatically authenticate the reviewed bundle, or authorize
the review. Five regressions cover first use, replay denial, stale
external head pins, local chain tampering and invalid registers/pins.

**Critical trust boundary:** the write operation is separate from
full bundle verification. The caller MUST first run the session-bound
full bundle verifier and MUST authenticate the session commitment
through an independent trust channel. The local SQLite file alone
is mutable and could be copied, deleted or rolled back; the caller
must independently archive its head/count checkpoints and coordinate
any multiple-host registrations. This is local replay detection,
not globally unique session issuance, strong rollback resistance,
authorization, deployment, or proof of physical custody. GO-13 remains
DRAFT / HOLD / DENY.

## Verified review-bundle session-use gate (2026-11-30)

`verify_and_record_review_session_use` combines the existing
independently pinned full JSON bundle-and-session verification with
the atomic local session-use register. The function requires the
expected complete-bundle SHA-256, independently authenticated
manifest and evidence pins, review-session context, and separately
authenticated session commitment. It first rechecks all bundle bytes,
manifest history, complete-bundle digest and review context, and
**only on success** calls `record_review_session_use` with the
independently authenticated prior register head and count.

A failed bundle or context verification does not attempt the database
append. A failed atomic register append is propagated as a denial.
Four regressions exercise valid first use and replay denial, altered
review scope without a write, changed evidence bytes without a write,
and a stale register head leaving the database unchanged.

**Operational limitations:** the register must already be explicitly
initialized. The caller remains responsible for authenticating every
trusted input and archiving the returned register head/count in an
independent rollback-resistant channel. The verified-bundle calculation
and local SQLite append are sequential, not one distributed transaction.
Other hosts, restored database copies and concurrent external
anchor publication are not automatically coordinated. The old lower-
level `record_review_session_use` remains available for compatibility,
but direct use can bypass bundle verification and should not be used
as a public ingestion entry point.

All outcomes are review-only; no receipt issuance, user permission,
custody approval, merge, deployment or automated restore is granted.
GO-13 remains DRAFT / HOLD / DENY.

## Independent read-only session-use ledger inspection (2026-11-30)

`inspect_review_session_use_register(db, expected_head_hash,
expected_session_count)` adds an independent **read-only**
full-history validation path for the local review-session register.
It refuses missing databases instead of creating them, opens SQLite
with `mode=ro`, checks database integrity and the expected five
schema columns, validates ordered sequential records, exact
64-character hexadecimal identifiers/commitments, uniqueness of
session IDs, and every domain-separated SHA-256 event-chain link.
The reconstructed final event hash and exact record count must
match **separately authenticated** independent checkpoints.

Five regression methods cover a valid pinned register without
modification, stale or incorrect head/count pins, altered local
commitment evidence, nonexistent registers not created by inspection,
and malformed pins or schema drift. Any failure returns HOLD/DENY
rather than changing the local ledger or issuing authorization.

This verifies only a **snapshot** of a local ledger; authenticity
and anti-rollback depend on externally archived and authenticated
head/count pins. Inspection cannot attest that no other local copy
or conflicting multi-host session-use ledger exists. It cannot
authorize custody, merge, recovery or deployment. GO-13 HOLD/DENY.
