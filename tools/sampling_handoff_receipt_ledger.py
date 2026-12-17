#!/usr/bin/env python3
"""Local atomic registry of signed sampling-succession handoff receipts.

The only accepted disposition is received-for-independent-review.
This SQLite store and local hash chain are NOT immutable or remote.
A previously authenticated head/count pin is required for every append
and read-only inspection. No authority or receipt issuance occurs.
"""
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path

_spec=importlib.util.spec_from_file_location(
    "palaco_handoff_receipt_ledger_verifier",
    Path(__file__).with_name("sampling_succession_evidence_handoff.py"))
handoff=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(handoff)

DOMAIN=b"PALACO-SAMPLING-HANDOFF-RECEIPT-LEDGER-V1\x00"
RECEIPT_DOMAIN=b"PALACO-SAMPLING-HANDOFF-RECEIPT-EVIDENCE-V1\x00"
GENESIS="0"*64
MAX_RECORDS=10000
TRUST_KEYS={
    "source_db","witness_roots","witness_organizations","revoked_witnesses",
    "required_organizations","trusted_genesis","trusted_head",
    "minimum_revision","trusted_ledger_head","minimum_ledger_batches",
    "expected_recipient","expected_package_hash","expected_nonce",
    "used_nonces","recipient_roots","allowed_recipients","revoked_recipients"
}


def _out(**values):
    return {"release_gate":"HOLD","authorization_granted":False,
            "automatic_restore":False,"recovery_approved":False,
            "state":"quarantined",**values}


def _digest(number,recipient,recipient_key,package_hash,nonce,
            receipt_hash,previous):
    raw=json.dumps([number,recipient,recipient_key,package_hash,nonce,
                    receipt_hash,previous],separators=(",",":"),
                   ensure_ascii=False,allow_nan=False).encode("utf-8")
    return hashlib.sha256(DOMAIN+raw).hexdigest()


def _path(db):
    if not isinstance(db,(str,Path)) or str(db)==":memory:":
        raise ValueError("persistent-handoff-receipt-ledger-required")
    path=Path(db)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError("invalid-handoff-receipt-ledger-target")
    return path


def _schema(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS sampling_handoff_receipts(
        sequence INTEGER PRIMARY KEY CHECK(sequence>0),
        recipient_id TEXT NOT NULL,
        recipient_key_id TEXT NOT NULL,
        package_sha256 TEXT NOT NULL,
        nonce_hex TEXT NOT NULL,
        receipt_sha256 TEXT NOT NULL,
        previous_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL,
        UNIQUE(recipient_key_id,package_sha256))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS sampling_handoff_nonces(
        nonce_hex TEXT PRIMARY KEY,
        receipt_sequence INTEGER NOT NULL UNIQUE,
        FOREIGN KEY(receipt_sequence) REFERENCES sampling_handoff_receipts(sequence))""")


def _schema_valid(conn):
    """Reject schema drift, including removed uniqueness or FK constraints."""
    expected={
        "sampling_handoff_receipts": """CREATE TABLE sampling_handoff_receipts(
        sequence INTEGER PRIMARY KEY CHECK(sequence>0),
        recipient_id TEXT NOT NULL,
        recipient_key_id TEXT NOT NULL,
        package_sha256 TEXT NOT NULL,
        nonce_hex TEXT NOT NULL,
        receipt_sha256 TEXT NOT NULL,
        previous_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL,
        UNIQUE(recipient_key_id,package_sha256))""",
        "sampling_handoff_nonces": """CREATE TABLE sampling_handoff_nonces(
        nonce_hex TEXT PRIMARY KEY,
        receipt_sequence INTEGER NOT NULL UNIQUE,
        FOREIGN KEY(receipt_sequence) REFERENCES sampling_handoff_receipts(sequence))"""
    }
    actual=dict(conn.execute(
        "SELECT name,sql FROM sqlite_master WHERE type='table' "
        "AND name IN (?,?)",tuple(expected)).fetchall())
    return (set(actual)==set(expected)
            and all(isinstance(actual[name],str)
                    and "".join(actual[name].split())=="".join(sql.split())
                    for name,sql in expected.items()))


def _storage_integrity_ok(conn):
    """Check SQLite structure and foreign-key consistency, without writes."""
    # Unlike quick_check, integrity_check also verifies UNIQUE constraints
    # and index/table consistency. One returned error is sufficient to deny.
    return (conn.execute("PRAGMA integrity_check(1)").fetchone()==("ok",)
            and conn.execute("PRAGMA foreign_key_check").fetchone() is None)


def _scan(conn):
    if not _schema_valid(conn) or not _storage_integrity_ok(conn):return None
    rows=conn.execute("""SELECT sequence,recipient_id,recipient_key_id,
         package_sha256,nonce_hex,receipt_sha256,previous_hash,event_hash
         FROM sampling_handoff_receipts ORDER BY sequence LIMIT ?""",
         (MAX_RECORDS+1,)).fetchall()
    if len(rows)>MAX_RECORDS:return None
    # Bound both ledger tables: a hostile nonce index must not force an
    # unbounded allocation even if the receipt chain is small.
    pins=conn.execute("""SELECT nonce_hex,receipt_sequence
         FROM sampling_handoff_nonces LIMIT ?""",
         (MAX_RECORDS+1,)).fetchall()
    if len(pins)>MAX_RECORDS:return None
    preceding=GENESIS
    expected=set()
    recipients=set()
    for number,row in enumerate(rows,1):
        seq,recipient,key,package,nonce,receipt_hash,prior,digest=row
        if (type(seq) is not int or seq!=number
            or not isinstance(recipient,str) or not handoff.IDENT.fullmatch(recipient)
            or any(not isinstance(x,str) or not handoff.HEX.fullmatch(x)
                   for x in (key,package,nonce,receipt_hash,prior,digest))
            or prior!=preceding or
            digest!=_digest(seq,recipient,key,package,nonce,receipt_hash,prior)):
            return None
        expected.add((nonce,seq))
        recipients.add((key,package))
        preceding=digest
    if len(expected)!=len(rows) or len(recipients)!=len(rows) or set(pins)!=expected:
        return None
    return {"receipts":len(rows),"head_hash":preceding,
            "used_nonces":{item[0] for item in expected}}


def register(db,package,receipt,trust,expected_previous_head,
             minimum_existing_receipts):
    def deny(reason):return _out(recorded=False,reason=reason)
    if (not isinstance(expected_previous_head,str)
        or not handoff.HEX.fullmatch(expected_previous_head)
        or type(minimum_existing_receipts) is not int
        or not 0<=minimum_existing_receipts<=MAX_RECORDS):
        return deny("missing-independent-handoff-ledger-pin")
    if not isinstance(trust,dict) or set(trust)!=TRUST_KEYS:
        return deny("invalid-handoff-ledger-verification-policy")
    try: path=_path(db)
    except ValueError as exc:return deny(str(exc))
    try:
        with sqlite3.connect(path,timeout=5) as conn:
            # SQLite disables FK enforcement by default on many connections.
            # Enable it before BEGIN: setting it inside a transaction is inert.
            conn.execute("PRAGMA foreign_keys=ON")
            if conn.execute("PRAGMA foreign_keys").fetchone()!=(1,):
                return deny("handoff-receipt-foreign-keys-unavailable")
            conn.execute("BEGIN IMMEDIATE")
            _schema(conn)
            state=_scan(conn)
            if state is None:
                return deny("handoff-receipt-ledger-integrity-failed")
            if state["receipts"]<minimum_existing_receipts:
                return deny("handoff-receipt-ledger-rollback")
            if state["head_hash"]!=expected_previous_head:
                return deny("handoff-receipt-ledger-head-mismatch")
            if state["receipts"]>=MAX_RECORDS:
                return deny("handoff-receipt-ledger-full")
            nonce=trust["expected_nonce"]
            if not isinstance(nonce,str) or not handoff.HEX.fullmatch(nonce):
                return deny("invalid-handoff-nonce")
            if nonce in state["used_nonces"]:
                return deny("handoff-receipt-nonce-replayed")
            if not isinstance(trust["used_nonces"],(set,frozenset)):
                return deny("missing-independent-handoff-nonce-policy")
            checked=handoff.verify_receipt(
                db=trust["source_db"],
                package=package,receipt=receipt,
                **{key:value for key,value in trust.items() if key!="source_db"})
            if not checked["receipt_valid"]:
                return deny(checked["reason"])
            key=checked["recipient_key_id"]
            digest=checked["package_sha256"]
            recipient=trust["expected_recipient"]
            nonce=checked["receipt_nonce_hex"]
            evidence=hashlib.sha256(
                RECEIPT_DOMAIN+handoff.canonical(receipt)).hexdigest()
            number=state["receipts"]+1
            event=_digest(number,recipient,key,digest,nonce,evidence,state["head_hash"])
            try:
                conn.execute("INSERT INTO sampling_handoff_receipts VALUES(?,?,?,?,?,?,?,?)",
                             (number,recipient,key,digest,nonce,evidence,state["head_hash"],event))
                conn.execute("INSERT INTO sampling_handoff_nonces VALUES(?,?)",
                             (nonce,number))
            except sqlite3.IntegrityError:
                # Returning normally from a sqlite3 connection context
                # commits any earlier successful statement. The receipt
                # insert MUST be undone if the nonce insert fails.
                conn.rollback()
                return deny("duplicate-handoff-package-or-nonce")
            # Recheck the post-write state before committing: malicious
            # SQLite triggers must never result in a successful receipt claim.
            written=_scan(conn)
            if (written is None or written["receipts"]!=number
                or written["head_hash"]!=event
                or nonce not in written["used_nonces"]):
                conn.rollback()
                return deny("handoff-receipt-ledger-postwrite-integrity-failed")
    except (sqlite3.Error,TypeError,ValueError,OverflowError,OSError):
        return deny("handoff-receipt-ledger-transaction-failed")
    return _out(recorded=True,state="pending-review",
                reason="locally-indexed-handoff-receipt-no-storage-authority",
                receipts=number,head_hash=event,
                receipt_sha256=evidence)


def inspect(db,expected_head,minimum_receipts):
    def deny(reason):return _out(ledger_valid=False,reason=reason)
    if (not isinstance(expected_head,str) or not handoff.HEX.fullmatch(expected_head)
        or type(minimum_receipts) is not int
        or not 1<=minimum_receipts<=MAX_RECORDS):
        return deny("missing-independent-handoff-ledger-pin")
    try:path=_path(db)
    except ValueError as exc:return deny(str(exc))
    if not path.is_file():return deny("missing-handoff-receipt-ledger")
    try:
        conn=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)
        try:
            conn.execute("BEGIN")
            state=_scan(conn)
            conn.commit()
        finally:
            conn.close()
    except (sqlite3.Error,ValueError,TypeError,OSError):
        return deny("unreadable-handoff-receipt-ledger")
    if state is None:return deny("handoff-receipt-ledger-integrity-failed")
    if state["receipts"]<minimum_receipts:return deny("handoff-receipt-ledger-rollback")
    if state["head_hash"]!=expected_head:return deny("handoff-receipt-ledger-head-mismatch")
    return _out(ledger_valid=True,state="pending-review",
                reason="locally-verified-handoff-receipts-against-external-pin",
                receipts=state["receipts"],head_hash=state["head_hash"])


def inspect_entry(db,expected_head,minimum_receipts,sequence):
    """Read-only inspection of one locally indexed receipt against a pinned chain.

    Returned metadata is a ledger claim, not proof of physical delivery.
    """
    def deny(reason):return _out(entry_valid=False,reason=reason)
    if (not isinstance(expected_head,str) or not handoff.HEX.fullmatch(expected_head)
        or type(minimum_receipts) is not int
        or not 1<=minimum_receipts<=MAX_RECORDS
        or type(sequence) is not int or not 1<=sequence<=MAX_RECORDS):
        return deny("invalid-independent-handoff-entry-policy")
    try:path=_path(db)
    except ValueError as exc:return deny(str(exc))
    if not path.is_file():return deny("missing-handoff-receipt-ledger")
    try:
        conn=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)
        try:
            conn.execute("BEGIN")
            state=_scan(conn)
            row=conn.execute("""SELECT recipient_id,recipient_key_id,
                package_sha256,nonce_hex,receipt_sha256,previous_hash,event_hash
                FROM sampling_handoff_receipts WHERE sequence=?""",
                (sequence,)).fetchone() if state is not None else None
            conn.commit()
        finally:
            conn.close()
    except (sqlite3.Error,ValueError,TypeError,OSError):
        return deny("unreadable-handoff-receipt-ledger")
    if state is None:return deny("handoff-receipt-ledger-integrity-failed")
    if state["receipts"]<minimum_receipts:
        return deny("handoff-receipt-ledger-rollback")
    if state["head_hash"]!=expected_head:
        return deny("handoff-receipt-ledger-head-mismatch")
    if row is None:return deny("handoff-receipt-entry-not-found")
    recipient,key,package,nonce,receipt_hash,previous,event=row
    return _out(entry_valid=True,state="pending-review",
                reason="locally-verified-handoff-entry-not-delivery-proof",
                sequence=sequence,receipts=state["receipts"],
                head_hash=state["head_hash"],recipient_id=recipient,
                recipient_key_id=key,package_sha256=package,
                receipt_nonce_hex=nonce,receipt_sha256=receipt_hash,
                previous_hash=previous,event_hash=event)


def verify_entry_evidence(db,package,receipt,trust,expected_head,
                          minimum_receipts,sequence):
    """Reverify signed evidence and bind it to a pinned local ledger entry.

    This read-only check does not establish physical delivery or custody.
    The supplied independent nonce policy must not classify this receipt's
    already-consumed nonce as a new replay attempt.
    """
    def deny(reason):return _out(evidence_valid=False,reason=reason)
    if not isinstance(trust,dict) or set(trust)!=TRUST_KEYS:
        return deny("invalid-handoff-ledger-verification-policy")
    entry=inspect_entry(db,expected_head,minimum_receipts,sequence)
    if not entry["entry_valid"]:
        return deny(entry["reason"])
    try:
        checked=handoff.verify_receipt(
            db=trust["source_db"],package=package,receipt=receipt,
            **{key:value for key,value in trust.items() if key!="source_db"})
        if not checked["receipt_valid"]:
            return deny(checked["reason"])
        evidence=hashlib.sha256(
            RECEIPT_DOMAIN+handoff.canonical(receipt)).hexdigest()
    except (TypeError,ValueError,OverflowError,KeyError,OSError,sqlite3.Error):
        return deny("invalid-handoff-entry-evidence")
    if (checked["recipient_key_id"]!=entry["recipient_key_id"]
        or checked["package_sha256"]!=entry["package_sha256"]
        or checked["receipt_nonce_hex"]!=entry["receipt_nonce_hex"]
        or trust["expected_recipient"]!=entry["recipient_id"]
        or evidence!=entry["receipt_sha256"]):
        return deny("handoff-entry-evidence-mismatch")
    # Signature/history verification can take time; do not return a success
    # against a ledger snapshot that changed while it was being checked.
    refreshed=inspect_entry(db,expected_head,minimum_receipts,sequence)
    if not refreshed["entry_valid"] or refreshed!=entry:
        return deny("handoff-entry-changed-during-verification")
    return _out(evidence_valid=True,state="pending-review",
                reason="reverified-signed-receipt-matches-pinned-local-entry",
                sequence=sequence,head_hash=entry["head_hash"],
                receipt_sha256=evidence)


MANIFEST_DOMAIN=b"PALACO-SAMPLING-HANDOFF-LEDGER-MANIFEST-V1\x00"


def export_review_manifest(db,expected_head,minimum_receipts):
    """Export a bounded read-only receipt index against a trusted ledger pin.

    The manifest is a local review artifact, not a signed independent anchor.
    """
    def deny(reason):return _out(manifest_exported=False,reason=reason)
    if (not isinstance(expected_head,str) or not handoff.HEX.fullmatch(expected_head)
        or type(minimum_receipts) is not int
        or not 1<=minimum_receipts<=MAX_RECORDS):
        return deny("missing-independent-handoff-ledger-pin")
    try:path=_path(db)
    except ValueError as exc:return deny(str(exc))
    if not path.is_file():return deny("missing-handoff-receipt-ledger")
    try:
        conn=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)
        try:
            conn.execute("BEGIN")
            state=_scan(conn)
            if state is None:
                return deny("handoff-receipt-ledger-integrity-failed")
            if state["receipts"]<minimum_receipts:
                return deny("handoff-receipt-ledger-rollback")
            if state["head_hash"]!=expected_head:
                return deny("handoff-receipt-ledger-head-mismatch")
            rows=conn.execute("""SELECT sequence,recipient_id,recipient_key_id,
                package_sha256,nonce_hex,receipt_sha256,previous_hash,event_hash
                FROM sampling_handoff_receipts ORDER BY sequence LIMIT ?""",
                (MAX_RECORDS+1,)).fetchall()
            if len(rows)!=state["receipts"]:
                return deny("handoff-receipt-ledger-changed-during-export")
            entries=[dict(zip(("sequence","recipient_id","recipient_key_id",
                "package_sha256","receipt_nonce_hex","receipt_sha256",
                "previous_hash","event_hash"),row)) for row in rows]
            conn.commit()
        finally:
            conn.close()
    except (sqlite3.Error,TypeError,ValueError,OverflowError,OSError):
        return deny("unreadable-handoff-receipt-ledger")
    manifest={"schema_version":"0.1.0","receipt_count":state["receipts"],
              "head_hash":state["head_hash"],"entries":entries}
    digest=hashlib.sha256(
        MANIFEST_DOMAIN+json.dumps(manifest,sort_keys=True,
        separators=(",",":"),ensure_ascii=False,allow_nan=False
        ).encode("utf-8")).hexdigest()
    return _out(manifest_exported=True,state="pending-review",
                reason="local-review-manifest-not-independent-custody",
                manifest=manifest,manifest_sha256=digest)


MANIFEST_FIELDS={"schema_version","receipt_count","head_hash","entries"}
MANIFEST_ENTRY_FIELDS={"sequence","recipient_id","recipient_key_id",
    "package_sha256","receipt_nonce_hex","receipt_sha256",
    "previous_hash","event_hash"}


def verify_review_manifest(manifest,expected_manifest_sha256,
                           expected_head,minimum_receipts):
    """Offline validation of a reviewer manifest against independent pins.

    No database or network access. The caller must authenticate the pins.
    """
    def deny(reason):return _out(manifest_valid=False,reason=reason)
    if (not all(isinstance(value,str) and handoff.HEX.fullmatch(value)
                for value in (expected_manifest_sha256,expected_head))
        or type(minimum_receipts) is not int
        or not 1<=minimum_receipts<=MAX_RECORDS):
        return deny("missing-independent-manifest-pins")
    if not isinstance(manifest,dict) or set(manifest)!=MANIFEST_FIELDS:
        return deny("invalid-review-manifest-schema")
    if (manifest["schema_version"]!="0.1.0"
        or type(manifest["receipt_count"]) is not int
        or not 1<=manifest["receipt_count"]<=MAX_RECORDS
        or not isinstance(manifest["entries"],list)
        or len(manifest["entries"])!=manifest["receipt_count"]
        or not isinstance(manifest["head_hash"],str)
        or not handoff.HEX.fullmatch(manifest["head_hash"])):
        return deny("invalid-review-manifest-schema")
    if manifest["receipt_count"]<minimum_receipts:
        return deny("review-manifest-rollback")
    if manifest["head_hash"]!=expected_head:
        return deny("review-manifest-head-mismatch")
    previous=GENESIS
    nonces=set()
    package_bindings=set()
    for sequence,entry in enumerate(manifest["entries"],1):
        if not isinstance(entry,dict) or set(entry)!=MANIFEST_ENTRY_FIELDS:
            return deny("invalid-review-manifest-entry")
        if (type(entry["sequence"]) is not int
            or entry["sequence"]!=sequence
            or not isinstance(entry["recipient_id"],str)
            or not handoff.IDENT.fullmatch(entry["recipient_id"])):
            return deny("invalid-review-manifest-entry")
        fields=("recipient_key_id","package_sha256","receipt_nonce_hex",
                "receipt_sha256","previous_hash","event_hash")
        if any(not isinstance(entry[field],str)
               or not handoff.HEX.fullmatch(entry[field]) for field in fields):
            return deny("invalid-review-manifest-entry")
        nonce=entry["receipt_nonce_hex"]
        binding=(entry["recipient_key_id"],entry["package_sha256"])
        if (entry["previous_hash"]!=previous
            or nonce in nonces or binding in package_bindings
            or entry["event_hash"]!=_digest(
                sequence,entry["recipient_id"],entry["recipient_key_id"],
                entry["package_sha256"],nonce,entry["receipt_sha256"],
                previous)):
            return deny("review-manifest-chain-invalid")
        nonces.add(nonce)
        package_bindings.add(binding)
        previous=entry["event_hash"]
    if previous!=expected_head:
        return deny("review-manifest-chain-head-mismatch")
    try:
        computed=hashlib.sha256(
            MANIFEST_DOMAIN+json.dumps(manifest,sort_keys=True,
            separators=(",",":"),ensure_ascii=False,allow_nan=False
            ).encode("utf-8")).hexdigest()
    except (TypeError,ValueError,OverflowError,UnicodeError):
        return deny("invalid-review-manifest-encoding")
    if computed!=expected_manifest_sha256:
        return deny("review-manifest-digest-mismatch")
    return _out(manifest_valid=True,state="pending-review",
                reason="offline-manifest-matches-independent-pins-not-custody",
                receipts=manifest["receipt_count"],head_hash=expected_head,
                manifest_sha256=computed)


def verify_manifest_succession(previous_manifest,previous_sha256,
                              previous_head,current_manifest,current_sha256,
                              current_head,minimum_previous_receipts):
    """Compare two independently pinned offline manifests for append-only growth.

    Each manifest must pass its own full offline integrity check first.
    This proves relative consistency, not trust in either external pin.
    """
    def deny(reason):return _out(succession_valid=False,reason=reason)
    before=verify_review_manifest(
        previous_manifest,previous_sha256,previous_head,
        minimum_previous_receipts)
    if not before["manifest_valid"]:
        return deny("previous-"+before["reason"])
    after=verify_review_manifest(
        current_manifest,current_sha256,current_head,
        previous_manifest["receipt_count"])
    if not after["manifest_valid"]:
        return deny("current-"+after["reason"])
    count=previous_manifest["receipt_count"]
    if current_manifest["entries"][:count]!=previous_manifest["entries"]:
        return deny("review-manifest-history-rewritten")
    if current_manifest["receipt_count"]==count:
        return _out(succession_valid=True,state="pending-review",
                    reason="identical-pinned-review-manifests-no-new-receipts",
                    previous_receipts=count,current_receipts=count,
                    head_hash=current_head)
    if current_manifest["entries"][count]["previous_hash"]!=previous_head:
        return deny("review-manifest-succession-link-invalid")
    return _out(succession_valid=True,state="pending-review",
                reason="offline-manifest-append-only-succession-not-custody",
                previous_receipts=count,
                current_receipts=current_manifest["receipt_count"],
                head_hash=current_head)


DELTA_DOMAIN=b"PALACO-SAMPLING-HANDOFF-MANIFEST-DELTA-V1\x00"
DELTA_FIELDS={"schema_version","previous_head","previous_receipts",
              "current_head","current_receipts","entries"}


def _manifest_hash(manifest):
    return hashlib.sha256(
        MANIFEST_DOMAIN+json.dumps(manifest,sort_keys=True,
        separators=(",",":"),ensure_ascii=False,allow_nan=False
        ).encode("utf-8")).hexdigest()


def _delta_hash(delta):
    return hashlib.sha256(
        DELTA_DOMAIN+json.dumps(delta,sort_keys=True,
        separators=(",",":"),ensure_ascii=False,allow_nan=False
        ).encode("utf-8")).hexdigest()


def create_review_delta(previous_manifest,previous_sha256,previous_head,
                        current_manifest,current_sha256,current_head,
                        minimum_previous_receipts):
    """Build a compact review-only append from two fully pinned manifests."""
    def deny(reason):return _out(delta_created=False,reason=reason)
    check=verify_manifest_succession(
        previous_manifest,previous_sha256,previous_head,
        current_manifest,current_sha256,current_head,minimum_previous_receipts)
    if not check["succession_valid"]:return deny(check["reason"])
    prior=previous_manifest["receipt_count"]
    delta={"schema_version":"0.1.0","previous_head":previous_head,
           "previous_receipts":prior,"current_head":current_head,
           "current_receipts":current_manifest["receipt_count"],
           "entries":current_manifest["entries"][prior:]}
    return _out(delta_created=True,state="pending-review",
                reason="pinned-review-delta-not-custody",
                delta=delta,delta_sha256=_delta_hash(delta))


def verify_review_delta(previous_manifest,previous_sha256,previous_head,
                        delta,expected_delta_sha256,expected_current_head,
                        minimum_previous_receipts):
    """Verify an independently pinned append without the full new manifest.

    Requires the independently authenticated previous manifest and both
    external delta/current-head pins. This does not verify signatures.
    """
    def deny(reason):return _out(delta_valid=False,reason=reason)
    prior=verify_review_manifest(previous_manifest,previous_sha256,
                                 previous_head,minimum_previous_receipts)
    if not prior["manifest_valid"]:return deny("previous-"+prior["reason"])
    if (not isinstance(expected_delta_sha256,str)
        or not handoff.HEX.fullmatch(expected_delta_sha256)
        or not isinstance(expected_current_head,str)
        or not handoff.HEX.fullmatch(expected_current_head)):
        return deny("missing-independent-delta-pins")
    if not isinstance(delta,dict) or set(delta)!=DELTA_FIELDS:
        return deny("invalid-review-delta-schema")
    count=previous_manifest["receipt_count"]
    if (delta["schema_version"]!="0.1.0"
        or type(delta["previous_receipts"]) is not int
        or type(delta["current_receipts"]) is not int
        or delta["previous_receipts"]!=count
        or not count<=delta["current_receipts"]<=MAX_RECORDS
        or not isinstance(delta["entries"],list)
        or len(delta["entries"])!=delta["current_receipts"]-count
        or type(delta["previous_head"]) is not str
        or type(delta["current_head"]) is not str
        or delta["previous_head"]!=previous_head
        or delta["current_head"]!=expected_current_head):
        return deny("invalid-review-delta-schema-or-pins")
    # Validate scalar shapes before serializing untrusted delta content.
    # This also bounds each field's size before constructing its digest.
    hex_fields=("recipient_key_id","package_sha256","receipt_nonce_hex",
                "receipt_sha256","previous_hash","event_hash")
    for sequence,entry in enumerate(delta["entries"],count+1):
        if (type(entry) is not dict or set(entry)!=MANIFEST_ENTRY_FIELDS):
            return deny("invalid-review-delta-entry")
        if (type(entry["sequence"]) is not int
            or entry["sequence"]!=sequence
            or type(entry["recipient_id"]) is not str
            or not handoff.IDENT.fullmatch(entry["recipient_id"])
            or any(type(entry[field]) is not str
                   or not handoff.HEX.fullmatch(entry[field])
                   for field in hex_fields)):
            return deny("invalid-review-delta-entry")
    try:computed=_delta_hash(delta)
    except (TypeError,ValueError,OverflowError,UnicodeError):
        return deny("invalid-review-delta-encoding")
    if computed!=expected_delta_sha256:
        return deny("review-delta-digest-mismatch")
    current={"schema_version":"0.1.0",
             "receipt_count":delta["current_receipts"],
             "head_hash":expected_current_head,
             "entries":previous_manifest["entries"]+delta["entries"]}
    try:current_sha256=_manifest_hash(current)
    except (TypeError,ValueError,OverflowError,UnicodeError):
        return deny("invalid-review-delta-encoding")
    checked=verify_manifest_succession(
        previous_manifest,previous_sha256,previous_head,
        current,current_sha256,expected_current_head,minimum_previous_receipts)
    if not checked["succession_valid"]:return deny(checked["reason"])
    return _out(delta_valid=True,state="pending-review",
                reason="offline-pinned-manifest-delta-not-custody",
                previous_receipts=count,
                current_receipts=delta["current_receipts"],
                head_hash=expected_current_head,
                current_manifest_sha256=current_sha256,
                delta_sha256=computed)


def verify_review_delta_with_manifest_pin(
        previous_manifest,previous_sha256,previous_head,
        delta,expected_delta_sha256,expected_current_head,
        expected_current_manifest_sha256,minimum_previous_receipts):
    """Strict delta verification with an independent reconstructed-manifest pin.

    The expected current manifest digest must be authenticated separately
    from the delta. The weaker legacy verifier remains review-only.
    """
    def deny(reason):return _out(delta_valid=False,reason=reason)
    if (not isinstance(expected_current_manifest_sha256,str)
        or not handoff.HEX.fullmatch(expected_current_manifest_sha256)):
        return deny("missing-independent-current-manifest-pin")
    checked=verify_review_delta(
        previous_manifest,previous_sha256,previous_head,
        delta,expected_delta_sha256,expected_current_head,
        minimum_previous_receipts)
    if not checked["delta_valid"]:
        return deny(checked["reason"])
    if checked["current_manifest_sha256"]!=expected_current_manifest_sha256:
        return deny("current-review-manifest-pin-mismatch")
    return _out(delta_valid=True,state="pending-review",
                reason="independently-pinned-offline-delta-not-custody",
                previous_receipts=checked["previous_receipts"],
                current_receipts=checked["current_receipts"],
                head_hash=expected_current_head,
                current_manifest_sha256=expected_current_manifest_sha256,
                delta_sha256=checked["delta_sha256"])


def assess_review_delta_fork(previous_manifest,previous_sha256,previous_head,
                             left_delta,left_delta_sha256,left_head,left_manifest_sha256,
                             right_delta,right_delta_sha256,right_head,right_manifest_sha256,
                             minimum_previous_receipts):
    """Compare two independently pinned deltas from the same trusted history.

    This is a conflict assessment, NEVER a choice of a canonical successor.
    """
    def deny(reason):return _out(assessment_valid=False,fork_detected=False,
                                 reason=reason)
    left=verify_review_delta_with_manifest_pin(
        previous_manifest,previous_sha256,previous_head,
        left_delta,left_delta_sha256,left_head,left_manifest_sha256,
        minimum_previous_receipts)
    if not left["delta_valid"]:
        return deny("left-"+left["reason"])
    right=verify_review_delta_with_manifest_pin(
        previous_manifest,previous_sha256,previous_head,
        right_delta,right_delta_sha256,right_head,right_manifest_sha256,
        minimum_previous_receipts)
    if not right["delta_valid"]:
        return deny("right-"+right["reason"])
    left_entries=left_delta["entries"]
    right_entries=right_delta["entries"]
    shared=min(len(left_entries),len(right_entries))
    if left_entries[:shared]!=right_entries[:shared]:
        first=next(i for i in range(shared)
                   if left_entries[i]!=right_entries[i])
        # A local commitment to the conflict evidence, not an independent
        # witness signature or an authorization to resolve the split.
        evidence={
            "schema_version":"0.1.0",
            "previous_manifest_sha256":previous_sha256,
            "previous_head":previous_head,
            "first_divergent_sequence":previous_manifest["receipt_count"]+first+1,
            "left_delta_sha256":left_delta_sha256,
            "right_delta_sha256":right_delta_sha256,
            "left_manifest_sha256":left_manifest_sha256,
            "right_manifest_sha256":right_manifest_sha256,
            "left_head":left_head,
            "right_head":right_head,
            "left_event_hash":left_entries[first]["event_hash"],
            "right_event_hash":right_entries[first]["event_hash"]
        }
        encoded=json.dumps(evidence,sort_keys=True,separators=(",",":"),
                           ensure_ascii=False,allow_nan=False).encode("utf-8")
        evidence_sha256=hashlib.sha256(
            b"PALACO-SAMPLING-HANDOFF-FORK-EVIDENCE-V1\x00"+encoded).hexdigest()
        return _out(assessment_valid=True,fork_detected=True,
                    reason="conflicting-independently-pinned-delta-branches",
                    left_head=left_head,right_head=right_head,
                    previous_head=previous_head,
                    fork_evidence=evidence,fork_evidence_sha256=evidence_sha256)
    if len(left_entries)==len(right_entries):
        return _out(assessment_valid=True,fork_detected=False,
                    state="pending-review",
                    reason="identical-independently-pinned-delta-branches",
                    head_hash=left_head)
    return _out(assessment_valid=True,fork_detected=False,
                state="pending-review",
                reason="prefix-compatible-delta-branches-not-custody",
                shorter_receipts=min(left["current_receipts"],
                                     right["current_receipts"]),
                longer_receipts=max(left["current_receipts"],
                                    right["current_receipts"]))


FORK_EVIDENCE_DOMAIN=b"PALACO-SAMPLING-HANDOFF-FORK-EVIDENCE-V1\x00"


def verify_review_fork_evidence(
        previous_manifest,previous_sha256,previous_head,
        left_delta,left_delta_sha256,left_head,left_manifest_sha256,
        right_delta,right_delta_sha256,right_head,right_manifest_sha256,
        minimum_previous_receipts,evidence,expected_evidence_sha256):
    """Independently recompute a pinned conflict assessment; never release it.

    Reverification is offline. The evidence SHA-256 and all manifest/delta
    pins must originate from authenticated external review channels.
    """
    def deny(reason):return _out(fork_evidence_valid=False,
                                 fork_detected=False,reason=reason)
    if (not isinstance(expected_evidence_sha256,str)
        or not handoff.HEX.fullmatch(expected_evidence_sha256)):
        return deny("missing-independent-fork-evidence-pin")
    assessment=assess_review_delta_fork(
        previous_manifest,previous_sha256,previous_head,
        left_delta,left_delta_sha256,left_head,left_manifest_sha256,
        right_delta,right_delta_sha256,right_head,right_manifest_sha256,
        minimum_previous_receipts)
    if not assessment["assessment_valid"]:
        return deny("fork-assessment-"+assessment["reason"])
    if not assessment["fork_detected"]:
        return deny("no-conflicting-review-delta-branches")
    if not isinstance(evidence,dict) or evidence!=assessment["fork_evidence"]:
        return deny("fork-evidence-does-not-match-verified-branches")
    encoded=json.dumps(assessment["fork_evidence"],sort_keys=True,
                       separators=(",",":"),ensure_ascii=False,
                       allow_nan=False).encode("utf-8")
    computed=hashlib.sha256(FORK_EVIDENCE_DOMAIN+encoded).hexdigest()
    if computed!=expected_evidence_sha256:
        return deny("fork-evidence-pin-mismatch")
    return _out(fork_evidence_valid=True,fork_detected=True,
                reason="reverified-conflicting-branches-remain-quarantined",
                fork_evidence_sha256=computed,
                first_divergent_sequence=evidence["first_divergent_sequence"])


MAX_DELTA_JSON_BYTES=8*1024*1024


def _unique_json_object(pairs):
    """Reject ambiguous duplicate JSON field names at every nesting level."""
    obj={}
    for key,value in pairs:
        if key in obj:
            raise ValueError("duplicate-review-delta-json-key")
        obj[key]=value
    return obj


def _reject_json_constant(value):
    raise ValueError("non-finite-review-delta-json-number")


def _bounded_json_integer(value):
    """Only bounded decimal integers are permissible in delta metadata."""
    if len(value)>10:
        raise ValueError("oversized-review-delta-json-integer")
    return int(value)


def _reject_json_float(value):
    """This schema has no floating-point fields; reject them in the parser."""
    raise ValueError("floating-point-review-delta-json-number")


def _decode_review_delta_json(raw_delta):
    """Shared bounded decoder for the basic and strict offline review routes."""
    if type(raw_delta) is not bytes:
        return None,"invalid-review-delta-json-type"
    if not 1<=len(raw_delta)<=MAX_DELTA_JSON_BYTES:
        return None,"review-delta-json-size-limit"
    try:
        delta=json.loads(raw_delta.decode("utf-8"),
                         object_pairs_hook=_unique_json_object,
                         parse_constant=_reject_json_constant,
                         parse_int=_bounded_json_integer,
                         parse_float=_reject_json_float)
    except (UnicodeError,ValueError,TypeError,RecursionError):
        return None,"invalid-or-ambiguous-review-delta-json"
    return delta,None


def verify_review_delta_json(previous_manifest,previous_sha256,previous_head,
                             raw_delta,expected_delta_sha256,
                             expected_current_head,minimum_previous_receipts):
    """Bound and strictly decode untrusted JSON bytes before delta checks."""
    delta,reason=_decode_review_delta_json(raw_delta)
    if reason is not None:
        return _out(delta_valid=False,reason=reason)
    return verify_review_delta(
        previous_manifest,previous_sha256,previous_head,
        delta,expected_delta_sha256,expected_current_head,
        minimum_previous_receipts)


def verify_review_delta_json_with_manifest_pin(
        previous_manifest,previous_sha256,previous_head,
        raw_delta,expected_delta_sha256,expected_current_head,
        expected_current_manifest_sha256,minimum_previous_receipts):
    """Strict bounded JSON intake with an external full-manifest pin.

    The manifest pin MUST be independently authenticated; never derive it
    from this received delta. A positive result is review-only.
    """
    def deny(reason):return _out(delta_valid=False,reason=reason)
    if (type(expected_current_manifest_sha256) is not str
        or not handoff.HEX.fullmatch(expected_current_manifest_sha256)):
        return deny("missing-independent-current-manifest-pin")
    delta,reason=_decode_review_delta_json(raw_delta)
    if reason is not None:
        return deny(reason)
    return verify_review_delta_with_manifest_pin(
        previous_manifest,previous_sha256,previous_head,
        delta,expected_delta_sha256,expected_current_head,
        expected_current_manifest_sha256,minimum_previous_receipts)


MAX_REVIEW_ANCHORS=64
MAX_ANCHOR_HISTORY_TOTAL_ENTRIES=100000
REVIEW_ANCHOR_FIELDS={"receipt_count","head_hash","manifest_sha256"}


def verify_review_anchor_history(manifests,authenticated_anchors,
                                 expected_latest_head,minimum_latest_receipts):
    """Check a bounded sequence of fully anchored append-only snapshots.

    Every entry in authenticated_anchors MUST be obtained from an
    independent trusted channel, not computed from received manifests.
    This verifier neither stores anchors nor grants release authority.
    """
    def deny(reason):return _out(anchor_history_valid=False,reason=reason)
    if (type(expected_latest_head) is not str
        or not handoff.HEX.fullmatch(expected_latest_head)
        or type(minimum_latest_receipts) is not int
        or not 1<=minimum_latest_receipts<=MAX_RECORDS):
        return deny("missing-independent-anchor-history-pin")
    if (type(manifests) is not list
        or type(authenticated_anchors) is not list
        or not 1<=len(manifests)<=MAX_REVIEW_ANCHORS
        or len(manifests)!=len(authenticated_anchors)):
        return deny("invalid-review-anchor-history")
    # Bound the aggregate manifest entries before hashing any checkpoint.
    # A 64-snapshot history may otherwise repeat up to 640,000 entries.
    aggregate_entries=0
    for manifest in manifests:
        if (type(manifest) is not dict or set(manifest)!=MANIFEST_FIELDS
            or type(manifest["receipt_count"]) is not int
            or not 1<=manifest["receipt_count"]<=MAX_RECORDS
            or type(manifest["entries"]) is not list
            or len(manifest["entries"])!=manifest["receipt_count"]):
            return deny("invalid-review-anchor-manifest-shape")
        aggregate_entries+=manifest["receipt_count"]
        if aggregate_entries>MAX_ANCHOR_HISTORY_TOTAL_ENTRIES:
            return deny("review-anchor-history-total-entries-limit")
    previous_manifest=None
    previous_pin=None
    for manifest,pin in zip(manifests,authenticated_anchors):
        if (type(pin) is not dict or set(pin)!=REVIEW_ANCHOR_FIELDS
            or type(pin["receipt_count"]) is not int
            or not 1<=pin["receipt_count"]<=MAX_RECORDS
            or any(type(pin[name]) is not str
                   or not handoff.HEX.fullmatch(pin[name])
                   for name in ("head_hash","manifest_sha256"))):
            return deny("invalid-independent-review-anchor")
        check=verify_review_manifest(
            manifest,pin["manifest_sha256"],pin["head_hash"],
            pin["receipt_count"])
        if not check["manifest_valid"]:
            return deny("anchor-"+check["reason"])
        if manifest["receipt_count"]!=pin["receipt_count"]:
            return deny("review-anchor-count-mismatch")
        if previous_manifest is not None:
            if pin["receipt_count"]<previous_pin["receipt_count"]:
                return deny("review-anchor-history-rollback")
            if pin["receipt_count"]==previous_pin["receipt_count"]:
                if pin!=previous_pin:
                    return deny("review-anchor-history-equivocation")
            else:
                continuation=verify_manifest_succession(
                    previous_manifest,previous_pin["manifest_sha256"],
                    previous_pin["head_hash"],manifest,
                    pin["manifest_sha256"],pin["head_hash"],
                    previous_pin["receipt_count"])
                if not continuation["succession_valid"]:
                    return deny("anchor-"+continuation["reason"])
        previous_manifest=manifest
        previous_pin=pin
    if previous_pin["receipt_count"]<minimum_latest_receipts:
        return deny("review-anchor-history-rollback")
    if previous_pin["head_hash"]!=expected_latest_head:
        return deny("review-anchor-latest-head-mismatch")
    return _out(anchor_history_valid=True,state="pending-review",
                reason="authenticated-anchor-history-consistent-not-custody",
                anchors=len(authenticated_anchors),
                latest_receipts=previous_pin["receipt_count"],
                head_hash=previous_pin["head_hash"])


def verify_review_anchor_history_with_latest_pin(
        manifests,authenticated_anchors,expected_latest_anchor):
    """Require the exact independently authenticated terminal anchor.

    An externally supplied minimum count alone cannot identify the latest
    state. The terminal count, head and manifest commitment must all match
    a separately retained trusted anchor; this function never issues one.
    """
    def deny(reason):return _out(anchor_history_valid=False,reason=reason)
    if (type(expected_latest_anchor) is not dict
        or set(expected_latest_anchor)!=REVIEW_ANCHOR_FIELDS
        or type(expected_latest_anchor["receipt_count"]) is not int
        or not 1<=expected_latest_anchor["receipt_count"]<=MAX_RECORDS
        or any(type(expected_latest_anchor[key]) is not str
               or not handoff.HEX.fullmatch(expected_latest_anchor[key])
               for key in ("head_hash","manifest_sha256"))):
        return deny("missing-independent-latest-review-anchor")
    checked=verify_review_anchor_history(
        manifests,authenticated_anchors,expected_latest_anchor["head_hash"],
        expected_latest_anchor["receipt_count"])
    if not checked["anchor_history_valid"]:
        return deny(checked["reason"])
    if authenticated_anchors[-1]!=expected_latest_anchor:
        return deny("latest-review-anchor-pin-mismatch")
    return _out(anchor_history_valid=True,state="pending-review",
                reason="exact-latest-independent-anchor-verified-not-custody",
                anchors=checked["anchors"],
                latest_receipts=expected_latest_anchor["receipt_count"],
                head_hash=expected_latest_anchor["head_hash"],
                manifest_sha256=expected_latest_anchor["manifest_sha256"])


def verify_review_anchor_advance(
        previous_manifest,previous_anchor,
        proposed_manifest,proposed_anchor,expected_new_anchor):
    """Verify an actual advance from a pinned checkpoint, never a replay.

    The expected new anchor is a separate, caller-authenticated trust
    input; deriving it from the candidate defeats anti-rollback.
    """
    def deny(reason):return _out(anchor_advance_valid=False,reason=reason)
    prior=verify_review_anchor_history_with_latest_pin(
        [previous_manifest],[previous_anchor],previous_anchor)
    if not prior["anchor_history_valid"]:
        return deny("previous-"+prior["reason"])
    checked=verify_review_anchor_history_with_latest_pin(
        [previous_manifest,proposed_manifest],
        [previous_anchor,proposed_anchor],expected_new_anchor)
    if not checked["anchor_history_valid"]:
        return deny(checked["reason"])
    if proposed_anchor["receipt_count"]<=previous_anchor["receipt_count"]:
        return deny("review-anchor-advance-requires-new-receipts")
    return _out(anchor_advance_valid=True,state="pending-review",
                reason="verified-strict-anchor-advance-not-custody",
                previous_receipts=previous_anchor["receipt_count"],
                current_receipts=proposed_anchor["receipt_count"],
                head_hash=proposed_anchor["head_hash"],
                manifest_sha256=proposed_anchor["manifest_sha256"])


ANCHOR_ADVANCE_DOMAIN=b"PALACO-SAMPLING-HANDOFF-ANCHOR-ADVANCE-V1\x00"


def build_review_anchor_advance_evidence(
        previous_manifest,previous_anchor,
        proposed_manifest,proposed_anchor,expected_new_anchor):
    """Derive deterministic, review-only evidence of a strictly verified advance.

    This SHA-256 commitment is not a signature, a trusted timestamp or
    permission to replace any independently retained checkpoint.
    """
    def deny(reason):return _out(advance_evidence_valid=False,reason=reason)
    checked=verify_review_anchor_advance(
        previous_manifest,previous_anchor,
        proposed_manifest,proposed_anchor,expected_new_anchor)
    if not checked["anchor_advance_valid"]:
        return deny(checked["reason"])
    old_count=previous_anchor["receipt_count"]
    first=proposed_manifest["entries"][old_count]
    evidence={
        "schema_version":"0.1.0",
        "previous_anchor":dict(previous_anchor),
        "current_anchor":dict(proposed_anchor),
        "added_receipts":proposed_anchor["receipt_count"]-old_count,
        "first_new_sequence":old_count+1,
        "first_new_event_hash":first["event_hash"],
        "last_event_hash":proposed_manifest["entries"][-1]["event_hash"]
    }
    encoded=json.dumps(evidence,sort_keys=True,separators=(",",":"),
                       ensure_ascii=False,allow_nan=False).encode("utf-8")
    commitment=hashlib.sha256(ANCHOR_ADVANCE_DOMAIN+encoded).hexdigest()
    return _out(advance_evidence_valid=True,state="pending-review",
                reason="deterministic-anchor-advance-evidence-not-custody",
                advance_evidence=evidence,advance_evidence_sha256=commitment)


def verify_review_anchor_advance_evidence(
        previous_manifest,previous_anchor,
        proposed_manifest,proposed_anchor,expected_new_anchor,
        evidence,expected_evidence_sha256):
    """Recompute an advance record against separately authenticated evidence."""
    def deny(reason):return _out(advance_evidence_valid=False,reason=reason)
    if (type(expected_evidence_sha256) is not str
        or not handoff.HEX.fullmatch(expected_evidence_sha256)):
        return deny("missing-independent-anchor-advance-evidence-pin")
    calculated=build_review_anchor_advance_evidence(
        previous_manifest,previous_anchor,
        proposed_manifest,proposed_anchor,expected_new_anchor)
    if not calculated["advance_evidence_valid"]:
        return deny(calculated["reason"])
    # Python value equality considers True == 1 and 1 == 1.0.
    # Compare canonical JSON bytes instead to preserve exact JSON types,
    # including those nested inside the externally supplied anchor records.
    if type(evidence) is not dict:
        return deny("anchor-advance-evidence-mismatch")
    try:
        received=json.dumps(evidence,sort_keys=True,separators=(",",":"),
                            ensure_ascii=False,allow_nan=False).encode("utf-8")
        expected=json.dumps(calculated["advance_evidence"],sort_keys=True,
                            separators=(",",":"),ensure_ascii=False,
                            allow_nan=False).encode("utf-8")
    except (TypeError,ValueError,OverflowError,UnicodeError,RecursionError):
        return deny("anchor-advance-evidence-mismatch")
    if received!=expected:
        return deny("anchor-advance-evidence-mismatch")
    if calculated["advance_evidence_sha256"]!=expected_evidence_sha256:
        return deny("anchor-advance-evidence-pin-mismatch")
    return _out(advance_evidence_valid=True,state="pending-review",
                reason="reverified-anchor-advance-evidence-not-custody",
                advance_evidence_sha256=expected_evidence_sha256,
                added_receipts=evidence["added_receipts"],
                head_hash=proposed_anchor["head_hash"])


def verify_review_anchor_advance_evidence_chain(
        manifests,authenticated_anchors,evidence_records,
        expected_evidence_sha256s,expected_latest_anchor):
    """Reverify every strictly growing step of a bounded audit history.

    All anchors and evidence digests MUST be authenticated externally.
    This does not establish their provenance or authorize advancement.
    """
    def deny(reason):return _out(advance_chain_valid=False,reason=reason)
    if (type(manifests) is not list or type(authenticated_anchors) is not list
        or type(evidence_records) is not list
        or type(expected_evidence_sha256s) is not list
        or not 2<=len(manifests)<=MAX_REVIEW_ANCHORS
        or len(authenticated_anchors)!=len(manifests)
        or len(evidence_records)!=len(manifests)-1
        or len(expected_evidence_sha256s)!=len(evidence_records)):
        return deny("invalid-anchor-advance-evidence-chain")
    history=verify_review_anchor_history_with_latest_pin(
        manifests,authenticated_anchors,expected_latest_anchor)
    if not history["anchor_history_valid"]:
        return deny("history-"+history["reason"])
    for index,(evidence,digest) in enumerate(zip(
            evidence_records,expected_evidence_sha256s)):
        checked=verify_review_anchor_advance_evidence(
            manifests[index],authenticated_anchors[index],
            manifests[index+1],authenticated_anchors[index+1],
            authenticated_anchors[index+1],evidence,digest)
        if not checked["advance_evidence_valid"]:
            return deny("transition-"+str(index+1)+"-"+checked["reason"])
    return _out(advance_chain_valid=True,state="pending-review",
                reason="complete-pinned-anchor-advance-evidence-chain-not-custody",
                transitions=len(evidence_records),
                latest_receipts=expected_latest_anchor["receipt_count"],
                head_hash=expected_latest_anchor["head_hash"])


MAX_ANCHOR_EVIDENCE_JSON_BYTES=64*1024
MAX_ANCHOR_EVIDENCE_CHAIN_JSON_BYTES=1024*1024


def _decode_anchor_advance_evidence_json(raw_evidence):
    """Reject oversized, ambiguous or noncanonical evidence before verification."""
    if type(raw_evidence) is not bytes:
        return None,"invalid-anchor-advance-evidence-json-type"
    if not 1<=len(raw_evidence)<=MAX_ANCHOR_EVIDENCE_JSON_BYTES:
        return None,"anchor-advance-evidence-json-size-limit"
    try:
        evidence=json.loads(raw_evidence.decode("utf-8"),
                            object_pairs_hook=_unique_json_object,
                            parse_constant=_reject_json_constant,
                            parse_int=_bounded_json_integer,
                            parse_float=_reject_json_float)
    except (UnicodeError,ValueError,TypeError,RecursionError):
        return None,"invalid-or-ambiguous-anchor-advance-evidence-json"
    return evidence,None


def verify_review_anchor_advance_evidence_json(
        previous_manifest,previous_anchor,
        proposed_manifest,proposed_anchor,expected_new_anchor,
        raw_evidence,expected_evidence_sha256):
    """Strict bounded byte intake for independently pinned advance evidence."""
    evidence,reason=_decode_anchor_advance_evidence_json(raw_evidence)
    if reason is not None:
        return _out(advance_evidence_valid=False,reason=reason)
    return verify_review_anchor_advance_evidence(
        previous_manifest,previous_anchor,
        proposed_manifest,proposed_anchor,expected_new_anchor,
        evidence,expected_evidence_sha256)


def verify_review_anchor_advance_evidence_json_chain(
        manifests,authenticated_anchors,raw_evidence_records,
        expected_evidence_sha256s,expected_latest_anchor):
    """Strictly decode each step before evaluating an audit evidence chain."""
    def deny(reason):return _out(advance_chain_valid=False,reason=reason)
    if (type(manifests) is not list or type(authenticated_anchors) is not list
        or type(raw_evidence_records) is not list
        or type(expected_evidence_sha256s) is not list
        or not 2<=len(manifests)<=MAX_REVIEW_ANCHORS
        or len(authenticated_anchors)!=len(manifests)
        or len(raw_evidence_records)!=len(manifests)-1
        or len(expected_evidence_sha256s)!=len(raw_evidence_records)):
        return deny("invalid-anchor-advance-evidence-chain")
    # Preflight every raw record before parsing any JSON, to avoid
    # accumulating many individually valid but collectively oversized inputs.
    total_bytes=0
    for index,raw in enumerate(raw_evidence_records,1):
        if type(raw) is not bytes:
            return deny("transition-"+str(index)+"-invalid-anchor-advance-evidence-json-type")
        size=len(raw)
        if not 1<=size<=MAX_ANCHOR_EVIDENCE_JSON_BYTES:
            return deny("transition-"+str(index)+"-anchor-advance-evidence-json-size-limit")
        total_bytes+=size
        if total_bytes>MAX_ANCHOR_EVIDENCE_CHAIN_JSON_BYTES:
            return deny("anchor-advance-evidence-chain-json-size-limit")
    records=[]
    for index,raw in enumerate(raw_evidence_records,1):
        evidence,reason=_decode_anchor_advance_evidence_json(raw)
        if reason is not None:
            return deny("transition-"+str(index)+"-"+reason)
        records.append(evidence)
    return verify_review_anchor_advance_evidence_chain(
        manifests,authenticated_anchors,records,
        expected_evidence_sha256s,expected_latest_anchor)


MAX_REVIEW_MANIFEST_JSON_BYTES=8*1024*1024
MAX_REVIEW_MANIFEST_HISTORY_JSON_BYTES=32*1024*1024


def verify_review_anchor_history_json_with_latest_pin(
        raw_manifests,authenticated_anchors,expected_latest_anchor):
    """Preflight full raw-manifest byte budget before JSON parsing.

    The anchor values must come from independently authenticated storage.
    Input limits do not grant trust in those values or in receipt signatures.
    """
    def deny(reason):return _out(anchor_history_valid=False,reason=reason)
    if (type(raw_manifests) is not list
        or type(authenticated_anchors) is not list
        or not 1<=len(raw_manifests)<=MAX_REVIEW_ANCHORS
        or len(authenticated_anchors)!=len(raw_manifests)):
        return deny("invalid-review-anchor-history")
    total_bytes=0
    for index,raw in enumerate(raw_manifests,1):
        if type(raw) is not bytes:
            return deny("manifest-"+str(index)+"-invalid-review-manifest-json-type")
        length=len(raw)
        if not 1<=length<=MAX_REVIEW_MANIFEST_JSON_BYTES:
            return deny("manifest-"+str(index)+"-review-manifest-json-size-limit")
        total_bytes+=length
        if total_bytes>MAX_REVIEW_MANIFEST_HISTORY_JSON_BYTES:
            return deny("review-manifest-history-json-size-limit")
    manifests=[]
    for index,raw in enumerate(raw_manifests,1):
        try:
            parsed=json.loads(
                raw.decode("utf-8"),object_pairs_hook=_unique_json_object,
                parse_constant=_reject_json_constant,
                parse_int=_bounded_json_integer,
                parse_float=_reject_json_float)
        except (UnicodeError,ValueError,TypeError,RecursionError):
            return deny("manifest-"+str(index)+"-invalid-or-ambiguous-review-manifest-json")
        manifests.append(parsed)
    return verify_review_anchor_history_with_latest_pin(
        manifests,authenticated_anchors,expected_latest_anchor)


def verify_review_anchor_complete_json_bundle(
        raw_manifests,authenticated_anchors,raw_evidence_records,
        expected_evidence_sha256s,expected_latest_anchor):
    """Cross-preflight manifest and evidence bytes before decoding either.

    Pins and digests must be authenticated independently. This API does
    not issue them and does not authorize record custody or release.
    """
    def deny(reason):return _out(advance_chain_valid=False,reason=reason)
    if (type(raw_manifests) is not list
        or type(authenticated_anchors) is not list
        or type(raw_evidence_records) is not list
        or type(expected_evidence_sha256s) is not list
        or not 2<=len(raw_manifests)<=MAX_REVIEW_ANCHORS
        or len(authenticated_anchors)!=len(raw_manifests)
        or len(raw_evidence_records)!=len(raw_manifests)-1
        or len(expected_evidence_sha256s)!=len(raw_evidence_records)):
        return deny("invalid-complete-anchor-evidence-json-bundle")

    manifest_total=0
    for index,raw in enumerate(raw_manifests,1):
        if type(raw) is not bytes:
            return deny("manifest-"+str(index)+"-invalid-review-manifest-json-type")
        size=len(raw)
        if not 1<=size<=MAX_REVIEW_MANIFEST_JSON_BYTES:
            return deny("manifest-"+str(index)+"-review-manifest-json-size-limit")
        manifest_total+=size
        if manifest_total>MAX_REVIEW_MANIFEST_HISTORY_JSON_BYTES:
            return deny("review-manifest-history-json-size-limit")

    evidence_total=0
    for index,raw in enumerate(raw_evidence_records,1):
        if type(raw) is not bytes:
            return deny("transition-"+str(index)+"-invalid-anchor-advance-evidence-json-type")
        size=len(raw)
        if not 1<=size<=MAX_ANCHOR_EVIDENCE_JSON_BYTES:
            return deny("transition-"+str(index)+"-anchor-advance-evidence-json-size-limit")
        evidence_total+=size
        if evidence_total>MAX_ANCHOR_EVIDENCE_CHAIN_JSON_BYTES:
            return deny("anchor-advance-evidence-chain-json-size-limit")

    # Both raw streams passed their entire preflight. Only now decode.
    manifests=[]
    for index,raw in enumerate(raw_manifests,1):
        try:
            manifest=json.loads(
                raw.decode("utf-8"),object_pairs_hook=_unique_json_object,
                parse_constant=_reject_json_constant,
                parse_int=_bounded_json_integer,
                parse_float=_reject_json_float)
        except (UnicodeError,ValueError,TypeError,RecursionError):
            return deny("manifest-"+str(index)+"-invalid-or-ambiguous-review-manifest-json")
        manifests.append(manifest)

    return verify_review_anchor_advance_evidence_json_chain(
        manifests,authenticated_anchors,raw_evidence_records,
        expected_evidence_sha256s,expected_latest_anchor)


COMPLETE_BUNDLE_DOMAIN=b"PALACO-SAMPLING-HANDOFF-COMPLETE-BUNDLE-V1\x00"


def _complete_bundle_commitment(raw_manifests,authenticated_anchors,
                                raw_evidence_records,expected_evidence_sha256s,
                                expected_latest_anchor):
    """Compute a local ordered byte-and-pin commitment, not an authentication."""
    payload={
        "schema_version":"0.1.0",
        "manifest_raw_sha256s":[hashlib.sha256(raw).hexdigest()
                                for raw in raw_manifests],
        "authenticated_anchors":authenticated_anchors,
        "evidence_raw_sha256s":[hashlib.sha256(raw).hexdigest()
                                for raw in raw_evidence_records],
        "expected_evidence_sha256s":expected_evidence_sha256s,
        "expected_latest_anchor":expected_latest_anchor
    }
    encoded=json.dumps(payload,sort_keys=True,separators=(",",":"),
                       ensure_ascii=False,allow_nan=False).encode("utf-8")
    return hashlib.sha256(COMPLETE_BUNDLE_DOMAIN+encoded).hexdigest()


def verify_review_anchor_complete_json_bundle_with_pin(
        raw_manifests,authenticated_anchors,raw_evidence_records,
        expected_evidence_sha256s,expected_latest_anchor,
        expected_bundle_sha256):
    """Require an external full-bundle commitment before JSON decoding.

    The complete-bundle digest MUST be independently authenticated:
    computing it from the received bundle and trusting that value
    defeats the protection. This function only verifies, never issues.
    """
    def deny(reason):return _out(advance_chain_valid=False,reason=reason)
    if (type(expected_bundle_sha256) is not str
        or not handoff.HEX.fullmatch(expected_bundle_sha256)):
        return deny("missing-independent-complete-bundle-pin")
    if (type(raw_manifests) is not list
        or type(authenticated_anchors) is not list
        or type(raw_evidence_records) is not list
        or type(expected_evidence_sha256s) is not list
        or not 2<=len(raw_manifests)<=MAX_REVIEW_ANCHORS
        or len(authenticated_anchors)!=len(raw_manifests)
        or len(raw_evidence_records)!=len(raw_manifests)-1
        or len(expected_evidence_sha256s)!=len(raw_evidence_records)):
        return deny("invalid-complete-anchor-evidence-json-bundle")
    total=0
    for index,raw in enumerate(raw_manifests,1):
        if type(raw) is not bytes:
            return deny("manifest-"+str(index)+"-invalid-review-manifest-json-type")
        size=len(raw)
        if not 1<=size<=MAX_REVIEW_MANIFEST_JSON_BYTES:
            return deny("manifest-"+str(index)+"-review-manifest-json-size-limit")
        total+=size
        if total>MAX_REVIEW_MANIFEST_HISTORY_JSON_BYTES:
            return deny("review-manifest-history-json-size-limit")
    total=0
    for index,raw in enumerate(raw_evidence_records,1):
        if type(raw) is not bytes:
            return deny("transition-"+str(index)+"-invalid-anchor-advance-evidence-json-type")
        size=len(raw)
        if not 1<=size<=MAX_ANCHOR_EVIDENCE_JSON_BYTES:
            return deny("transition-"+str(index)+"-anchor-advance-evidence-json-size-limit")
        total+=size
        if total>MAX_ANCHOR_EVIDENCE_CHAIN_JSON_BYTES:
            return deny("anchor-advance-evidence-chain-json-size-limit")
    try:
        actual=_complete_bundle_commitment(
            raw_manifests,authenticated_anchors,raw_evidence_records,
            expected_evidence_sha256s,expected_latest_anchor)
    except (TypeError,ValueError,OverflowError,UnicodeError,RecursionError):
        return deny("invalid-complete-bundle-pin-metadata")
    if actual!=expected_bundle_sha256:
        return deny("complete-bundle-pin-mismatch")
    checked=verify_review_anchor_complete_json_bundle(
        raw_manifests,authenticated_anchors,raw_evidence_records,
        expected_evidence_sha256s,expected_latest_anchor)
    if not checked["advance_chain_valid"]:
        return deny(checked["reason"])
    return _out(advance_chain_valid=True,state="pending-review",
                reason="externally-pinned-complete-bundle-reviewed-not-custody",
                transitions=checked["transitions"],
                latest_receipts=checked["latest_receipts"],
                head_hash=checked["head_hash"],
                complete_bundle_sha256=actual)


BUNDLE_REVIEW_SESSION_DOMAIN=b"PALACO-SAMPLING-HANDOFF-BUNDLE-REVIEW-SESSION-V1\x00"
BUNDLE_REVIEW_SESSION_FIELDS={
    "review_session_id","reviewer_key_sha256","review_scope_sha256"
}


def _bundle_review_session_commitment(bundle_sha256,review_context):
    """Locally compute a context-bound digest, not independent authority."""
    payload={"schema_version":"0.1.0",
             "complete_bundle_sha256":bundle_sha256,
             "review_context":review_context}
    raw=json.dumps(payload,sort_keys=True,separators=(",",":"),
                   ensure_ascii=False,allow_nan=False).encode("utf-8")
    return hashlib.sha256(BUNDLE_REVIEW_SESSION_DOMAIN+raw).hexdigest()


def verify_review_anchor_complete_json_bundle_for_session(
        raw_manifests,authenticated_anchors,raw_evidence_records,
        expected_evidence_sha256s,expected_latest_anchor,
        expected_bundle_sha256,review_context,
        expected_session_commitment_sha256):
    """Recheck a full bundle under independently authenticated review context.

    Session id, reviewer key fingerprint, review scope, bundle pin and
    session commitment must be independently supplied and authenticated.
    This stateless verifier does not consume a nonce or prevent replay
    within the *same* review session; caller-owned state is required.
    """
    def deny(reason):return _out(advance_chain_valid=False,reason=reason)
    if (type(review_context) is not dict
        or set(review_context)!=BUNDLE_REVIEW_SESSION_FIELDS
        or any(type(review_context[field]) is not str
               or not handoff.HEX.fullmatch(review_context[field])
               for field in BUNDLE_REVIEW_SESSION_FIELDS)
        or type(expected_session_commitment_sha256) is not str
        or not handoff.HEX.fullmatch(expected_session_commitment_sha256)):
        return deny("missing-independent-bundle-review-session-pins")
    if (type(expected_bundle_sha256) is not str
        or not handoff.HEX.fullmatch(expected_bundle_sha256)):
        return deny("missing-independent-complete-bundle-pin")
    actual=_bundle_review_session_commitment(
        expected_bundle_sha256,review_context)
    if actual!=expected_session_commitment_sha256:
        return deny("bundle-review-session-commitment-mismatch")
    checked=verify_review_anchor_complete_json_bundle_with_pin(
        raw_manifests,authenticated_anchors,raw_evidence_records,
        expected_evidence_sha256s,expected_latest_anchor,
        expected_bundle_sha256)
    if not checked["advance_chain_valid"]:
        return deny(checked["reason"])
    return _out(advance_chain_valid=True,state="pending-review",
                reason="externally-pinned-bundle-review-session-not-custody",
                complete_bundle_sha256=expected_bundle_sha256,
                review_session_id=review_context["review_session_id"],
                review_scope_sha256=review_context["review_scope_sha256"],
                session_commitment_sha256=actual,
                transitions=checked["transitions"],
                head_hash=checked["head_hash"])


REVIEW_SESSION_LEDGER_DOMAIN=b"PALACO-SAMPLING-REVIEW-SESSION-USE-V1\x00"


def initialize_review_session_use_register(db):
    """Explicitly create an empty LOCAL replay register; no trust is issued."""
    def deny(reason):return _out(session_register_initialized=False,reason=reason)
    try:
        path=_path(db)
        with sqlite3.connect(path,timeout=10) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("""CREATE TABLE IF NOT EXISTS review_session_uses(
                sequence INTEGER PRIMARY KEY,
                review_session_id TEXT NOT NULL UNIQUE,
                session_commitment_sha256 TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL)""")
            conn.commit()
    except (ValueError,sqlite3.Error,OSError):
        return deny("invalid-review-session-register")
    return _out(session_register_initialized=True,state="pending-review",
                reason="local-session-register-initialized-not-authenticated")


def record_review_session_use(db,expected_previous_head,
                              expected_previous_count,review_context,
                              expected_session_commitment_sha256):
    """Atomically record one verified review-session use, never authorize it.

    Call ONLY after full review-bundle verification. External head/count
    pins must be authenticated independently. This records use, not
    approval; a copied/rolled-back local DB cannot prove global uniqueness.
    """
    def deny(reason):return _out(session_use_recorded=False,reason=reason)
    if (type(expected_previous_head) is not str
        or not handoff.HEX.fullmatch(expected_previous_head)
        or type(expected_previous_count) is not int
        or not 0<=expected_previous_count<=MAX_RECORDS
        or type(review_context) is not dict
        or set(review_context)!=BUNDLE_REVIEW_SESSION_FIELDS
        or any(type(review_context[field]) is not str
               or not handoff.HEX.fullmatch(review_context[field])
               for field in BUNDLE_REVIEW_SESSION_FIELDS)
        or type(expected_session_commitment_sha256) is not str
        or not handoff.HEX.fullmatch(expected_session_commitment_sha256)):
        return deny("missing-independent-session-use-pins")
    if expected_previous_count==MAX_RECORDS:
        return deny("review-session-register-capacity-reached")
    try:
        path=_path(db)
        with sqlite3.connect(path,timeout=10) as conn:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("PRAGMA integrity_check(1)").fetchone()[0]!="ok":
                return deny("review-session-register-integrity-failed")
            rows=conn.execute("""SELECT sequence,review_session_id,
                session_commitment_sha256,previous_hash,event_hash
                FROM review_session_uses ORDER BY sequence""").fetchall()
            previous=GENESIS
            used=set()
            for sequence,session_id,commitment,link,event_hash in rows:
                if (type(sequence) is not int or sequence!=len(used)+1
                    or session_id in used or link!=previous
                    or any(type(v) is not str or not handoff.HEX.fullmatch(v)
                           for v in (session_id,commitment,link,event_hash))):
                    return deny("review-session-register-integrity-failed")
                encoded=json.dumps([sequence,session_id,commitment,link],
                                   separators=(",",":"),allow_nan=False).encode("utf-8")
                if hashlib.sha256(REVIEW_SESSION_LEDGER_DOMAIN+encoded).hexdigest()!=event_hash:
                    return deny("review-session-register-integrity-failed")
                used.add(session_id)
                previous=event_hash
            if len(rows)!=expected_previous_count or previous!=expected_previous_head:
                return deny("review-session-register-independent-pin-mismatch")
            session_id=review_context["review_session_id"]
            if session_id in used:
                return deny("review-session-id-replayed")
            sequence=len(rows)+1
            encoded=json.dumps([sequence,session_id,
                expected_session_commitment_sha256,previous],
                separators=(",",":"),allow_nan=False).encode("utf-8")
            event_hash=hashlib.sha256(REVIEW_SESSION_LEDGER_DOMAIN+encoded).hexdigest()
            conn.execute("""INSERT INTO review_session_uses
                (sequence,review_session_id,session_commitment_sha256,
                 previous_hash,event_hash) VALUES (?,?,?,?,?)""",
                 (sequence,session_id,expected_session_commitment_sha256,
                  previous,event_hash))
            conn.commit()
    except (ValueError,sqlite3.Error,OSError,TypeError,UnicodeError):
        return deny("review-session-register-write-failed")
    return _out(session_use_recorded=True,state="pending-review",
                reason="local-review-session-use-recorded-no-authorization",
                session_uses=sequence,head_hash=event_hash)


def verify_and_record_review_session_use(
        db,expected_previous_register_head,expected_previous_register_count,
        raw_manifests,authenticated_anchors,raw_evidence_records,
        expected_evidence_sha256s,expected_latest_anchor,
        expected_bundle_sha256,review_context,
        expected_session_commitment_sha256):
    """Require full pinned bundle review before recording a local session use.

    No session registration occurs on verification failure. The register
    append is atomic under its own SQLite transaction; this function
    does not make external trust-anchor archival atomic with the write.
    """
    def deny(reason):return _out(session_use_recorded=False,reason=reason)
    checked=verify_review_anchor_complete_json_bundle_for_session(
        raw_manifests,authenticated_anchors,raw_evidence_records,
        expected_evidence_sha256s,expected_latest_anchor,
        expected_bundle_sha256,review_context,
        expected_session_commitment_sha256)
    if not checked["advance_chain_valid"]:
        return deny("bundle-review-"+checked["reason"])
    written=record_review_session_use(
        db,expected_previous_register_head,expected_previous_register_count,
        review_context,expected_session_commitment_sha256)
    if not written["session_use_recorded"]:
        return deny("session-register-"+written["reason"])
    return _out(session_use_recorded=True,state="pending-review",
                reason="verified-bundle-session-use-recorded-not-custody",
                session_uses=written["session_uses"],
                head_hash=written["head_hash"],
                complete_bundle_sha256=expected_bundle_sha256,
                session_commitment_sha256=expected_session_commitment_sha256)


def inspect_review_session_use_register(
        db,expected_head_hash,expected_session_count):
    """Read-only full local session ledger audit against independent pins.

    A valid digest chain verifies only this local snapshot. The supplied
    head and exact count MUST come from a trusted, rollback-resistant
    source independent of the database being inspected.
    """
    def deny(reason):return _out(session_register_valid=False,reason=reason)
    if (type(expected_head_hash) is not str
        or not handoff.HEX.fullmatch(expected_head_hash)
        or type(expected_session_count) is not int
        or not 0<=expected_session_count<=MAX_RECORDS):
        return deny("missing-independent-session-register-pins")
    try:
        path=_path(db)
        if not path.is_file():
            return deny("missing-review-session-register")
        # mode=ro prevents missing-file creation and any SQLite writes.
        with sqlite3.connect(path.resolve().as_uri()+"?mode=ro",
                             uri=True,timeout=10) as conn:
            if conn.execute("PRAGMA integrity_check(1)").fetchone()[0]!="ok":
                return deny("review-session-register-integrity-failed")
            tables=conn.execute("""SELECT name FROM sqlite_master
                WHERE type='table' AND name='review_session_uses'""").fetchall()
            if len(tables)!=1:
                return deny("missing-review-session-register-schema")
            columns=conn.execute(
                "PRAGMA table_info(review_session_uses)").fetchall()
            if [(row[1],row[2]) for row in columns]!=[
                ("sequence","INTEGER"),("review_session_id","TEXT"),
                ("session_commitment_sha256","TEXT"),
                ("previous_hash","TEXT"),("event_hash","TEXT")]:
                return deny("invalid-review-session-register-schema")
            rows=conn.execute("""SELECT sequence,review_session_id,
                session_commitment_sha256,previous_hash,event_hash
                FROM review_session_uses ORDER BY sequence""").fetchall()
        if len(rows)>MAX_RECORDS:
            return deny("review-session-register-capacity-exceeded")
        previous=GENESIS
        used=set()
        for sequence,session_id,commitment,link,event_hash in rows:
            if (type(sequence) is not int or sequence!=len(used)+1
                or session_id in used or link!=previous
                or any(type(value) is not str
                       or not handoff.HEX.fullmatch(value)
                       for value in (session_id,commitment,link,event_hash))):
                return deny("review-session-register-integrity-failed")
            encoded=json.dumps([sequence,session_id,commitment,link],
                               separators=(",",":"),allow_nan=False).encode("utf-8")
            if hashlib.sha256(
                    REVIEW_SESSION_LEDGER_DOMAIN+encoded).hexdigest()!=event_hash:
                return deny("review-session-register-integrity-failed")
            used.add(session_id)
            previous=event_hash
        if len(rows)!=expected_session_count or previous!=expected_head_hash:
            return deny("review-session-register-independent-pin-mismatch")
    except (ValueError,sqlite3.Error,OSError,TypeError,UnicodeError):
        return deny("review-session-register-read-failed")
    return _out(session_register_valid=True,state="pending-review",
                reason="pinned-readonly-review-session-register-not-custody",
                session_uses=len(rows),head_hash=previous)
