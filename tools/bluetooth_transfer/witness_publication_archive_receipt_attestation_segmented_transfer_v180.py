"""v18.0 encrypted resumable portable evidence transfer, HOLD/DENY.

Out-of-band 32-byte random shared secret and independent header/bundle pins
required. Ciphertext only in durable transfer database; no BLE driver or
key exchange. Signed final receipt requires complete v17.9 replay.
"""
from __future__ import annotations

from contextlib import closing
import secrets
from pathlib import Path
import sqlite3

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
import witness_publication_archive_receipt_attestation_recovery_bundle_v179 as bundle

VERSION = "PALACO-BT-CI-ENCRYPTED-SEGMENTS-V1"
RECEIPT = "PALACO-BT-CI-SEGMENT-RECEIPT-V1"
FIELDS = {"version", "transfer_id", "bundle_digest", "size", "segment_size",
          "segments", "head", "count", "nonce", "exporter_ids", "recipient_ids",
          "decision", "authorization", "signatures"}
RECEIPT_FIELDS = {"version", "header_digest", "bundle_digest", "manifest_digest",
                  "head", "count", "segments", "nonce", "recipient_ids",
                  "decision", "authorization", "signatures"}
ARG_FIELDS = {"bundle_pin", "trust", "reviewers", "witnesses", "exporters",
              "recipients", "head", "count", "nonce"}
MIN_SEGMENT = 4096
MAX_SEGMENT = 1024 * 1024
MAX_DB = 320 * 1024 * 1024
HEADER = """CREATE TABLE transfer_header (
 singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
 payload BLOB NOT NULL
);"""
SEGMENTS = """CREATE TABLE segments (
 segment_index INTEGER PRIMARY KEY CHECK(segment_index >= 0),
 ciphertext BLOB NOT NULL
);"""
FINAL = """CREATE TABLE completion (
 singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
 receipt BLOB NOT NULL
);"""


def _args(args):
    if type(args) is not dict or set(args) != ARG_FIELDS:
        raise EvidenceRejected("exact independently trusted bundle parameters required")
    bundle._anchor(args["head"], args["count"], args["nonce"])
    check_hex(args["bundle_pin"])
    bundle._trust(args["trust"], args["reviewers"], args["witnesses"],
                  args["exporters"], args["recipients"])


def _geometry(size, segment_size):
    if (type(size) is not int or not 0 < size <= bundle.MAX_BUNDLE
            or type(segment_size) is not int or not MIN_SEGMENT <= segment_size <= MAX_SEGMENT):
        raise EvidenceRejected("invalid encrypted segment geometry")
    return (size + segment_size - 1) // segment_size


def _header(raw, pin, args):
    _args(args)
    check_hex(pin)
    if type(raw) is not bytes or not 0 < len(raw) <= 8192 or digest(raw) != pin:
        raise EvidenceRejected("transfer header not independently pinned")
    doc = strictly_parse(raw, FIELDS)
    check_hex(doc["transfer_id"])
    count = _geometry(doc["size"], doc["segment_size"])
    if (doc["version"] != VERSION or type(doc["segments"]) is not int
            or doc["segments"] != count or doc["bundle_digest"] != args["bundle_pin"]
            or doc["head"] != args["head"] or type(doc["count"]) is not int
            or doc["count"] != args["count"] or doc["nonce"] != args["nonce"]
            or doc["exporter_ids"] != sorted(args["exporters"])
            or doc["recipient_ids"] != sorted(args["recipients"])
            or doc["decision"] != "HOLD" or doc["authorization"] != "DENY"):
        raise EvidenceRejected("encrypted transfer binding mismatch")
    bundle._verify_signature(raw, doc, args["exporters"])
    return doc


def _cipher(secret, doc, pin):
    if type(secret) is not bytes or len(secret) != 32:
        raise EvidenceRejected("32-byte externally established secret required")
    key = HKDF(algorithm=hashes.SHA256(), length=32,
               salt=bytes.fromhex(doc["transfer_id"]),
               info=b"PALACO-BT-SEGMENTS-V1\x00"+bytes.fromhex(pin)).derive(secret)
    return AESGCM(key)


def _index(doc, index):
    if type(index) is not int or not 0 <= index < doc["segments"]:
        raise EvidenceRejected("segment index outside signed geometry")
    return min(doc["segment_size"], doc["size"]-index*doc["segment_size"])


def _aad(pin, index):
    return b"PALACO-BT-SEGMENT-V1\x00"+bytes.fromhex(pin)+index.to_bytes(8,"big")


def _decrypt(cipher, doc, pin, index, ciphertext):
    length = _index(doc, index)
    if type(ciphertext) is not bytes or len(ciphertext) != length+16:
        raise EvidenceRejected("invalid ciphertext length")
    try:
        return cipher.decrypt(index.to_bytes(12,"big"), ciphertext, _aad(pin,index))
    except InvalidTag as exc:
        raise EvidenceRejected("segment authentication failed") from exc


def create(raw, args, keys, secret, segment_size=65536):
    _args(args)
    bundle._signers(keys, args["exporters"])
    bundle.verify(raw=raw, **args)
    count = _geometry(len(raw), segment_size)
    body = {"version": VERSION, "transfer_id": secrets.token_hex(32),
            "bundle_digest": args["bundle_pin"], "size": len(raw), "segment_size": segment_size,
            "segments": count, "head": args["head"], "count": args["count"],
            "nonce": args["nonce"], "exporter_ids": sorted(args["exporters"]),
            "recipient_ids": sorted(args["recipients"]), "decision": "HOLD",
            "authorization": "DENY"}
    header = bundle._signed(body, keys)
    pin = digest(header)
    cipher = _cipher(secret, body, pin)
    frames = tuple(cipher.encrypt(i.to_bytes(12,"big"),
                    raw[i*segment_size:(i+1)*segment_size], _aad(pin,i)) for i in range(count))
    return header, frames


def _connect(path, read_only):
    if (not isinstance(path, Path) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > MAX_DB):
        raise EvidenceRejected("transfer store unavailable or oversized")
    mode = "ro" if read_only else "rw"
    con = sqlite3.connect(path.resolve().as_uri()+"?mode="+mode, uri=True,
                          isolation_level=None, timeout=30)
    try:
        con.execute("PRAGMA trusted_schema=OFF")
        con.execute("PRAGMA query_only=ON" if read_only else "PRAGMA synchronous=FULL")
        return con
    except Exception:
        con.close()
        raise


def initialize(path, header, header_pin, args):
    _header(header, header_pin, args)
    if (not isinstance(path, Path) or path.exists() or path.is_symlink()
            or not path.parent.is_dir()):
        raise EvidenceRejected("transfer destination unavailable")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.execute("BEGIN IMMEDIATE")
        for schema in (HEADER, SEGMENTS, FINAL):
            con.execute(schema)
        con.execute("INSERT INTO transfer_header VALUES (1,?)",(header,))
        con.execute("COMMIT")


def _schema(con, header):
    expected = sorted([("table", n, sql.rstrip(";")) for n,sql in
                       (("transfer_header",HEADER),("segments",SEGMENTS),("completion",FINAL))])
    actual = con.execute("SELECT type,name,sql FROM sqlite_master "
                         "WHERE name NOT GLOB 'sqlite_*'").fetchall()
    if sorted(actual) != expected:
        raise EvidenceRejected("unexpected transfer schema")
    if con.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
        raise EvidenceRejected("unexpected journal mode")
    if (con.execute("PRAGMA page_count").fetchone()[0]
            * con.execute("PRAGMA page_size").fetchone()[0] > MAX_DB):
        raise EvidenceRejected("transfer store capacity exceeded")
    if con.execute("SELECT singleton,payload FROM transfer_header LIMIT 2").fetchall() != [(1,header)]:
        raise EvidenceRejected("stored transfer header replaced")


def _scan(con, doc, pin, cipher, assemble=False):
    present = set()
    parts = [] if assemble else None
    for index, raw in con.execute("SELECT segment_index,ciphertext FROM segments ORDER BY segment_index"):
        plain = _decrypt(cipher,doc,pin,index,raw)
        present.add(index)
        if assemble:
            parts.append(plain)
    missing = tuple(i for i in range(doc["segments"]) if i not in present)
    if assemble:
        if missing:
            raise EvidenceRejected("transfer incomplete")
        result = b"".join(parts)
        if len(result) != doc["size"] or digest(result) != doc["bundle_digest"]:
            raise EvidenceRejected("reassembled bundle digest mismatch")
        return result
    return missing


def _completion(con):
    rows = con.execute("SELECT singleton,receipt FROM completion LIMIT 2").fetchall()
    if not rows:
        return None
    if len(rows) != 1 or rows[0][0] != 1 or type(rows[0][1]) is not bytes:
        raise EvidenceRejected("invalid stored completion")
    return rows[0][1]


def _receipt_body(doc, pin, verified, nonce):
    check_hex(nonce)
    return {"version": RECEIPT, "header_digest": pin,
            **{k:verified[k] for k in ("bundle_digest","manifest_digest","head","count")},
            "segments": doc["segments"], "nonce": nonce,
            "recipient_ids": doc["recipient_ids"], "decision":"HOLD","authorization":"DENY"}


def accept(path, header, header_pin, args, secret, index, ciphertext):
    doc = _header(header,header_pin,args)
    cipher = _cipher(secret,doc,header_pin)
    _decrypt(cipher,doc,header_pin,index,ciphertext)
    try:
        with closing(_connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            _schema(con,header)
            if _completion(con) is not None:
                raise EvidenceRejected("completed transfer cannot accept segments")
            existing = con.execute("SELECT ciphertext FROM segments WHERE segment_index=?",(index,)).fetchone()
            if existing is not None:
                if existing != (ciphertext,):
                    raise EvidenceRejected("conflicting duplicate segment")
                status = "IDENTICAL_SEGMENT_ALREADY_STORED"
            else:
                con.execute("INSERT INTO segments VALUES (?,?)",(index,ciphertext))
                status = "ENCRYPTED_SEGMENT_COMMITTED"
            _schema(con,header)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic segment registration denied") from exc
    return {"status":status,"index":index,"decision":"HOLD","authorization":"DENY"}


def progress(path, header, header_pin, args, secret):
    doc = _header(header,header_pin,args)
    cipher = _cipher(secret,doc,header_pin)
    try:
        with closing(_connect(path,True)) as con:
            con.execute("BEGIN")
            _schema(con,header)
            missing = _scan(con,doc,header_pin,cipher)
            stored = _completion(con) is not None
            if stored and missing:
                raise EvidenceRejected("completed transfer missing segments")
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("transfer progress unavailable") from exc
    return {"missing":missing,"received":doc["segments"]-len(missing),
            "completion_record_present":stored,"decision":"HOLD","authorization":"DENY"}


def finalize(path, header, header_pin, args, secret, keys, receipt_nonce):
    doc = _header(header,header_pin,args)
    bundle._signers(keys,args["recipients"])
    cipher = _cipher(secret,doc,header_pin)
    try:
        with closing(_connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            _schema(con,header)
            if _completion(con) is not None:
                raise EvidenceRejected("completion already recorded")
            raw = _scan(con,doc,header_pin,cipher,True)
            verified = bundle.verify(raw=raw,**args)
            body = _receipt_body(doc,header_pin,verified,receipt_nonce)
            receipt = bundle._signed(body,keys)
            con.execute("INSERT INTO completion VALUES (1,?)",(receipt,))
            _schema(con,header)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic completion registration denied") from exc
    return {"status":"LOCAL_ENCRYPTED_TRANSFER_COMPLETED_REQUIRES_INDEPENDENT_PIN",
            "receipt":receipt,"receipt_digest":digest(receipt),"quarantine":True,
            "decision":"HOLD","authorization":"DENY"}


def inspect_receipt(path, header, header_pin, args, secret, receipt_pin, receipt_nonce):
    doc = _header(header,header_pin,args)
    check_hex(receipt_pin)
    cipher = _cipher(secret,doc,header_pin)
    try:
        with closing(_connect(path,True)) as con:
            con.execute("BEGIN")
            _schema(con,header)
            receipt = _completion(con)
            if receipt is None or digest(receipt) != receipt_pin:
                raise EvidenceRejected("completion receipt not independently pinned")
            raw = _scan(con,doc,header_pin,cipher,True)
            verified = bundle.verify(raw=raw,**args)
            body = _receipt_body(doc,header_pin,verified,receipt_nonce)
            signed = strictly_parse(receipt,RECEIPT_FIELDS)
            if serialize({k:v for k,v in signed.items() if k != "signatures"}) != serialize(body):
                raise EvidenceRejected("completion receipt binding mismatch")
            bundle._verify_signature(receipt,signed,args["recipients"])
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("completion inspection unavailable") from exc
    return {**body,"status":"VERIFIED_ENCRYPTED_TRANSFER_CUSTODY_TESTIMONY",
            "receipt_digest":receipt_pin,"quarantine":True}
