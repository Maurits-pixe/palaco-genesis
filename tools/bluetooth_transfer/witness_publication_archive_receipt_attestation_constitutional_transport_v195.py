"""v19.5 recipient-bound encrypted constitutional dossier transfer.

Pinned recipient X25519 key, dual exporter-signed header, ciphertext-only
SQLite receipt store. Independently pinned bundle/header/receipt required.
No global session registry, physical BLE driver or authority.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import secrets
import sqlite3

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex,serialize
from witness_handoff_lineage_v79 import digest
import witness_publication_archive_receipt_attestation_constitutional_export_v194 as dossier
import witness_publication_archive_receipt_attestation_segmented_transfer_v180 as segments

bundle = dossier.bundle
anchors = dossier.anchors
VERSION = "PALACO-BT-CI-CONSTITUTIONAL-ENCRYPTED-TRANSPORT-V1"
RECEIPT = "PALACO-BT-CI-CONSTITUTIONAL-TRANSPORT-RECEIPT-V1"
FIELDS = {"version","transfer_id","bundle_digest","size","segment_size","segments",
          "pins_digest","nonce","recipient_key","ephemeral_key","exporter_ids","recipient_ids",
          "decision","authorization","quarantine","signatures"}
R_FIELDS = {"version","header_digest","bundle_digest","manifest_digest","context_digest",
            "segments","nonce","recipient_ids","recipient_key","quarantine",
            "decision","authorization","signatures"}
ARG_FIELDS = {"bundle_pin","trust","pins","nonce","recipient_pin"}
# Reuse tested geometry, ciphertext validation and exact database schema.
# The separate signed header domain and key derivation bind this protocol.


def _public(key):
    if not isinstance(key,X25519PublicKey):
        raise EvidenceRejected("trusted X25519 recipient public key required")
    return key.public_bytes(Encoding.Raw,PublicFormat.Raw)


def _args(args):
    if type(args) is not dict or set(args)!=ARG_FIELDS:
        raise EvidenceRejected("exact independently trusted transport parameters required")
    for field in ("bundle_pin","nonce","recipient_pin"):
        check_hex(args[field])
    dossier._pins(args["pins"])
    trust = args["trust"]
    if type(trust) is not dict or set(trust)!=dossier.TRUST_FIELDS:
        raise EvidenceRejected("exact dossier trust policy required")
    e = bundle._roster(trust["exporters"])
    r = bundle._roster(trust["recipients"])
    if set(e)&set(r):
        raise EvidenceRejected("transport exporter and recipient overlap")
    return e,r


def _header(raw,pin,args):
    e,r = _args(args)
    doc = anchors._read(raw,pin,FIELDS,e)
    for k in ("transfer_id","recipient_key","ephemeral_key"):
        check_hex(doc[k])
    count = segments._geometry(doc["size"],doc["segment_size"])
    if (doc["version"]!=VERSION or doc["bundle_digest"]!=args["bundle_pin"]
            or doc["pins_digest"]!=digest(serialize(args["pins"])) or doc["nonce"]!=args["nonce"]
            or digest(bytes.fromhex(doc["recipient_key"]))!=args["recipient_pin"]
            or type(doc["segments"]) is not int or doc["segments"]!=count
            or doc["exporter_ids"]!=sorted(e) or doc["recipient_ids"]!=sorted(r)
            or doc["decision"]!="HOLD" or doc["authorization"]!="DENY"
            or doc["quarantine"] is not True):
        raise EvidenceRejected("constitutional transfer binding mismatch")
    return doc


def _exchange(private,public):
    try:
        return private.exchange(public)
    except ValueError as exc:
        raise EvidenceRejected("invalid X25519 agreement") from exc


def _receiver(header,header_pin,args,recipient_key):
    doc = _header(header,header_pin,args)
    if not isinstance(recipient_key,X25519PrivateKey):
        raise EvidenceRejected("recipient private key required")
    if _public(recipient_key.public_key()).hex()!=doc["recipient_key"]:
        raise EvidenceRejected("incorrect recipient decryption key")
    secret = _exchange(recipient_key,X25519PublicKey.from_public_bytes(bytes.fromhex(doc["ephemeral_key"])))
    return doc,segments._cipher(secret,doc,header_pin)


def _verify(raw,args):
    return dossier.verify(raw,args["bundle_pin"],args["trust"],args["pins"],args["nonce"])


def create(raw,args,keys,recipient,segment_size=65536):
    e,r = _args(args)
    bundle._signers(keys,e)
    recipient_raw = _public(recipient)
    if digest(recipient_raw)!=args["recipient_pin"]:
        raise EvidenceRejected("recipient public key not independently pinned")
    _verify(raw,args)
    count = segments._geometry(len(raw),segment_size)
    ephemeral = X25519PrivateKey.generate()
    body = {"version":VERSION,"transfer_id":secrets.token_hex(32),
            "bundle_digest":args["bundle_pin"],"size":len(raw),"segment_size":segment_size,
            "segments":count,"pins_digest":digest(serialize(args["pins"])),"nonce":args["nonce"],
            "recipient_key":recipient_raw.hex(),"ephemeral_key":_public(ephemeral.public_key()).hex(),
            "exporter_ids":sorted(e),"recipient_ids":sorted(r),
            "decision":"HOLD","authorization":"DENY","quarantine":True}
    header = bundle._signed(body,keys)
    pin = digest(header)
    cipher = segments._cipher(_exchange(ephemeral,recipient),body,pin)
    frames = tuple(cipher.encrypt(i.to_bytes(12,"big"),
        raw[i*segment_size:(i+1)*segment_size],segments._aad(pin,i)) for i in range(count))
    return {"header":header,"header_pin":pin,"frames":frames,"decision":"HOLD","authorization":"DENY"}


def initialize(path,header,header_pin,args,recipient_key):
    _receiver(header,header_pin,args,recipient_key)
    if (not isinstance(path,Path) or path.exists() or path.is_symlink() or not path.parent.is_dir()):
        raise EvidenceRejected("recipient transfer destination unavailable")
    try:
        with path.open("xb"):
            pass
        with closing(sqlite3.connect(path,isolation_level=None)) as con:
            con.execute("PRAGMA journal_mode=DELETE")
            con.execute("PRAGMA synchronous=FULL")
            con.execute("BEGIN IMMEDIATE")
            for schema in (segments.HEADER,segments.SEGMENTS,segments.FINAL):
                con.execute(schema)
            con.execute("INSERT INTO transfer_header VALUES (1,?)",(header,))
            segments._schema(con,header)
            con.execute("COMMIT")
    except (sqlite3.Error,OSError) as exc:
        raise EvidenceRejected("recipient transfer initialization failed") from exc


def accept(path,header,header_pin,args,recipient_key,index,ciphertext):
    doc,cipher = _receiver(header,header_pin,args,recipient_key)
    segments._decrypt(cipher,doc,header_pin,index,ciphertext)
    try:
        with closing(segments._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            segments._schema(con,header)
            if segments._completion(con) is not None:
                raise EvidenceRejected("completed dossier cannot accept segments")
            old = con.execute("SELECT ciphertext FROM segments WHERE segment_index=?",(index,)).fetchone()
            if old is not None and old!=(ciphertext,):
                raise EvidenceRejected("conflicting duplicate dossier segment")
            if old is None:
                con.execute("INSERT INTO segments VALUES (?,?)",(index,ciphertext))
            segments._schema(con,header)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic dossier segment registration denied") from exc
    return {"status":"IDENTICAL_SEGMENT" if old else "ENCRYPTED_SEGMENT_COMMITTED",
            "index":index,"decision":"HOLD","authorization":"DENY"}


def progress(path,header,header_pin,args,recipient_key):
    doc,cipher = _receiver(header,header_pin,args,recipient_key)
    try:
        with closing(segments._connect(path,True)) as con:
            con.execute("BEGIN")
            segments._schema(con,header)
            missing = segments._scan(con,doc,header_pin,cipher)
            present = segments._completion(con) is not None
            if present and missing:
                raise EvidenceRejected("completed dossier missing ciphertext")
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("dossier progress unavailable") from exc
    return {"missing":missing,"received":doc["segments"]-len(missing),
            "unverified_completion_present":present,"decision":"HOLD","authorization":"DENY"}


def _receipt(doc,pin,result,nonce):
    check_hex(nonce)
    return {"version":RECEIPT,"header_digest":pin,
            **{k:result[k] for k in ("bundle_digest","manifest_digest","context_digest")},
            "segments":doc["segments"],"nonce":nonce,"recipient_ids":doc["recipient_ids"],
            "recipient_key":doc["recipient_key"],"quarantine":True,"decision":"HOLD","authorization":"DENY"}


def finalize(path,header,header_pin,args,recipient_key,keys,receipt_nonce):
    doc,cipher = _receiver(header,header_pin,args,recipient_key)
    bundle._signers(keys,bundle._roster(args["trust"]["recipients"]))
    try:
        with closing(segments._connect(path,False)) as con:
            con.execute("BEGIN IMMEDIATE")
            segments._schema(con,header)
            if segments._completion(con) is not None:
                raise EvidenceRejected("dossier completion already registered")
            raw = segments._scan(con,doc,header_pin,cipher,True)
            result = _verify(raw,args)
            receipt = bundle._signed(_receipt(doc,header_pin,result,receipt_nonce),keys)
            con.execute("INSERT INTO completion VALUES (1,?)",(receipt,))
            segments._schema(con,header)
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("atomic dossier receipt denied") from exc
    return {"status":"LOCAL_DOSSIER_CUSTODY_REQUIRES_INDEPENDENT_PIN","receipt":receipt,
            "receipt_digest":digest(receipt),"quarantine":True,"decision":"HOLD","authorization":"DENY"}


def inspect_receipt(path,header,header_pin,args,recipient_key,receipt_pin,receipt_nonce):
    doc,cipher = _receiver(header,header_pin,args,recipient_key)
    try:
        with closing(segments._connect(path,True)) as con:
            con.execute("BEGIN")
            segments._schema(con,header)
            raw = segments._scan(con,doc,header_pin,cipher,True)
            result = _verify(raw,args)
            receipt = segments._completion(con)
            signed = anchors._read(receipt,receipt_pin,R_FIELDS,bundle._roster(args["trust"]["recipients"]))
            anchors._equal(signed,_receipt(doc,header_pin,result,receipt_nonce))
            con.execute("COMMIT")
    except sqlite3.Error as exc:
        raise EvidenceRejected("dossier custody inspection unavailable") from exc
    return {**result,"status":"VERIFIED_ENCRYPTED_DOSSIER_CUSTODY",
            "receipt_digest":receipt_pin}
