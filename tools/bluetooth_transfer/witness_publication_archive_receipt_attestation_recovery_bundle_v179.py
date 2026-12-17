"""v17.9 bounded portable recovery bundle with offline replay and receipt.

Trust roots are caller supplied, not accepted from the archive. Every
historical input is copied and replayed before signing and after transfer.
No authority, network access, extraction outside private scratch or release.
"""
from __future__ import annotations

import base64
from contextlib import closing
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import zipfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strict_object, signature_check, strictly_parse
from witness_handoff_lineage_v79 import digest
import witness_publication_archive_receipt_attestation_recovery_ledger_v178 as ledger

vault = ledger.vault
VERSION = "PALACO-BT-CI-PORTABLE-RECOVERY-BUNDLE-V1"
RECEIPT = "PALACO-BT-CI-RECOVERY-BUNDLE-RECEIPT-V1"
MAX_BUNDLE = 256 * 1024 * 1024
MAX_MANIFEST = 65536
MAX_RECORDS = 8
SOURCE_FIELDS = {"registry", "base_checkpoint", "base_pin", "witnesses", "root",
                 "root_pin", "publication_id", "publishers"}
ROW_FIELDS = {"attestation_pin", "nonce", "quarantine_head", "quarantine_count",
              "vault_head", "vault_count", "external_generation", "external_receipt_pin",
              "checkpoint_pin"}
FIELDS = {"version", "head", "count", "nonce", "rows", "files",
          "exporter_ids", "recipient_ids", "decision", "authorization", "signatures"}
RECEIPT_FIELDS = {"version", "bundle_digest", "manifest_digest", "head", "count",
                  "nonce", "recipient_ids", "decision", "authorization", "signatures"}
NAMES = ("local.sqlite", "publication.sqlite", "quarantine.sqlite", "vault.sqlite",
         "checkpoint.json")


def _roster(keys):
    return ledger.publication.mixed.mixed.endpoint._roster(keys)


def _signers(keys, roster):
    if (type(keys) is not tuple or len(keys) != 2 or any(
            not isinstance(k, Ed25519PrivateKey) for k in keys)
            or {public_id(k.public_key()) for k in keys} != set(_roster(roster))):
        raise EvidenceRejected("exact two-key signing quorum required")


def _signed(body, keys):
    return serialize({**body, "signatures": {public_id(k.public_key()):
        base64.b64encode(k.sign(serialize(body))).decode("ascii") for k in keys}})


def _verify_signature(raw, doc, roster):
    if serialize(doc) != raw:
        raise EvidenceRejected("noncanonical signed document")
    signatures = doc["signatures"]
    if type(signatures) is not dict or set(signatures) != set(roster):
        raise EvidenceRejected("incomplete signature quorum")
    body = serialize({k:v for k,v in doc.items() if k != "signatures"})
    for identity, key in roster.items():
        encoded = signatures[identity]
        signature_check(key, encoded, body)
        if base64.b64encode(base64.b64decode(encoded)).decode("ascii") != encoded:
            raise EvidenceRejected("noncanonical signature")


def _trust(trust, reviewers, witnesses, exporters, recipients):
    if type(trust) is not dict or set(trust) != {"source", "auditors", "custodians"}:
        raise EvidenceRejected("exact independently trusted context required")
    s = trust["source"]
    if type(s) is not dict or set(s) != SOURCE_FIELDS:
        raise EvidenceRejected("exact independently trusted source required")
    roles = [reviewers, witnesses, exporters, recipients, trust["auditors"],
             trust["custodians"], s["registry"]["governors"], s["witnesses"], s["publishers"]]
    reserved = set()
    for role in roles:
        ids = set(_roster(role))
        if ids & reserved:
            raise EvidenceRejected("portable custody roles overlap")
        reserved.update(ids)


def _anchor(head, count, nonce):
    ledger.quarantine._anchor(head, count)
    check_hex(nonce)
    if not 1 <= count <= MAX_RECORDS:
        raise EvidenceRejected("portable bundle entry limit")


def _snapshot(path, is_vault=False):
    connect = vault._connect if is_vault else vault.durable._connect
    limit = vault.MAX_DB if is_vault else vault.MAX_SNAPSHOT
    try:
        with closing(connect(path, True)) as source, tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "copy.sqlite"
            with closing(sqlite3.connect(dest)) as target:
                source.backup(target)
            if not 0 < dest.stat().st_size <= limit:
                raise EvidenceRejected("portable snapshot exceeds limit")
            return dest.read_bytes()
    except sqlite3.Error as exc:
        raise EvidenceRejected("portable snapshot unavailable") from exc


def _names(count):
    return ["ledger.sqlite"] + [f"{i}/{n}" for i in range(1, count+1) for n in NAMES]


def _limit(name):
    if name.endswith("checkpoint.json"):
        return 8192
    if name.endswith("/vault.sqlite"):
        return vault.MAX_DB
    return vault.MAX_SNAPSHOT


def _row(original):
    a = original["archive"]
    s = a["source"]
    return {"attestation_pin": original["attestation_pin"], "nonce": original["nonce"],
            "quarantine_head": a["quarantine_head"], "quarantine_count": a["quarantine_count"],
            "vault_head": a["head"], "vault_count": a["count"],
            "external_generation": s["external_generation"],
            "external_receipt_pin": s["external_receipt_pin"],
            "checkpoint_pin": s["checkpoint_pin"]}


def _replay(files, rows, trust, reviewers, witnesses, exporters, recipients, head, count):
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for name, blob in files.items():
            dest = folder / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(blob)
        originals = []
        for i, row in enumerate(rows, 1):
            if type(row) is not dict or set(row) != ROW_FIELDS:
                raise EvidenceRejected("unexpected portable source metadata")
            for field in ("attestation_pin", "nonce", "quarantine_head", "vault_head",
                          "external_receipt_pin", "checkpoint_pin"):
                check_hex(row[field])
            for field in ("quarantine_count", "vault_count", "external_generation"):
                if type(row[field]) is not int or not 0 <= row[field] <= 1024:
                    raise EvidenceRejected("invalid portable source generation")
            root = folder / str(i)
            source = dict(trust["source"], local=root/"local.sqlite", path=root/"publication.sqlite",
                          checkpoint=files[f"{i}/checkpoint.json"], checkpoint_pin=row["checkpoint_pin"],
                          external_generation=row["external_generation"],
                          external_receipt_pin=row["external_receipt_pin"])
            archive = dict(path=root/"vault.sqlite", quarantine_path=root/"quarantine.sqlite",
                           source=source, auditors=trust["auditors"], custodians=trust["custodians"],
                           quarantine_head=row["quarantine_head"], quarantine_count=row["quarantine_count"],
                           head=row["vault_head"], count=row["vault_count"])
            originals.append(dict(archive=archive, attestation_pin=row["attestation_pin"], nonce=row["nonce"]))
        ledger_path = folder/"ledger.sqlite"
        result = ledger.inspect(ledger_path, tuple(originals), reviewers, witnesses, head, count)
        # Reuse the validated continuity checker to exclude historical governors
        # from both portable roles, not just the genesis roster.
        with closing(vault.durable._connect(ledger_path, True)) as con:
            con.execute("BEGIN")
            attestations = con.execute("SELECT attestation FROM recovery_records ORDER BY sequence").fetchall()
            for original, (raw,) in zip(originals, attestations):
                verified = strictly_parse(raw, ledger.recovery.FIELDS)
                for role in (exporters, recipients):
                    ledger._continuity(original["archive"], verified, None, role)
            con.execute("COMMIT")
        return result


def create(path, originals, trust, reviewers, witnesses, exporters, recipients, keys, head, count, nonce):
    _anchor(head, count, nonce)
    _trust(trust, reviewers, witnesses, exporters, recipients)
    _signers(keys, exporters)
    if type(originals) is not tuple or len(originals) != count:
        raise EvidenceRejected("complete original sources required")
    files = {"ledger.sqlite": _snapshot(path)}
    rows = []
    total = len(files["ledger.sqlite"])
    for i, original in enumerate(originals, 1):
        a, s = original["archive"], original["archive"]["source"]
        rows.append(_row(original))
        for name, location in zip(NAMES[:4], (s["local"], s["path"], a["quarantine_path"], a["path"])):
            blob = _snapshot(location, name == "vault.sqlite")
            total += len(blob)
            if total > MAX_BUNDLE - MAX_MANIFEST:
                raise EvidenceRejected("portable bundle capacity exceeded")
            files[f"{i}/{name}"] = blob
        cp = s["checkpoint"]
        if type(cp) is not bytes or not 0 < len(cp) <= 8192:
            raise EvidenceRejected("invalid checkpoint bytes")
        files[f"{i}/checkpoint.json"] = cp
        total += len(cp)
    _replay(files, rows, trust, reviewers, witnesses, exporters, recipients, head, count)
    body = {"version": VERSION, "head": head, "count": count, "nonce": nonce, "rows": rows,
            "files": [[n, len(files[n]), digest(files[n])] for n in _names(count)],
            "exporter_ids": sorted(exporters), "recipient_ids": sorted(recipients),
            "decision": "HOLD", "authorization": "DENY"}
    manifest = _signed(body, keys)
    if len(manifest) > MAX_MANIFEST:
        raise EvidenceRejected("portable manifest oversized")
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("manifest.json", manifest)
        for n in _names(count):
            archive.writestr(n, files[n])
    raw = output.getvalue()
    if len(raw) > MAX_BUNDLE:
        raise EvidenceRejected("portable bundle oversized")
    return raw


def verify(raw, bundle_pin, trust, reviewers, witnesses, exporters, recipients, head, count, nonce):
    _anchor(head, count, nonce)
    _trust(trust, reviewers, witnesses, exporters, recipients)
    check_hex(bundle_pin)
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_BUNDLE or digest(raw) != bundle_pin:
        raise EvidenceRejected("portable bundle not independently pinned")
    names = _names(count)
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries = archive.infolist()
            if [x.filename for x in entries] != ["manifest.json"]+names:
                raise EvidenceRejected("unexpected or duplicate archive members")
            for info in entries:
                limit = MAX_MANIFEST if info.filename == "manifest.json" else _limit(info.filename)
                if (info.compress_type != zipfile.ZIP_STORED or info.flag_bits & 1
                        or not 0 < info.file_size <= limit
                        or info.file_size != info.compress_size):
                    raise EvidenceRejected("invalid bounded archive member")
            if sum(x.file_size for x in entries) > MAX_BUNDLE:
                raise EvidenceRejected("archive expansion exceeds budget")
            manifest = archive.read("manifest.json")
            doc = json.loads(manifest.decode("utf-8"), object_pairs_hook=strict_object)
            if (type(doc) is not dict or set(doc) != FIELDS or doc["version"] != VERSION
                    or type(doc["count"]) is not int or doc["count"] != count
                    or doc["head"] != head or doc["nonce"] != nonce
                    or doc["exporter_ids"] != sorted(exporters)
                    or doc["recipient_ids"] != sorted(recipients)
                    or doc["decision"] != "HOLD" or doc["authorization"] != "DENY"
                    or type(doc["rows"]) is not list or len(doc["rows"]) != count):
                raise EvidenceRejected("portable manifest binding mismatch")
            _verify_signature(manifest, doc, exporters)
            files = {n: archive.read(n) for n in names}
            expected = [[n,len(files[n]),digest(files[n])] for n in names]
            if serialize(doc["files"]) != serialize(expected):
                raise EvidenceRejected("portable file manifest mismatch")
    except (zipfile.BadZipFile, UnicodeError, ValueError, RuntimeError, OSError) as exc:
        raise EvidenceRejected("invalid portable archive") from exc
    _replay(files, doc["rows"], trust, reviewers, witnesses, exporters, recipients, head, count)
    return {"status": "VERIFIED_PORTABLE_RECOVERY_EVIDENCE", "bundle_digest": bundle_pin,
            "manifest_digest": digest(manifest), "head": head, "count": count,
            "quarantine": True, "decision": "HOLD", "authorization": "DENY"}


def _receipt_body(args, receipt_nonce):
    check_hex(receipt_nonce)
    result = verify(**args)
    return {"version": RECEIPT, **{k:result[k] for k in
            ("bundle_digest", "manifest_digest", "head", "count")},
            "nonce": receipt_nonce, "recipient_ids": sorted(args["recipients"]),
            "decision": "HOLD", "authorization": "DENY"}


def receive(args, keys, receipt_nonce):
    _signers(keys, args["recipients"])
    return _signed(_receipt_body(args, receipt_nonce), keys)


def verify_receipt(raw, pin, args, receipt_nonce):
    check_hex(pin)
    if type(raw) is not bytes or not 0 < len(raw) <= 8192 or digest(raw) != pin:
        raise EvidenceRejected("receipt not independently pinned")
    doc = strictly_parse(raw, RECEIPT_FIELDS)
    expected = _receipt_body(args, receipt_nonce)
    if serialize({k:v for k,v in doc.items() if k != "signatures"}) != serialize(expected):
        raise EvidenceRejected("portable receipt binding mismatch")
    _verify_signature(raw, doc, args["recipients"])
    return {**expected, "status": "VERIFIED_PORTABLE_CUSTODY_TESTIMONY",
            "receipt_digest": pin, "quarantine": True}
