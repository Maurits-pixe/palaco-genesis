"""v19.4 portable constitutional dossier; offline replay, never authorization."""
from __future__ import annotations

from contextlib import closing
from io import BytesIO
from pathlib import Path
import sqlite3
import tempfile
import zipfile

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex,serialize
from witness_handoff_lineage_v79 import digest
import witness_publication_archive_receipt_attestation_constitutional_conflicts_v193 as conflicts

publication = conflicts.publication
master = conflicts.master
archive = conflicts.archive
anchors = conflicts.anchors
bundle = conflicts.bundle
VERSION = "PALACO-BT-CI-CONSTITUTIONAL-DOSSIER-V1"
RECEIPT = "PALACO-BT-CI-CONSTITUTIONAL-DOSSIER-RECEIPT-V1"
NAMES = ("device-progress.sqlite","progress-publication.sqlite","incidents.sqlite",
         "recovery.sqlite","recovery-publication.sqlite","master.sqlite",
         "finality-publication.sqlite","constitutional-conflicts.sqlite")
MAX_BUNDLE = 256*1024*1024
MAX_MANIFEST = 8192
TRUST_FIELDS = {"policy","auditors","reviewers","recovery_publishers","recovery_publication_id",
                "council","witnesses","publishers","publication_id","conflict_auditors",
                "exporters","recipients"}
PINS = master.PIN_FIELDS | {"finality_head","finality_count","finality_receipt_head",
                            "finality_receipt_count","conflict_head","conflict_count"}
CONDITIONS = ("independent_key_custody","external_anchor_custody","physical_ble_validation",
              "mandatory_runtime_gate","independent_security_performance_review",
              "operational_recovery_revocation","explicit_go13_authorization")
FIELDS = {"version","context_digest","pins","nonce","files","conditions","exporter_ids",
          "recipient_ids","quarantine","decision","authorization","signatures"}
R_FIELDS = {"version","bundle_digest","manifest_digest","context_digest","nonce",
            "recipient_ids","quarantine","decision","authorization","signatures"}


def _paths(source,incident_path):
    s = source["state"]
    return (s["source"]["local"],s["source"]["path"],s["incident_path"],s["recovery_path"],
            s["recovery_publication_path"],source["local"],source["path"],incident_path)


def _source(trust,pins,paths):
    local,pub,inc,rec,rpub,final,fpub,_ = paths
    s = dict(source={**trust["policy"],**{k:pins[k] for k in archive.PINS},"local":local,"path":pub},
             incident_path=inc,recovery_path=rec,recovery_publication_path=rpub,
             auditors=trust["auditors"],reviewers=trust["reviewers"],
             recovery_publishers=trust["recovery_publishers"],
             recovery_publication_id=trust["recovery_publication_id"],
             **{k:pins[k] for k in master.PIN_FIELDS-archive.PINS})
    return dict(path=fpub,local=final,state=s,council=trust["council"],witnesses=trust["witnesses"],
                publishers=trust["publishers"],publication_id=trust["publication_id"],
                head=pins["finality_head"],count=pins["finality_count"],
                receipt_head=pins["finality_receipt_head"],receipt_count=pins["finality_receipt_count"])


def _pins(pins):
    if type(pins) is not dict or set(pins)!=PINS:
        raise EvidenceRejected("exact independently supplied dossier anchors required")
    master._validate_pins({k:pins[k] for k in master.PIN_FIELDS})
    for h,n in (("finality_head","finality_count"),("finality_receipt_head","finality_receipt_count")):
        conflicts.ledger._anchor(pins[h],pins[n])
    conflicts._anchor(pins["conflict_head"],pins["conflict_count"])
    if (not pins["finality_count"] or pins["finality_count"]!=pins["finality_receipt_count"]
            or not pins["conflict_count"]):
        raise EvidenceRejected("nonempty pinned incident and matching finality coverage required")


def _policy(trust,pins,paths):
    if type(trust) is not dict or set(trust)!=TRUST_FIELDS:
        raise EvidenceRejected("exact independently trusted dossier policy required")
    _pins(pins)
    source = _source(trust,pins,paths)
    roles = conflicts._policy(paths[-1],source,trust["conflict_auditors"])
    c,f,p,a,_,_,_,ic = roles
    e = bundle._roster(trust["exporters"])
    r = bundle._roster(trust["recipients"])
    if set(e)&(set(c)|set(f)|set(p)|set(a)|set(r)) or set(r)&(set(c)|set(f)|set(p)|set(a)):
        raise EvidenceRejected("dossier exporter or recipient role overlap")
    master._policy(source["state"],e)
    master._policy(source["state"],r)
    context = digest(serialize({"version":VERSION,"incident_context":ic,
                                "exporters":sorted(e),"recipients":sorted(r)}))
    return source,roles,e,r,context


def _check(trust,pins,paths):
    source,roles,e,r,context = _policy(trust,pins,paths)
    result = publication.reconcile(**source)
    if result["status"]!="VERIFIED_MATCHING_FINALITY_PUBLICATION":
        raise EvidenceRejected("dossier finality histories do not match")
    # Verify both additional rosters against current and archived underlying
    # device identities. Old constitutional forks remain signed testimony.
    for role in (roles[3],e,r):
        master._snapshot(source["state"],role)
    conflicts.inspect(paths[-1],source,trust["conflict_auditors"],
                      pins["conflict_head"],pins["conflict_count"])
    return e,r,context


def _body(context,pins,nonce,files,e,r):
    check_hex(nonce)
    return {"version":VERSION,"context_digest":context,"pins":pins,"nonce":nonce,
            "files":[{"name":n,"size":len(files[n]),"digest":digest(files[n])} for n in NAMES],
            "conditions":{k:"OPEN" for k in CONDITIONS},"exporter_ids":sorted(e),
            "recipient_ids":sorted(r),"quarantine":True,"decision":"HOLD","authorization":"DENY"}


def _materialize(files,folder):
    paths = tuple(Path(folder)/n for n in NAMES)
    for n,path in zip(NAMES,paths):
        blob = files[n]
        if type(blob) is not bytes or not 0<len(blob)<=archive.MAX_SNAPSHOT:
            raise EvidenceRejected("dossier snapshot capacity exceeded")
        path.write_bytes(blob)
    return paths


def create(source,incident_path,trust,pins,keys,nonce):
    """Snapshot eight sources then replay the exact bytes that will be signed."""
    paths = _paths(source,incident_path)
    expected,_,_,_,_ = _policy(trust,pins,paths)
    if source!=expected:
        raise EvidenceRejected("export source differs from independent policy or anchors")
    files = {}
    total = 0
    for name,path in zip(NAMES,paths):
        blob = archive._snapshot(path)
        total += len(blob)
        if total>MAX_BUNDLE-MAX_MANIFEST-65536:
            raise EvidenceRejected("dossier capacity exceeded")
        files[name] = blob
    with tempfile.TemporaryDirectory() as tmp:
        e,r,context = _check(trust,pins,_materialize(files,tmp))
    bundle._signers(keys,e)
    manifest = bundle._signed(_body(context,pins,nonce,files,e,r),keys)
    if len(manifest)>MAX_MANIFEST:
        raise EvidenceRejected("dossier manifest oversized")
    output = BytesIO()
    with zipfile.ZipFile(output,"w",compression=zipfile.ZIP_STORED) as z:
        z.writestr("manifest.json",manifest)
        for n in NAMES:
            z.writestr(n,files[n])
    raw = output.getvalue()
    if len(raw)>MAX_BUNDLE:
        raise EvidenceRejected("dossier capacity exceeded")
    return {"bundle":raw,"bundle_digest":digest(raw),"manifest_digest":digest(manifest),
            "decision":"HOLD","authorization":"DENY"}


def _unpack(raw,pin):
    check_hex(pin)
    if type(raw) is not bytes or not 0<len(raw)<=MAX_BUNDLE or digest(raw)!=pin:
        raise EvidenceRejected("independent dossier digest mismatch")
    try:
        with zipfile.ZipFile(BytesIO(raw),"r") as z:
            infos = z.infolist()
            if tuple(i.filename for i in infos)!=("manifest.json",)+NAMES or z.comment:
                raise EvidenceRejected("unexpected dossier members")
            total = 0
            for i in infos:
                cap = MAX_MANIFEST if i.filename=="manifest.json" else archive.MAX_SNAPSHOT
                if (i.compress_type!=zipfile.ZIP_STORED or i.flag_bits&1
                        or i.file_size!=i.compress_size or not 0<i.file_size<=cap):
                    raise EvidenceRejected("invalid dossier member")
                total += i.file_size
            if total>MAX_BUNDLE:
                raise EvidenceRejected("dossier expanded size exceeded")
            manifest = z.read(infos[0])
            files = {i.filename:z.read(i) for i in infos[1:]}
    except (zipfile.BadZipFile,RuntimeError,ValueError,NotImplementedError,EOFError) as exc:
        raise EvidenceRejected("invalid dossier container") from exc
    return manifest,files


def verify(raw,bundle_pin,trust,pins,nonce):
    """Offline: no original source paths or embedded trust roots are accepted."""
    manifest,files = _unpack(raw,bundle_pin)
    with tempfile.TemporaryDirectory() as tmp:
        paths = _materialize(files,tmp)
        _,_,e,r,context = _policy(trust,pins,paths)
        signed = anchors._read(manifest,digest(manifest),FIELDS,e)
        anchors._equal(signed,_body(context,pins,nonce,files,e,r))
        try:
            _check(trust,pins,paths)
        except sqlite3.Error as exc:
            raise EvidenceRejected("offline source replay unavailable") from exc
    return {"status":"VERIFIED_OFFLINE_CONSTITUTIONAL_EVIDENCE","bundle_digest":bundle_pin,
            "manifest_digest":digest(manifest),"context_digest":context,
            "conditions":{k:"OPEN" for k in CONDITIONS},"quarantine":True,
            "decision":"HOLD","authorization":"DENY"}


def _receipt(result,trust,receipt_nonce):
    check_hex(receipt_nonce)
    return {"version":RECEIPT,"bundle_digest":result["bundle_digest"],
            "manifest_digest":result["manifest_digest"],"context_digest":result["context_digest"],
            "nonce":receipt_nonce,"recipient_ids":sorted(trust["recipients"]),
            "quarantine":True,"decision":"HOLD","authorization":"DENY"}


def receive(raw,bundle_pin,trust,pins,nonce,keys,receipt_nonce):
    result = verify(raw,bundle_pin,trust,pins,nonce)
    bundle._signers(keys,bundle._roster(trust["recipients"]))
    receipt = bundle._signed(_receipt(result,trust,receipt_nonce),keys)
    return {"receipt":receipt,"receipt_digest":digest(receipt),"quarantine":True,
            "decision":"HOLD","authorization":"DENY"}


def verify_receipt(raw,bundle_pin,trust,pins,nonce,receipt,receipt_pin,receipt_nonce):
    result = verify(raw,bundle_pin,trust,pins,nonce)
    signed = anchors._read(receipt,receipt_pin,R_FIELDS,bundle._roster(trust["recipients"]))
    anchors._equal(signed,_receipt(result,trust,receipt_nonce))
    return {**result,"receipt_digest":receipt_pin}
