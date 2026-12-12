#!/usr/bin/env python3
"""v7.0 independent attestations over sealed recovery bytes, never activation."""
import copy
import hashlib
import importlib.util
import json
import os
import sqlite3
import stat
import tempfile
from pathlib import Path

_spec=importlib.util.spec_from_file_location("reconstruction_v69",
    Path(__file__).with_name("rfc3161_verified_temporal_reconstruction.py"))
reconstruction=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(reconstruction)
retrieval,replica,remote,registry=(reconstruction.retrieval,reconstruction.replica,
                                  reconstruction.remote,reconstruction.registry)
evidence=replica.evidence
DOMAIN=b"PALACO-RECOVERY-ATTESTATION-LEDGER-V7.0\x00"
ROSTER_DOMAIN=b"PALACO-INDEPENDENT-RECOVERY-WITNESSES-V7.0\x00"
CLAIM_DOMAIN=b"PALACO-INDEPENDENT-RECOVERY-ATTESTATION-V7.0\x00"
GENESIS=hashlib.sha256(DOMAIN).hexdigest()
MAX_EVENTS,MAX_BYTES=16,65536
SCHEMA="""CREATE TABLE IF NOT EXISTS recovery_attestations(
    seq INTEGER PRIMARY KEY, previous TEXT NOT NULL, raw BLOB NOT NULL,
    digest TEXT NOT NULL UNIQUE);
    CREATE TRIGGER IF NOT EXISTS recovery_attestations_no_update BEFORE UPDATE ON recovery_attestations
    BEGIN SELECT RAISE(ABORT, 'immutable recovery attestation'); END;
    CREATE TRIGGER IF NOT EXISTS recovery_attestations_no_delete BEFORE DELETE ON recovery_attestations
    BEGIN SELECT RAISE(ABORT, 'immutable recovery attestation'); END;"""


def _deny(reason,**fields):
    return {**reconstruction._deny(reason),"recovery_attestation_ledger_valid":False,
            "independent_recovery_attestation_recorded":False,
            "constitutional_recovery_review_valid":False,
            "recovery_admitted":False,**fields}


def _hash(previous,seq,raw):
    return hashlib.sha256(DOMAIN+bytes.fromhex(previous)+seq.to_bytes(8,"big")+raw).hexdigest()


def _open(path,write):
    if write:
        conn=sqlite3.connect(path,isolation_level=None,timeout=5)
        try:
            conn.execute("PRAGMA synchronous=FULL")
            conn.executescript(SCHEMA)
            conn.execute("BEGIN IMMEDIATE")
            return conn
        except BaseException:
            conn.close()
            raise
    conn=sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,
                         isolation_level=None,timeout=5)
    conn.execute("BEGIN")
    return conn


def _sidecars(path):
    if any(os.path.lexists(str(path)+suffix) for suffix in ("-wal","-shm","-journal")):
        raise ValueError("unexpected recovery sidecar")


def _identity(info):
    return (info.st_dev,info.st_ino,info.st_mode,info.st_nlink,info.st_size,
            info.st_mtime_ns,info.st_ctime_ns)


def _file_bytes(path):
    if (type(path) is not str or not Path(path).is_absolute()
            or Path(path).parent.resolve()!=Path(path).parent
            or not hasattr(os,"O_NOFOLLOW") or not hasattr(os,"O_NONBLOCK")):
        raise ValueError("unsupported or untrusted recovery path")
    _sidecars(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_mode&0o222 or before.st_nlink!=1
                or not 1<=before.st_size<=reconstruction.MAX_FILE):
            raise ValueError("unsealed or aliased recovery file")
        with os.fdopen(os.dup(fd),"rb") as stream:
            raw=stream.read(reconstruction.MAX_FILE+1)
        if (len(raw)!=before.st_size or _identity(before)!=_identity(os.fstat(fd))
                or _identity(before)!=_identity(os.lstat(path))):
            raise ValueError("recovery file changed while reading")
        _sidecars(path)
        return raw
    finally:
        os.close(fd)


def _subject(recovery_inputs,expected_manifest_pin):
    """Audit the exact bytes captured from one stable file descriptor."""
    a=copy.deepcopy(recovery_inputs)
    if type(a) is not dict or set(a)!={"journal_path","journal_head","journal_count","policy",
            "policy_pin","expected_snapshot","expected_head","expected_count","destination"}:
        raise ValueError("invalid recovery inputs")
    evidence._separate(a["journal_path"],a["destination"])
    args,state=reconstruction._candidate(a["journal_path"],a["journal_head"],a["journal_count"],
        a["policy"],a["policy_pin"],a["expected_snapshot"],a["expected_head"],a["expected_count"])
    manifest=reconstruction._manifest(args,state,a["journal_head"],a["journal_count"],a["policy_pin"])
    if (not remote._hex(expected_manifest_pin)
            or remote._digest(reconstruction.DOMAIN,manifest)!=expected_manifest_pin):
        raise ValueError("independent manifest mismatch")
    raw=_file_bytes(a["destination"])
    with tempfile.TemporaryDirectory(prefix="palaco-attestation-") as tmp:
        stage=Path(tmp)/"audit.sqlite"
        stage.write_bytes(raw)
        reconstruction._audit_file(stage,args,state)
    conn=retrieval._open(a["journal_path"],False)
    try:
        _,used,_,_=retrieval._scan(conn,a["journal_head"],a["journal_count"],
                                 a["policy"],a["policy_pin"])
    finally:
        conn.close()
    roster=args["replica_roster"]
    state["ids"].update(roster["keys"])
    state["keys"].update(roster["keys"].values())
    state["orgs"].update(roster["organizations"].values())
    state["nonces"].update(used)
    return {"manifest":manifest,"manifest_sha256":expected_manifest_pin,
            "file_sha256":hashlib.sha256(raw).hexdigest(),"file_bytes":len(raw)},state


def prepare_recovery_attestation_subject(recovery_inputs,expected_manifest_pin):
    try:
        subject,_=_subject(recovery_inputs,expected_manifest_pin)
        return _deny("recovery subject verified no admission",physical_reconstruction_valid=True,
                     attestation_subject=subject)
    except retrieval.ERRORS:
        return _deny("invalid recovery attestation subject")


def _claim(subject,roster_pin,head,count,nonce):
    return {"schema_version":"7.0.0","subject":subject,"witness_roster_sha256":roster_pin,
            "prior_attestation_sha256":head,"prior_attestation_count":count,
            "challenge_sha256":nonce}


def _verify(event,subject,state,roster,roster_pin,head,count,used):
    if (type(event) is not dict or set(event)!={"claim","signatures"}
            or type(event["claim"]) is not dict):
        raise ValueError("invalid attestation envelope")
    nonce=event["claim"]["challenge_sha256"]
    if (not remote._hex(nonce) or nonce in used or nonce in state["nonces"]
            or event["claim"]!=_claim(subject,roster_pin,head,count,nonce)
            or not remote._hex(roster_pin) or remote._digest(ROSTER_DOMAIN,roster)!=roster_pin
            or set(roster["keys"]).intersection(state["ids"])):
        raise ValueError("attestation binding, role or replay mismatch")
    evidence._quorum(roster,event["signatures"],CLAIM_DOMAIN,
                     registry._canonical(event["claim"]),state["keys"],state["orgs"])
    used.add(nonce)


def _scan(conn,head,count,subject,state,roster,roster_pin):
    if (not remote._hex(head) or type(count) is not int or not 0<=count<=MAX_EVENTS
            or not remote._hex(roster_pin) or remote._digest(ROSTER_DOMAIN,roster)!=roster_pin):
        raise ValueError("invalid independent attestation anchors")
    previous,actual,used=GENESIS,0,set()
    for seq,prev,size,raw,digest in conn.execute(
            "SELECT seq,previous,length(raw),CASE WHEN length(raw)<=65536 "
            "THEN raw ELSE NULL END,digest FROM recovery_attestations ORDER BY seq"):
        if (actual>=MAX_EVENTS or seq!=actual+1 or prev!=previous
                or type(raw) is not bytes or not 1<=size<=MAX_BYTES
                or _hash(previous,seq,raw)!=digest):
            raise ValueError("attestation chain mismatch")
        event=json.loads(raw.decode("utf-8"))
        if registry._canonical(event)!=raw:
            raise ValueError("noncanonical attestation")
        _verify(event,subject,state,roster,roster_pin,previous,actual,used)
        actual,previous=seq,digest
    if actual!=count or previous!=head:
        raise ValueError("attestation terminal mismatch")
    return used


def record_independent_recovery_attestation(path,head,count,recovery_inputs,
        expected_manifest_pin,expected_file_sha256,roster,roster_pin,nonce,signatures):
    conn=None
    try:
        recovery_inputs,roster,signatures=copy.deepcopy((recovery_inputs,roster,signatures))
        for key in ("journal_path","destination"):
            evidence._separate(path,recovery_inputs[key])
        subject,state=_subject(recovery_inputs,expected_manifest_pin)
        if subject["file_sha256"]!=expected_file_sha256:
            raise ValueError("independent physical file pin mismatch")
        conn=_open(path,True)
        used=_scan(conn,head,count,subject,state,roster,roster_pin)
        if count>=MAX_EVENTS:
            raise ValueError("attestation capacity")
        event={"claim":_claim(subject,roster_pin,head,count,nonce),"signatures":signatures}
        _verify(event,subject,state,roster,roster_pin,head,count,used)
        raw=registry._canonical(event)
        if not 1<=len(raw)<=MAX_BYTES:
            raise ValueError("attestation record exceeds budget")
        terminal=_hash(head,count+1,raw)
        conn.execute("INSERT INTO recovery_attestations VALUES (?,?,?,?)",(count+1,head,raw,terminal))
        conn.execute("COMMIT")
        return _deny("independent recovery attestation recorded hold",
                     independent_recovery_attestation_recorded=True,recovery_attestation_ledger_valid=True,
                     constitutional_recovery_review_valid=True,
                     temporal_quarantine_active=subject["manifest"]["temporal_quarantine_active"],
                     attestation_head_sha256=terminal,attestation_event_count=count+1)
    except retrieval.ERRORS:
        return _deny("recovery attestation denied")
    finally:
        if conn is not None:
            conn.close()


def audit_independent_recovery_attestations(path,head,count,recovery_inputs,
        expected_manifest_pin,expected_file_sha256,roster,roster_pin):
    conn=None
    try:
        recovery_inputs,roster=copy.deepcopy((recovery_inputs,roster))
        for key in ("journal_path","destination"):
            evidence._separate(path,recovery_inputs[key])
        subject,state=_subject(recovery_inputs,expected_manifest_pin)
        if subject["file_sha256"]!=expected_file_sha256 or type(count) is not int or count<1:
            raise ValueError("no independently pinned attestations")
        conn=_open(path,False)
        used=_scan(conn,head,count,subject,state,roster,roster_pin)
        return _deny("historical recovery attestations audited hold",
                     recovery_attestation_ledger_valid=True,constitutional_recovery_review_valid=True,
                     temporal_quarantine_active=subject["manifest"]["temporal_quarantine_active"],
                     consumed_attestation_nonce_count=len(used),attestation_head_sha256=head,
                     attestation_event_count=count)
    except retrieval.ERRORS:
        return _deny("recovery attestation audit denied")
    finally:
        if conn is not None:
            conn.close()
