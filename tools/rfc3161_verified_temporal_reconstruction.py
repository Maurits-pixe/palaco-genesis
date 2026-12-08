#!/usr/bin/env python3
"""v6.9 isolated physical reconstruction from completed temporal retrieval."""
import copy
import hashlib
import importlib.util
import json
import os
import sqlite3
import stat
import tempfile
from pathlib import Path

_spec=importlib.util.spec_from_file_location("temporal_retrieval_v68",
    Path(__file__).with_name("rfc3161_authenticated_temporal_replica_recovery.py"))
retrieval=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(retrieval)
replica,remote,registry=retrieval.replica,retrieval.remote,retrieval.registry
base=replica.base
SEAL="CREATE TRIGGER reconstruction_sealed BEFORE INSERT ON dual_tsa_evidence BEGIN SELECT RAISE(ABORT, 'isolated recovery is sealed'); END"
DOMAIN=b"PALACO-ISOLATED-RECOVERY-MANIFEST-V6.9\x00"
CONFIG_FIELDS=retrieval.CONFIG_FIELDS[:6]
MAX_FILE=64*1024*1024


def _deny(reason,**fields):
    return {**retrieval._deny(reason),"physical_reconstruction_valid":False,
            "isolated_recovery_file_created":False,"recovery_file_audit_valid":False,
            "recovery_activated":False,**fields}


def _candidate(path,head,count,policy,pin,expected_snapshot,expected_head,expected_count):
    """Select only the latest reservation, and only if it completed."""
    if type(count) is not int or count<2:
        raise ValueError("no completed recovery batch")
    conn=retrieval._open(path,False)
    try:
        pending,_,prior,completed=retrieval._scan(conn,head,count,policy,pin)
        if pending is not None or not completed:
            raise ValueError("incomplete retrieval history")
        rows=conn.execute("SELECT seq,CASE WHEN length(raw)<=69206016 THEN raw ELSE NULL END,digest "
                          "FROM temporal_retrieval WHERE seq IN (?,?) ORDER BY seq",(count-1,count)).fetchall()
        if len(rows)!=2 or any(type(row[1]) is not bytes for row in rows):
            raise ValueError("missing terminal batch")
        reserve,finish=(json.loads(row[1].decode("utf-8")) for row in rows)
        if (reserve["kind"]!="reserve" or finish["kind"]!="complete"
                or finish["reservation_sha256"]!=rows[0][2]):
            raise ValueError("latest reservation not completed")
        args=retrieval._decoded(reserve["inputs"])
        if (not remote._hex(expected_snapshot) or not remote._hex(expected_head)
                or type(expected_count) is not int or args["head"]!=expected_head
                or args["count"]!=expected_count or args["expected_snapshot_sha256"]!=expected_snapshot):
            raise ValueError("independent recovery target mismatch")
        state=replica._verify(**args)
        if state["heads"]!=prior["heads"] or state["divergence"]!=prior["divergence"]:
            raise ValueError("latest recovery state mismatch")
        return args,state
    finally:
        conn.close()


def _manifest(args,state,journal_head,journal_count,policy_pin):
    return {"schema_version":"6.9.0","retrieval_journal_sha256":journal_head,
            "retrieval_journal_count":journal_count,"retrieval_policy_sha256":policy_pin,
            "snapshot_sha256":args["expected_snapshot_sha256"],"evidence_head_sha256":args["head"],
            "evidence_event_count":args["count"],"temporal_quarantine_active":state["divergence"] is not None}


def _audit_file(path,args,state):
    """Revalidate logical bytes and exact seal from one read snapshot."""
    config=tuple(args[k] for k in CONFIG_FIELDS)
    snapshot=json.loads(args["raw"].decode("utf-8"))
    conn=base._open(path,False)
    try:
        if conn.execute("PRAGMA quick_check").fetchall()!=[("ok",)]:
            raise ValueError("SQLite integrity check failed")
        _,_,_,divergence=base._scan(conn,args["head"],args["count"],config)
        if divergence!=state["divergence"]:
            raise ValueError("reconstruction quarantine mismatch")
        # Require original append-only triggers as well as the new insertion seal.
        required={"dual_tsa_no_update","dual_tsa_no_delete","reconstruction_sealed"}
        actual=dict(conn.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger'"))
        if set(actual)!=required or actual["reconstruction_sealed"]!=SEAL:
            raise ValueError("missing or unexpected seal")
        for name,operation in (("dual_tsa_no_update","UPDATE"),("dual_tsa_no_delete","DELETE")):
            expected=("CREATE TRIGGER "+name+" BEFORE "+operation+" ON dual_tsa_evidence\n"
                      "    BEGIN SELECT RAISE(ABORT, 'immutable TSA evidence'); END;").rstrip(";")
            if actual[name]!=expected:
                raise ValueError("modified append-only trigger")
        objects=set(conn.execute("SELECT type,name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"))
        if objects!={("table","dual_tsa_evidence")}|{("trigger",x) for x in required}:
            raise ValueError("unexpected recovery schema")
        rows=[]
        for seq,prev,raw,digest in conn.execute(
                "SELECT seq,previous,CASE WHEN length(raw)<=12582912 THEN raw ELSE NULL END,digest "
                "FROM dual_tsa_evidence ORDER BY seq"):
            if type(raw) is not bytes or len(rows)>=base.MAX_EVENTS:
                raise ValueError("invalid recovery row")
            rows.append({"seq":seq,"previous":prev,"raw":raw.hex(),"digest":digest})
        if rows!=snapshot["rows"]:
            raise ValueError("reconstructed evidence differs from exact snapshot")
    finally:
        conn.close()


def _build(path,args,state):
    snapshot=json.loads(args["raw"].decode("utf-8"))
    conn=base._open(path,True)
    try:
        for row in snapshot["rows"]:
            conn.execute("INSERT INTO dual_tsa_evidence VALUES (?,?,?,?)",
                         (row["seq"],row["previous"],bytes.fromhex(row["raw"]),row["digest"]))
        conn.execute(SEAL)
        conn.execute("COMMIT")
    finally:
        conn.close()
    _audit_file(path,args,state)
    if os.stat(path).st_size>MAX_FILE:
        raise ValueError("physical recovery capacity exceeded")
    with open(path,"rb") as stream:
        os.fsync(stream.fileno())


def reconstruct_isolated_temporal_evidence(journal_path,journal_head,journal_count,
        policy,policy_pin,expected_snapshot,expected_head,expected_count,destination):
    """Publish a verified, sealed local copy using atomic no-replace hard link."""
    published=False
    parent_fd=None
    try:
        policy=copy.deepcopy(policy)
        if type(destination) is not str or not Path(destination).is_absolute():
            raise ValueError("absolute recovery destination required")
        target=Path(destination)
        if target.name in ("",".","..") or target.suffix!=".sqlite":
            raise ValueError("invalid recovery filename")
        # Trusted parent directory is an explicit prerequisite. Refuse symlink
        # parents and any existing target, including dangling symlinks.
        parent=target.parent
        if parent.resolve()!=parent or os.path.lexists(target):
            raise ValueError("existing target or noncanonical parent")
        replica.evidence._separate(journal_path,destination)
        if not hasattr(os,"O_DIRECTORY") or not hasattr(os,"O_NOFOLLOW"):
            raise ValueError("unsupported recovery platform")
        parent_fd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        args,state=_candidate(journal_path,journal_head,journal_count,policy,policy_pin,
                              expected_snapshot,expected_head,expected_count)
        manifest=_manifest(args,state,journal_head,journal_count,policy_pin)
        with tempfile.TemporaryDirectory(prefix=".palaco-recovery-",dir=parent) as tmp:
            stage=Path(tmp)/"candidate.sqlite"
            _build(stage,args,state)
            os.chmod(stage,0o400)
            with open(stage,"rb") as stream:
                os.fsync(stream.fileno())
            # No replacement, even if another writer creates the destination
            # after the initial existence test.
            os.link(stage,target.name,dst_dir_fd=parent_fd,follow_symlinks=False)
            published=True
            os.fsync(parent_fd)
        return _deny("sealed recovery reconstructed hold",physical_reconstruction_valid=True,
                     isolated_recovery_file_created=True,
                     temporal_quarantine_active=state["divergence"] is not None,
                     recovery_manifest=manifest,
                     recovery_manifest_sha256=remote._digest(DOMAIN,manifest))
    except retrieval.ERRORS:
        return _deny("reconstruction publication uncertain; independently audit destination" if published
                     else "isolated reconstruction denied",publication_uncertain=published)
    finally:
        if parent_fd is not None:
            os.close(parent_fd)


def audit_isolated_temporal_reconstruction(journal_path,journal_head,journal_count,
        policy,policy_pin,expected_snapshot,expected_head,expected_count,destination,
        expected_manifest_sha256):
    try:
        policy=copy.deepcopy(policy)
        args,state=_candidate(journal_path,journal_head,journal_count,policy,policy_pin,
                              expected_snapshot,expected_head,expected_count)
        manifest=_manifest(args,state,journal_head,journal_count,policy_pin)
        if remote._digest(DOMAIN,manifest)!=expected_manifest_sha256:
            raise ValueError("independent recovery manifest mismatch")
        if type(destination) is not str or not Path(destination).is_absolute():
            raise ValueError("invalid destination")
        info=os.lstat(destination)
        if not stat.S_ISREG(info.st_mode) or info.st_size>MAX_FILE or info.st_mode&0o222:
            raise ValueError("unsealed recovery file permissions or type")
        replica.evidence._separate(journal_path,destination)
        _audit_file(destination,args,state)
        return _deny("isolated recovery independently replayed hold",
                     recovery_file_audit_valid=True,physical_reconstruction_valid=True,
                     temporal_quarantine_active=state["divergence"] is not None,
                     recovery_manifest_sha256=expected_manifest_sha256)
    except retrieval.ERRORS:
        return _deny("isolated recovery audit denied")
