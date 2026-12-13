#!/usr/bin/env python3
"""v11.1 bounded dual custody of complete v11.0 historical replay inputs."""
import copy
import hashlib
import importlib.util
import json
import os
import re
import stat
import tempfile
from pathlib import Path

_spec=importlib.util.spec_from_file_location("continuity_v110",
    Path(__file__).with_name("constitutional_recovery_conflict_continuity.py"))
continuity=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(continuity)
fork,ledger,vault,succession=continuity.fork,continuity.ledger,continuity.vault,continuity.succession
ERRORS=continuity.ERRORS
DOMAIN=b"PALACO-CONFLICT-CUSTODY-PACKAGE-V11.1\0"
CLAIM_DOMAIN=b"PALACO-CONFLICT-CUSTODY-CLAIM-V11.1\0"
MAX_FILE=8*1024*1024
MAX_TOTAL=32*1024*1024
MAX_PACKAGE=2*MAX_TOTAL+2*1024*1024
MAX_FILES=512
CONFIG={"path","head","count","history","prior","recovery","recovery_pin","policy_pin","witnesses","witness_pin"}
NAME=re.compile(r"file-[0-9]{4}\.sqlite")


def _deny(reason,**fields):
    return {"schema_version":"11.1.0","custody_prepared":False,"custody_recorded":False,
            "archive_valid":False,"historical_replay_valid":False,"both_copies_verified":False,
            "conflict_quarantine_required":True,"external_independence_proven":False,
            "global_freshness_proven":False,"authorization_granted":False,"release":"HOLD",
            "reason":reason,**fields}


def _identity(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)


def _sidecars(p):
    for suffix in ("-wal","-shm","-journal"):
        q=Path(str(p)+suffix)
        if q.exists() or q.is_symlink():
            raise ValueError("active database sidecar")


def _read(path,limit):
    p=Path(path)
    if p.is_symlink():
        raise ValueError("symlink evidence")
    _sidecars(p)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink!=1
                or not 1<=before.st_size<=limit):
            raise ValueError("invalid bounded evidence file")
        with os.fdopen(fd,"rb",closefd=False) as handle:
            raw=handle.read(limit+1)
        if (len(raw)!=before.st_size or _identity(os.fstat(fd))!=_identity(before)
                or _identity(p.lstat())!=_identity(before)):
            raise ValueError("evidence changed during capture")
        _sidecars(p)
        return raw,(before.st_dev,before.st_ino)
    finally:
        os.close(fd)


def _map_paths(config,fn):
    c=copy.deepcopy(config)
    if type(c) is not dict or set(c)!=CONFIG:
        raise ValueError("invalid historical configuration")
    if (type(c["count"]) is not int or not 1<=c["count"]<=continuity.MAX_EVENTS
            or type(c["history"]) is not list or len(c["history"])!=c["count"]):
        raise ValueError("nonempty pinned history required")
    c["path"]=fn(c["path"])
    def views(items):
        if type(items) is not list or len(items)>ledger.MAX_EVENTS:
            raise ValueError("invalid source inventory")
        for v in items:
            if type(v) is not dict or set(v)!=succession.history.FIELDS:
                raise ValueError("invalid vault descriptor")
            for key in ("primary","replica"):
                v[key]=fn(v[key])
    views(c["prior"]["views"])
    for pair in c["history"]:
        if type(pair) is not list or len(pair)!=2:
            raise ValueError("invalid branch pair")
        for branch in pair:
            if type(branch) is not dict or set(branch)!=fork.FIELDS:
                raise ValueError("invalid branch descriptor")
            branch["path"]=fn(branch["path"])
            views(branch["views"])
    return c


def _capture(config):
    if continuity.audit_history(**config).get("history_valid") is not True:
        raise ValueError("original history denied")
    names,files,inodes={}, {},set()
    total=0
    def add(path):
        nonlocal total
        if type(path) is not str or not path:
            raise ValueError("invalid source path")
        p=Path(path)
        if p.is_symlink():
            raise ValueError("symlink evidence")
        key=str(p.resolve(strict=True))
        if key in names:
            return names[key]
        if len(files)>=MAX_FILES:
            raise ValueError("source inventory capacity")
        raw,identity=_read(p,min(MAX_FILE,MAX_TOTAL-total))
        if identity in inodes:
            raise ValueError("aliased source")
        inodes.add(identity)
        total+=len(raw)
        name="file-%04d.sqlite"%len(files)
        names[key]=name
        files[name]=raw.hex()
        return name
    portable=_map_paths(config,add)
    package=vault._canonical({"config":portable,"files":files})
    if not 1<=len(package)<=MAX_PACKAGE:
        raise ValueError("archive size limit")
    return package,set(names)


def _decode(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_PACKAGE:
        raise ValueError("bounded package required")
    obj=json.loads(raw)
    if type(obj) is not dict or set(obj)!={"config","files"} or vault._canonical(obj)!=raw:
        raise ValueError("invalid canonical archive")
    files=obj["files"]
    if type(files) is not dict or not 1<=len(files)<=MAX_FILES:
        raise ValueError("invalid file inventory")
    total=0
    for name,value in files.items():
        if (type(name) is not str or not NAME.fullmatch(name) or type(value) is not str
                or not 2<=len(value)<=MAX_FILE*2 or len(value)%2):
            raise ValueError("invalid archive entry")
        data=bytes.fromhex(value)
        if data.hex()!=value:
            raise ValueError("noncanonical evidence bytes")
        total+=len(data)
        if total>MAX_TOTAL:
            raise ValueError("archive source capacity")
    return obj


def _claim(raw,custodians,custody_pin,nonce,expected_head,expected_count):
    vault._roster(custodians,custody_pin)
    if not fork.hex64(nonce) or not fork.hex64(expected_head) or type(expected_count) is not int:
        raise ValueError("independent anchors required")
    obj=_decode(raw)
    files=obj["files"]
    with tempfile.TemporaryDirectory(prefix="palaco-conflict-custody-") as tmp:
        root=Path(tmp)
        used=set()
        def locate(name):
            if type(name) is not str or name not in files:
                raise ValueError("missing evidence file")
            used.add(name)
            return str(root/name)
        cfg=_map_paths(obj["config"],locate)
        if used!=set(files):
            raise ValueError("surplus evidence")
        if cfg["head"]!=expected_head or cfg["count"]!=expected_count:
            raise ValueError("independent terminal scope mismatch")
        for name,value in files.items():
            (root/name).write_bytes(bytes.fromhex(value))
        result=continuity.audit_history(**cfg)
        if result.get("history_valid") is not True:
            raise ValueError("archived historical replay denied")
        s=ledger._origin(cfg["prior"],cfg["recovery"],cfg["recovery_pin"],cfg["policy_pin"])
        reserved=succession._union(s["retired_custody"],s["retired_reviewers"])
        for roster in (s["current"],s["reviewers"],cfg["recovery"],cfg["witnesses"]):
            reserved=succession._union(reserved,succession._roles(roster))
        nonces=set(s["used"])
        for pair in cfg["history"]:
            for branch in pair:
                cap=fork._capture(branch,cfg["prior"],cfg["recovery"],cfg["recovery_pin"],cfg["policy_pin"])
                reserved=succession._union(reserved,cap[2])
                nonces.update(cap[3])
        if nonce in nonces or succession._overlap(reserved,succession._roles(custodians)):
            raise ValueError("custodians overlap verified historical roles")
        manifest=[{"name":name,"size":len(value)//2,
                   "sha256":hashlib.sha256(bytes.fromhex(value)).hexdigest()}
                  for name,value in sorted(files.items())]
        return {"schema_version":"11.1.0","archive_sha256":hashlib.sha256(DOMAIN+raw).hexdigest(),
                "origin_sha256":result["origin_sha256"],"ledger_head_sha256":expected_head,
                "event_count":expected_count,"historical_conflict_recorded":result["historical_conflict_recorded"],
                "manifest_sha256":vault._digest(DOMAIN,manifest),"file_count":len(files),
                "source_bytes":sum(x["size"] for x in manifest),"custody_roster_sha256":custody_pin,
                "challenge_sha256":nonce,"authorization_granted":False,"release":"HOLD"}


def _paths(primary,replica,sources=()):
    paths=[Path(primary),Path(replica)]
    for p in paths:
        if p.is_symlink() or str(p.resolve()) in sources:
            raise ValueError("archive aliases source")
    if paths[0].resolve()==paths[1].resolve() or paths[0].parent.resolve()==paths[1].parent.resolve():
        raise ValueError("distinct archive locations required")
    return paths


def _write(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())
    parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def prepare_custody(config,custodians,custody_pin,nonce):
    try:
        config,custodians=copy.deepcopy((config,custodians))
        raw,_=_capture(config)
        c=_claim(raw,custodians,custody_pin,nonce,config["head"],config["count"])
        return _deny("custody prepared hold",custody_prepared=True,claim=c)
    except ERRORS:
        return _deny("custody preparation denied")


def audit_custody(primary,replica,expected_archive_pin,expected_head,expected_count,
                  custodians,custody_pin,nonce,signatures):
    try:
        custodians,signatures=copy.deepcopy((custodians,signatures))
        p,q=_paths(primary,replica)
        raw,first=_read(p,MAX_PACKAGE)
        other,second=_read(q,MAX_PACKAGE)
        if first==second or raw!=other or hashlib.sha256(DOMAIN+raw).hexdigest()!=expected_archive_pin:
            raise ValueError("dual archive mismatch")
        c=_claim(raw,custodians,custody_pin,nonce,expected_head,expected_count)
        succession._signatures(custodians,signatures,CLAIM_DOMAIN,c)
        return _deny("dual custody and historical replay verified hold",archive_valid=True,
                     historical_replay_valid=True,both_copies_verified=True,claim=c)
    except ERRORS:
        return _deny("custody audit denied")


def record_custody(primary,replica,config,custodians,custody_pin,nonce,signatures):
    try:
        config,custodians,signatures=copy.deepcopy((config,custodians,signatures))
        raw,sources=_capture(config)
        c=_claim(raw,custodians,custody_pin,nonce,config["head"],config["count"])
        succession._signatures(custodians,signatures,CLAIM_DOMAIN,c)
        p,q=_paths(primary,replica,sources)
        if p.exists() or q.exists():
            raise ValueError("archive already exists")
        _write(p,raw)
        _write(q,raw)
        out=audit_custody(p,q,c["archive_sha256"],config["head"],config["count"],
                          custodians,custody_pin,nonce,signatures)
        if out["archive_valid"] is not True:
            raise ValueError("post-write custody audit denied")
        out["custody_recorded"]=True
        return out
    except ERRORS:
        return _deny("custody commit unconfirmed")
