#!/usr/bin/env python3
"""v10.3 pinned offline evidence copies and independent replay; HOLD only."""
import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

_spec=importlib.util.spec_from_file_location("assurance_v102",
    Path(__file__).with_name("constitutional_full_chain_assurance.py"))
assurance=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(assurance)
MAX_FILES=4096
MAX_FILE=512*1024*1024
MAX_TOTAL=16*1024*1024*1024
MAX_MANIFEST=2*1024*1024
DESCRIPTOR="root.json"
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.sqlite")
CHUNK=1024*1024


def _deny(reason,**fields):
    return {"schema_version":"10.3.0","snapshot_replay_valid":False,
            "snapshot_integrity_valid":False,"external_trust_proven":False,
            "authorization_granted":False,"release":"HOLD","reason":reason,**fields}


def _manifest(raw,pin):
    if (type(raw) is not bytes or not 1<=len(raw)<=MAX_MANIFEST
            or not assurance._hex(pin) or hashlib.sha256(raw).hexdigest()!=pin):
        raise ValueError("independent snapshot manifest mismatch")
    m=assurance._decode(raw)
    if (type(m) is not dict or set(m)!={"schema_version","root_sha256","descriptor_sha256","files"}
            or m["schema_version"]!="10.3.0" or not assurance._hex(m["root_sha256"])
            or not assurance._hex(m["descriptor_sha256"])
            or type(m["files"]) is not list or not 2<=len(m["files"])<=MAX_FILES):
        raise ValueError("invalid snapshot manifest")
    names=[]
    total=0
    for f in m["files"]:
        if type(f) is not dict or set(f)!={"name","size","sha256"}:
            raise ValueError("invalid file record")
        n=f["name"]
        if (type(n) is not str or (n!=DESCRIPTOR and not NAME.fullmatch(n))
                or type(f["size"]) is not int or not 1<=f["size"]<=MAX_FILE
                or not assurance._hex(f["sha256"])):
            raise ValueError("invalid snapshot file identity")
        if n==DESCRIPTOR and (f["sha256"]!=m["descriptor_sha256"] or f["size"]>assurance.MAX_DESCRIPTOR):
            raise ValueError("invalid descriptor manifest binding")
        names.append(n)
        total+=f["size"]
    if names!=sorted(set(names)) or DESCRIPTOR not in names or total>MAX_TOTAL:
        raise ValueError("manifest order, duplicate or capacity")
    return m


def _inventory(directory,files):
    if set(os.listdir(directory))!={f["name"] for f in files}:
        raise ValueError("snapshot inventory mismatch or SQLite sidecar present")


def _identity(st):
    return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns,st.st_nlink)


def _stream(directory_fd,entry,target=None):
    fd=os.open(entry["name"],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory_fd)
    try:
        before=os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink!=1
                or before.st_size!=entry["size"]):
            raise ValueError("nonregular, linked or unexpected source size")
        h=hashlib.sha256()
        size=0
        with os.fdopen(fd,"rb",closefd=False) as src:
            while True:
                data=src.read(CHUNK)
                if not data:
                    break
                size+=len(data)
                if size>entry["size"]:
                    raise ValueError("source grew")
                h.update(data)
                if target is not None:
                    target.write(data)
        after=os.fstat(fd)
        current=os.stat(entry["name"],dir_fd=directory_fd,follow_symlinks=False)
        if (_identity(before)!=_identity(after) or _identity(after)!=_identity(current)
                or size!=entry["size"] or h.hexdigest()!=entry["sha256"]):
            raise ValueError("source changed or independent digest mismatch")
    finally:
        os.close(fd)


def _paths(value,names):
    # Current protocol uses path and *_path fields. This is a shape check,
    # not a substitute for OS-level containment or trusted descriptor review.
    if type(value) is dict:
        for k,v in value.items():
            if k=="path" or k.endswith("_path"):
                if type(v) is not str or v not in names or v==DESCRIPTOR:
                    raise ValueError("unlisted or nonrelative evidence path")
            else:
                _paths(v,names)
    elif type(value) is list:
        for v in value:
            _paths(v,names)


def _check(directory,m):
    _inventory(directory,m["files"])
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for entry in m["files"]:
            _stream(fd,entry)
        _inventory(directory,m["files"])
    finally:
        os.close(fd)


@contextlib.contextmanager
def snapshot(source,m):
    # Exact flat inventory: no WAL, rollback journals, directories or extra files.
    source=Path(source).absolute()
    fd=os.open(source,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        _inventory(source,m["files"])
        with tempfile.TemporaryDirectory(prefix="palaco-evidence-") as tmp:
            dst=Path(tmp)
            try:
                for entry in m["files"]:
                    with (dst/entry["name"]).open("xb") as target:
                        _stream(fd,entry,target)
                        target.flush()
                    (dst/entry["name"]).chmod(0o400)
                _inventory(source,m["files"])
                # Detect source changes through end of copying, not future writes.
                for entry in m["files"]:
                    _stream(fd,entry)
                _inventory(source,m["files"])
                _check(dst,m)
                with (dst/DESCRIPTOR).open("rb") as f:
                    d=assurance._descriptor(f.read(assurance.MAX_DESCRIPTOR+1),
                                             m["descriptor_sha256"],m["root_sha256"])
                _paths(d,{f["name"] for f in m["files"]})
                # Reject non-SQLite files before legacy replay opens them.
                for entry in m["files"]:
                    if entry["name"]!=DESCRIPTOR:
                        with (dst/entry["name"]).open("rb") as f:
                            if f.read(16)!=b"SQLite format 3\0":
                                raise ValueError("invalid SQLite file header")
                dst.chmod(0o500)
                yield dst
                _check(dst,m)
            finally:
                # Restore permissions for cleanup only, never on original sources.
                dst.chmod(0o700)
    finally:
        os.close(fd)


def _replay(directory,m,seconds,memory_mib):
    script=Path(assurance.__file__).resolve()
    proc=subprocess.run([sys.executable,"-I",str(script),"--descriptor",DESCRIPTOR,
                        "--descriptor-sha256",m["descriptor_sha256"],
                        "--expected-root-pin",m["root_sha256"],
                        "--seconds",str(seconds),"--memory-mib",str(memory_mib)],
                        cwd=directory,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                        timeout=seconds+10,check=False)
    if proc.returncode!=0 or not 1<=len(proc.stdout)<=assurance.MAX_REPORT:
        raise ValueError("isolated replay denied")
    report=assurance._decode(proc.stdout)
    if (type(report) is not dict or report.get("replay_valid") is not True
            or report.get("descriptor_sha256")!=m["descriptor_sha256"]
            or report.get("root_sha256")!=m["root_sha256"]
            or report.get("external_trust_proven") is not False
            or report.get("authorization_granted") is not False or report.get("release")!="HOLD"):
        raise ValueError("unconfirmed replay result")
    return report


def run_snapshot(source,manifest_raw,manifest_pin,expected_root_pin,seconds=120,memory_mib=1024):
    try:
        assurance._limits(seconds,memory_mib)
        m=_manifest(manifest_raw,manifest_pin)
        if not assurance._hex(expected_root_pin) or m["root_sha256"]!=expected_root_pin:
            raise ValueError("independent root pin mismatch")
        with snapshot(source,m) as directory:
            report=_replay(directory,m,seconds,memory_mib)
        # Reached only if exact snapshot bytes also passed post-replay checks.
        return _deny("pinned snapshot replay verified hold",snapshot_replay_valid=True,
                     snapshot_integrity_valid=True,manifest_sha256=manifest_pin,
                     file_count=len(m["files"]),snapshot_bytes=sum(f["size"] for f in m["files"]),
                     replay_report=report)
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,
            OverflowError,MemoryError,subprocess.SubprocessError):
        return _deny("snapshot capture, integrity or replay denied")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source",required=True)
    p.add_argument("--manifest",required=True)
    p.add_argument("--manifest-sha256",required=True)
    p.add_argument("--expected-root-pin",required=True)
    p.add_argument("--seconds",type=int,default=120)
    p.add_argument("--memory-mib",type=int,default=1024)
    a=p.parse_args()
    try:
        with open(a.manifest,"rb") as f:
            raw=f.read(MAX_MANIFEST+1)
        result=run_snapshot(a.source,raw,a.manifest_sha256,a.expected_root_pin,a.seconds,a.memory_mib)
    except (OSError,ValueError,MemoryError):
        result=_deny("manifest unavailable")
    print(json.dumps(result,sort_keys=True,allow_nan=False))
    return 0 if result["snapshot_replay_valid"] else 1


if __name__=="__main__":
    raise SystemExit(main())
