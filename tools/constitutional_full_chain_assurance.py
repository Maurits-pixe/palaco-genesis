#!/usr/bin/env python3
"""v10.2 bounded operator-supplied v9.9 replay; no release authority."""
import argparse
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import time
from pathlib import Path

MAX_DESCRIPTOR=8*1024*1024
MAX_REPORT=65536
HEX=re.compile(r"[0-9a-f]{64}")
FIELDS={"path","children","context","witnesses","witness_pin","nonce"}


def _hex(value):
    return type(value) is str and HEX.fullmatch(value) is not None


def _deny(reason,**fields):
    return {"schema_version":"10.2.0","replay_valid":False,"reason":reason,
            "full_namespace_receipts_verified":False,"external_trust_proven":False,
            "authorization_granted":False,"release":"HOLD",**fields}


def _pairs(items):
    result={}
    for k,v in items:
        if k in result:
            raise ValueError("duplicate JSON key")
        result[k]=v
    return result


def _reject_constant(_):
    raise ValueError("nonfinite JSON value")


def _decode(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_DESCRIPTOR:
        raise ValueError("descriptor size")
    return json.loads(raw.decode("utf-8"),object_pairs_hook=_pairs,parse_constant=_reject_constant)


def _descriptor(raw,expected_descriptor_pin,expected_root_pin):
    if (not _hex(expected_descriptor_pin) or not _hex(expected_root_pin)
            or hashlib.sha256(raw).hexdigest()!=expected_descriptor_pin):
        raise ValueError("independent descriptor or root anchor mismatch")
    d=_decode(raw)
    if type(d) is not dict or set(d)!=FIELDS:
        raise ValueError("unexpected descriptor fields")
    if type(d["path"]) is not str or not d["path"] or not _hex(d["witness_pin"]) or not _hex(d["nonce"]):
        raise ValueError("invalid root descriptor")
    return d


def _load():
    spec=importlib.util.spec_from_file_location("palaco_recursive_v99",
        Path(__file__).with_name("rfc3161_federation_recursive_root.py"))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _audit(raw,descriptor_pin,root_pin):
    d=_descriptor(raw,descriptor_pin,root_pin)
    module=_load()
    result=module.audit_recursive_root(expected_root_pin=root_pin,**d)
    if (result.get("recursive_root_valid") is not True
            or result.get("root_sha256")!=root_pin
            or result.get("authorization_granted") is not False
            or result.get("global_distribution_complete") is not False
            or result.get("federation_conflict_frozen") is not True):
        return _deny("recursive evidence verification denied")
    registered,missing=result["registered_count"],result["missing_count"]
    coverage=result["namespace_coverage_complete"]
    complete=result["full_namespace_receipts_verified"]
    parts=result["covered_shards"]
    if (type(registered) is not int or type(missing) is not int
            or not 0<=registered or not 0<=missing or registered+missing>22220
            or type(coverage) is not bool or type(complete) is not bool
            or type(parts) is not list or any(type(p) is not int or not 1<=p<=1389 for p in parts)
            or parts!=sorted(set(parts)) or not _hex(result["merkle_root_sha256"])
            or coverage!=(registered+missing==22220 and len(parts)==1389)
            or complete!=(coverage and missing==0)):
        return _deny("inconsistent recursive evidence result")
    return _deny("pinned recursive evidence replay completed hold",replay_valid=True,
                 descriptor_sha256=descriptor_pin,root_sha256=root_pin,
                 merkle_root_sha256=result["merkle_root_sha256"],covered_shard_count=len(parts),
                 registered_count=registered,missing_count=missing,namespace_coverage_complete=coverage,
                 full_namespace_receipts_verified=complete)


def _limits(seconds,memory_mib):
    if (type(seconds) is not int or not 1<=seconds<=900
            or type(memory_mib) is not int or not 128<=memory_mib<=4096):
        raise ValueError("unsupported resource budget")


def _worker(raw,descriptor_pin,root_pin,seconds,memory_mib):
    import resource
    _limits(seconds,memory_mib)
    # Linux process-local ceilings, applied before loading the historical verifier.
    resource.setrlimit(resource.RLIMIT_AS,(memory_mib*1024*1024,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(seconds,seconds+1))
    start=time.monotonic()
    try:
        result=_audit(raw,descriptor_pin,root_pin)
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,MemoryError,OverflowError):
        result=_deny("worker input or evidence denied")
    result.update(elapsed_seconds=round(time.monotonic()-start,3),
                  peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return result


def run_replay(raw,descriptor_pin,root_pin,seconds=120,memory_mib=1024):
    start=time.monotonic()
    try:
        _limits(seconds,memory_mib)
        if type(raw) is not bytes or not 1<=len(raw)<=MAX_DESCRIPTOR:
            raise ValueError("descriptor size")
        if (not _hex(descriptor_pin) or not _hex(root_pin)
                or hashlib.sha256(raw).hexdigest()!=descriptor_pin):
            raise ValueError("independent anchor mismatch")
        proc=subprocess.run([sys.executable,"-I",str(Path(__file__).resolve()),"--worker",
                            "--descriptor-sha256",descriptor_pin,"--expected-root-pin",root_pin,
                            "--seconds",str(seconds),"--memory-mib",str(memory_mib)],
                            input=raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                            timeout=seconds+2,check=False)
        if proc.returncode!=0 or not 1<=len(proc.stdout)<=MAX_REPORT:
            return _deny("worker denied or resource limit reached",worker_exit_code=proc.returncode)
        result=_decode(proc.stdout)
        if (type(result) is not dict or result.get("replay_valid") is not True
                or result.get("root_sha256")!=root_pin or result.get("descriptor_sha256")!=descriptor_pin
                or result.get("authorization_granted") is not False or result.get("release")!="HOLD"
                or result.get("external_trust_proven") is not False):
            return _deny("worker did not establish pinned replay")
        result["supervisor_seconds"]=round(time.monotonic()-start,3)
        return result
    except subprocess.TimeoutExpired:
        return _deny("worker wall-clock limit reached")
    except (OSError,ValueError,TypeError,KeyError,RecursionError,OverflowError,MemoryError):
        return _deny("supervisor input or execution denied")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--descriptor")
    p.add_argument("--descriptor-sha256",required=True)
    p.add_argument("--expected-root-pin",required=True)
    p.add_argument("--seconds",type=int,default=120)
    p.add_argument("--memory-mib",type=int,default=1024)
    p.add_argument("--worker",action="store_true",help=argparse.SUPPRESS)
    a=p.parse_args()
    try:
        if a.worker and a.descriptor is None:
            result=_worker(sys.stdin.buffer.read(MAX_DESCRIPTOR+1),a.descriptor_sha256,
                           a.expected_root_pin,a.seconds,a.memory_mib)
        elif not a.worker and a.descriptor is not None:
            with open(a.descriptor,"rb") as f:
                raw=f.read(MAX_DESCRIPTOR+1)
            result=run_replay(raw,a.descriptor_sha256,a.expected_root_pin,a.seconds,a.memory_mib)
        else:
            result=_deny("invalid input mode")
    except (OSError,ValueError,TypeError,MemoryError):
        result=_deny("input or resource setup denied")
    print(json.dumps(result,sort_keys=True,allow_nan=False))
    return 0 if result["replay_valid"] else 1


if __name__=="__main__":
    raise SystemExit(main())
