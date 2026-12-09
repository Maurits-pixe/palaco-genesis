#!/usr/bin/env python3
"""PALACO v10.0: exact local candidate baseline; never a release authorization."""
import argparse
import hashlib
import json
import re
import stat
import subprocess
from pathlib import Path, PurePosixPath

BASE_COMMIT="3ca5993093ce4191a25f9b578d8f38ba7fbb9f0b"
BASE_TREE="ddcf139402a9098b986970204f5f94d04b3a1808"
WORKFLOW=".github/workflows/session-ledger-security.yml"
MANIFEST="docs/architecture/constitutional-evidence-foundation-v10.0.json"
ADDITIONS=("tools/verify_constitutional_evidence_foundation.py","tests/test_constitutional_evidence_foundation.py","docs/architecture/constitutional-evidence-foundation-v10.0.md",MANIFEST)
GATES=("authenticated_external_trust_roots","full_scale_cryptographic_replay",
       "independent_trias_review","independent_oracle_review","independent_mentor_review",
       "production_integration_and_operational_controls","explicit_go13_release_authorization")
SCALE={"mundo_count":4444,"citadels_per_mundo":5,"address_count":22220,
       "shard_size":16,"shard_count":1389,"last_shard_size":12,"fanout":8}
MAX_FILE=16*1024*1024
HEX40=re.compile(r"[0-9a-f]{40}")


def _git(root,*args):
    return subprocess.run(["git","-C",str(root),*args],check=True,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=60).stdout


def _path(root,name):
    if (type(name) is not str or "\\" in name or "\x00" in name
            or any(p in ("",".","..") for p in name.split("/"))):
        raise ValueError("unsafe inventory path")
    path=root
    for part in PurePosixPath(name).parts:
        path=path/part
        if path.is_symlink():
            raise ValueError("symlink in inventory path")
    return path


def _tree(root,ref):
    rows=[]
    for item in _git(root,"ls-tree","-r","-l","-z","--full-tree",ref).split(b"\0"):
        if not item:
            continue
        meta,name=item.split(b"\t",1)
        mode,kind,oid,size=meta.decode("ascii").split()
        if mode!="100644" or kind!="blob" or not HEX40.fullmatch(oid):
            raise ValueError("unexpected Git object type")
        size=int(size)
        if not 0<=size<=MAX_FILE:
            raise ValueError("file capacity")
        path=name.decode("utf-8")
        _path(root,path)
        rows.append({"path":path,"mode":mode,"git_blob_sha1":oid,"size":size})
    rows.sort(key=lambda x:x["path"])
    if len({x["path"] for x in rows})!=len(rows):
        raise ValueError("duplicate inventory path")
    return rows


def _bytes(root,entry):
    path=_path(root,entry["path"])
    st=path.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_size!=entry["size"] or st.st_size>MAX_FILE:
        raise ValueError("file type or size mismatch: "+entry["path"])
    if st.st_mode & 0o111:
        raise ValueError("unexpected executable mode: "+entry["path"])
    with path.open("rb") as f:
        raw=f.read(MAX_FILE+1)
    if len(raw)!=entry["size"]:
        raise ValueError("file length mismatch: "+entry["path"])
    oid=hashlib.sha1(b"blob "+str(len(raw)).encode("ascii")+b"\0"+raw).hexdigest()
    if oid!=entry["git_blob_sha1"]:
        raise ValueError("Git blob mismatch: "+entry["path"])
    return raw


def _commands(workflow):
    return [s.strip() for s in workflow.splitlines()
            if s.strip().startswith("python -m unittest discover -s tests -p ")]


def _expected_workflow(previous):
    filter_marker='      - "'+WORKFLOW+'"'
    step_marker="    steps:\n      - uses: actions/checkout@v4"
    checkout_marker="          persist-credentials: false\n"
    if any(previous.count(x)!=1 for x in (filter_marker,step_marker,checkout_marker)):
        raise ValueError("ambiguous baseline workflow")
    result=previous.replace(filter_marker,"\n".join('      - "'+p+'"' for p in ADDITIONS)+"\n"+filter_marker)
    result=result.replace(step_marker,
        "          - suite: constitutional_evidence_foundation\n"
        "            commands: |\n"
        "              python -m unittest discover -s tests -p 'test_constitutional_evidence_foundation.py' -v\n"
        "              python "+ADDITIONS[0]+" --base-commit "+BASE_COMMIT+" --base-tree "+BASE_TREE+"\n"+step_marker)
    return result.replace(checkout_marker,checkout_marker+"          fetch-depth: 2\n")


def scale_plan():
    # Deterministic address arithmetic only; no simulated cryptographic success.
    addresses={(m,c) for m in range(1,4445) for c in range(1,6)}
    parts={}
    for m,c in addresses:
        shard=((m-1)*5+c-1)//16+1
        parts.setdefault(shard,set()).add((m,c))
    if (len(parts)!=1389 or len(parts[1389])!=12 or
            any(len(v)!=16 for k,v in parts.items() if k!=1389)):
        raise ValueError("partition arithmetic mismatch")
    widths=[len(parts)]
    while widths[-1]>1:
        widths.append((widths[-1]+7)//8)
    return {"addresses":len(addresses),"shards":len(parts),"last_shard_size":len(parts[1389]),
            "fanout_8_levels":widths,"cryptographic_scale_test_passed":False}


def verify(root,base_commit,base_tree):
    root=Path(root).resolve()
    if base_commit!=BASE_COMMIT or base_tree!=BASE_TREE:
        raise ValueError("unexpected independent baseline anchor")
    if _git(root,"rev-parse",base_commit+"^{tree}").decode().strip()!=base_tree:
        raise ValueError("predecessor tree mismatch")
    parent=_git(root,"rev-list","--parents","-n","1","HEAD").decode().split()
    if len(parent)!=2 or parent[1]!=base_commit:
        raise ValueError("candidate is not the exact direct successor")
    original=_tree(root,base_commit)
    current=_tree(root,"HEAD")
    if len(original)!=599:
        raise ValueError("unexpected baseline inventory count")
    old={x["path"]:x for x in original}
    new={x["path"]:x for x in current}
    if set(new)!=set(old)|set(ADDITIONS) or set(old)&set(ADDITIONS):
        raise ValueError("candidate tracked inventory mismatch")
    for p in old:
        if p!=WORKFLOW and old[p]!=new[p]:
            raise ValueError("unexpected inherited change: "+p)
    if new[WORKFLOW]==old[WORKFLOW]:
        raise ValueError("required workflow extension missing")
    # Verify checked-out bytes against the exact Git tree, including new files.
    inventory=hashlib.sha256()
    for entry in current:
        raw=_bytes(root,entry)
        # Compare actual bytes against the independently selected Git blob too.
        if raw!=_git(root,"cat-file","blob",entry["git_blob_sha1"]):
            raise ValueError("object byte mismatch: "+entry["path"])
        inventory.update(json.dumps([entry["path"],hashlib.sha256(raw).hexdigest()],
                                    ensure_ascii=True,separators=(",",":")).encode()+b"\n")
    m=json.loads(_bytes(root,new[MANIFEST]))
    prior=_git(root,"cat-file","blob",old[WORKFLOW]["git_blob_sha1"]).decode("utf-8")
    expected={"schema_version":"10.0.0","base_commit":base_commit,"base_tree":base_tree,
              "authorization":"DENY","release":"HOLD","files":original,
              "baseline_additions":sorted(ADDITIONS),"workflow":WORKFLOW,
              "predecessor_test_commands":_commands(prior),"scale":SCALE,
              "required_external_gates":list(GATES)}
    if m!=expected:
        raise ValueError("baseline manifest mismatch")
    workflow=_bytes(root,new[WORKFLOW]).decode("utf-8")
    if workflow!=_expected_workflow(prior) or len(_commands(prior))!=83 or len(_commands(workflow))!=84:
        raise ValueError("workflow continuity mismatch")
    return {"baseline_integrity_valid":True,"base_commit":base_commit,"base_tree":base_tree,
            "candidate_commit":parent[0],"inherited_files":len(original)-1,
            "candidate_files":len(current),"inventory_sha256":inventory.hexdigest(),
            "scheduled_test_commands":len(_commands(workflow)),"scale_plan":scale_plan(),
            "required_external_gates":list(GATES),"independent_review_completed":False,
            "ci_success_proven":False,"authorization_granted":False,"release":"HOLD"}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--base-commit",required=True)
    parser.add_argument("--base-tree",required=True)
    parser.add_argument("--root",default=str(Path(__file__).resolve().parents[1]))
    a=parser.parse_args()
    try:
        report=verify(a.root,a.base_commit,a.base_tree)
    except (OSError,ValueError,TypeError,KeyError,UnicodeError,subprocess.SubprocessError) as exc:
        print(json.dumps({"baseline_integrity_valid":False,"reason":str(exc),
                          "authorization_granted":False,"release":"HOLD"},sort_keys=True))
        return 1
    print(json.dumps(report,sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
