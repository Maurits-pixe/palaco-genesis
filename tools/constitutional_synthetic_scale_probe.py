"""Synthetic v10.1 scale probe; public fixture keys, no production authority."""
import argparse
import hashlib
import json
import resource
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

N=22220
DOMAIN=b"PALACO-V10.1-SYNTHETIC\0"


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")


def digest(label,raw):
    return hashlib.sha256(DOMAIN+label+b"\0"+raw).digest()


def key(i,slot):
    return Ed25519PrivateKey.from_private_bytes(digest(b"public-fixture-key",i.to_bytes(4,"big")+bytes([slot])))


def claim(i):
    return {"mundo":i//5+1,"citadel":i%5+1,"shard":i//16+1,
            "nonce":digest(b"nonce",i.to_bytes(4,"big")).hex(),"authorization_granted":False}


def generate(n):
    if type(n) is not int or not 1<=n<=N:
        raise ValueError("invalid fixture size")
    for i in range(n):
        c=claim(i)
        raw=DOMAIN+canonical(c)
        yield {"claim":c,"signatures":[key(i,s).sign(raw).hex() for s in (0,1)]}


def tree(leaves):
    if not leaves:
        raise ValueError("empty tree")
    widths=[len(leaves)]
    while len(leaves)>1:
        leaves=[digest(b"node",bytes([len(leaves[i:i+8])])+b"".join(leaves[i:i+8]))
                for i in range(0,len(leaves),8)]
        widths.append(len(leaves))
    return digest(b"root",widths[0].to_bytes(4,"big")+leaves[0]).hex(),widths


def verify(records,n):
    if type(n) is not int or not 1<=n<=N:
        raise ValueError("invalid fixture size")
    leaves,group,nonces=[],[],set()
    count=0
    for i,event in enumerate(records):
        if i>=n or type(event) is not dict or set(event)!={"claim","signatures"}:
            raise ValueError("invalid event")
        c=event["claim"]
        if canonical(c)!=canonical(claim(i)) or c["nonce"] in nonces:
            raise ValueError("address, nonce or denial mismatch")
        sig=event["signatures"]
        if type(sig) is not list or len(sig)!=2 or any(type(s) is not str or len(s)!=128 or s!=s.lower() for s in sig):
            raise ValueError("invalid signature encoding")
        for slot,s in enumerate(sig):
            key(i,slot).public_key().verify(bytes.fromhex(s),DOMAIN+canonical(c))
        nonces.add(c["nonce"])
        group.append(digest(b"receipt",canonical(event)))
        count+=1
        if len(group)==16 or count==n:
            leaves.append(digest(b"shard",len(group).to_bytes(2,"big")+b"".join(group)))
            group=[]
    if count!=n:
        raise ValueError("missing receipts")
    root,widths=tree(leaves)
    return {"verified_receipts":count,"verified_signatures":2*count,"shards":len(leaves),
            "tree_widths":widths,"fixture_root_sha256":root,"full_synthetic_namespace":count==N,
            "production_chain_verified":False,"authorization_granted":False,"release":"HOLD"}


def benchmark():
    start=time.perf_counter()
    result=verify(generate(N),N)
    result.update(seconds=round(time.perf_counter()-start,3),peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return result


if __name__=="__main__":
    print(json.dumps(benchmark(),sort_keys=True))
