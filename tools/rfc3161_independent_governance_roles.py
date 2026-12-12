#!/usr/bin/env python3
"""v6.2 opt-in independent governance and per-event auditor quorum."""
import copy
import hashlib
import importlib.util
import sqlite3
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "writer_admission_v61", Path(__file__).with_name("rfc3161_constitutional_writer_admission.py"))
writer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(writer)
evidence, registry, remote = writer.evidence, writer.registry, writer.remote
POLICY_DOMAIN = b"PALACO-INDEPENDENT-ROLE-POLICY-V6.2\x00"
AUDIT_DOMAIN = b"PALACO-INDEPENDENT-EVENT-AUDIT-V6.2\x00"
ROLES = ("governance", "writer", "archive", "checkpoint", "auditor")
LIMIT = 65536
GATES = {}
for table in ("writer_admission", "checkpoint_evidence", "role_audit"):
    name = "v62_" + table + "_insert"
    GATES[name] = (f"CREATE TRIGGER {name} BEFORE INSERT ON {table} "
                   "WHEN palaco_v62_admitted() IS NOT 1 "
                   "BEGIN SELECT RAISE(ABORT, 'independent role admission required'); END")
for table in ("role_policy", "role_audit"):
    for op in ("UPDATE", "DELETE"):
        name = "v62_" + table + "_" + op.lower()
        GATES[name] = (f"CREATE TRIGGER {name} BEFORE {op} ON {table} "
                       "BEGIN SELECT RAISE(ABORT, 'immutable role evidence'); END")
for table in ("role_policy", "writer_trust"):
    name = "v62_" + table + "_sealed"
    GATES[name] = (f"CREATE TRIGGER {name} BEFORE INSERT ON {table} "
                   "BEGIN SELECT RAISE(ABORT, 'role policy and trust sealed'); END")


def _deny(reason, **fields):
    return {**writer._deny(reason), "independent_role_policy_valid": False,
            "independent_audit_recorded": False, **fields}


def _gate(conn, install=False):
    for name, sql in GATES.items():
        row = conn.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?",
                           (name,)).fetchone()
        if row is None and install:
            conn.execute(sql)
        elif row is None or row[0] != sql:
            raise ValueError("missing or changed independent gate")


def _policy_pin(policy):
    return remote._digest(POLICY_DOMAIN, policy)


def _check_policy(policy, pin, signatures, trust, trust_pin):
    if (type(policy) is not dict or set(policy) != {"schema_version", "registry_id", "trust_pin", "roles"}
            or policy["schema_version"] != "6.2.0"
            or type(policy["registry_id"]) is not str or not registry.ID.fullmatch(policy["registry_id"])
            or policy["trust_pin"] != trust_pin or not remote._hex(pin)
            or _policy_pin(policy) != pin or type(policy["roles"]) is not dict
            or set(policy["roles"]) != set(ROLES)):
        raise ValueError("invalid pinned role policy")
    ids, keys, orgs = set(), set(), set()
    for role in ROLES:
        roster = policy["roles"][role]
        if (type(roster) is not dict or set(roster) != {"keys","organizations","revoked"}
                or type(roster["keys"]) is not dict or type(roster["organizations"]) is not dict
                or not 2 <= len(roster["keys"]) <= 8
                or set(roster["keys"]) != set(roster["organizations"])
                or roster["revoked"] != []):
            raise ValueError("invalid role roster")
        for sid, key in roster["keys"].items():
            org = roster["organizations"][sid]
            if (type(sid) is not str or not registry.ID.fullmatch(sid) or sid in ids
                    or not remote._hex(key) or key in keys or type(org) is not str
                    or not registry.ID.fullmatch(org) or org in orgs):
                raise ValueError("cross-role identity collision")
            ids.add(sid)
            keys.add(key)
            orgs.add(org)
    active = {sid: m for sid, m in trust["members"].items() if sid not in trust["revoked"]}
    if policy["roles"]["writer"] != {"keys": {sid:m["key"] for sid,m in active.items()},
            "organizations": {sid:m["organization"] for sid,m in active.items()}, "revoked": []}:
        raise ValueError("role policy not bound to active writers")
    evidence._quorum(policy["roles"]["governance"], signatures,
                     POLICY_DOMAIN, registry._canonical(policy))


def enroll_independent_roles(path, trust_pin, policy, expected_policy_pin, governance_signatures):
    """Seal a previously enrolled, unused v6.1 registry; no automatic migration."""
    conn = None
    try:
        policy, signatures = copy.deepcopy((policy, governance_signatures))
        conn = writer._open(path, True)
        trust, _, _ = writer._scan(conn, trust_pin, trust_pin, 1, evidence.GENESIS, 0)
        _check_policy(policy, expected_policy_pin, signatures, trust, trust_pin)
        raw = registry._canonical({"policy":policy,"signatures":signatures})
        if len(raw)>LIMIT:
            raise ValueError("role policy too large")
        conn.execute("CREATE TABLE role_policy(singleton INTEGER PRIMARY KEY CHECK(singleton=1), raw BLOB NOT NULL)")
        conn.execute("CREATE TABLE role_audit(seq INTEGER PRIMARY KEY, raw BLOB NOT NULL, nonce TEXT NOT NULL UNIQUE)")
        conn.execute("INSERT INTO role_policy VALUES (1,?)", (raw,))
        _gate(conn, install=True)
        conn.execute("COMMIT")
        return _deny("independent-role-policy-enrolled-hold", independent_role_policy_valid=True,
                     role_policy_sha256=expected_policy_pin)
    except evidence.ERRORS:
        return _deny("independent-role-enrollment-denied")
    finally:
        if conn is not None:
            conn.close()


def _roles(event, policy):
    roles = policy["roles"]
    if event["kind"] == "publication":
        if (event["checkpoint"]["roster"] != roles["checkpoint"]
                or event["archive_roster"] != roles["archive"]):
            raise ValueError("unapproved publication roles")
    elif event["kind"] == "split-view":
        if any(view["roster"] != roles["checkpoint"] for view in event["views"]):
            raise ValueError("unapproved incident checkpoint roles")
    else:
        raise ValueError("unknown event role")


def _audit_claim(policy_pin, writer_claim, writer_signature, nonce):
    return {"schema_version":"6.2.0", "role_policy_sha256":policy_pin,
            "writer_claim_sha256":hashlib.sha256(registry._canonical(writer_claim)).hexdigest(),
            "writer_signature_sha256":hashlib.sha256(bytes.fromhex(writer_signature)).hexdigest(),
            "audit_nonce":nonce}


def _audit_event(policy, pin, event, claim, sig, proof, used):
    _roles(event, policy)
    if type(proof) is not dict or set(proof) != {"claim","signatures"}:
        raise ValueError("invalid audit envelope")
    nonce = proof["claim"]["audit_nonce"]
    if (not remote._hex(nonce) or nonce in used
            or proof["claim"] != _audit_claim(pin, claim, sig, nonce)):
        raise ValueError("audit binding or replay mismatch")
    evidence._quorum(policy["roles"]["auditor"], proof["signatures"], AUDIT_DOMAIN,
                     registry._canonical(proof["claim"]))
    used.add(nonce)


def _scan(conn, trust_pin, policy_pin, head, count):
    _gate(conn)
    trust, used, state = writer._scan(conn, trust_pin, trust_pin, 1, head, count)
    rows = conn.execute("SELECT CASE WHEN length(raw)<=65536 THEN raw ELSE NULL END FROM role_policy").fetchall()
    if len(rows)!=1:
        raise ValueError("missing role policy")
    envelope=writer._canonical(rows[0][0], LIMIT)
    if set(envelope)!={"policy","signatures"}:
        raise ValueError("invalid stored policy")
    policy=envelope["policy"]
    _check_policy(policy, policy_pin, envelope["signatures"], trust, trust_pin)
    # Writer nonces and audit nonces share a namespace, including historical writers.
    for event_raw, claim_raw, sig, proof_raw, nonce in conn.execute(
            "SELECT e.raw,w.raw,w.signature,CASE WHEN length(a.raw)<=65536 THEN a.raw ELSE NULL END,a.nonce "
            "FROM checkpoint_evidence e JOIN writer_admission w ON e.seq=w.seq "
            "LEFT JOIN role_audit a ON e.seq=a.seq ORDER BY e.seq"):
        event=writer._canonical(event_raw,evidence.MAX_BYTES)
        claim=writer._canonical(claim_raw,4096)
        proof=writer._canonical(proof_raw,LIMIT)
        if nonce!=proof["claim"]["audit_nonce"]:
            raise ValueError("audit nonce column mismatch")
        _audit_event(policy,policy_pin,event,claim,sig,proof,used)
    if conn.execute("SELECT COUNT(*) FROM role_audit").fetchone()[0]!=count:
        raise ValueError("missing or orphaned audit")
    return policy,trust,used,state


def audit_independent_roles(path, trust_pin, policy_pin, head, count):
    conn=None
    try:
        conn=writer._open(path,False)
        _,_,used,state=_scan(conn,trust_pin,policy_pin,head,count)
        return _deny("independent-role-history-audited-hold",
                     independent_role_policy_valid=True,writer_registry_valid=True,
                     evidence_journal_valid=True,consumed_admission_nonce_count=len(used),
                     frozen_journal_ids=sorted(state[3]),evidence_head_sha256=head,
                     evidence_event_count=count)
    except evidence.ERRORS:
        return _deny("independent-role-audit-denied")
    finally:
        if conn is not None:
            conn.close()


def _append(path,trust_pin,policy_pin,head,count,event,writer_id,writer_nonce,
            writer_signature,audit_nonce,audit_signatures):
    conn=None
    try:
        conn=writer._open(path,True)
        policy,trust,used,state=_scan(conn,trust_pin,policy_pin,head,count)
        if writer_nonce in used or (state[3] and event["kind"]!="split-view"):
            raise ValueError("quarantine or writer replay")
        claim=writer._claim(writer_id,writer_nonce,trust_pin,trust_pin,1,head,count,event)
        writer._signature(claim,writer_signature,trust)
        used.add(writer_nonce)
        proof={"claim":_audit_claim(policy_pin,claim,writer_signature,audit_nonce),
               "signatures":copy.deepcopy(audit_signatures)}
        _audit_event(policy,policy_pin,event,claim,writer_signature,proof,used)
        evidence._apply(event,*state)
        raw=registry._canonical(event)
        proof_raw=registry._canonical(proof)
        if count>=evidence.MAX_EVENTS or not 1<=len(raw)<=evidence.MAX_BYTES or len(proof_raw)>LIMIT:
            raise ValueError("evidence capacity exceeded")
        terminal=evidence._hash(head,count+1,raw)
        conn.create_function("palaco_v61_admitted",0,lambda:1)
        conn.create_function("palaco_v62_admitted",0,lambda:1)
        conn.execute("INSERT INTO writer_admission VALUES (?,?,?,?)",
                     (count+1,registry._canonical(claim),writer_signature,writer_nonce))
        conn.execute("INSERT INTO role_audit VALUES (?,?,?)",(count+1,proof_raw,audit_nonce))
        conn.execute("INSERT INTO checkpoint_evidence VALUES (?,?,?,?)",(count+1,head,raw,terminal))
        conn.execute("COMMIT")
        return _deny("independent-role-admission-recorded-hold",
                     independent_role_policy_valid=True,independent_audit_recorded=True,
                     writer_admission_recorded=True,evidence_journal_valid=True,
                     publication_receipts_recorded=event["kind"]=="publication",
                     split_view_incident_recorded=event["kind"]=="split-view",
                     evidence_head_sha256=terminal,evidence_event_count=count+1)
    except evidence.ERRORS:
        return _deny("independent-role-admission-denied")
    finally:
        if conn is not None:
            conn.close()


def record_independent_publication(path,trust_pin,policy_pin,head,count,writer_id,writer_nonce,
                                   writer_signature,audit_nonce,audit_signatures,publication_inputs):
    try:
        event=writer.publication_event(path,**copy.deepcopy(publication_inputs))
        return _append(path,trust_pin,policy_pin,head,count,event,writer_id,writer_nonce,
                       writer_signature,audit_nonce,audit_signatures)
    except evidence.ERRORS:
        return _deny("invalid-independent-publication")


def record_independent_incident(path,trust_pin,policy_pin,head,count,writer_id,writer_nonce,
                                writer_signature,audit_nonce,audit_signatures,left_inputs,right_inputs):
    try:
        event=writer.incident_event(path,left_inputs,right_inputs)
        return _append(path,trust_pin,policy_pin,head,count,event,writer_id,writer_nonce,
                       writer_signature,audit_nonce,audit_signatures)
    except evidence.ERRORS:
        return _deny("invalid-independent-incident")
