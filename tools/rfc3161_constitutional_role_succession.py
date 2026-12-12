#!/usr/bin/env python3
"""PALACO v6.3 — read-only historical role succession, never runtime activation."""
import copy
import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "independent_roles_v62", Path(__file__).with_name("rfc3161_independent_governance_roles.py"))
roles = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(roles)
evidence, registry, remote = roles.evidence, roles.registry, roles.remote
STATE_DOMAIN = b"PALACO-ROLE-STATE-V6.3\x00"
CHAIN_DOMAIN = b"PALACO-ROLE-CHAIN-V6.3\x00"
TRANSITION_DOMAIN = b"PALACO-ROLE-TRANSITION-V6.3\x00"
REVIEW_DOMAIN = b"PALACO-HISTORICAL-AUTHORITY-REVIEW-V6.3\x00"
MAX_REVISIONS = 32
MAX_MEMBERS = 128
MAX_ENTRY = 65536


def _deny(reason, **fields):
    return {**roles._deny(reason), "role_succession_history_valid": False,
            "historical_authority_review_valid": False,
            "current_writer_authority_granted": False, "role_policy_activated": False,
            **fields}


def _pin(state):
    return remote._digest(STATE_DOMAIN, state)


def _active(state, role):
    members = {sid: m for sid, m in state["members"].items()
               if m["role"] == role and sid not in state["revoked"]}
    return {"keys": {sid:m["key"] for sid,m in members.items()},
            "organizations": {sid:m["organization"] for sid,m in members.items()},
            "revoked": []}


def _genesis(policy, policy_pin):
    return {"schema_version":"6.3.0", "registry_id":policy["registry_id"],
            "genesis_policy_sha256":policy_pin, "revision":1, "previous_state_sha256":"0"*64,
            "members":{sid:{"role":role,"key":key,
                "organization":roster["organizations"][sid]}
                for role,roster in policy["roles"].items() for sid,key in roster["keys"].items()},
            "revoked":[]}


def _validate(state):
    if (type(state) is not dict or set(state) != {"schema_version","registry_id",
            "genesis_policy_sha256","revision","previous_state_sha256","members","revoked"}
            or state["schema_version"]!="6.3.0"
            or type(state["registry_id"]) is not str or not registry.ID.fullmatch(state["registry_id"])
            or not remote._hex(state["genesis_policy_sha256"])
            or not remote._hex(state["previous_state_sha256"])
            or type(state["revision"]) is not int or not 1<=state["revision"]<=MAX_REVISIONS
            or type(state["members"]) is not dict or not 10<=len(state["members"])<=MAX_MEMBERS
            or type(state["revoked"]) is not list
            or any(type(x) is not str for x in state["revoked"])
            or state["revoked"]!=sorted(set(state["revoked"]))
            or not set(state["revoked"]).issubset(state["members"])):
        raise ValueError("invalid historical role state")
    keys, orgs = set(), set()
    for sid,m in state["members"].items():
        if (type(sid) is not str or not registry.ID.fullmatch(sid)
                or type(m) is not dict or set(m)!={"role","key","organization"}
                or m["role"] not in roles.ROLES or not remote._hex(m["key"]) or m["key"] in keys
                or type(m["organization"]) is not str or not registry.ID.fullmatch(m["organization"])
                or m["organization"] in orgs):
            raise ValueError("historical role identity collision")
        keys.add(m["key"])
        orgs.add(m["organization"])
    if any(not 2<=len(_active(state, role)["keys"])<=8 for role in roles.ROLES):
        raise ValueError("invalid active role quorum")


def _transition(old, new, chain_head, nonce):
    return {"schema_version":"6.3.0","registry_id":old["registry_id"],
            "genesis_policy_sha256":old["genesis_policy_sha256"],
            "previous_chain_sha256":chain_head, "previous_state_sha256":_pin(old),
            "successor_state_sha256":_pin(new),"previous_revision":old["revision"],
            "successor_revision":new["revision"],"challenge_nonce_sha256":nonce}


def _initial_head(policy, signatures, trust):
    return remote._digest(CHAIN_DOMAIN, {"policy":policy,"signatures":signatures,"trust":trust})


def _next_head(previous, entry):
    return remote._digest(CHAIN_DOMAIN, {"previous":previous,"entry":entry})


def _history(genesis_policy, genesis_policy_pin, genesis_trust, genesis_trust_pin,
             genesis_governance_signatures, transitions, expected_terminal_state_sha256,
             expected_terminal_chain_sha256, expected_revision):
    if (type(transitions) is not list or len(transitions)>=MAX_REVISIONS
            or type(expected_revision) is not int or expected_revision!=len(transitions)+1
            or not remote._hex(expected_terminal_state_sha256)
            or not remote._hex(expected_terminal_chain_sha256)):
        raise ValueError("invalid externally anchored history")
    policy, trust, sigs, transitions = copy.deepcopy(
        (genesis_policy,genesis_trust,genesis_governance_signatures,transitions))
    roles.writer.authority._validate_roster(trust)
    if (trust["revision"]!=1 or trust["previous_sha256"]!="0"*64
            or roles.writer._pin(trust)!=genesis_trust_pin):
        raise ValueError("invalid genesis writer trust")
    roles._check_policy(policy,genesis_policy_pin,sigs,trust,genesis_trust_pin)
    old=_genesis(policy,genesis_policy_pin)
    _validate(old)
    head=_initial_head(policy,sigs,trust)
    states, heads, used = {1:old}, {1:head}, set()
    for entry in transitions:
        if (type(entry) is not dict or set(entry)!={"successor","nonce","old_governance",
                "new_governance","old_auditors","new_auditors"}
                or len(registry._canonical(entry))>MAX_ENTRY):
            raise ValueError("invalid transition envelope")
        new, nonce = entry["successor"], entry["nonce"]
        _validate(new)
        if (not remote._hex(nonce) or nonce in used
                or new["registry_id"]!=old["registry_id"]
                or new["genesis_policy_sha256"]!=old["genesis_policy_sha256"]
                or new["revision"]!=old["revision"]+1 or new["previous_state_sha256"]!=_pin(old)
                or not set(old["revoked"]).issubset(new["revoked"])
                or any(new["members"].get(sid)!=m for sid,m in old["members"].items())
                or (new["members"]==old["members"] and new["revoked"]==old["revoked"])):
            raise ValueError("rollback, reassignment, replay or no-op transition")
        raw=registry._canonical(_transition(old,new,head,nonce))
        for state,role,field in ((old,"governance","old_governance"),
                (new,"governance","new_governance"),(old,"auditor","old_auditors"),
                (new,"auditor","new_auditors")):
            evidence._quorum(_active(state,role),entry[field],TRANSITION_DOMAIN,raw)
        used.add(nonce)
        head=_next_head(head,entry)
        old=new
        states[old["revision"]]=old
        heads[old["revision"]]=head
    if _pin(old)!=expected_terminal_state_sha256 or head!=expected_terminal_chain_sha256:
        raise ValueError("terminal history anchor mismatch")
    return states,heads,used


def verify_constitutional_role_history(**history_inputs):
    """Review an offline signed history; external genesis and terminal pins mandatory."""
    try:
        states,heads,used=_history(**history_inputs)
        current=states[len(states)]
        return _deny("role-history-verified-no-activation",
                     role_succession_history_valid=True, revision=current["revision"],
                     terminal_state_sha256=_pin(current), terminal_chain_sha256=heads[len(states)],
                     transition_nonce_count=len(used), revoked_ids=current["revoked"],
                     active_role_counts={role:len(_active(current,role)["keys"]) for role in roles.ROLES})
    except evidence.ERRORS:
        return _deny("invalid-constitutional-role-history")


def _review_claim(state, historical_head, terminal_head, writer, evidence_sha256, nonce):
    return {"schema_version":"6.3.0","registry_id":state["registry_id"],
            "historical_revision":state["revision"],"historical_state_sha256":_pin(state),
            "historical_chain_sha256":historical_head,"reviewed_terminal_chain_sha256":terminal_head,
            "writer_id":writer,"evidence_sha256":evidence_sha256,"review_nonce_sha256":nonce}


def verify_historical_authority_review(history_inputs, historical_revision, writer_id,
        expected_evidence_sha256, nonce, writer_signature, auditor_signatures):
    """Verify signatures against a historical state, not trusted signing time or admission."""
    try:
        states,heads,used=_history(**copy.deepcopy(history_inputs))
        if (type(historical_revision) is not int or historical_revision not in states
                or not remote._hex(expected_evidence_sha256) or not remote._hex(nonce)
                or nonce in used or type(writer_id) is not str
                or type(writer_signature) is not str or not registry.HEX128.fullmatch(writer_signature)):
            raise ValueError("invalid historical review binding")
        historical=states[historical_revision]
        active=_active(historical,"writer")["keys"]
        if writer_id not in active:
            raise ValueError("writer not active in claimed revision")
        raw=registry._canonical(_review_claim(historical,heads[historical_revision],
            heads[len(states)],writer_id,expected_evidence_sha256,nonce))
        remote.Ed25519PublicKey.from_public_bytes(bytes.fromhex(active[writer_id])).verify(
            bytes.fromhex(writer_signature), REVIEW_DOMAIN+raw)
        # Bind auditor quorum to the specific writer signature as well.
        audited=registry._canonical({"review":_review_claim(historical,heads[historical_revision],
            heads[len(states)],writer_id,expected_evidence_sha256,nonce),"writer_signature":writer_signature})
        evidence._quorum(_active(historical,"auditor"),copy.deepcopy(auditor_signatures),
                         REVIEW_DOMAIN,audited)
        return _deny("historical-signatures-verified-no-current-authority-or-trusted-time",
                     role_succession_history_valid=True,historical_authority_review_valid=True,
                     historical_revision=historical_revision,
                     writer_currently_in_active_roster=writer_id in _active(states[len(states)],"writer")["keys"],
                     historical_signing_time_proven=False)
    except evidence.ERRORS:
        return _deny("invalid-historical-authority-review")
