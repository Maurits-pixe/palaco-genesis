#!/usr/bin/env python3
"""v10.7 one-step offline recovery/reviewer handoff from a pinned v10.6 history."""
import copy
import importlib.util
from pathlib import Path

_spec=importlib.util.spec_from_file_location("succession_v106",
    Path(__file__).with_name("constitutional_custodian_succession.py"))
succession=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(succession)
vault=succession.vault
ERRORS=vault.ERRORS
hex64=vault.hex64
POLICY_DOMAIN=b"PALACO-EMERGENCY-POLICY-V10.7\0"
CLAIM_DOMAIN=b"PALACO-EMERGENCY-HANDOFF-V10.7\0"
SEAL_DOMAIN=b"PALACO-EMERGENCY-HANDOFF-SEAL-V10.7\0"
HISTORY_FIELDS={"views","transitions","initial","initial_pin","reviewers","reviewer_pin",
                "nonce","expected_count","expected_head","plan_pin","expected_transition_head",
                "signatures","expected_review_pin"}
MODES=("EMERGENCY_CUSTODY","REVIEWER_SUCCESSION")


def _deny(reason,**fields):
    return {"schema_version":"10.7.0","handoff_prepared":False,"handoff_valid":False,
            "both_copies_verified":False,"key_loss_proven":False,
            "prior_policy_publication_proven":False,"operational_revocation_enforced":False,
            "external_independence_proven":False,"global_freshness_proven":False,
            "authorization_granted":False,"release":"HOLD","reason":reason,**fields}


def policy_digest(initial_pin,recovery_pin):
    if not hex64(initial_pin) or not hex64(recovery_pin):
        raise ValueError("invalid policy roots")
    return vault._digest(POLICY_DOMAIN,{"schema_version":"10.7.0",
             "initial_custody_roster_sha256":initial_pin,"recovery_roster_sha256":recovery_pin,
             "emergency_requires":"RECOVERY_AND_CURRENT_REVIEWERS_AND_NEW_CUSTODIANS",
             "reviewer_successor_requires":"CURRENT_CUSTODIANS_AND_OLD_AND_NEW_REVIEWERS",
             "authorization_granted":False,"release":"HOLD"})


def _proposal(prior,next_view,mode,new_roster,recovery,recovery_pin,policy_pin,nonce,incident_pin):
    if type(prior) is not dict or set(prior)!=HISTORY_FIELDS or mode not in MODES:
        raise ValueError("invalid historical handoff")
    vault._roster(recovery,recovery_pin)
    if not hex64(policy_pin) or policy_digest(prior["initial_pin"],recovery_pin)!=policy_pin:
        raise ValueError("independent recovery policy mismatch")
    # Verify the original final review against its separately supplied anchor.
    if succession.audit_succession(**prior).get("succession_valid") is not True:
        raise ValueError("prior history denied")
    p,rows,current,retired,used=succession._walk(
        prior["views"],prior["transitions"],prior["initial"],prior["initial_pin"],
        prior["reviewers"],prior["reviewer_pin"],prior["nonce"],
        prior["expected_count"],prior["expected_head"])
    reviewers=prior["reviewers"]
    cr,rr,er,nr=map(succession._roles,(current,reviewers,recovery,new_roster))
    old_roles=succession._union(succession._union(cr,rr),retired)
    if succession._overlap(er,old_roles) or succession._overlap(nr,succession._union(old_roles,er)):
        raise ValueError("historical, recovery or successor role collision")
    if (type(next_view) is not dict or set(next_view)!=succession.history.FIELDS
            or any(not hex64(next_view[k]) for k in ("seal","manifest_pin","root_pin","nonce"))
            or any(type(next_view[k]) is not str or not next_view[k] for k in ("primary","replica"))
            or next_view["seal"] in {vault.GENESIS,*[v["seal"] for v in prior["views"]]}
            or not hex64(nonce) or nonce in used
            or next_view["nonce"] in used|{nonce} or not hex64(incident_pin)):
        raise ValueError("invalid next generation, incident digest or challenge")
    if mode=="EMERGENCY_CUSTODY":
        custodians,successor_reviewers=new_roster,reviewers
        retired=succession._union(retired,cr)
        retired_reviewers=succession._empty_roles()
        groups={"recovery":recovery,"current_reviewers":reviewers,"new_custodians":new_roster}
    else:
        custodians,successor_reviewers=current,new_roster
        retired_reviewers=rr
        groups={"current_custodians":current,"old_reviewers":reviewers,"new_reviewers":new_roster}
    generation=prior["expected_count"]+1
    row={"generation":generation,"previous_vault_sha256":prior["expected_head"],
         "vault_sha256":next_view["seal"],"manifest_sha256":next_view["manifest_pin"],
         "root_sha256":next_view["root_pin"],"challenge_sha256":next_view["nonce"],
         "custody_roster_sha256":succession._pin(custodians)}
    # Single audit scope rejects cross-generation aliases and validates every copy.
    succession._audit(prior["views"]+[next_view],rows+[(row,custodians)])
    claim={"schema_version":"10.7.0","mode":mode,"policy_sha256":policy_pin,
           "prior_plan_sha256":prior["plan_pin"],"prior_review_sha256":prior["expected_review_pin"],
           "prior_transition_sha256":prior["expected_transition_head"],
           "previous_vault_sha256":prior["expected_head"],"next_vault":row,
           "old_custody_roster_sha256":succession._pin(current),
           "old_review_roster_sha256":prior["reviewer_pin"],"recovery_roster_sha256":recovery_pin,
           "next_custody_roster_sha256":succession._pin(custodians),
           "next_review_roster_sha256":succession._pin(successor_reviewers),
           "retired_custody":succession._retired(retired),
           "retired_reviewers":succession._retired(retired_reviewers),
           "incident_evidence_sha256":incident_pin,"challenge_sha256":nonce,
           "authorization_granted":False,"release":"HOLD"}
    return claim,groups


def prepare_handoff(prior,next_view,mode,new_roster,recovery,recovery_pin,policy_pin,nonce,incident_pin):
    try:
        c,groups=_proposal(*copy.deepcopy((prior,next_view,mode,new_roster,recovery,recovery_pin,
                                          policy_pin,nonce,incident_pin)))
        return _deny("handoff prepared hold",handoff_prepared=True,both_copies_verified=True,
                     claim=c,required_signature_groups=sorted(groups))
    except ERRORS:
        return _deny("handoff preparation denied")


def audit_handoff(prior,next_view,mode,new_roster,recovery,recovery_pin,policy_pin,nonce,incident_pin,
                  signatures,expected_handoff_pin):
    try:
        c,groups=_proposal(*copy.deepcopy((prior,next_view,mode,new_roster,recovery,recovery_pin,
                                          policy_pin,nonce,incident_pin)))
        signatures=copy.deepcopy(signatures)
        if type(signatures) is not dict or set(signatures)!=set(groups):
            raise ValueError("missing or unexpected signature group")
        for group,roster in groups.items():
            succession._signatures(roster,signatures[group],CLAIM_DOMAIN,c)
        seal=vault._digest(SEAL_DOMAIN,{"claim":c,"signatures":signatures})
        if not hex64(expected_handoff_pin) or seal!=expected_handoff_pin:
            raise ValueError("independent handoff seal mismatch")
        return _deny("one-step historical handoff verified hold",handoff_valid=True,both_copies_verified=True,
                     handoff_sha256=seal,generation=c["next_vault"]["generation"],
                     terminal_vault_sha256=c["next_vault"]["vault_sha256"],
                     next_custody_roster_sha256=c["next_custody_roster_sha256"],
                     next_review_roster_sha256=c["next_review_roster_sha256"],
                     retired_custody=c["retired_custody"],retired_reviewers=c["retired_reviewers"])
    except ERRORS:
        return _deny("handoff audit denied")
