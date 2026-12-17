"""PALACO Bluetooth v13.2 — portable independently rooted governance timeline.

A deterministic signed ZIP embeds a v13.1 history bundle, the initial public
governance roster, and a chain of double-signed, epoch-effective key changes.
Old proof keys remain verifiable for their original epoch; revocation blocks
future use and never rewrites older history. Genesis trust, all high-water
pins and the inner v13.1 verification inputs MUST come from independently
trusted sources outside this bundle. No trust activation. GO-13 HOLD/DENY.
"""
from __future__ import annotations

import base64
import binascii
from io import BytesIO
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_historic_snapshots_v131 import (
    verify_bundle as verify_inner, ZIP_TIMESTAMP,
)

VERSION = "PALACO-BT-CI-PORTABLE-GOVERNANCE-EPOCHS-V1"
TRANSITION_VERSION = "PALACO-BT-CI-GOVERNANCE-KEY-TRANSITION-V1"
BODY_FIELDS = {"version", "sequence", "previous_digest", "effective_sequence",
               "new_keys", "revoked", "old_signer", "new_signer",
               "decision", "authorization"}
TRANSITION_FIELDS = BODY_FIELDS | {"old_signature", "new_signature"}
HEADER_FIELDS = {"version", "nonce", "v131_digest", "genesis_digest",
                 "transition_head", "transition_count", "custodian_ids",
                 "decision", "authorization", "signatures"}
MAX_TRANSITIONS = 64
MAX_BUNDLE = 64 * 1024 * 1024
MAX_ENTRY = 16 * 1024 * 1024
MAX_HEADER = 131072


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(value: object, size: int) -> bytes:
    try:
        if type(value) is not str:
            raise ValueError("not a string")
        result = base64.b64decode(value, validate=True)
        if len(result) != size or _b64(result) != value:
            raise ValueError("noncanonical or invalid size")
        return result
    except (ValueError, TypeError, binascii.Error) as exc:
        raise EvidenceRejected("invalid canonical Ed25519 material") from exc


def _roster(roster: dict[str, Ed25519PublicKey]) -> dict[str, str]:
    if (type(roster) is not dict or not 2 <= len(roster) <= 64
            or any(type(i) is not str
                   or not isinstance(k, Ed25519PublicKey)
                   or public_id(k) != i for i, k in roster.items())):
        raise EvidenceRejected("invalid independently trusted governance roster")
    return {i: _b64(key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw))
        for i, key in sorted(roster.items())}


def _parse_roster(raw: bytes) -> dict[str, Ed25519PublicKey]:
    doc = strictly_parse(raw, {"version", "keys", "decision", "authorization"})
    if (serialize(doc) != raw or doc["version"] != VERSION
            or doc["decision"] != "HOLD" or doc["authorization"] != "DENY"
            or type(doc["keys"]) is not dict):
        raise EvidenceRejected("untrusted governance genesis encoding")
    roster = {}
    for identity, b64 in doc["keys"].items():
        if type(identity) is not str:
            raise EvidenceRejected("invalid governance identity")
        key = Ed25519PublicKey.from_public_bytes(_unb64(b64, 32))
        if public_id(key) != identity:
            raise EvidenceRejected("governance key identity substitution")
        roster[identity] = key
    _roster(roster)
    return roster


def genesis_bytes(keys: dict[str, Ed25519PublicKey]) -> bytes:
    return serialize({"version": VERSION, "keys": _roster(keys),
                      "decision": "HOLD", "authorization": "DENY"})


def _transition_body(sequence: int, previous: str, effective: int,
                     added: dict[str, Ed25519PublicKey], revoked: list[str],
                     old_id: str, new_id: str) -> dict:
    check_hex(previous)
    if (type(sequence) is not int or not 1 <= sequence <= MAX_TRANSITIONS
            or type(effective) is not int or not 2 <= effective <= 10000
            or type(revoked) is not list
            or any(type(i) is not str for i in revoked)
            or revoked != sorted(set(revoked))
            or type(old_id) is not str or type(new_id) is not str
            or old_id == new_id):
        raise EvidenceRejected("invalid governance transition boundaries")
    return {"version": TRANSITION_VERSION, "sequence": sequence,
            "previous_digest": previous, "effective_sequence": effective,
            "new_keys": _roster(added) if len(added) >= 2 else _added(added),
            "revoked": revoked, "old_signer": old_id, "new_signer": new_id,
            "decision": "HOLD", "authorization": "DENY"}


def _added(keys: dict[str, Ed25519PublicKey]) -> dict[str, str]:
    if type(keys) is not dict or len(keys) > 64:
        raise EvidenceRejected("invalid added key map")
    result = {}
    for identity, key in keys.items():
        if (type(identity) is not str or not isinstance(key, Ed25519PublicKey)
                or public_id(key) != identity):
            raise EvidenceRejected("invalid new governance key")
        result[identity] = _b64(key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw))
    return dict(sorted(result.items()))


def _apply(doc: dict, active: dict[str, Ed25519PublicKey],
           historically_revoked: set[str]) -> dict[str, Ed25519PublicKey]:
    if type(doc["new_keys"]) is not dict or type(doc["revoked"]) is not list:
        raise EvidenceRejected("invalid governance transition types")
    if doc["revoked"] != sorted(set(doc["revoked"])):
        raise EvidenceRejected("repeated or disordered revocations")
    added = {}
    for identity, encoded in doc["new_keys"].items():
        if type(identity) is not str:
            raise EvidenceRejected("invalid successor identity")
        key = Ed25519PublicKey.from_public_bytes(_unb64(encoded, 32))
        if (public_id(key) != identity or identity in active
                or identity in historically_revoked):
            raise EvidenceRejected("reused, revived or substituted governance key")
        added[identity] = key
    if (any(identity not in active for identity in doc["revoked"])
            or not added and not doc["revoked"]):
        raise EvidenceRejected("unapproved or vacuous governance transition")
    updated = {identity: key for identity, key in active.items()
               if identity not in doc["revoked"]}
    updated.update(added)
    _roster(updated)
    return updated


def sign_transition(sequence: int, previous_digest: str, effective_sequence: int,
                    old_active: dict[str, Ed25519PublicKey],
                    revoked_so_far: set[str],
                    added: dict[str, Ed25519PublicKey], revoked: list[str],
                    old_signer: Ed25519PrivateKey,
                    new_signer: Ed25519PrivateKey) -> bytes:
    old_id = public_id(old_signer.public_key())
    new_id = public_id(new_signer.public_key())
    body = _transition_body(sequence, previous_digest, effective_sequence,
                            added, revoked, old_id, new_id)
    updated = _apply(body, old_active, revoked_so_far)
    if old_id not in old_active or new_id not in updated:
        raise EvidenceRejected("governance change lacks prior/new authority")
    return serialize({**body,
                      "old_signature": _b64(old_signer.sign(serialize(body))),
                      "new_signature": _b64(new_signer.sign(serialize(body)))})


def verify_timeline(transitions: list[bytes],
                    independent_genesis: dict[str, Ed25519PublicKey],
                    independent_genesis_digest: str,
                    independent_transition_head: str,
                    independent_transition_count: int,
                    sequence: int) -> dict:
    check_hex(independent_genesis_digest)
    check_hex(independent_transition_head)
    if (type(transitions) is not list or len(transitions) > MAX_TRANSITIONS
            or type(independent_transition_count) is not int
            or len(transitions) != independent_transition_count
            or type(sequence) is not int or not 1 <= sequence <= 10000):
        raise EvidenceRejected("governance history count invalid")
    if digest(genesis_bytes(independent_genesis)) != independent_genesis_digest:
        raise EvidenceRejected("untrusted governance genesis root")
    active = dict(independent_genesis)
    revoked = set()
    previous = ZERO
    last_effective = 1
    selected = dict(active)
    for index, raw in enumerate(transitions, 1):
        if type(raw) is not bytes or not raw or len(raw) > MAX_HEADER:
            raise EvidenceRejected("invalid historical governance transition")
        doc = strictly_parse(raw, TRANSITION_FIELDS)
        if serialize(doc) != raw:
            raise EvidenceRejected("noncanonical historical governance record")
        if (doc["version"] != TRANSITION_VERSION
                or doc["sequence"] != index or doc["previous_digest"] != previous
                or doc["decision"] != "HOLD" or doc["authorization"] != "DENY"
                or type(doc["effective_sequence"]) is not int
                or doc["effective_sequence"] <= last_effective):
            raise EvidenceRejected("governance epoch rollback, fork or reordering")
        new_roster = _apply(doc, active, revoked)
        old_id, new_id = doc["old_signer"], doc["new_signer"]
        if (type(old_id) is not str or type(new_id) is not str
                or old_id == new_id or old_id not in active or new_id not in new_roster):
            raise EvidenceRejected("governance signers lack relevant authority")
        body = {key: doc[key] for key in BODY_FIELDS}
        for key, encoded in ((active[old_id], doc["old_signature"]),
                             (new_roster[new_id], doc["new_signature"])):
            try:
                key.verify(_unb64(encoded, 64), serialize(body))
            except InvalidSignature as exc:
                raise EvidenceRejected("forged governance epoch approval") from exc
        if sequence >= doc["effective_sequence"]:
            selected = dict(new_roster)
        revoked.update(doc["revoked"])
        active = new_roster
        last_effective = doc["effective_sequence"]
        previous = digest(raw)
    if previous != independent_transition_head:
        raise EvidenceRejected("independent governance high-water pin mismatch")
    return {"status": "VERIFIED_PINNED_GOVERNANCE_HISTORY",
            "epoch_effective": sequence,
            "active_keys": selected,
            "latest_head": previous,
            "transitions": len(transitions),
            "decision": "HOLD", "authorization": "DENY"}


def _zip(members: dict[str, bytes]) -> bytes:
    output = BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED,
                         allowZip64=False) as archive:
        for name in sorted(members):
            entry = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_STORED
            entry.create_system = 3
            entry.external_attr = (0o100600 << 16)
            archive.writestr(entry, members[name])
    result = output.getvalue()
    if len(result) > MAX_BUNDLE:
        raise EvidenceRejected("governance transport exceeds size cap")
    return result


def create_bundle(v131: bytes, trusted_genesis: dict[str, Ed25519PublicKey],
                  transitions: list[bytes], nonce: str,
                  custodians: tuple[Ed25519PrivateKey, Ed25519PrivateKey]) -> bytes:
    if (type(v131) is not bytes or not v131 or len(v131) > MAX_ENTRY
            or type(transitions) is not list or len(transitions) > MAX_TRANSITIONS
            or type(custodians) is not tuple or len(custodians) != 2):
        raise EvidenceRejected("invalid historical governance transport parameters")
    roster = {public_id(k.public_key()): k.public_key() for k in custodians}
    if len(roster) != 2:
        raise EvidenceRejected("duplicated governance transport custodians")
    root = genesis_bytes(trusted_genesis)
    # Construction can calculate proposed commits, never independently trust them.
    last = digest(transitions[-1]) if transitions else ZERO
    verify_timeline(transitions, trusted_genesis, digest(root), last,
                    len(transitions), 10000)
    check_hex(nonce)
    body = {"version": VERSION, "nonce": nonce, "v131_digest": digest(v131),
            "genesis_digest": digest(root), "transition_head": last,
            "transition_count": len(transitions), "custodian_ids": sorted(roster),
            "decision": "HOLD", "authorization": "DENY"}
    header = serialize({**body, "signatures": {
        public_id(k.public_key()): _b64(k.sign(serialize(body))) for k in custodians}})
    if len(header) > MAX_HEADER:
        raise EvidenceRejected("governance header oversized")
    members = {"bundle-v131.zip": v131, "genesis-v132.json": root,
               "bundle-v132.json": header}
    for i, record in enumerate(transitions, 1):
        members[f"governance/{i:06d}.json"] = record
    return _zip(members)


def verify_bundle(raw: bytes, independently_pinned_v132_digest: str,
                  independently_pinned_v131_digest: str,
                  independently_trusted_genesis: dict[str, Ed25519PublicKey],
                  independently_pinned_genesis_digest: str,
                  independently_pinned_transition_head: str,
                  independently_pinned_transition_count: int,
                  independently_trusted_custodians: dict[str, Ed25519PublicKey],
                  nonce: str, inner_v131_verification_args: dict,
                  checkpoint_sequence: int) -> dict:
    for value in (independently_pinned_v132_digest,
                  independently_pinned_v131_digest,
                  independently_pinned_genesis_digest,
                  independently_pinned_transition_head):
        check_hex(value)
    if type(raw) is not bytes or len(raw) > MAX_BUNDLE or digest(raw) != independently_pinned_v132_digest:
        raise EvidenceRejected("outer governance ZIP unpinned")
    try:
        with zipfile.ZipFile(BytesIO(raw), "r") as zipfileobj:
            infos = zipfileobj.infolist()
            if (not 3 <= len(infos) <= MAX_TRANSITIONS + 3
                    or len({i.filename for i in infos}) != len(infos)):
                raise EvidenceRejected("duplicate or missing governance ZIP members")
            files = {}
            for info in infos:
                if (info.is_dir() or info.flag_bits & 1 or info.compress_type != zipfile.ZIP_STORED
                        or info.file_size != info.compress_size or info.file_size > MAX_ENTRY):
                    raise EvidenceRejected("unsafe governance ZIP member")
                files[info.filename] = zipfileobj.read(info)
    except (OSError, ValueError, RuntimeError, EOFError, zipfile.BadZipFile) as exc:
        raise EvidenceRejected("corrupt governance transport") from exc
    if (type(independently_pinned_transition_count) is not int
            or not 0 <= independently_pinned_transition_count <= MAX_TRANSITIONS):
        raise EvidenceRejected("invalid independent governance transition count")
    names = {"bundle-v131.zip", "genesis-v132.json", "bundle-v132.json"}
    names.update(f"governance/{i:06d}.json" for i in range(1, independently_pinned_transition_count+1))
    if set(files) != names:
        raise EvidenceRejected("missing or unexpected historical governance record")
    inner, root = files["bundle-v131.zip"], files["genesis-v132.json"]
    if digest(inner) != independently_pinned_v131_digest or digest(root) != independently_pinned_genesis_digest:
        raise EvidenceRejected("governance source root or prior bundle pin mismatch")
    if root != genesis_bytes(independently_trusted_genesis):
        raise EvidenceRejected("embedded governance genesis differs from independent trust root")
    transitions = [files[f"governance/{i:06d}.json"] for i in range(1, independently_pinned_transition_count+1)]
    checked = verify_timeline(
        transitions, independently_trusted_genesis, independently_pinned_genesis_digest,
        independently_pinned_transition_head, independently_pinned_transition_count,
        checkpoint_sequence)
    header = files["bundle-v132.json"]
    if len(header) > MAX_HEADER:
        raise EvidenceRejected("governance signed transport header oversized")
    doc = strictly_parse(header, HEADER_FIELDS)
    if serialize(doc) != header:
        raise EvidenceRejected("noncanonical governance transport header")
    if (type(independently_trusted_custodians) is not dict
            or len(independently_trusted_custodians) != 2
            or any(public_id(k) != identity for identity, k
                   in independently_trusted_custodians.items())):
        raise EvidenceRejected("two trusted governance custodians required")
    body = {"version": VERSION, "nonce": nonce, "v131_digest": digest(inner),
            "genesis_digest": digest(root),
            "transition_head": independently_pinned_transition_head,
            "transition_count": independently_pinned_transition_count,
            "custodian_ids": sorted(independently_trusted_custodians),
            "decision": "HOLD", "authorization": "DENY"}
    check_hex(nonce)
    if {key: val for key, val in doc.items() if key != "signatures"} != body:
        raise EvidenceRejected("governance transport approval binds different source")
    sigs = doc["signatures"]
    if type(sigs) is not dict or set(sigs) != set(independently_trusted_custodians):
        raise EvidenceRejected("signed governance transport custody missing")
    for identity, key in independently_trusted_custodians.items():
        try:
            key.verify(_unb64(sigs[identity], 64), serialize(body))
        except InvalidSignature as exc:
            raise EvidenceRejected("invalid governance custody signature") from exc
    if (type(inner_v131_verification_args) is not dict
            or "independently_pinned_v131_digest" in inner_v131_verification_args
            or "raw" in inner_v131_verification_args):
        raise EvidenceRejected("unsafe nested verifier argument override")
    previous = verify_inner(
        inner, independently_pinned_v131_digest=independently_pinned_v131_digest,
        **inner_v131_verification_args)
    return {"status": "VERIFIED_PINNED_PORTABLE_GOVERNANCE_TIMELINE",
            "v132_digest": independently_pinned_v132_digest,
            "v131_digest": independently_pinned_v131_digest,
            "governance_head": checked["latest_head"],
            "active_keys_at_sequence": sorted(checked["active_keys"]),
            "transitions": checked["transitions"],
            "history_count": previous["count"],
            "decision": "HOLD", "authorization": "DENY"}
