"""v18.1 authenticated ephemeral device exchange for v18.0 transfers.

Both Ed25519 device keys must be independently trusted. X25519 ephemeral
keys, role-separated confirmation and signed header binding. No pairing,
device enrollment, durable replay cache or authority activation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, public_id, serialize, strictly_parse
from witness_handoff_lineage_v79 import digest
import witness_publication_archive_receipt_attestation_segmented_transfer_v180 as transfer

bundle = transfer.bundle
DOMAIN = "PALACO-BT-CI-AUTHENTICATED-DEVICE-EXCHANGE-V1"
OFFER = DOMAIN + "-OFFER"
ANSWER = DOMAIN + "-ANSWER"
FINISH = DOMAIN + "-FINISH"
BINDING = DOMAIN + "-HEADER"
COMMON = {"version","intent","sender","receiver","decision","authorization"}
OFFER_FIELDS = COMMON | {"challenge","ephemeral","signatures"}
ANSWER_FIELDS = COMMON | {"offer_digest","challenge","ephemeral","confirmation","signatures"}
FINISH_FIELDS = COMMON | {"offer_digest","answer_digest","transcript","confirmation","signatures"}
BINDING_FIELDS = COMMON | {"transcript","header_digest","signatures"}
CONTEXT_FIELDS = {"session","args","sender","receiver","header","header_pin","binding"}


@dataclass(frozen=True)
class Session:
    intent: str
    transcript: str
    sender: str
    receiver: str
    role: str
    secret: bytes = field(repr=False)


def _identity(key):
    if not isinstance(key, Ed25519PublicKey):
        raise EvidenceRejected("independently trusted Ed25519 device required")
    return public_id(key)


def _private(key):
    if not isinstance(key, Ed25519PrivateKey):
        raise EvidenceRejected("device signing key required")
    return key.public_key()


def _intent(args, sender, receiver):
    transfer._args(args)
    a, b = _identity(sender), _identity(receiver)
    trust = args["trust"]
    source = trust["source"]
    roles = (args["reviewers"],args["witnesses"],args["exporters"],args["recipients"],
             trust["auditors"],trust["custodians"],source["registry"]["governors"],
             source["witnesses"],source["publishers"])
    reserved = set().union(*(set(role) for role in roles))
    if a == b or a in reserved or b in reserved:
        raise EvidenceRejected("device identities must be distinct from evidence roles")
    return digest(serialize({"version": DOMAIN, "sender":a,"receiver":b,
        "bundle_digest":args["bundle_pin"],"head":args["head"],"count":args["count"],
        "nonce":args["nonce"],"registry_id":source["registry"]["registry_id"],
        "base_pin":source["base_pin"],"root_pin":source["root_pin"],
        "publication_id":source["publication_id"],"role_ids":[sorted(role) for role in roles],
        "decision":"HOLD","authorization":"DENY"}))


def _common(version, intent, sender, receiver):
    return {"version":version,"intent":intent,"sender":_identity(sender),
            "receiver":_identity(receiver),"decision":"HOLD","authorization":"DENY"}


def _ephemeral(key):
    if not isinstance(key, X25519PrivateKey):
        raise EvidenceRejected("ephemeral X25519 private key required")
    return key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()


def _read(raw, fields, key):
    if type(raw) is not bytes or not 0 < len(raw) <= 8192:
        raise EvidenceRejected("invalid device exchange message")
    doc = strictly_parse(raw, fields)
    bundle._verify_signature(raw,doc,{_identity(key):key})
    return doc


def _equal(doc, body):
    if serialize({k:v for k,v in doc.items() if k != "signatures"}) != serialize(body):
        raise EvidenceRejected("device exchange context mismatch")


def _offer(raw, intent, sender, receiver):
    doc = _read(raw,OFFER_FIELDS,sender)
    check_hex(doc["challenge"])
    check_hex(doc["ephemeral"])
    _equal(doc,{**_common(OFFER,intent,sender,receiver),
                "challenge":doc["challenge"],"ephemeral":doc["ephemeral"]})
    return doc


def _answer_body(intent,sender,receiver,offer,challenge,ephemeral):
    check_hex(challenge)
    check_hex(ephemeral)
    return {**_common(ANSWER,intent,sender,receiver),"offer_digest":digest(offer),
            "challenge":challenge,"ephemeral":ephemeral}


def _derive(private, peer_hex, offer, answer_body):
    check_hex(peer_hex)
    if not isinstance(private, X25519PrivateKey):
        raise EvidenceRejected("ephemeral key unavailable")
    try:
        shared = private.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(peer_hex)))
    except ValueError as exc:
        raise EvidenceRejected("invalid X25519 peer key") from exc
    transcript = digest(serialize({"domain":DOMAIN,"offer_digest":digest(offer),
                                   "answer":answer_body}))
    keys = HKDF(algorithm=hashes.SHA256(),length=96,salt=bytes.fromhex(transcript),
                info=DOMAIN.encode("ascii")).derive(shared)
    return transcript,keys[:32],keys[32:64],keys[64:96]


def _tag(key, role, transcript):
    return hmac.new(key,DOMAIN.encode("ascii")+b"\x00"+role+bytes.fromhex(transcript),
                    hashlib.sha256).hexdigest()


def _confirm(actual, expected):
    check_hex(actual)
    if not hmac.compare_digest(actual,expected):
        raise EvidenceRejected("device key confirmation failed")


def offer(args, sender_key, receiver):
    sender = _private(sender_key)
    intent = _intent(args,sender,receiver)
    ephemeral = X25519PrivateKey.generate()
    body = {**_common(OFFER,intent,sender,receiver),
            "challenge":secrets.token_hex(32),"ephemeral":_ephemeral(ephemeral)}
    return bundle._signed(body,(sender_key,)),ephemeral


def answer(args, offer_raw, sender, receiver_key):
    receiver = _private(receiver_key)
    intent = _intent(args,sender,receiver)
    offered = _offer(offer_raw,intent,sender,receiver)
    ephemeral = X25519PrivateKey.generate()
    body = _answer_body(intent,sender,receiver,offer_raw,secrets.token_hex(32),_ephemeral(ephemeral))
    transcript,_,response_key,_ = _derive(ephemeral,offered["ephemeral"],offer_raw,body)
    signed = {**body,"confirmation":_tag(response_key,b"receiver",transcript)}
    return bundle._signed(signed,(receiver_key,)),ephemeral


def finish_sender(args, offer_raw, answer_raw, ephemeral, sender_key, receiver):
    sender = _private(sender_key)
    intent = _intent(args,sender,receiver)
    offered = _offer(offer_raw,intent,sender,receiver)
    if offered["ephemeral"] != _ephemeral(ephemeral):
        raise EvidenceRejected("sender ephemeral key mismatch")
    answered = _read(answer_raw,ANSWER_FIELDS,receiver)
    body = _answer_body(intent,sender,receiver,offer_raw,answered["challenge"],answered["ephemeral"])
    _equal(answered,{**body,"confirmation":answered["confirmation"]})
    transcript,secret,response_key,finish_key = _derive(ephemeral,answered["ephemeral"],offer_raw,body)
    _confirm(answered["confirmation"],_tag(response_key,b"receiver",transcript))
    final = {**_common(FINISH,intent,sender,receiver),"offer_digest":digest(offer_raw),
             "answer_digest":digest(answer_raw),"transcript":transcript,
             "confirmation":_tag(finish_key,b"sender",transcript)}
    return bundle._signed(final,(sender_key,)),Session(intent,transcript,_identity(sender),
                                                       _identity(receiver),"sender",secret)


def finish_receiver(args, offer_raw, answer_raw, finish_raw, ephemeral, sender, receiver_key):
    receiver = _private(receiver_key)
    intent = _intent(args,sender,receiver)
    offered = _offer(offer_raw,intent,sender,receiver)
    answered = _read(answer_raw,ANSWER_FIELDS,receiver)
    if answered["ephemeral"] != _ephemeral(ephemeral):
        raise EvidenceRejected("receiver ephemeral key mismatch")
    body = _answer_body(intent,sender,receiver,offer_raw,answered["challenge"],answered["ephemeral"])
    _equal(answered,{**body,"confirmation":answered["confirmation"]})
    transcript,secret,response_key,finish_key = _derive(ephemeral,offered["ephemeral"],offer_raw,body)
    _confirm(answered["confirmation"],_tag(response_key,b"receiver",transcript))
    final = _read(finish_raw,FINISH_FIELDS,sender)
    _equal(final,{**_common(FINISH,intent,sender,receiver),"offer_digest":digest(offer_raw),
                  "answer_digest":digest(answer_raw),"transcript":transcript,
                  "confirmation":final["confirmation"]})
    _confirm(final["confirmation"],_tag(finish_key,b"sender",transcript))
    return Session(intent,transcript,_identity(sender),_identity(receiver),"receiver",secret)


def _session(session,args,sender,receiver,role):
    if (type(session) is not Session or session.role != role
            or session.intent != _intent(args,sender,receiver)
            or session.sender != _identity(sender) or session.receiver != _identity(receiver)
            or type(session.secret) is not bytes or len(session.secret) != 32):
        raise EvidenceRejected("authenticated device session mismatch")
    check_hex(session.transcript)


def create_transfer(raw,args,export_keys,session,sender_key,receiver,segment_size=65536):
    sender = _private(sender_key)
    _session(session,args,sender,receiver,"sender")
    header,frames = transfer.create(raw,args,export_keys,session.secret,segment_size)
    body = {**_common(BINDING,session.intent,sender,receiver),
            "transcript":session.transcript,"header_digest":digest(header)}
    return header,frames,bundle._signed(body,(sender_key,))


def _receiver(context):
    if type(context) is not dict or set(context) != CONTEXT_FIELDS:
        raise EvidenceRejected("exact authenticated transfer context required")
    session,args = context["session"],context["args"]
    sender,receiver = context["sender"],context["receiver"]
    _session(session,args,sender,receiver,"receiver")
    header,pin = context["header"],context["header_pin"]
    transfer._header(header,pin,args)
    signed = _read(context["binding"],BINDING_FIELDS,sender)
    _equal(signed,{**_common(BINDING,session.intent,sender,receiver),
                   "transcript":session.transcript,"header_digest":pin})
    return dict(header=header,header_pin=pin,args=args,secret=session.secret)


def initialize(path,context):
    params = _receiver(context)
    del params["secret"]
    return transfer.initialize(path,**params)


def accept(path,context,index,ciphertext):
    return transfer.accept(path,**_receiver(context),index=index,ciphertext=ciphertext)


def progress(path,context):
    return transfer.progress(path,**_receiver(context))


def finalize(path,context,keys,receipt_nonce):
    return transfer.finalize(path,**_receiver(context),keys=keys,receipt_nonce=receipt_nonce)


def inspect_receipt(path,context,receipt_pin,receipt_nonce):
    return transfer.inspect_receipt(path,**_receiver(context),receipt_pin=receipt_pin,
                                    receipt_nonce=receipt_nonce)
