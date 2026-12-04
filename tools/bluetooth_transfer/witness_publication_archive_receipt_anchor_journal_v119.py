"""PALACO Bluetooth v11.9: append-only anchor readback evidence journal.

Deny-only reference. A separately pinned journal head and independently
provided per-attempt evidence pins/readback are REQUIRED. Replay checks every
v11.8 signature, digest, predecessor link and exact old/new anchor tuple.
A signed readback is not proof of durable external persistence, and this
module never writes to the external anchor store.
GO-13 HOLD/DENY. No merge or deployment.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from verify_scm_ci_incident import EvidenceRejected
from witness_continuity_v63 import check_hex, serialize, strictly_parse
from witness_handoff_lineage_v79 import ZERO, digest
from witness_publication_archive_receipt_anchor_cas_v118 import (
    INTENT_FIELDS, OBS_FIELDS, verify_observation,
)

VERSION = "PALACO-BT-CI-ANCHOR-READBACK-JOURNAL-V1"
FIELDS = {"version", "sequence", "previous_digest", "nonce", "review_digest",
          "intent_digest", "observation_digest", "old_head", "old_registry",
          "old_cycles", "new_head", "new_registry", "new_cycles",
          "decision", "authorization"}
SCHEMA = """
CREATE TABLE anchor_readback_attempts (
 sequence INTEGER PRIMARY KEY CHECK(sequence > 0),
 nonce TEXT NOT NULL UNIQUE,
 intent_digest TEXT NOT NULL UNIQUE,
 observation_digest TEXT NOT NULL UNIQUE,
 event_digest TEXT NOT NULL UNIQUE,
 payload BLOB NOT NULL
);
"""
MAX_ATTEMPTS = 10000
MAX_EVENT_BYTES = 8192


def initialize(path: Path) -> None:
    if path.exists() or path.is_symlink() or not path.parent.is_dir():
        raise EvidenceRejected("readback journal already exists or unsafe")
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path, isolation_level=None)) as con:
        con.execute("PRAGMA journal_mode=DELETE")
        con.execute("PRAGMA synchronous=FULL")
        con.executescript(SCHEMA)


def connect(path: Path) -> sqlite3.Connection:
    if path.is_symlink() or not path.is_file():
        raise EvidenceRejected("readback journal missing or unsafe")
    con = sqlite3.connect(path, isolation_level=None, timeout=5)
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    return con


def _proof(evidence: dict) -> tuple[dict, dict, dict]:
    """Trusted per-attempt evidence must originate outside the journal."""
    expected = {"review", "intent", "observation", "review_digest",
                "intent_digest", "observation_digest",
                "reviewers", "observer", "read_head", "read_registry",
                "read_cycles"}
    if type(evidence) is not dict or set(evidence) != expected:
        raise EvidenceRejected("independent evidence envelope incomplete")
    for field in ("review_digest", "intent_digest", "observation_digest",
                  "read_head", "read_registry"):
        check_hex(evidence[field])
    for name in ("review", "intent", "observation"):
        if type(evidence[name]) is not bytes:
            raise EvidenceRejected("nonbinary independent proof")
    if (digest(evidence["review"]) != evidence["review_digest"]
            or digest(evidence["intent"]) != evidence["intent_digest"]
            or digest(evidence["observation"]) != evidence["observation_digest"]):
        raise EvidenceRejected("independent evidence pin mismatch")
    intent = strictly_parse(evidence["intent"], INTENT_FIELDS)
    observation = strictly_parse(evidence["observation"], OBS_FIELDS)
    if serialize(intent) != evidence["intent"] or serialize(observation) != evidence["observation"]:
        raise EvidenceRejected("noncanonical independent recovery proof")
    if type(evidence["read_cycles"]) is not int:
        raise EvidenceRejected("independent cycle count must be integer")
    result = verify_observation(
        evidence["observation"], evidence["intent"], evidence["review"],
        evidence["review_digest"], evidence["reviewers"], evidence["intent_digest"],
        evidence["observation_digest"], intent["nonce"], evidence["observer"],
        evidence["read_head"], evidence["read_registry"], evidence["read_cycles"])
    return intent, observation, result


def _event(sequence: int, previous: str, intent: dict, observation: dict,
           proof: dict) -> dict:
    check_hex(previous)
    if type(sequence) is not int or not 1 <= sequence <= MAX_ATTEMPTS:
        raise EvidenceRejected("invalid readback attempt sequence")
    return {"version": VERSION, "sequence": sequence,
            "previous_digest": previous, "nonce": intent["nonce"],
            "review_digest": proof["review_digest"],
            "intent_digest": proof["intent_digest"],
            "observation_digest": proof["observation_digest"],
            "old_head": observation["old_head"],
            "old_registry": observation["old_registry"],
            "old_cycles": observation["old_cycles"],
            "new_head": observation["new_head"],
            "new_registry": observation["new_registry"],
            "new_cycles": observation["new_cycles"],
            "decision": "HOLD", "authorization": "DENY"}


def replay(con: sqlite3.Connection, independently_pinned_head: str,
           independent_attempts: list[dict],
           independently_pinned_start: tuple[str, str, int]) -> dict:
    check_hex(independently_pinned_head)
    if (type(independent_attempts) is not list
            or len(independent_attempts) > MAX_ATTEMPTS
            or type(independently_pinned_start) is not tuple
            or len(independently_pinned_start) != 3):
        raise EvidenceRejected("invalid independent attempt ledger inputs")
    start_head, start_registry, start_cycles = independently_pinned_start
    check_hex(start_head)
    check_hex(start_registry)
    if type(start_cycles) is not int or start_cycles < 0:
        raise EvidenceRejected("invalid start cycle count")
    rows = con.execute(
        "SELECT sequence,nonce,intent_digest,observation_digest,event_digest,payload "
        "FROM anchor_readback_attempts ORDER BY sequence").fetchall()
    if len(rows) != len(independent_attempts):
        raise EvidenceRejected("missing or unexpected independently recorded attempt")
    previous = ZERO
    current = independently_pinned_start
    used_nonces = set()
    for seq, (number, nonce, intent_hash, obs_hash, event_hash, raw) in enumerate(rows, 1):
        if (type(number) is not int or number != seq
                or type(raw) is not bytes or not raw or len(raw) > MAX_EVENT_BYTES
                or digest(raw) != event_hash):
            raise EvidenceRejected("gap or modified recovery event")
        proof = independent_attempts[seq - 1]
        intent, observation, _ = _proof(proof)
        event = strictly_parse(raw, FIELDS)
        if serialize(event) != raw or event != _event(seq, previous, intent, observation, proof):
            raise EvidenceRejected("recovery journal entry differs from signed independent evidence")
        if (event["nonce"] != nonce
                or event["intent_digest"] != intent_hash
                or event["observation_digest"] != obs_hash
                or nonce in used_nonces):
            raise EvidenceRejected("duplicate or misbound recovery evidence")
        if ((event["old_head"], event["old_registry"], event["old_cycles"]) != current
                or event["new_cycles"] != current[2] + 1):
            raise EvidenceRejected("conflicting, stale or skipped external-anchor transition")
        current = (event["new_head"], event["new_registry"], event["new_cycles"])
        used_nonces.add(nonce)
        previous = event_hash
    if previous != independently_pinned_head:
        raise EvidenceRejected("independent readback journal high-water mismatch")
    return {"attempts": len(rows), "latest_digest": previous,
            "last_external_tuple": current, "decision": "HOLD",
            "authorization": "DENY"}


def inspect(path: Path, independently_pinned_head: str,
            independent_attempts: list[dict],
            independently_pinned_start: tuple[str, str, int]) -> dict:
    with closing(connect(path)) as con:
        con.execute("BEGIN")
        result = replay(con, independently_pinned_head, independent_attempts,
                        independently_pinned_start)
        con.execute("COMMIT")
        return result


def append(path: Path, independently_pinned_prior_head: str,
           independent_prior_attempts: list[dict], new_evidence: dict,
           independently_pinned_start: tuple[str, str, int]) -> dict:
    check_hex(independently_pinned_prior_head)
    intent, observation, _ = _proof(new_evidence)
    with closing(connect(path)) as con:
        try:
            con.execute("BEGIN IMMEDIATE")
            prior = replay(con, independently_pinned_prior_head,
                           independent_prior_attempts, independently_pinned_start)
            count = prior["attempts"]
            if count >= MAX_ATTEMPTS:
                raise EvidenceRejected("recovery journal capacity exceeded")
            current = prior["last_external_tuple"]
            if ((observation["old_head"], observation["old_registry"],
                 observation["old_cycles"]) != current
                    or observation["new_cycles"] != current[2] + 1):
                raise EvidenceRejected("concurrent recovery or stale external anchor")
            event = _event(count + 1, prior["latest_digest"], intent,
                           observation, new_evidence)
            raw = serialize(event)
            if len(raw) > MAX_EVENT_BYTES:
                raise EvidenceRejected("recovery journal event exceeds size limit")
            head = digest(raw)
            con.execute("INSERT INTO anchor_readback_attempts VALUES (?,?,?,?,?,?)",
                        (count + 1, event["nonce"], event["intent_digest"],
                         event["observation_digest"], head, raw))
            con.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise EvidenceRejected("duplicate or conflicting recovery attempt") from exc
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
    return {"attempts": count + 1, "latest_digest": head,
            "status": "LOCAL_REFERENCE_JOURNAL_REQUIRES_INDEPENDENT_PIN",
            "decision": "HOLD", "authorization": "DENY"}
