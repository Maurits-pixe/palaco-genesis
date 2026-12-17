#!/usr/bin/env python3
"""PALACO v5.5 — read stored snapshot bytes and replay candidate ancestry.

Local trusted mounts only; no external storage provisioning or authority.
"""
import copy
import hashlib
import importlib.util
import os
import sqlite3
import stat
from pathlib import Path
from contextlib import ExitStack

_spec = importlib.util.spec_from_file_location(
    "palaco_replica_v54",
    Path(__file__).with_name("rfc3161_incident_replica_recovery_continuity.py"))
replica = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(replica)
history = replica.incident.custody.checkpoint.history
MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
ORIGIN_FIELDS = ("initial_previous_publication_sha256",
                 "genesis_witness_roster_sha256", "genesis_policy_sha256")


def _deny(reason):
    return {**replica._deny(reason), "stored_replica_content_valid": False,
            "recovery_candidate_ancestry_valid": False,
            "remote_storage_proven": False}


def verify_stored_incident_replicas(replica_inputs, replica_paths):
    """Read distinct regular files from caller-controlled trusted directories.

    Paths and directory ancestry must be independently authorized. O_NOFOLLOW
    protects the final component only. No fallback on unsupported platforms.
    Identical content is checked against the externally pinned v5.4 digest;
    device/inode separation does not prove separate hosts or administrators.
    """
    try:
        if type(replica_inputs) is not dict or type(replica_paths) is not dict:
            return _deny("invalid-replica-retrieval-inputs")
        args = copy.deepcopy(replica_inputs)
        paths = dict(replica_paths)
        checked = replica.verify_independent_incident_replica_receipts(**args)
        if not checked["independent_incident_replication_valid"]:
            return _deny("unverified-replica-receipts")
        if set(paths) != set(args["replica_receipts"]):
            return _deny("missing-or-unexpected-replica-path")
        if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_NONBLOCK"):
            return _deny("unsupported-safe-file-open")
        identities = set()
        with ExitStack() as stack:
            for rid in sorted(paths):
                path = paths[rid]
                if type(path) is not str or not os.path.isabs(path):
                    return _deny("invalid-trusted-replica-path")
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                stack.callback(os.close, fd)
                before = os.fstat(fd)
                identity = (before.st_dev, before.st_ino)
                if (not stat.S_ISREG(before.st_mode) or identity in identities
                        or not 1 <= before.st_size <= MAX_SNAPSHOT_BYTES):
                    return _deny("nonindependent-or-unbounded-replica-file")
                identities.add(identity)
                with os.fdopen(os.dup(fd), "rb") as stream:
                    raw = stream.read(MAX_SNAPSHOT_BYTES + 1)
                after = os.fstat(fd)
                if (len(raw) != before.st_size or len(raw) > MAX_SNAPSHOT_BYTES
                        or (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                        != (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
                    return _deny("changed-or-truncated-replica-file")
                if hashlib.sha256(replica.SNAPSHOT_DOMAIN + raw).hexdigest() != checked[
                        "ledger_snapshot_sha256"]:
                    return _deny("retrieved-replica-content-mismatch")
        return {**_deny("stored-replica-bytes-verified-no-remote-custody-proof"),
                "stored_replica_content_valid": True,
                "retrieved_replica_count": len(identities),
                "ledger_snapshot_sha256": checked["ledger_snapshot_sha256"]}
    except (OSError, ValueError, TypeError, KeyError, AttributeError,
            RecursionError, OverflowError, sqlite3.Error):
        return _deny("invalid-or-unavailable-stored-replica")


def _extends(previous, current):
    """Compare only independently replayed history outputs."""
    if any(previous[k] != current[k] for k in ORIGIN_FIELDS):
        return False
    old = previous["verified_publications"]
    new = current["verified_publications"]
    return len(new) >= len(old) and new[:len(old)] == old


def verify_recovery_candidate_ancestry(recovery_inputs):
    """Reverify v5.4 signatures and every v5.0 candidate publication chain.

    Identical candidates are idempotent, not progress; actual extensions must
    preserve the full verified prefix and the exact prior evidence packages.
    The latter is deliberately conservative, including publisher trust data.
    """
    try:
        if type(recovery_inputs) is not dict:
            return _deny("invalid-recovery-ancestry-inputs")
        args = copy.deepcopy(recovery_inputs)
        checked = replica.verify_historical_recovery_continuity(**args)
        if not checked["historical_recovery_continuity_valid"]:
            return _deny("unverified-v54-recovery-history")
        previous = None
        prior_packages = None
        extensions = 0
        for entry in args["recovery_entries"]:
            candidate = entry["v53_inputs"]["candidate_custody_inputs"]
            history_inputs = candidate["checkpoint_inputs"]["history_inputs"]
            current = history.verify_historical_egress_publication_and_witness_chain(
                **history_inputs)
            if not current["egress_publication_history_valid"]:
                return _deny("unverified-candidate-publication-chain")
            packages = history_inputs["publications"]
            if previous is not None:
                if (not _extends(previous, current)
                        or packages[:len(prior_packages)] != prior_packages):
                    return _deny("recovery-candidate-ancestry-fork-or-rollback")
                if len(packages) > len(prior_packages):
                    extensions += 1
            previous, prior_packages = current, packages
        return {**_deny("candidate-ancestry-verified-no-quarantine-release"),
                "recovery_candidate_ancestry_valid": True,
                "historical_recovery_continuity_valid": True,
                "strict_extension_count": extensions,
                "terminal_publication_sha256": previous["terminal_publication_sha256"],
                "terminal_recovery_sha256": checked["terminal_recovery_sha256"]}
    except (OSError, ValueError, TypeError, KeyError, AttributeError,
            RecursionError, OverflowError, sqlite3.Error):
        return _deny("invalid-recovery-ancestry-evidence")
