//! Joined custody and original-evidence review across consecutive audit segments.
//!
//! Both custody and signature verifier interfaces are caller-provided, and
//! therefore require independent trust validation beyond this crate.
//! ReviewOnly is never permission to recover or execute.

use crate::orcheastra_audit_chain::{AuditChainExpectation, AuditLink, MAX_AUDIT_LINKS};
use crate::orcheastra_audit_continuity::inspect_audit_continuity;
use crate::orcheastra_audit_custody::AuditCustodyWitness;
use crate::orcheastra_audit_evidence::{
    inspect_audit_evidence, inspect_audit_evidence_budget, inspect_audit_evidence_floors,
    inspect_audit_evidence_lineage, inspect_audit_evidence_signers,
    inspect_audit_receipt_fingerprints, inspect_audit_receipt_source_binding, RecoveryEvidence,
};
use crate::orcheastra_audit_receipts::inspect_bound_audit_receipts;
use crate::orcheastra_payload::{
    inspect_restart_chain_payloads, MAX_CHAIN_CHECKPOINTS, MAX_SNAPSHOT_BYTES,
};
use crate::orcheastra_restart::{inspect_restart_chain, RestartInspection};
use crate::orcheastra_review_receipt::ReviewReceipt;
use crate::orcheastra_signed_anchor::{Ed25519Verifier, MAX_KEY_ID_BYTES};

/// Borrowed complete input for reviewing one audit segment.
pub struct AuditSegmentEvidence<'a> {
    /// Hash-linked audit records.
    pub links: &'a [AuditLink],
    /// Corresponding review receipts, ordered as the audit records.
    pub receipts: &'a [ReviewReceipt],
    /// Original checkpoint and payload evidence for each receipt.
    pub evidence: &'a [RecoveryEvidence<'a>],
    /// Expected endpoints from an independently checked custodian.
    pub expected: &'a AuditChainExpectation,
}

/// Verifies that recovery and custody counters cannot decrease at a segment boundary.
///
/// Each segment's own integrity validation is handled separately. This gate
/// compares the final verified receipt and evidence of the preceding segment
/// with the initial receipt and evidence of the next segment. The checkpoint
/// intervals must meet exactly without gaps or overlaps; both complete
/// checkpoint histories and their predecessor hash junction are validated.
/// Counters cannot decrease, and floors and registry values must be feasible.
#[must_use]
pub fn inspect_transition_monotonicity(
    previous: &AuditSegmentEvidence<'_>,
    current: &AuditSegmentEvidence<'_>,
) -> RestartInspection {
    // Standalone callers must not bypass full source-history checks by
    // presenting a valid-looking last/first source at the segment junction.
    // Preflight both bounded segments before inspecting adjoining counters.
    if inspect_segment_snapshot_continuity(previous) != RestartInspection::ReviewOnly
        || inspect_segment_snapshot_continuity(current) != RestartInspection::ReviewOnly
        || inspect_audit_evidence_floors(previous.evidence) != RestartInspection::ReviewOnly
        || inspect_audit_evidence_floors(current.evidence) != RestartInspection::ReviewOnly
        || inspect_transition_signer_continuity(previous, current) != RestartInspection::ReviewOnly
    {
        return RestartInspection::Deny;
    }
    let (
        Some(previous_receipt),
        Some(current_receipt),
        Some(previous_source),
        Some(current_source),
    ) = (
        previous.receipts.last(),
        current.receipts.first(),
        previous.evidence.last(),
        current.evidence.first(),
    )
    else {
        return RestartInspection::Deny;
    };

    // The direct gate must bind both receipts to the actual source chains.
    // Otherwise forged receipt counts and endpoints can appear contiguous.
    let (Some(previous_last), Some(current_last)) = (
        previous_source.checkpoints.last(),
        current_source.checkpoints.last(),
    ) else {
        return RestartInspection::Deny;
    };
    if previous_source.checkpoints.len() != previous_receipt.checkpoint_count
        || current_source.checkpoints.len() != current_receipt.checkpoint_count
        || previous_source.checkpoints.len() != previous_source.payloads.len()
        || current_source.checkpoints.len() != current_source.payloads.len()
        || previous_receipt.checkpoint_sequence != previous_last.sequence
        || current_receipt.checkpoint_sequence != current_last.sequence
        || previous_receipt.checkpoint_sequence != previous_source.signed.anchor.sequence
        || current_receipt.checkpoint_sequence != current_source.signed.anchor.sequence
    {
        return RestartInspection::Deny;
    }

    // Receipt counters can agree even when original checkpoint histories
    // contain a blocked record or an invalid cross-source predecessor hash.
    let Some(current_first) = current_source.checkpoints.first() else {
        return RestartInspection::Deny;
    };
    let Some(next_sequence) = previous_last.sequence.checked_add(1) else {
        return RestartInspection::Deny;
    };
    if inspect_restart_chain(
        previous_source.checkpoints,
        Some(&previous_source.signed.anchor),
    ) != RestartInspection::ReviewOnly
        || inspect_restart_chain(
            current_source.checkpoints,
            Some(&current_source.signed.anchor),
        ) != RestartInspection::ReviewOnly
        || current_first.sequence != next_sequence
        || current_first.predecessor_digest != previous_last.snapshot_digest
    {
        return RestartInspection::Deny;
    }

    // A strictly increasing end sequence alone does not rule out a gap or
    // overlapping checkpoints. The next receipt must begin at prior_end + 1.
    let Some(current_count) = u64::try_from(current_receipt.checkpoint_count).ok() else {
        return RestartInspection::Deny;
    };
    let Some(previous_count) = u64::try_from(previous_receipt.checkpoint_count).ok() else {
        return RestartInspection::Deny;
    };
    let Some(current_predecessor) = current_receipt
        .checkpoint_sequence
        .checked_sub(current_count)
    else {
        return RestartInspection::Deny;
    };
    if previous_count == 0
        || previous_receipt.checkpoint_count > MAX_CHAIN_CHECKPOINTS
        || current_count == 0
        || current_receipt.checkpoint_count > MAX_CHAIN_CHECKPOINTS
        || previous_receipt.checkpoint_sequence < previous_count
        || current_predecessor != previous_receipt.checkpoint_sequence
        || previous_receipt.checkpoint_sequence == 0
        || current_receipt.checkpoint_sequence <= previous_receipt.checkpoint_sequence
        || previous_receipt.registry_sequence == 0
        || current_receipt.registry_sequence == 0
        || current_receipt.registry_sequence < previous_receipt.registry_sequence
        || previous_source.floor.checkpoint_sequence == 0
        || current_source.floor.checkpoint_sequence == 0
        || current_source.floor.checkpoint_sequence < previous_source.floor.checkpoint_sequence
        || previous_source.floor.registry_sequence == 0
        || current_source.floor.registry_sequence == 0
        || current_source.floor.registry_sequence < previous_source.floor.registry_sequence
        || previous_source.trusted_key.registry_sequence == 0
        || current_source.trusted_key.registry_sequence == 0
        || current_source.trusted_key.registry_sequence
            < previous_source.trusted_key.registry_sequence
        || previous_source.floor.checkpoint_sequence > previous_receipt.checkpoint_sequence
        || current_source.floor.checkpoint_sequence > current_receipt.checkpoint_sequence
        || previous_source.floor.registry_sequence > previous_source.trusted_key.registry_sequence
        || current_source.floor.registry_sequence > current_source.trusted_key.registry_sequence
        || previous_receipt.registry_sequence != previous_source.trusted_key.registry_sequence
        || current_receipt.registry_sequence != current_source.trusted_key.registry_sequence
    {
        return RestartInspection::Deny;
    }

    RestartInspection::ReviewOnly
}

/// Requires an exact snapshot hash-chain junction between two audit segments.
///
/// This standalone boundary validates the complete bounded checkpoint
/// succession inside both segments, including receipt/source metadata, before
/// examining the adjacent source chains and comparing their junction.
/// Receipts must also match each adjacent source's checkpoint count, tip
/// sequence and key registry revision. It rejects skipped, replayed or
/// mislinked junction checkpoints. Hash consistency is not authentication.
#[must_use]
pub fn inspect_transition_snapshot_link(
    previous: &AuditSegmentEvidence<'_>,
    current: &AuditSegmentEvidence<'_>,
) -> RestartInspection {
    // Enforce full segment lineage, signer consistency and recovery-floor
    // monotonicity on direct snapshot junction calls. A hash-connected junction
    // is insufficient if independently claimed recovery floors go backwards.
    if inspect_transition_monotonicity(previous, current) != RestartInspection::ReviewOnly {
        return RestartInspection::Deny;
    }
    let (Some(previous_source), Some(current_source)) =
        (previous.evidence.last(), current.evidence.first())
    else {
        return RestartInspection::Deny;
    };
    let (Some(previous_checkpoint), Some(current_checkpoint)) = (
        previous_source.checkpoints.last(),
        current_source.checkpoints.first(),
    ) else {
        return RestartInspection::Deny;
    };
    let (Some(previous_receipt), Some(current_receipt), Some(current_last)) = (
        previous.receipts.last(),
        current.receipts.first(),
        current_source.checkpoints.last(),
    ) else {
        return RestartInspection::Deny;
    };
    // A correct source junction is not enough when receipts advertise
    // different checkpoint intervals or key-registry revisions.
    if previous_source.checkpoints.len() != previous_source.payloads.len()
        || current_source.checkpoints.len() != current_source.payloads.len()
        || previous_receipt.checkpoint_count != previous_source.checkpoints.len()
        || current_receipt.checkpoint_count != current_source.checkpoints.len()
        || previous_receipt.checkpoint_sequence != previous_checkpoint.sequence
        || current_receipt.checkpoint_sequence != current_last.sequence
        || previous_receipt.registry_sequence != previous_source.trusted_key.registry_sequence
        || current_receipt.registry_sequence != current_source.trusted_key.registry_sequence
    {
        return RestartInspection::Deny;
    }
    // A valid boundary is insufficient when either original source has a
    // blocked, revoked, or disconnected checkpoint inside its own chain.
    if previous_source.checkpoints.len() > MAX_CHAIN_CHECKPOINTS
        || current_source.checkpoints.len() > MAX_CHAIN_CHECKPOINTS
        || inspect_restart_chain(
            previous_source.checkpoints,
            Some(&previous_source.signed.anchor),
        ) != RestartInspection::ReviewOnly
        || inspect_restart_chain(
            current_source.checkpoints,
            Some(&current_source.signed.anchor),
        ) != RestartInspection::ReviewOnly
    {
        return RestartInspection::Deny;
    }
    let Some(next_sequence) = previous_checkpoint.sequence.checked_add(1) else {
        return RestartInspection::Deny;
    };
    if previous_checkpoint.snapshot_digest == [0; 32]
        || current_checkpoint.sequence != next_sequence
        || current_checkpoint.predecessor_digest != previous_checkpoint.snapshot_digest
    {
        return RestartInspection::Deny;
    }

    RestartInspection::ReviewOnly
}

/// Requires an unchanged signer identity across two audit segments.
///
/// This deliberately denies all key rotations until a separate, independently
/// authenticated rotation policy is implemented. The key validity interval
/// must also remain identical, so expanding, shrinking or shifting a key's
/// allowed checkpoint window is denied until separately authenticated.
/// Both registry revisions must be nonzero and never regress across the
/// transition, even when this guard is called without the composite review.
/// Malformed signatures, verification flags, and anchors that do not exactly
/// match their source's last checkpoint are denied. Adjacent receipts must
/// match the checkpoint counts, tip sequences and registry revisions of their
/// original sources. Both checkpoint chains must be structurally valid.
/// Matching caller-provided keys are only a consistency check, not proof of
/// key ownership or authenticity.
#[must_use]
pub fn inspect_transition_signer_continuity(
    previous: &AuditSegmentEvidence<'_>,
    current: &AuditSegmentEvidence<'_>,
) -> RestartInspection {
    // Enforce the combined two-segment work budget on direct calls, not
    // merely the budget of each segment independently. This also binds
    // audit-link counts to source and receipt counts before traversal.
    if inspect_transition_evidence_budget(previous, current) != RestartInspection::ReviewOnly {
        return RestartInspection::Deny;
    }
    // Inspect the entire bounded signer and snapshot histories on direct
    // calls. A valid adjacent key pair must not conceal an earlier revoked,
    // rotated or disconnected source within either audit segment.
    if inspect_segment_signer_consistency(previous) != RestartInspection::ReviewOnly
        || inspect_segment_signer_consistency(current) != RestartInspection::ReviewOnly
        || inspect_segment_snapshot_continuity(previous) != RestartInspection::ReviewOnly
        || inspect_segment_snapshot_continuity(current) != RestartInspection::ReviewOnly
    {
        return RestartInspection::Deny;
    }
    let (Some(previous_source), Some(current_source)) =
        (previous.evidence.last(), current.evidence.first())
    else {
        return RestartInspection::Deny;
    };
    let (Some(previous_last), Some(current_last)) = (
        previous_source.checkpoints.last(),
        current_source.checkpoints.last(),
    ) else {
        return RestartInspection::Deny;
    };
    let (Some(previous_receipt), Some(current_receipt)) =
        (previous.receipts.last(), current.receipts.first())
    else {
        return RestartInspection::Deny;
    };
    let previous_key = previous_source.trusted_key;
    let current_key = current_source.trusted_key;
    // Receipt metadata must describe these exact signed source bundles,
    // rather than merely accompany two compatible key identities.
    if previous_source.checkpoints.len() != previous_source.payloads.len()
        || current_source.checkpoints.len() != current_source.payloads.len()
        || previous_receipt.checkpoint_count != previous_source.checkpoints.len()
        || current_receipt.checkpoint_count != current_source.checkpoints.len()
        || previous_receipt.checkpoint_sequence != previous_last.sequence
        || current_receipt.checkpoint_sequence != current_last.sequence
        || previous_receipt.registry_sequence != previous_key.registry_sequence
        || current_receipt.registry_sequence != current_key.registry_sequence
    {
        return RestartInspection::Deny;
    }
    // A correct final anchor and stable signer do not make either source's
    // earlier HOLD, revoked, uncommitted or broken checkpoints acceptable.
    if previous_source.checkpoints.len() > MAX_CHAIN_CHECKPOINTS
        || current_source.checkpoints.len() > MAX_CHAIN_CHECKPOINTS
        || inspect_restart_chain(
            previous_source.checkpoints,
            Some(&previous_source.signed.anchor),
        ) != RestartInspection::ReviewOnly
        || inspect_restart_chain(
            current_source.checkpoints,
            Some(&current_source.signed.anchor),
        ) != RestartInspection::ReviewOnly
        || previous_key.revoked
        || current_key.revoked
        || previous_key.key_id.is_empty()
        || previous_key.key_id.len() > MAX_KEY_ID_BYTES
        || previous_key.key_id != current_key.key_id
        || previous_key.public_key == [0; 32]
        || previous_key.public_key != current_key.public_key
        || previous_key.registry_sequence == 0
        || current_key.registry_sequence == 0
        || current_key.registry_sequence < previous_key.registry_sequence
        || previous_source.signed.key_id != previous_key.key_id
        || current_source.signed.key_id != current_key.key_id
        || previous_source.signed.public_key != previous_key.public_key
        || current_source.signed.public_key != current_key.public_key
        || previous_source.signed.signature == [0; 64]
        || current_source.signed.signature == [0; 64]
        || !previous_source.signed.anchor.externally_verified
        || !current_source.signed.anchor.externally_verified
        || previous_source.signed.anchor.snapshot_digest == [0; 32]
        || current_source.signed.anchor.snapshot_digest == [0; 32]
        || previous_source.signed.anchor.predecessor_digest == [0; 32]
        || current_source.signed.anchor.predecessor_digest == [0; 32]
        || previous_source.signed.anchor.sequence != previous_last.sequence
        || previous_source.signed.anchor.snapshot_digest != previous_last.snapshot_digest
        || previous_source.signed.anchor.predecessor_digest != previous_last.predecessor_digest
        || current_source.signed.anchor.sequence != current_last.sequence
        || current_source.signed.anchor.snapshot_digest != current_last.snapshot_digest
        || current_source.signed.anchor.predecessor_digest != current_last.predecessor_digest
        || previous_key.first_sequence == 0
        || previous_key.first_sequence > previous_key.last_sequence
        || previous_key.first_sequence != current_key.first_sequence
        || previous_key.last_sequence != current_key.last_sequence
        || previous_source.signed.anchor.sequence < previous_key.first_sequence
        || previous_source.signed.anchor.sequence > previous_key.last_sequence
        || current_source.signed.anchor.sequence < current_key.first_sequence
        || current_source.signed.anchor.sequence > current_key.last_sequence
    {
        return RestartInspection::Deny;
    }
    RestartInspection::ReviewOnly
}

/// Denies unannounced signer changes anywhere inside a review segment.
///
/// The complete audit source budget is verified before source signer and
/// checkpoint traversal, including payload sizes and aggregate source counts.
///
/// Each receipt must have exactly one source evidence bundle. Every bundle
/// must use the same key identity and validity window as the first, and each
/// signed anchor must be bound to that key. Registry revisions may advance,
/// but never roll back. Every source's complete checkpoint chain must be
/// structurally valid and match its final claimed signed anchor.
/// This is not key or signature authentication.
#[must_use]
pub fn inspect_segment_signer_consistency(segment: &AuditSegmentEvidence<'_>) -> RestartInspection {
    let Some(first) = segment.evidence.first() else {
        return RestartInspection::Deny;
    };
    if segment.evidence.len() != segment.receipts.len()
        || inspect_audit_evidence_budget(segment.evidence) != RestartInspection::ReviewOnly
        || inspect_audit_evidence_floors(segment.evidence) != RestartInspection::ReviewOnly
        || segment
            .receipts
            .iter()
            .any(|receipt| receipt.digest == [0; 32])
    {
        return RestartInspection::Deny;
    }
    // A stable signer does not validate an impossible or rollbacked recovery
    // floor. Require floor feasibility before direct signer review.
    // An absent receipt commitment is also inadmissible.
    let baseline = first.trusted_key;
    if baseline.key_id.is_empty()
        || baseline.key_id.len() > MAX_KEY_ID_BYTES
        || baseline.public_key == [0; 32]
        || baseline.first_sequence == 0
        || baseline.first_sequence > baseline.last_sequence
    {
        return RestartInspection::Deny;
    }

    let mut prior_registry_sequence = 0;
    for (source, receipt) in segment.evidence.iter().zip(segment.receipts.iter()) {
        let Some(last_checkpoint) = source.checkpoints.last() else {
            return RestartInspection::Deny;
        };
        let key = source.trusted_key;
        // A matching key and final anchor do not make an internally blocked,
        // revoked, uncommitted or broken checkpoint chain reviewable.
        if source.checkpoints.len() > MAX_CHAIN_CHECKPOINTS
            || receipt.checkpoint_count != source.checkpoints.len()
            || receipt.checkpoint_sequence != last_checkpoint.sequence
            || receipt.registry_sequence != key.registry_sequence
            || inspect_restart_chain(source.checkpoints, Some(&source.signed.anchor))
                != RestartInspection::ReviewOnly
            || key.revoked
            || key.key_id != baseline.key_id
            || key.public_key != baseline.public_key
            || key.first_sequence != baseline.first_sequence
            || key.last_sequence != baseline.last_sequence
            || key.registry_sequence == 0
            || key.registry_sequence < prior_registry_sequence
            || source.signed.key_id != key.key_id
            || source.signed.public_key != key.public_key
            || source.signed.signature == [0; 64]
            || !source.signed.anchor.externally_verified
            || source.signed.anchor.snapshot_digest == [0; 32]
            || source.signed.anchor.predecessor_digest == [0; 32]
            || source.signed.anchor.sequence != last_checkpoint.sequence
            || source.signed.anchor.snapshot_digest != last_checkpoint.snapshot_digest
            || source.signed.anchor.predecessor_digest != last_checkpoint.predecessor_digest
            || source.signed.anchor.sequence < key.first_sequence
            || source.signed.anchor.sequence > key.last_sequence
        {
            return RestartInspection::Deny;
        }
        prior_registry_sequence = key.registry_sequence;
    }

    RestartInspection::ReviewOnly
}

/// Enforces exact checkpoint lineage between recovery receipts in one segment.
///
/// Every source's internal checkpoint chain is also validated against its
/// final anchor: a direct call rejects HOLD, revocation, uncommitted records,
/// sequence gaps and broken internal links. Each receipt must correspond to
/// its exact source checkpoint count, tip sequence and key registry revision.
/// The full audit-evidence byte and checkpoint budget is checked before chain
/// traversal. The boundary between consecutive receipts must be contiguous.
/// Hash consistency is not a substitute for independent authentication.
#[must_use]
pub fn inspect_segment_snapshot_continuity(
    segment: &AuditSegmentEvidence<'_>,
) -> RestartInspection {
    // Direct callers must not accept connected snapshot chains accompanied
    // by impossible or rollbacked checkpoint and registry recovery floors.
    if segment.evidence.is_empty()
        || segment.evidence.len() != segment.receipts.len()
        || inspect_audit_evidence_budget(segment.evidence) != RestartInspection::ReviewOnly
        || inspect_audit_evidence_floors(segment.evidence) != RestartInspection::ReviewOnly
        || inspect_segment_signer_consistency(segment) != RestartInspection::ReviewOnly
    {
        return RestartInspection::Deny;
    }
    let mut prior_sequence: Option<u64> = None;
    let mut prior_digest = [0; 32];
    for (source, receipt) in segment.evidence.iter().zip(segment.receipts.iter()) {
        let (Some(first), Some(last)) = (source.checkpoints.first(), source.checkpoints.last())
        else {
            return RestartInspection::Deny;
        };
        // A placeholder receipt digest cannot commit to any original
        // snapshot history, even if counters and hashes appear contiguous.
        if source.checkpoints.len() > MAX_CHAIN_CHECKPOINTS
            || source.checkpoints.len() != source.payloads.len()
            || receipt.digest == [0; 32]
            || receipt.checkpoint_count != source.checkpoints.len()
            || receipt.checkpoint_sequence != last.sequence
            || receipt.registry_sequence != source.trusted_key.registry_sequence
            || inspect_restart_chain(source.checkpoints, Some(&source.signed.anchor))
                != RestartInspection::ReviewOnly
        {
            return RestartInspection::Deny;
        }
        if let Some(previous) = prior_sequence {
            let Some(next) = previous.checked_add(1) else {
                return RestartInspection::Deny;
            };
            if first.sequence != next || first.predecessor_digest != prior_digest {
                return RestartInspection::Deny;
            }
        }
        prior_sequence = Some(last.sequence);
        prior_digest = last.snapshot_digest;
    }
    RestartInspection::ReviewOnly
}

/// Upper bound on cumulative snapshot bytes for one two-segment review.
pub const MAX_TRANSITION_PAYLOAD_BYTES: usize = 8 * MAX_SNAPSHOT_BYTES;
/// Upper bound on cumulative checkpoints for one two-segment review.
pub const MAX_TRANSITION_CHECKPOINTS: usize = 1024;
/// Upper bound on cumulative audit links across both transition segments.
pub const MAX_TRANSITION_AUDIT_LINKS: usize = MAX_AUDIT_LINKS;

/// Rejects oversized audit evidence before signature or snapshot hashing.
///
/// Counts every occurrence, including repeated borrowed payload buffers, since
/// each occurrence would otherwise be hashed again. The combined number of
/// audit links is bounded and each link must have one receipt and source.
/// All additions are checked.
/// These are per-call limits, not global concurrency or API rate limits.
#[must_use]
pub fn inspect_transition_evidence_budget(
    previous: &AuditSegmentEvidence<'_>,
    current: &AuditSegmentEvidence<'_>,
) -> RestartInspection {
    let mut total_bytes = 0usize;
    let mut total_checkpoints = 0usize;
    let mut total_links = 0usize;
    for segment in [previous, current] {
        if segment.evidence.is_empty()
            || segment.evidence.len() != segment.receipts.len()
            || segment.links.len() != segment.receipts.len()
        {
            return RestartInspection::Deny;
        }
        let Some(links) = total_links.checked_add(segment.links.len()) else {
            return RestartInspection::Deny;
        };
        if links > MAX_TRANSITION_AUDIT_LINKS {
            return RestartInspection::Deny;
        }
        total_links = links;
        for source in segment.evidence {
            if source.checkpoints.is_empty()
                || source.checkpoints.len() > MAX_CHAIN_CHECKPOINTS
                || source.checkpoints.len() != source.payloads.len()
            {
                return RestartInspection::Deny;
            }
            let Some(count) = total_checkpoints.checked_add(source.checkpoints.len()) else {
                return RestartInspection::Deny;
            };
            if count > MAX_TRANSITION_CHECKPOINTS {
                return RestartInspection::Deny;
            }
            total_checkpoints = count;
            for payload in source.payloads {
                if payload.len() > MAX_SNAPSHOT_BYTES {
                    return RestartInspection::Deny;
                }
                let Some(bytes) = total_bytes.checked_add(payload.len()) else {
                    return RestartInspection::Deny;
                };
                if bytes > MAX_TRANSITION_PAYLOAD_BYTES {
                    return RestartInspection::Deny;
                }
                total_bytes = bytes;
            }
        }
    }
    RestartInspection::ReviewOnly
}

/// Recomputes both segments' snapshot chains before external verifier calls.
///
/// The aggregate budget must be checked before this function to bound hashing
/// across the two segments. Each original checkpoint and payload is checked
/// against its supplied signed anchor; these anchors still need authentic
/// signatures and independently trusted custody.
#[must_use]
pub fn inspect_transition_payload_integrity(
    previous: &AuditSegmentEvidence<'_>,
    current: &AuditSegmentEvidence<'_>,
) -> RestartInspection {
    if inspect_transition_evidence_budget(previous, current) != RestartInspection::ReviewOnly
        || inspect_transition_snapshot_link(previous, current) != RestartInspection::ReviewOnly
    {
        return RestartInspection::Deny;
    }
    // Complete source and junction checks precede any payload hashing:
    // individually valid payload chains must not conceal a rollback, signer
    // change, or disconnected checkpoint boundary between the two segments.
    // A standalone payload pass must bind every receipt to its exact
    // original-source fingerprint, not just its counters and metadata.
    // Audit-chain links and expected endpoints must also match those receipts.
    // These checks are deterministic and invoke no external verifier.
    for segment in [previous, current] {
        if inspect_bound_audit_receipts(segment.links, segment.receipts, Some(segment.expected))
            != RestartInspection::ReviewOnly
            || inspect_audit_receipt_source_binding(segment.receipts, segment.evidence)
                != RestartInspection::ReviewOnly
            || inspect_audit_receipt_fingerprints(segment.receipts, segment.evidence)
                != RestartInspection::ReviewOnly
        {
            return RestartInspection::Deny;
        }
        for source in segment.evidence {
            if inspect_restart_chain_payloads(
                source.checkpoints,
                source.payloads,
                Some(&source.signed.anchor),
            ) != RestartInspection::ReviewOnly
            {
                return RestartInspection::Deny;
            }
        }
    }
    RestartInspection::ReviewOnly
}

/// Requires consecutive witnessed segments and complete recovery evidence.
///
/// Checks both source-evidence batches as well as the exact transition between
/// independently witnessed audit endpoints. Every rejection remains Deny.
/// Complete bounded snapshot and receipt-fingerprint integrity on both sides
/// precedes any external signature-verifier call; full source revalidation
/// then precedes custody.
/// No external custody implementation or Ed25519 algorithm is provided here.
#[must_use]
pub fn inspect_custodied_audit_transition(
    previous: &AuditSegmentEvidence<'_>,
    current: &AuditSegmentEvidence<'_>,
    witness: Option<&impl AuditCustodyWitness>,
    verifier: &impl Ed25519Verifier,
) -> RestartInspection {
    // Missing custody authority is a terminal configuration error. Deny
    // before invoking any caller-supplied signature verifier.
    if witness.is_none() {
        return RestartInspection::Deny;
    }
    // Deterministic source preflight must precede external custody callbacks.
    if inspect_audit_evidence_budget(previous.evidence) != RestartInspection::ReviewOnly
        || inspect_audit_evidence_budget(current.evidence) != RestartInspection::ReviewOnly
        || inspect_audit_evidence_lineage(previous.evidence) != RestartInspection::ReviewOnly
        || inspect_audit_evidence_lineage(current.evidence) != RestartInspection::ReviewOnly
        || inspect_audit_evidence_signers(previous.evidence) != RestartInspection::ReviewOnly
        || inspect_audit_evidence_signers(current.evidence) != RestartInspection::ReviewOnly
        || inspect_audit_evidence_floors(previous.evidence) != RestartInspection::ReviewOnly
        || inspect_audit_evidence_floors(current.evidence) != RestartInspection::ReviewOnly
        || inspect_audit_receipt_source_binding(previous.receipts, previous.evidence)
            != RestartInspection::ReviewOnly
        || inspect_audit_receipt_source_binding(current.receipts, current.evidence)
            != RestartInspection::ReviewOnly
        || inspect_bound_audit_receipts(previous.links, previous.receipts, Some(previous.expected))
            != RestartInspection::ReviewOnly
        || inspect_bound_audit_receipts(current.links, current.receipts, Some(current.expected))
            != RestartInspection::ReviewOnly
        || inspect_transition_evidence_budget(previous, current) != RestartInspection::ReviewOnly
        || inspect_segment_snapshot_continuity(previous) != RestartInspection::ReviewOnly
        || inspect_segment_snapshot_continuity(current) != RestartInspection::ReviewOnly
        || inspect_segment_signer_consistency(previous) != RestartInspection::ReviewOnly
        || inspect_segment_signer_consistency(current) != RestartInspection::ReviewOnly
        || inspect_transition_monotonicity(previous, current) != RestartInspection::ReviewOnly
        || inspect_transition_snapshot_link(previous, current) != RestartInspection::ReviewOnly
        || inspect_transition_signer_continuity(previous, current) != RestartInspection::ReviewOnly
        || inspect_transition_payload_integrity(previous, current) != RestartInspection::ReviewOnly
        || inspect_audit_receipt_fingerprints(previous.receipts, previous.evidence)
            != RestartInspection::ReviewOnly
        || inspect_audit_receipt_fingerprints(current.receipts, current.evidence)
            != RestartInspection::ReviewOnly
        || inspect_audit_evidence(
            previous.links,
            previous.receipts,
            previous.evidence,
            Some(previous.expected),
            verifier,
        ) != RestartInspection::ReviewOnly
        || inspect_audit_evidence(
            current.links,
            current.receipts,
            current.evidence,
            Some(current.expected),
            verifier,
        ) != RestartInspection::ReviewOnly
        || inspect_audit_continuity(
            previous.links,
            Some(previous.expected),
            current.links,
            Some(current.expected),
            witness,
        ) != RestartInspection::ReviewOnly
    {
        return RestartInspection::Deny;
    }

    RestartInspection::ReviewOnly
}

#[cfg(test)]
mod tests {
    use super::{
        inspect_custodied_audit_transition, inspect_segment_signer_consistency,
        inspect_segment_snapshot_continuity, inspect_transition_evidence_budget,
        inspect_transition_monotonicity, inspect_transition_payload_integrity,
        inspect_transition_signer_continuity, inspect_transition_snapshot_link,
        AuditSegmentEvidence,
    };
    use crate::orcheastra_audit_chain::{
        audit_link_digest, AuditChainExpectation, AuditLink, MAX_AUDIT_LINKS,
    };
    use crate::orcheastra_audit_custody::{AuditCustodyWitness, CustodyVerdict};
    use crate::orcheastra_audit_evidence::RecoveryEvidence;
    use crate::orcheastra_audit_receipts::inspect_bound_audit_receipts;
    use crate::orcheastra_payload::{digest_snapshot, MAX_SNAPSHOT_BYTES};
    use crate::orcheastra_recovery::RecoveryFloor;
    use crate::orcheastra_restart::{RestartAnchor, RestartCheckpoint, RestartInspection};
    use crate::orcheastra_review_receipt::{review_receipt, ReviewReceipt};
    use crate::orcheastra_signed_anchor::{
        anchor_message_v2, Ed25519Verifier, SignatureVerdict, SignedAnchor, TrustedKey,
        MAX_KEY_ID_BYTES,
    };

    // These adapters only test wiring. Neither is a trusted implementation.
    struct TestWitness([AuditChainExpectation; 2]);
    impl AuditCustodyWitness for TestWitness {
        fn verify_expectation(&self, expected: &AuditChainExpectation) -> CustodyVerdict {
            if self.0.contains(expected) {
                CustodyVerdict::Verified
            } else {
                CustodyVerdict::Denied
            }
        }
    }

    // Test-only witness: accepts only the preceding endpoint and records
    // calls. A rejected current endpoint must deny the full transition.
    struct FirstOnlyWitness(AuditChainExpectation, std::cell::Cell<usize>);
    impl AuditCustodyWitness for FirstOnlyWitness {
        fn verify_expectation(&self, expected: &AuditChainExpectation) -> CustodyVerdict {
            self.1.set(self.1.get() + 1);
            if *expected == self.0 {
                CustodyVerdict::Verified
            } else {
                CustodyVerdict::Denied
            }
        }
    }

    struct CountingWitness(std::cell::Cell<usize>);
    impl AuditCustodyWitness for CountingWitness {
        fn verify_expectation(&self, _expected: &AuditChainExpectation) -> CustodyVerdict {
            self.0.set(self.0.get() + 1);
            CustodyVerdict::Verified
        }
    }

    struct TestVerifier([Vec<u8>; 2]);
    impl Ed25519Verifier for TestVerifier {
        fn verify(
            &self,
            _key: &[u8; 32],
            message: &[u8],
            _signature: &[u8; 64],
        ) -> SignatureVerdict {
            if self.0.iter().any(|candidate| candidate == message) {
                SignatureVerdict::Valid
            } else {
                SignatureVerdict::Invalid
            }
        }
    }

    struct CountingVerifier(std::cell::Cell<usize>);
    impl Ed25519Verifier for CountingVerifier {
        fn verify(
            &self,
            _key: &[u8; 32],
            _message: &[u8],
            _signature: &[u8; 64],
        ) -> SignatureVerdict {
            self.0.set(self.0.get() + 1);
            SignatureVerdict::Valid
        }
    }

    // Deliberately test-only: accepts one selected anchor message and
    // rejects the other. Real signature authentication is external.
    struct FirstOnlyVerifier(Vec<u8>, std::cell::Cell<usize>);
    impl Ed25519Verifier for FirstOnlyVerifier {
        fn verify(
            &self,
            _key: &[u8; 32],
            message: &[u8],
            _signature: &[u8; 64],
        ) -> SignatureVerdict {
            self.1.set(self.1.get() + 1);
            if message == self.0.as_slice() {
                SignatureVerdict::Valid
            } else {
                SignatureVerdict::Invalid
            }
        }
    }

    struct RejectVerifier;
    impl Ed25519Verifier for RejectVerifier {
        fn verify(
            &self,
            _key: &[u8; 32],
            _message: &[u8],
            _signature: &[u8; 64],
        ) -> SignatureVerdict {
            SignatureVerdict::Invalid
        }
    }

    #[test]
    fn transition_revalidates_both_segments_and_denies_changed_evidence() {
        let first = digest_snapshot(7, &[6; 32], b"first").unwrap_or([0; 32]);
        let second = digest_snapshot(8, &first, b"second").unwrap_or([0; 32]);
        let checkpoints_previous = [RestartCheckpoint {
            sequence: 7,
            predecessor_digest: [6; 32],
            snapshot_digest: first,
            committed: true,
            hold: false,
            revoked: false,
        }];
        let checkpoints_current = [RestartCheckpoint {
            sequence: 8,
            predecessor_digest: first,
            snapshot_digest: second,
            committed: true,
            hold: false,
            revoked: false,
        }];
        let signed_previous = SignedAnchor {
            key_id: "audit-key",
            public_key: [4; 32],
            signature: [9; 64],
            anchor: RestartAnchor {
                sequence: 7,
                predecessor_digest: [6; 32],
                snapshot_digest: first,
                externally_verified: true,
            },
        };
        let signed_current = SignedAnchor {
            key_id: "audit-key",
            public_key: [4; 32],
            signature: [8; 64],
            anchor: RestartAnchor {
                sequence: 8,
                predecessor_digest: first,
                snapshot_digest: second,
                externally_verified: true,
            },
        };
        let key = TrustedKey {
            key_id: "audit-key",
            public_key: [4; 32],
            registry_sequence: 3,
            first_sequence: 7,
            last_sequence: 8,
            revoked: false,
        };
        let floor_previous = RecoveryFloor {
            checkpoint_sequence: 7,
            registry_sequence: 3,
        };
        let floor_current = RecoveryFloor {
            checkpoint_sequence: 8,
            registry_sequence: 3,
        };
        let verifier = TestVerifier([
            anchor_message_v2(&signed_previous.anchor, &key).unwrap_or_default(),
            anchor_message_v2(&signed_current.anchor, &key).unwrap_or_default(),
        ]);
        let payloads_previous: &[&[u8]] = &[b"first"];
        let payloads_current: &[&[u8]] = &[b"second"];
        let receipt_previous = review_receipt(
            &checkpoints_previous,
            payloads_previous,
            Some(&signed_previous),
            Some(&key),
            Some(&floor_previous),
            &verifier,
        );
        let receipt_current = review_receipt(
            &checkpoints_current,
            payloads_current,
            Some(&signed_current),
            Some(&key),
            Some(&floor_current),
            &verifier,
        );
        assert!(receipt_previous.is_some() && receipt_current.is_some());
        let receipts_previous = [receipt_previous.unwrap_or(ReviewReceipt {
            digest: [0; 32],
            checkpoint_sequence: 0,
            registry_sequence: 0,
            checkpoint_count: 0,
        })];
        let receipts_current = [receipt_current.unwrap_or(ReviewReceipt {
            digest: [0; 32],
            checkpoint_sequence: 0,
            registry_sequence: 0,
            checkpoint_count: 0,
        })];
        let digest_previous =
            audit_link_digest(10, &[5; 32], &receipts_previous[0].digest).unwrap_or([0; 32]);
        let digest_current =
            audit_link_digest(11, &digest_previous, &receipts_current[0].digest).unwrap_or([0; 32]);
        let links_previous = [AuditLink {
            sequence: 10,
            predecessor_digest: [5; 32],
            receipt_digest: receipts_previous[0].digest,
            link_digest: digest_previous,
        }];
        let links_current = [AuditLink {
            sequence: 11,
            predecessor_digest: digest_previous,
            receipt_digest: receipts_current[0].digest,
            link_digest: digest_current,
        }];
        let expected_previous = AuditChainExpectation {
            first_sequence: 10,
            predecessor_digest: [5; 32],
            last_sequence: 10,
            final_digest: digest_previous,
        };
        let expected_current = AuditChainExpectation {
            first_sequence: 11,
            predecessor_digest: digest_previous,
            last_sequence: 11,
            final_digest: digest_current,
        };
        let evidence_previous = [RecoveryEvidence {
            checkpoints: &checkpoints_previous,
            payloads: payloads_previous,
            signed: &signed_previous,
            trusted_key: &key,
            floor: &floor_previous,
        }];
        let evidence_current = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let previous = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &receipts_previous,
            evidence: &evidence_previous,
            expected: &expected_previous,
        };
        let current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &current),
            RestartInspection::ReviewOnly
        );
        // A direct monotonicity call must apply the complete source budget,
        // even when the adjoining checkpoint counters are otherwise valid.
        let oversized = vec![0u8; MAX_SNAPSHOT_BYTES + 1];
        let oversized_payloads: &[&[u8]] = &[oversized.as_slice()];
        let oversized_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_previous,
            payloads: oversized_payloads,
            signed: &signed_previous,
            trusted_key: &key,
            floor: &floor_previous,
        }];
        let oversized_previous = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &receipts_previous,
            evidence: &oversized_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_transition_monotonicity(&oversized_previous, &current),
            RestartInspection::Deny
        );
        // Matching counters and checkpoint hashes cannot hide an unauthorized
        // signer switch from the standalone monotonicity gate.
        let changed_key = TrustedKey {
            key_id: "unexpected-key",
            public_key: [7; 32],
            ..key
        };
        let changed_signed = SignedAnchor {
            key_id: "unexpected-key",
            public_key: [7; 32],
            ..signed_current.clone()
        };
        let changed_signer_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &changed_signed,
            trusted_key: &changed_key,
            floor: &floor_current,
        }];
        let changed_signer_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &changed_signer_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &changed_signer_current),
            RestartInspection::Deny
        );
        // Independently supplied recovery floors must remain feasible.
        let impossible_floor = RecoveryFloor {
            checkpoint_sequence: 9,
            ..floor_current
        };
        let impossible_floor_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &key,
            floor: &impossible_floor,
        }];
        let impossible_floor_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &impossible_floor_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &impossible_floor_current),
            RestartInspection::Deny
        );
        // Receipt counters and endpoints must match the source checkpoints,
        // not merely form a plausible interval with the adjacent receipt.
        let forged_previous_receipt = [ReviewReceipt {
            checkpoint_count: 2,
            ..receipts_previous[0]
        }];
        let forged_previous = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &forged_previous_receipt,
            evidence: &evidence_previous,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_transition_monotonicity(&forged_previous, &current),
            RestartInspection::Deny
        );
        let forged_current_checkpoint = [RestartCheckpoint {
            sequence: 9,
            ..checkpoints_current[0]
        }];
        let forged_current_evidence = [RecoveryEvidence {
            checkpoints: &forged_current_checkpoint,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let forged_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &forged_current_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &forged_current),
            RestartInspection::Deny
        );
        let mismatched_anchor = SignedAnchor {
            anchor: RestartAnchor {
                sequence: 9,
                ..signed_current.anchor
            },
            ..signed_current.clone()
        };
        let mismatched_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &mismatched_anchor,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let mismatched_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &mismatched_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &mismatched_current),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_monotonicity(&previous, &current),
            RestartInspection::ReviewOnly
        );
        // Matching receipt counters are insufficient if the checkpoint
        // predecessor hash at the boundary is not the previous source tip.
        let disconnected_checkpoint = [RestartCheckpoint {
            predecessor_digest: [8; 32],
            ..checkpoints_current[0]
        }];
        let disconnected_anchor = SignedAnchor {
            anchor: RestartAnchor {
                predecessor_digest: [8; 32],
                ..signed_current.anchor
            },
            ..signed_current.clone()
        };
        let disconnected_evidence = [RecoveryEvidence {
            checkpoints: &disconnected_checkpoint,
            payloads: payloads_current,
            signed: &disconnected_anchor,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let disconnected_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &disconnected_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &disconnected_current),
            RestartInspection::Deny
        );
        let blocked_previous_checkpoint = [RestartCheckpoint {
            hold: true,
            ..checkpoints_previous[0]
        }];
        let blocked_previous_evidence = [RecoveryEvidence {
            checkpoints: &blocked_previous_checkpoint,
            payloads: payloads_previous,
            signed: &signed_previous,
            trusted_key: &key,
            floor: &floor_previous,
        }];
        let blocked_previous = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &receipts_previous,
            evidence: &blocked_previous_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_transition_monotonicity(&blocked_previous, &current),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_monotonicity(&previous, &current),
            RestartInspection::ReviewOnly
        );
        let mut rollback_receipt = receipts_current;
        rollback_receipt[0].checkpoint_sequence = receipts_previous[0].checkpoint_sequence;
        let rollback_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &rollback_receipt,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &rollback_current),
            RestartInspection::Deny
        );
        let mut rollback_registry_receipt = receipts_current;
        rollback_registry_receipt[0].registry_sequence = 2;
        let rollback_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &rollback_registry_receipt,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &rollback_current),
            RestartInspection::Deny
        );
        let rollback_floor = RecoveryFloor {
            checkpoint_sequence: 6,
            registry_sequence: 2,
        };
        let rollback_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &key,
            floor: &rollback_floor,
        }];
        let rollback_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &rollback_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &rollback_current),
            RestartInspection::Deny
        );
        let rollback_key = TrustedKey {
            key_id: key.key_id,
            public_key: key.public_key,
            registry_sequence: 2,
            first_sequence: key.first_sequence,
            last_sequence: key.last_sequence,
            revoked: key.revoked,
        };
        let rollback_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &rollback_key,
            floor: &floor_current,
        }];
        let rollback_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &rollback_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &rollback_current),
            RestartInspection::Deny
        );
        let empty_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &[],
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &empty_current),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_snapshot_link(&previous, &current),
            RestartInspection::ReviewOnly
        );
        // The snapshot junction is structurally valid, but the floor from
        // the second segment must not roll back below the previous floor.
        let rollback_checkpoint_floor = RecoveryFloor {
            checkpoint_sequence: 6,
            ..floor_current
        };
        let rollback_checkpoint_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &key,
            floor: &rollback_checkpoint_floor,
        }];
        let rollback_checkpoint_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &rollback_checkpoint_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&rollback_checkpoint_segment),
            RestartInspection::ReviewOnly
        );
        assert_eq!(
            inspect_transition_snapshot_link(&previous, &rollback_checkpoint_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_payload_integrity(&previous, &rollback_checkpoint_segment),
            RestartInspection::Deny
        );
        let rollback_registry_floor = RecoveryFloor {
            registry_sequence: 2,
            ..floor_current
        };
        let rollback_registry_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &key,
            floor: &rollback_registry_floor,
        }];
        let rollback_registry_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &rollback_registry_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&rollback_registry_segment),
            RestartInspection::ReviewOnly
        );
        assert_eq!(
            inspect_transition_snapshot_link(&previous, &rollback_registry_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_payload_integrity(&previous, &rollback_registry_segment),
            RestartInspection::Deny
        );
        // A valid hash junction does not permit an unexpected signer rotation.
        // Match the forged signed metadata to the rotated key, so only the
        // cross-segment signer identity guard can detect the change.
        let rotated_key = TrustedKey {
            key_id: "other-audit-key",
            public_key: [7; 32],
            ..key
        };
        let rotated_signed = SignedAnchor {
            key_id: "other-audit-key",
            public_key: [7; 32],
            ..signed_current.clone()
        };
        let rotated_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &rotated_signed,
            trusted_key: &rotated_key,
            floor: &floor_current,
        }];
        let rotated_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &rotated_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_snapshot_link(&previous, &rotated_current),
            RestartInspection::Deny
        );
        // An edge-only check would accept this junction even though an
        // earlier source bundle in the previous segment is blocked.
        let earlier_blocked_checkpoint = [RestartCheckpoint {
            sequence: 6,
            predecessor_digest: [5; 32],
            snapshot_digest: [6; 32],
            committed: true,
            hold: true,
            revoked: false,
        }];
        let earlier_blocked_signed = SignedAnchor {
            anchor: RestartAnchor {
                sequence: 6,
                predecessor_digest: [5; 32],
                snapshot_digest: [6; 32],
                externally_verified: true,
            },
            ..signed_previous.clone()
        };
        let earlier_blocked_evidence = [
            RecoveryEvidence {
                checkpoints: &earlier_blocked_checkpoint,
                payloads: &[b"older"],
                signed: &earlier_blocked_signed,
                trusted_key: &key,
                floor: &floor_previous,
            },
            RecoveryEvidence {
                checkpoints: &checkpoints_previous,
                payloads: payloads_previous,
                signed: &signed_previous,
                trusted_key: &key,
                floor: &floor_previous,
            },
        ];
        let earlier_blocked_receipts = [receipts_previous[0], receipts_previous[0]];
        let earlier_blocked_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &earlier_blocked_receipts,
            evidence: &earlier_blocked_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_transition_snapshot_link(&earlier_blocked_segment, &current),
            RestartInspection::Deny
        );
        // Standalone junction review must reject oversized original payloads
        // before any chain traversal, including on an otherwise valid edge.
        let oversized_junction_payload = vec![0u8; super::MAX_SNAPSHOT_BYTES + 1];
        let oversized_junction_payloads: &[&[u8]] = &[oversized_junction_payload.as_slice()];
        let oversized_junction_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_previous,
            payloads: oversized_junction_payloads,
            signed: &signed_previous,
            trusted_key: &key,
            floor: &floor_previous,
        }];
        let oversized_junction_previous = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &receipts_previous,
            evidence: &oversized_junction_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_transition_snapshot_link(&oversized_junction_previous, &current),
            RestartInspection::Deny
        );

        // A structurally linked junction is not reviewable when one of its
        // adjacent receipts falsifies the underlying source metadata.
        let wrong_junction_count = [ReviewReceipt {
            checkpoint_count: 2,
            ..receipts_current[0]
        }];
        let wrong_junction_count_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &wrong_junction_count,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_snapshot_link(&previous, &wrong_junction_count_current),
            RestartInspection::Deny
        );
        let wrong_junction_tip = [ReviewReceipt {
            checkpoint_sequence: 9,
            ..receipts_current[0]
        }];
        let wrong_junction_tip_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &wrong_junction_tip,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_snapshot_link(&previous, &wrong_junction_tip_current),
            RestartInspection::Deny
        );
        let wrong_junction_registry = [ReviewReceipt {
            registry_sequence: 4,
            ..receipts_current[0]
        }];
        let wrong_junction_registry_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &wrong_junction_registry,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_snapshot_link(&previous, &wrong_junction_registry_current),
            RestartInspection::Deny
        );

        assert_eq!(
            inspect_segment_signer_consistency(&previous),
            RestartInspection::ReviewOnly
        );
        // A legitimate signer cannot make an invented checkpoint count
        // or tip sequence in a receipt consistent with its original source.
        let inflated_signer_receipt = [ReviewReceipt {
            checkpoint_count: receipts_previous[0].checkpoint_count + 1,
            ..receipts_previous[0]
        }];
        let inflated_signer_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &inflated_signer_receipt,
            evidence: &evidence_previous,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_signer_consistency(&inflated_signer_segment),
            RestartInspection::Deny
        );
        let shifted_signer_receipt = [ReviewReceipt {
            checkpoint_sequence: receipts_previous[0].checkpoint_sequence + 1,
            ..receipts_previous[0]
        }];
        let shifted_signer_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &shifted_signer_receipt,
            evidence: &evidence_previous,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_signer_consistency(&shifted_signer_segment),
            RestartInspection::Deny
        );
        // A receipt's registry revision must name the exact source key
        // revision, even when both checkpoint counters and signer agree.
        let mismatched_signer_registry_receipt = [ReviewReceipt {
            registry_sequence: receipts_previous[0].registry_sequence + 1,
            ..receipts_previous[0]
        }];
        let mismatched_signer_registry_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &mismatched_signer_registry_receipt,
            evidence: &evidence_previous,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_signer_consistency(&mismatched_signer_registry_segment),
            RestartInspection::Deny
        );
        // Direct signer inspection must not overlook a missing receipt
        // commitment merely because the original key identity is stable.
        let absent_receipt_commitment = [ReviewReceipt {
            digest: [0; 32],
            ..receipts_previous[0]
        }];
        let absent_commitment_previous = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &absent_receipt_commitment,
            evidence: &evidence_previous,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_signer_consistency(&absent_commitment_previous),
            RestartInspection::Deny
        );

        let mut gap_checkpoints = checkpoints_current;
        gap_checkpoints[0].sequence = 9;
        let gap_evidence = [RecoveryEvidence {
            checkpoints: &gap_checkpoints,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let gap_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &gap_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_snapshot_link(&previous, &gap_current),
            RestartInspection::Deny
        );
        let mut wrong_predecessor = checkpoints_current;
        wrong_predecessor[0].predecessor_digest[0] ^= 1;
        let wrong_evidence = [RecoveryEvidence {
            checkpoints: &wrong_predecessor,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let wrong_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &wrong_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_snapshot_link(&previous, &wrong_current),
            RestartInspection::Deny
        );
        // The direct junction guard must not accept an otherwise correct
        // junction if either source contains invalid internal checkpoints.
        let prior_internal = [
            RestartCheckpoint {
                sequence: 6,
                predecessor_digest: [5; 32],
                snapshot_digest: [6; 32],
                committed: true,
                hold: true,
                revoked: false,
            },
            checkpoints_previous[0],
        ];
        let prior_internal_evidence = [RecoveryEvidence {
            checkpoints: &prior_internal,
            payloads: &[b"older", b"first"],
            signed: &signed_previous,
            trusted_key: &key,
            floor: &floor_previous,
        }];
        let blocked_previous = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &receipts_previous,
            evidence: &prior_internal_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_transition_snapshot_link(&blocked_previous, &current),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_signer_continuity(&blocked_previous, &current),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_segment_signer_consistency(&blocked_previous),
            RestartInspection::Deny
        );
        let current_internal = [
            checkpoints_current[0],
            RestartCheckpoint {
                sequence: 9,
                predecessor_digest: second,
                snapshot_digest: [9; 32],
                committed: true,
                hold: false,
                revoked: true,
            },
        ];
        let extended_anchor = SignedAnchor {
            anchor: RestartAnchor {
                sequence: 9,
                predecessor_digest: second,
                snapshot_digest: [9; 32],
                externally_verified: true,
            },
            ..signed_current.clone()
        };
        let current_internal_evidence = [RecoveryEvidence {
            checkpoints: &current_internal,
            payloads: &[b"second", b"later"],
            signed: &extended_anchor,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let revoked_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &current_internal_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_snapshot_link(&previous, &revoked_current),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &revoked_current),
            RestartInspection::Deny
        );
        // A direct snapshot lineage call must not accept an internally
        // connected segment backed by an explicitly revoked signer key.
        assert_eq!(
            inspect_segment_snapshot_continuity(&revoked_current),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_segment_signer_consistency(&revoked_current),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_snapshot_link(&previous, &current),
            RestartInspection::ReviewOnly
        );
        let empty_source = [RecoveryEvidence {
            checkpoints: &[],
            payloads: &[],
            signed: &signed_current,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let missing_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &empty_source,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_snapshot_link(&previous, &missing_current),
            RestartInspection::Deny
        );
        let missing_source = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &[],
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_snapshot_link(&previous, &missing_source),
            RestartInspection::Deny
        );
        let mut replay_checkpoint = checkpoints_current;
        replay_checkpoint[0].sequence = 7;
        let replay_evidence = [RecoveryEvidence {
            checkpoints: &replay_checkpoint,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let replay_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &replay_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_snapshot_link(&previous, &replay_current),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &current),
            RestartInspection::ReviewOnly
        );
        // Direct signer continuity cannot bypass source payload budgets.
        // The boundary signer and receipt metadata remain valid here.
        let excessive_signer_payload = vec![0u8; MAX_SNAPSHOT_BYTES + 1];
        let excessive_signer_payloads: &[&[u8]] = &[excessive_signer_payload.as_slice()];
        let excessive_signer_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_previous,
            payloads: excessive_signer_payloads,
            signed: &signed_previous,
            trusted_key: &key,
            floor: &floor_previous,
        }];
        let excessive_signer_previous = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &receipts_previous,
            evidence: &excessive_signer_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_transition_signer_continuity(&excessive_signer_previous, &current),
            RestartInspection::Deny
        );
        // Direct signer inspection must enforce the combined segment limit
        // before checking the adjoining keys. Even if the boundary keys and
        // checkpoint chains match, excess audit links are not admissible.
        let excess_links = vec![links_previous[0]; MAX_AUDIT_LINKS];
        let excessive_links_previous = AuditSegmentEvidence {
            links: &excess_links,
            receipts: &receipts_previous,
            evidence: &evidence_previous,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_transition_signer_continuity(&excessive_links_previous, &current),
            RestartInspection::Deny
        );
        // A mismatch between audit links and original receipts must also
        // fail closed, even when the source signer pair is consistent.
        let missing_links_previous = AuditSegmentEvidence {
            links: &[],
            receipts: &receipts_previous,
            evidence: &evidence_previous,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_transition_signer_continuity(&missing_links_previous, &current),
            RestartInspection::Deny
        );
        // A stable signer is not sufficient if the receipt metadata does
        // not match the underlying source's checkpoint and key revision.
        let forged_signer_receipt = [ReviewReceipt {
            registry_sequence: receipts_current[0].registry_sequence + 1,
            ..receipts_current[0]
        }];
        let forged_signer_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &forged_signer_receipt,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &forged_signer_current),
            RestartInspection::Deny
        );
        let forged_signer_count = [ReviewReceipt {
            checkpoint_count: 2,
            ..receipts_current[0]
        }];
        let forged_count_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &forged_signer_count,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &forged_count_current),
            RestartInspection::Deny
        );
        let forged_signer_end = [ReviewReceipt {
            checkpoint_sequence: receipts_current[0].checkpoint_sequence + 1,
            ..receipts_current[0]
        }];
        let forged_end_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &forged_signer_end,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &forged_end_current),
            RestartInspection::Deny
        );

        let different_key_id = TrustedKey {
            key_id: "different-key",
            public_key: key.public_key,
            registry_sequence: key.registry_sequence,
            first_sequence: key.first_sequence,
            last_sequence: key.last_sequence,
            revoked: false,
        };
        let different_identity = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &different_key_id,
            floor: &floor_current,
        }];
        let rotated_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &different_identity,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &rotated_current),
            RestartInspection::Deny
        );
        let different_public_key = TrustedKey {
            key_id: key.key_id,
            public_key: [7; 32],
            registry_sequence: key.registry_sequence,
            first_sequence: key.first_sequence,
            last_sequence: key.last_sequence,
            revoked: false,
        };
        let different_identity = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &different_public_key,
            floor: &floor_current,
        }];
        let rotated_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &different_identity,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &rotated_current),
            RestartInspection::Deny
        );
        let revoked_key = TrustedKey {
            key_id: key.key_id,
            public_key: key.public_key,
            registry_sequence: key.registry_sequence,
            first_sequence: key.first_sequence,
            last_sequence: key.last_sequence,
            revoked: true,
        };
        let revoked_identity = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &revoked_key,
            floor: &floor_current,
        }];
        let revoked_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &revoked_identity,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &revoked_current),
            RestartInspection::Deny
        );
        let expanded_key = TrustedKey {
            key_id: key.key_id,
            public_key: key.public_key,
            registry_sequence: key.registry_sequence,
            first_sequence: key.first_sequence,
            last_sequence: 9,
            revoked: false,
        };
        let expanded_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &expanded_key,
            floor: &floor_current,
        }];
        let expanded_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &expanded_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &expanded_current),
            RestartInspection::Deny
        );
        let shifted_key = TrustedKey {
            key_id: key.key_id,
            public_key: key.public_key,
            registry_sequence: key.registry_sequence,
            first_sequence: 8,
            last_sequence: key.last_sequence,
            revoked: false,
        };
        let shifted_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &shifted_key,
            floor: &floor_current,
        }];
        let shifted_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &shifted_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &shifted_current),
            RestartInspection::Deny
        );
        let expired_key = TrustedKey {
            key_id: key.key_id,
            public_key: key.public_key,
            registry_sequence: key.registry_sequence,
            first_sequence: key.first_sequence,
            last_sequence: 7,
            revoked: false,
        };
        let expired_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &expired_key,
            floor: &floor_current,
        }];
        let expired_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &expired_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &expired_current),
            RestartInspection::Deny
        );
        let missing_identity = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &[],
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &missing_identity),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_segment_signer_consistency(&previous),
            RestartInspection::ReviewOnly
        );
        let repeated_evidence = [
            RecoveryEvidence {
                checkpoints: &checkpoints_previous,
                payloads: payloads_previous,
                signed: &signed_previous,
                trusted_key: &key,
                floor: &floor_previous,
            },
            RecoveryEvidence {
                checkpoints: &checkpoints_previous,
                payloads: payloads_previous,
                signed: &signed_previous,
                trusted_key: &key,
                floor: &floor_previous,
            },
        ];
        let repeated_receipts = [receipts_previous[0], receipts_previous[0]];
        let repeated_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &repeated_receipts,
            evidence: &repeated_evidence,
            expected: &expected_previous,
        };
        // Repeating the same source and floor is a replay, not valid signer
        // continuity. The direct signer gate must fail closed.
        assert_eq!(
            inspect_segment_signer_consistency(&repeated_segment),
            RestartInspection::Deny
        );
        let changed_middle_key = TrustedKey {
            key_id: "unannounced-key",
            public_key: key.public_key,
            registry_sequence: key.registry_sequence,
            first_sequence: key.first_sequence,
            last_sequence: key.last_sequence,
            revoked: false,
        };
        let changed_evidence = [
            RecoveryEvidence {
                checkpoints: &checkpoints_previous,
                payloads: payloads_previous,
                signed: &signed_previous,
                trusted_key: &key,
                floor: &floor_previous,
            },
            RecoveryEvidence {
                checkpoints: &checkpoints_previous,
                payloads: payloads_previous,
                signed: &signed_previous,
                trusted_key: &changed_middle_key,
                floor: &floor_previous,
            },
        ];
        let changed_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &repeated_receipts,
            evidence: &changed_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_signer_consistency(&changed_segment),
            RestartInspection::Deny
        );
        let missing_receipt_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &receipts_previous,
            evidence: &repeated_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_signer_consistency(&missing_receipt_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_segment_snapshot_continuity(&previous),
            RestartInspection::ReviewOnly
        );
        // Connected checkpoint chains must not be accepted with a receipt
        // that has no content commitment at all.
        let missing_digest_receipt = [ReviewReceipt {
            digest: [0; 32],
            ..receipts_previous[0]
        }];
        let missing_digest_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &missing_digest_receipt,
            evidence: &evidence_previous,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&missing_digest_segment),
            RestartInspection::Deny
        );
        // Structural checkpoint continuity alone must not accept an
        // impossible recovery floor above its own verified checkpoint tip.
        let elevated_floor = RecoveryFloor {
            checkpoint_sequence: 8,
            ..floor_previous
        };
        let elevated_floor_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_previous,
            payloads: payloads_previous,
            signed: &signed_previous,
            trusted_key: &key,
            floor: &elevated_floor,
        }];
        let elevated_floor_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &receipts_previous,
            evidence: &elevated_floor_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&elevated_floor_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_segment_signer_consistency(&elevated_floor_segment),
            RestartInspection::Deny
        );
        // A floor registry revision cannot exceed its source's registry.
        let elevated_registry_floor = RecoveryFloor {
            registry_sequence: 4,
            ..floor_previous
        };
        let elevated_registry_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_previous,
            payloads: payloads_previous,
            signed: &signed_previous,
            trusted_key: &key,
            floor: &elevated_registry_floor,
        }];
        let elevated_registry_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &receipts_previous,
            evidence: &elevated_registry_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&elevated_registry_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_segment_signer_consistency(&elevated_registry_segment),
            RestartInspection::Deny
        );
        // Direct snapshot-continuity review must enforce audit resource
        // limits before walking checkpoint chains, even with matching counts.
        let oversized_payload = vec![0u8; super::MAX_SNAPSHOT_BYTES + 1];
        let oversized_source_payloads: &[&[u8]] = &[oversized_payload.as_slice()];
        let oversized_source_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_previous,
            payloads: oversized_source_payloads,
            signed: &signed_previous,
            trusted_key: &key,
            floor: &floor_previous,
        }];
        let oversized_source = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &receipts_previous,
            evidence: &oversized_source_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&oversized_source),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_segment_signer_consistency(&oversized_source),
            RestartInspection::Deny
        );
        let excessive_evidence: Vec<RecoveryEvidence<'_>> = (0..=MAX_AUDIT_LINKS)
            .map(|_| RecoveryEvidence {
                checkpoints: &checkpoints_previous,
                payloads: payloads_previous,
                signed: &signed_previous,
                trusted_key: &key,
                floor: &floor_previous,
            })
            .collect();
        let excessive_receipts = vec![receipts_previous[0]; MAX_AUDIT_LINKS + 1];
        let excessive_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &excessive_receipts,
            evidence: &excessive_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&excessive_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_segment_signer_consistency(&excessive_segment),
            RestartInspection::Deny
        );

        let linked_evidence = [
            RecoveryEvidence {
                checkpoints: &checkpoints_previous,
                payloads: payloads_previous,
                signed: &signed_previous,
                trusted_key: &key,
                floor: &floor_previous,
            },
            RecoveryEvidence {
                checkpoints: &checkpoints_current,
                payloads: payloads_current,
                signed: &signed_current,
                trusted_key: &key,
                floor: &floor_current,
            },
        ];
        let linked_receipts = [receipts_previous[0], receipts_current[0]];
        let linked_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &linked_receipts,
            evidence: &linked_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&linked_segment),
            RestartInspection::ReviewOnly
        );
        // Direct use must validate the complete internal chain of a source,
        // not only the first and last checkpoint.
        let internal_checkpoints = [checkpoints_previous[0], checkpoints_current[0]];
        let internal_payloads: &[&[u8]] = &[b"first", b"second"];
        let internally_linked_evidence = [RecoveryEvidence {
            checkpoints: &internal_checkpoints,
            payloads: internal_payloads,
            signed: &signed_current,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let internal_receipts = [ReviewReceipt {
            checkpoint_count: 2,
            ..receipts_current[0]
        }];
        let internally_linked = AuditSegmentEvidence {
            links: &links_current,
            receipts: &internal_receipts,
            evidence: &internally_linked_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&internally_linked),
            RestartInspection::ReviewOnly
        );
        let mismatched_internal_receipt = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &internally_linked_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&mismatched_internal_receipt),
            RestartInspection::Deny
        );
        let forged_end_receipt = [ReviewReceipt {
            checkpoint_sequence: receipts_current[0].checkpoint_sequence + 1,
            ..receipts_current[0]
        }];
        let forged_end_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &forged_end_receipt,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&forged_end_segment),
            RestartInspection::Deny
        );
        let forged_registry_receipt = [ReviewReceipt {
            registry_sequence: receipts_current[0].registry_sequence + 1,
            ..receipts_current[0]
        }];
        let forged_registry_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &forged_registry_receipt,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&forged_registry_segment),
            RestartInspection::Deny
        );
        let blocked_checkpoints = [
            RestartCheckpoint {
                hold: true,
                ..checkpoints_previous[0]
            },
            checkpoints_current[0],
        ];
        let blocked_evidence = [RecoveryEvidence {
            checkpoints: &blocked_checkpoints,
            payloads: internal_payloads,
            signed: &signed_current,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let blocked_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &blocked_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&blocked_segment),
            RestartInspection::Deny
        );
        let revoked_checkpoints = [
            RestartCheckpoint {
                revoked: true,
                ..checkpoints_previous[0]
            },
            checkpoints_current[0],
        ];
        let revoked_evidence = [RecoveryEvidence {
            checkpoints: &revoked_checkpoints,
            payloads: internal_payloads,
            signed: &signed_current,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let revoked_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &revoked_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&revoked_segment),
            RestartInspection::Deny
        );
        let skipped_checkpoints = [
            RestartCheckpoint {
                sequence: 6,
                ..checkpoints_previous[0]
            },
            checkpoints_current[0],
        ];
        let skipped_evidence = [RecoveryEvidence {
            checkpoints: &skipped_checkpoints,
            payloads: internal_payloads,
            signed: &signed_current,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let skipped_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &skipped_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&skipped_segment),
            RestartInspection::Deny
        );

        let duplicate_evidence = [
            RecoveryEvidence {
                checkpoints: &checkpoints_previous,
                payloads: payloads_previous,
                signed: &signed_previous,
                trusted_key: &key,
                floor: &floor_previous,
            },
            RecoveryEvidence {
                checkpoints: &checkpoints_previous,
                payloads: payloads_previous,
                signed: &signed_previous,
                trusted_key: &key,
                floor: &floor_previous,
            },
        ];
        let duplicate_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &linked_receipts,
            evidence: &duplicate_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&duplicate_segment),
            RestartInspection::Deny
        );
        let mut gap_checkpoint = checkpoints_current;
        gap_checkpoint[0].sequence = 9;
        let gap_evidence = [
            RecoveryEvidence {
                checkpoints: &checkpoints_previous,
                payloads: payloads_previous,
                signed: &signed_previous,
                trusted_key: &key,
                floor: &floor_previous,
            },
            RecoveryEvidence {
                checkpoints: &gap_checkpoint,
                payloads: payloads_current,
                signed: &signed_current,
                trusted_key: &key,
                floor: &floor_current,
            },
        ];
        let gap_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &linked_receipts,
            evidence: &gap_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&gap_segment),
            RestartInspection::Deny
        );
        let mut changed_predecessor = checkpoints_current;
        changed_predecessor[0].predecessor_digest[0] ^= 1;
        let changed_evidence = [
            RecoveryEvidence {
                checkpoints: &checkpoints_previous,
                payloads: payloads_previous,
                signed: &signed_previous,
                trusted_key: &key,
                floor: &floor_previous,
            },
            RecoveryEvidence {
                checkpoints: &changed_predecessor,
                payloads: payloads_current,
                signed: &signed_current,
                trusted_key: &key,
                floor: &floor_current,
            },
        ];
        let changed_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &linked_receipts,
            evidence: &changed_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&changed_segment),
            RestartInspection::Deny
        );
        let missing_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &linked_receipts,
            evidence: &evidence_previous,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_snapshot_continuity(&missing_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_evidence_budget(&previous, &current),
            RestartInspection::ReviewOnly
        );
        let max_payload = vec![0u8; 1_048_576];
        let large_payloads: &[&[u8]] = &[max_payload.as_slice()];
        let large_evidence: Vec<RecoveryEvidence<'_>> = (0..9)
            .map(|_| RecoveryEvidence {
                checkpoints: &checkpoints_current,
                payloads: large_payloads,
                signed: &signed_current,
                trusted_key: &key,
                floor: &floor_current,
            })
            .collect();
        let large_receipts = vec![receipts_current[0]; 9];
        let oversized_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &large_receipts,
            evidence: &large_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_evidence_budget(&previous, &oversized_current),
            RestartInspection::Deny
        );
        let excessive_checkpoints = vec![checkpoints_current[0]; 256];
        let tiny_payloads: Vec<&[u8]> = vec![b"second".as_slice(); 256];
        let excess_evidence: Vec<RecoveryEvidence<'_>> = (0..5)
            .map(|_| RecoveryEvidence {
                checkpoints: &excessive_checkpoints,
                payloads: &tiny_payloads,
                signed: &signed_current,
                trusted_key: &key,
                floor: &floor_current,
            })
            .collect();
        let excess_receipts = vec![receipts_current[0]; 5];
        let excessive_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &excess_receipts,
            evidence: &excess_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_evidence_budget(&previous, &excessive_current),
            RestartInspection::Deny
        );
        // A combined two-segment review must never exceed the audit-link budget.
        let oversized_links = vec![links_previous[0]; MAX_AUDIT_LINKS];
        let oversized_receipts = vec![receipts_previous[0]; MAX_AUDIT_LINKS];
        let oversized_sources: Vec<RecoveryEvidence<'_>> = (0..MAX_AUDIT_LINKS)
            .map(|_| RecoveryEvidence {
                checkpoints: &checkpoints_previous,
                payloads: payloads_previous,
                signed: &signed_previous,
                trusted_key: &key,
                floor: &floor_previous,
            })
            .collect();
        let oversized_previous = AuditSegmentEvidence {
            links: &oversized_links,
            receipts: &oversized_receipts,
            evidence: &oversized_sources,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_transition_evidence_budget(&oversized_previous, &current),
            RestartInspection::Deny
        );
        let mismatched_links = AuditSegmentEvidence {
            links: &[],
            receipts: &receipts_previous,
            evidence: &evidence_previous,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_transition_evidence_budget(&mismatched_links, &current),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_evidence_budget(&previous, &current),
            RestartInspection::ReviewOnly
        );
        let missing_payloads = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: &[],
            signed: &signed_current,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let mismatched_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &missing_payloads,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_evidence_budget(&previous, &mismatched_current),
            RestartInspection::Deny
        );
        let never_called = CountingWitness(std::cell::Cell::new(0));
        let invalid_floor = RecoveryFloor {
            checkpoint_sequence: 0,
            registry_sequence: 3,
        };
        let invalid_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &key,
            floor: &invalid_floor,
        }];
        let invalid_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &invalid_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &invalid_current,
                Some(&never_called),
                &verifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(never_called.0.get(), 0);
        let invalid_prior_floor = RecoveryFloor {
            checkpoint_sequence: 0,
            registry_sequence: 3,
        };
        let invalid_previous_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_previous,
            payloads: payloads_previous,
            signed: &signed_previous,
            trusted_key: &key,
            floor: &invalid_prior_floor,
        }];
        let invalid_previous = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &receipts_previous,
            evidence: &invalid_previous_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_custodied_audit_transition(
                &invalid_previous,
                &current,
                Some(&never_called),
                &verifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(never_called.0.get(), 0);
        // Corrupted receipt linkage must reject before invoking custody.
        let bad_receipt = [ReviewReceipt {
            digest: [0; 32],
            ..receipts_current[0]
        }];
        let bad_receipt_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &bad_receipt,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &bad_receipt_segment,
                Some(&never_called),
                &verifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(never_called.0.get(), 0);
        let bad_links = [AuditLink {
            receipt_digest: [1; 32],
            ..links_previous[0]
        }];
        let bad_link_segment = AuditSegmentEvidence {
            links: &bad_links,
            receipts: &receipts_previous,
            evidence: &evidence_previous,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_custodied_audit_transition(
                &bad_link_segment,
                &current,
                Some(&never_called),
                &verifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(never_called.0.get(), 0);
        let wrong_source_count = [ReviewReceipt {
            checkpoint_count: 2,
            ..receipts_current[0]
        }];
        let mismatched_count_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &wrong_source_count,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &mismatched_count_current,
                Some(&never_called),
                &verifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(never_called.0.get(), 0);
        let wrong_source_registry = [ReviewReceipt {
            registry_sequence: receipts_previous[0].registry_sequence + 1,
            ..receipts_previous[0]
        }];
        let mismatched_registry_previous = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &wrong_source_registry,
            evidence: &evidence_previous,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_custodied_audit_transition(
                &mismatched_registry_previous,
                &current,
                Some(&never_called),
                &verifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(never_called.0.get(), 0);
        // Direct signer entrypoints also fail closed on malformed anchors.
        let zero_signature = SignedAnchor {
            signature: [0; 64],
            ..signed_current.clone()
        };
        let zero_signature_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &zero_signature,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let malformed_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &zero_signature_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_segment_signer_consistency(&malformed_current),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &malformed_current),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &malformed_current,
                Some(&never_called),
                &verifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(never_called.0.get(), 0);

        let invalid_anchor = SignedAnchor {
            anchor: RestartAnchor {
                externally_verified: false,
                ..signed_previous.anchor
            },
            ..signed_previous.clone()
        };
        let invalid_anchor_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_previous,
            payloads: payloads_previous,
            signed: &invalid_anchor,
            trusted_key: &key,
            floor: &floor_previous,
        }];
        let malformed_previous = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &receipts_previous,
            evidence: &invalid_anchor_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_signer_consistency(&malformed_previous),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_signer_continuity(&malformed_previous, &current),
            RestartInspection::Deny
        );
        assert_eq!(never_called.0.get(), 0);

        let long_key_id = "x".repeat(MAX_KEY_ID_BYTES + 1);
        let oversized_key = TrustedKey {
            key_id: &long_key_id,
            ..key.clone()
        };
        let oversized_signed = SignedAnchor {
            key_id: &long_key_id,
            ..signed_current.clone()
        };
        let oversized_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &oversized_signed,
            trusted_key: &oversized_key,
            floor: &floor_current,
        }];
        let oversized_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &oversized_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_segment_signer_consistency(&oversized_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &oversized_segment),
            RestartInspection::Deny
        );
        // Independently callable signer checks must bind anchors to the final
        // source checkpoint even before full payload or signature validation.
        let wrong_current_anchor = SignedAnchor {
            anchor: RestartAnchor {
                sequence: 7,
                ..signed_current.anchor
            },
            ..signed_current.clone()
        };
        let wrong_current_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &wrong_current_anchor,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let wrong_current_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &wrong_current_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_segment_signer_consistency(&wrong_current_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &wrong_current_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &wrong_current_segment,
                Some(&never_called),
                &verifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(never_called.0.get(), 0);

        let wrong_previous_anchor = SignedAnchor {
            anchor: RestartAnchor {
                predecessor_digest: [3; 32],
                ..signed_previous.anchor
            },
            ..signed_previous.clone()
        };
        let wrong_previous_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_previous,
            payloads: payloads_previous,
            signed: &wrong_previous_anchor,
            trusted_key: &key,
            floor: &floor_previous,
        }];
        let wrong_previous_segment = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &receipts_previous,
            evidence: &wrong_previous_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_segment_signer_consistency(&wrong_previous_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_signer_continuity(&wrong_previous_segment, &current),
            RestartInspection::Deny
        );
        let wrong_snapshot_anchor = SignedAnchor {
            anchor: RestartAnchor {
                snapshot_digest: [3; 32],
                ..signed_current.anchor
            },
            ..signed_current.clone()
        };
        let wrong_snapshot_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &wrong_snapshot_anchor,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let wrong_snapshot_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &wrong_snapshot_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_segment_signer_consistency(&wrong_snapshot_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &wrong_snapshot_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_segment_signer_consistency(&current),
            RestartInspection::ReviewOnly
        );
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &current),
            RestartInspection::ReviewOnly
        );
        // Standalone signer continuity must reject zero and decreasing key
        // revisions without relying on a separate monotonicity review.
        let zero_registry_key = TrustedKey {
            registry_sequence: 0,
            ..key.clone()
        };
        let zero_registry_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &zero_registry_key,
            floor: &floor_current,
        }];
        let zero_registry_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &zero_registry_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &zero_registry_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_segment_signer_consistency(&zero_registry_segment),
            RestartInspection::Deny
        );
        let older_registry_key = TrustedKey {
            registry_sequence: 2,
            ..key.clone()
        };
        let older_registry_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &older_registry_key,
            floor: &floor_current,
        }];
        let older_registry_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &older_registry_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_segment_signer_consistency(&older_registry_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &older_registry_segment),
            RestartInspection::Deny
        );
        let newer_registry_key = TrustedKey {
            registry_sequence: 4,
            ..key.clone()
        };
        let newer_registry_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &newer_registry_key,
            floor: &floor_current,
        }];
        let newer_registry_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &newer_registry_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &newer_registry_segment),
            RestartInspection::Deny
        );
        // Advancing the registry remains reviewable only when the adjacent
        // receipt explicitly reflects the same source registry revision.
        let newer_registry_receipt = [ReviewReceipt {
            registry_sequence: newer_registry_key.registry_sequence,
            ..receipts_current[0]
        }];
        let aligned_newer_registry = AuditSegmentEvidence {
            links: &links_current,
            receipts: &newer_registry_receipt,
            evidence: &newer_registry_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &aligned_newer_registry),
            RestartInspection::ReviewOnly
        );
        assert_eq!(
            inspect_transition_signer_continuity(&previous, &current),
            RestartInspection::ReviewOnly
        );
        // A forged receipt in the second segment can be recomposed into a
        // locally valid audit link and expectation, but it must not cause even
        // the first segment's external signature verifier to be called.
        let falsified_receipts = [ReviewReceipt {
            digest: [13; 32],
            ..receipts_current[0]
        }];
        let falsified_link_digest =
            audit_link_digest(11, &digest_previous, &falsified_receipts[0].digest)
                .unwrap_or([0; 32]);
        let falsified_links = [AuditLink {
            receipt_digest: falsified_receipts[0].digest,
            link_digest: falsified_link_digest,
            ..links_current[0]
        }];
        let falsified_expectation = AuditChainExpectation {
            final_digest: falsified_link_digest,
            ..expected_current
        };
        let falsified_current = AuditSegmentEvidence {
            links: &falsified_links,
            receipts: &falsified_receipts,
            evidence: &evidence_current,
            expected: &falsified_expectation,
        };
        assert_eq!(
            inspect_bound_audit_receipts(
                falsified_current.links,
                falsified_current.receipts,
                Some(falsified_current.expected)
            ),
            RestartInspection::ReviewOnly
        );
        let zero_verifier = CountingVerifier(std::cell::Cell::new(0));
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &falsified_current,
                Some(&never_called),
                &zero_verifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(zero_verifier.0.get(), 0);
        assert_eq!(never_called.0.get(), 0);

        // A standalone monotonicity check must deny receipt intervals that
        // overlap or skip checkpoint sequences, even when end numbers rise.
        let overlap_receipt = [ReviewReceipt {
            checkpoint_count: 2,
            ..receipts_current[0]
        }];
        let overlap_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &overlap_receipt,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &overlap_segment),
            RestartInspection::Deny
        );
        let gap_receipt = [ReviewReceipt {
            checkpoint_sequence: receipts_current[0].checkpoint_sequence + 1,
            ..receipts_current[0]
        }];
        let gap_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &gap_receipt,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &gap_segment),
            RestartInspection::Deny
        );
        let impossible_receipt = [ReviewReceipt {
            checkpoint_count: 0,
            ..receipts_current[0]
        }];
        let impossible_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &impossible_receipt,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &impossible_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_monotonicity(&previous, &current),
            RestartInspection::ReviewOnly
        );
        // Direct monotonicity review must reject impossible or zero counters.
        let missing_current_registry = [ReviewReceipt {
            registry_sequence: 0,
            ..receipts_current[0]
        }];
        let missing_registry_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &missing_current_registry,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &missing_registry_segment),
            RestartInspection::Deny
        );
        let impossible_current_floor = RecoveryFloor {
            checkpoint_sequence: 9,
            registry_sequence: 3,
        };
        let impossible_floor_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &key,
            floor: &impossible_current_floor,
        }];
        let impossible_floor_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &impossible_floor_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &impossible_floor_segment),
            RestartInspection::Deny
        );
        let future_registry_floor = RecoveryFloor {
            checkpoint_sequence: 8,
            registry_sequence: 4,
        };
        let future_registry_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: payloads_current,
            signed: &signed_current,
            trusted_key: &key,
            floor: &future_registry_floor,
        }];
        let future_registry_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &future_registry_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &future_registry_segment),
            RestartInspection::Deny
        );
        let inconsistent_receipt = [ReviewReceipt {
            registry_sequence: 4,
            ..receipts_current[0]
        }];
        let inconsistent_registry_segment = AuditSegmentEvidence {
            links: &links_current,
            receipts: &inconsistent_receipt,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_monotonicity(&previous, &inconsistent_registry_segment),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_transition_monotonicity(&previous, &current),
            RestartInspection::ReviewOnly
        );
        // Both independently supplied custody endpoints must be verified:
        // acceptance of the previous segment cannot authorize the next.
        let first_only_witness = FirstOnlyWitness(expected_previous, std::cell::Cell::new(0));
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &current,
                Some(&first_only_witness),
                &verifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(first_only_witness.1.get(), 2);
        // Rejecting the preceding endpoint must short-circuit custody:
        // the next endpoint must never be consulted after the first denial.
        let second_only_witness = FirstOnlyWitness(expected_current, std::cell::Cell::new(0));
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &current,
                Some(&second_only_witness),
                &verifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(second_only_witness.1.get(), 1);
        let witness = TestWitness([expected_previous, expected_current]);
        assert_eq!(
            inspect_custodied_audit_transition(&previous, &current, Some(&witness), &verifier),
            RestartInspection::ReviewOnly
        );
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &current,
                None::<&TestWitness>,
                &verifier
            ),
            RestartInspection::Deny
        );
        // Absence of the custody witness must fail before any signature
        // callback; do not perform externally delegated work on a request
        // that is already guaranteed to be denied.
        let missing_witness_verifier = CountingVerifier(std::cell::Cell::new(0));
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &current,
                None::<&TestWitness>,
                &missing_witness_verifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(missing_witness_verifier.0.get(), 0);
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &current,
                Some(&witness),
                &RejectVerifier
            ),
            RestartInspection::Deny
        );
        let changed_payloads: &[&[u8]] = &[b"SECOND"];
        let changed_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_current,
            payloads: changed_payloads,
            signed: &signed_current,
            trusted_key: &key,
            floor: &floor_current,
        }];
        let changed_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &changed_evidence,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &changed_current,
                Some(&witness),
                &verifier,
            ),
            RestartInspection::Deny
        );
        // Complete receipt and payload revalidation precedes external custody.
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &changed_current,
                Some(&never_called),
                &verifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(never_called.0.get(), 0);
        let changed_prior_payloads: &[&[u8]] = &[b"FIRST"];
        let changed_prior_evidence = [RecoveryEvidence {
            checkpoints: &checkpoints_previous,
            payloads: changed_prior_payloads,
            signed: &signed_previous,
            trusted_key: &key,
            floor: &floor_previous,
        }];
        let changed_prior = AuditSegmentEvidence {
            links: &links_previous,
            receipts: &receipts_previous,
            evidence: &changed_prior_evidence,
            expected: &expected_previous,
        };
        assert_eq!(
            inspect_custodied_audit_transition(
                &changed_prior,
                &current,
                Some(&never_called),
                &verifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(never_called.0.get(), 0);
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &current,
                Some(&never_called),
                &RejectVerifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(never_called.0.get(), 0);
        // Verify both source signatures before consulting any custody
        // witness: a valid first signature cannot mask a rejected second.
        let first_only_verifier = FirstOnlyVerifier(
            anchor_message_v2(&signed_previous.anchor, &key).unwrap_or_default(),
            std::cell::Cell::new(0),
        );
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &current,
                Some(&never_called),
                &first_only_verifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(first_only_verifier.1.get(), 2);
        assert_eq!(never_called.0.get(), 0);
        // Rejecting the preceding signature must short-circuit the second
        // signature and all custody callbacks, even when the second message
        // would otherwise be accepted by this test-only adapter.
        let second_only_verifier = FirstOnlyVerifier(
            anchor_message_v2(&signed_current.anchor, &key).unwrap_or_default(),
            std::cell::Cell::new(0),
        );
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &current,
                Some(&never_called),
                &second_only_verifier,
            ),
            RestartInspection::Deny
        );
        assert_eq!(second_only_verifier.1.get(), 1);
        assert_eq!(never_called.0.get(), 0);
        // The second segment's corrupted bytes must be rejected before any
        // verifier call on the otherwise valid first segment.
        let verifier_counter = CountingVerifier(std::cell::Cell::new(0));
        assert_eq!(
            inspect_transition_payload_integrity(&previous, &changed_current),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &changed_current,
                Some(&never_called),
                &verifier_counter,
            ),
            RestartInspection::Deny
        );
        assert_eq!(verifier_counter.0.get(), 0);
        assert_eq!(never_called.0.get(), 0);
        assert_eq!(
            inspect_transition_payload_integrity(&changed_prior, &current),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_custodied_audit_transition(
                &changed_prior,
                &current,
                Some(&never_called),
                &verifier_counter,
            ),
            RestartInspection::Deny
        );
        assert_eq!(verifier_counter.0.get(), 0);
        assert_eq!(
            inspect_transition_payload_integrity(&previous, &current),
            RestartInspection::ReviewOnly
        );
        // Correct original payloads cannot redeem an invented receipt tip
        // in a direct transition integrity check.
        let forged_payload_receipts = [ReviewReceipt {
            checkpoint_sequence: receipts_current[0].checkpoint_sequence + 1,
            ..receipts_current[0]
        }];
        let forged_payload_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &forged_payload_receipts,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_payload_integrity(&previous, &forged_payload_current),
            RestartInspection::Deny
        );
        // An unchanged source and valid segment boundary cannot redeem
        // a nonzero but forged receipt fingerprint in a direct payload call.
        let mut forged_fingerprint = receipts_current[0].digest;
        forged_fingerprint[0] ^= 1;
        let wrong_fingerprint_receipts = [ReviewReceipt {
            digest: forged_fingerprint,
            ..receipts_current[0]
        }];
        let wrong_fingerprint_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &wrong_fingerprint_receipts,
            evidence: &evidence_current,
            expected: &expected_current,
        };
        assert_eq!(
            inspect_transition_payload_integrity(&previous, &wrong_fingerprint_current),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &current,
                Some(&never_called),
                &verifier_counter,
            ),
            RestartInspection::ReviewOnly
        );
        assert_eq!(verifier_counter.0.get(), 2);
        assert_eq!(never_called.0.get(), 2);
        let wrong_expected = AuditChainExpectation {
            first_sequence: 12,
            ..expected_current
        };
        let wrong_current = AuditSegmentEvidence {
            links: &links_current,
            receipts: &receipts_current,
            evidence: &evidence_current,
            expected: &wrong_expected,
        };
        // Exact payloads and receipts are insufficient if the expected
        // audit-chain endpoint does not bind to those submitted links.
        assert_eq!(
            inspect_transition_payload_integrity(&previous, &wrong_current),
            RestartInspection::Deny
        );
        assert_eq!(
            inspect_custodied_audit_transition(
                &previous,
                &wrong_current,
                Some(&witness),
                &verifier
            ),
            RestartInspection::Deny
        );
    }
}
