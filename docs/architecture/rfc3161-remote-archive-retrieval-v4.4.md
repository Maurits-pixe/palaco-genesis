# PALACO INDUSTRIE v4.4 — Independent Archive Retrieval & Freshness Verification

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, root promotion, issuance, trusted-time authorization or automatic recovery.

## Built

`tools/rfc3161_remote_archive_retrieval.py` introduces two read-only verification components:

1. `retrieve_pinned_archive_response` uses Python's verified PKIX TLS
   and hostname checking, externally pinned SHA-256 of the certificate
   leaf SPKI, one bounded HTTPS GET for each independently approved
   archive hostname and strict fixed-path endpoint. A five-second
   connection timeout, no HTTP proxy, redirects, HTTP errors,
   arbitrary ports, URL credentials, URL query or fragments,
   compressed/transfer-encoded bodies, unexpected media types,
   truncated payloads and bodies over 8 KiB are rejected.
   The TLS certificate's SPKI is verified before processing the HTTP
   response. The caller must enforce trusted DNS resolution and network
   egress restrictions; hostname validation alone does not prevent
   DNS-to-private-address SSRF if untrusted endpoints were accepted.
2. `verify_independent_remote_archive_freshness` first re-verifies
   the complete v4.3 independent receipt-custody challenge, then
   retrieves independently signed, canonical JSON freshness
   declarations from **at least two distinct trusted archive
   organizations**. Each declaration is Ed25519 signed with a
   separately authenticated key and binds the archive identity,
   exact v4.3 custody challenge hash, custody challenge nonce,
   exact terminal receipt and receipt-sequence commitment,
   external request nonce, and an archive-*claimed* observation time.

Freshness claims must lie within an externally authenticated
evaluation time minus 3,600 seconds and must not be in the future
relative to that external time. The verifier rejects mismatched
nonces, manipulated receipt hashes, forged signatures, repeated
keys or organizations, revoked or unknown archive identities and
all retrieved response formatting and network errors.

## Security assumptions and critical limitations

The external API hostnames, independently retained SPKI fingerprints,
archive signing keys and affiliations, revocation status, challenge
nonce and trusted evaluation time are **caller-supplied policy**. The
verifier cannot independently prove this policy is authentic. The
HTTP client is intended only for trusted, explicitly configured
DNS hosts with a controlled outbound network policy and trusted root
store; it is **not safe to accept arbitrary endpoint hostnames**.
Test-only transport injection supplies controlled synthetic responses
and does not demonstrate a real live archive retrieval.

An authentic signature proves that an archive key signed a claimed
observation time; it does not prove that the claimed UTC clock was
correct, that the archive genuinely held the data at that instant,
or that all relevant world-wide archive records have been retrieved.
No production archive hosts, TLS SPKI pins, archive trust roots or
external time source have been enrolled or authenticated. The
remaining RFC 3161 and historical creation-time limitations apply.

All positive and negative outcomes preserve
`rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false`, and `release_gate: HOLD`.
Only read-only forensic evaluation is authorized.

## Regression tests

`python -m unittest discover -s tests -p test_rfc3161_remote_archive_retrieval.py -v`

Nine cases cover a two-organization signed freshness quorum with
HOLD, invalid URL schemes/credentials/ports/IPs, expired/future
claims and invalid time input, reused nonce and modified custody
hash, forged signatures/noncanonical JSON, missing/oversized
responses, revoked and colluding archives, missing SPKI pins or
corrupt v4.3 evidence, and simulated rejected HTTP/transport
responses. Network transport is faked in these tests; live PKIX
routing, egress security and server failure recovery require
separate integration validation.

The specialized GitHub Actions workflow runs all v1.7–v4.4 suites.
