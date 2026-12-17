# PALACO INDUSTRIE v4.5 — Independent Remote Archive Trust & Network Egress Assurance

**Governance:** GO-13 DRAFT / HOLD / DENY. No merge, deployment, release, root promotion, identity issuance or automatic recovery.

## Built

`tools/rfc3161_remote_archive_egress_assurance.py` adds a **separately authenticated egress trust boundary** in front of the v4.4 remote freshness and v4.3 custody verification chain.

A strict canonical v4.5 Ed25519-signed policy binds the **exact archive identities, HTTPS endpoint URLs, Ed25519 public keys, authenticated organizations, TLS leaf SPKI SHA-256 pins, separately allowed public IP addresses and archive revocation list**. An independently supplied SHA-256 policy anchor must match. Two distinct, non-revoked governance authorities from different organizations verify the **exact bytes** of the policy; governance keys/organizations must not overlap archive keys/organizations.

The new network transport resolves each hostname once using `getaddrinfo`, rejects **any** disallowed, non-global, private, loopback, link-local, multicast, documentation, reserved or noncanonical address, and rejects mixed safe/unsafe DNS responses. Every returned address must be in the independently authenticated IP allowlist. It then opens the socket **directly to the selected vetted numeric IP** so the actual dial cannot trigger a second DNS lookup. The TLS handshake still uses the **original HTTPS host as SNI and as the PKIX hostname verifier**, with a trusted CA store and an independently pinned leaf SPKI hash. Redirects, arbitrary ports, proxies, compressed or transfer-encoded payloads and unbounded responses are rejected, retaining the v4.4 request constraints.

The governed entrypoint compares v4.4 archive endpoints, signed public keys, organizations, TLS pins and revoked archive IDs **exactly** with the independently signed policy before performing network activity. It reuses v4.4's signature-verified archive freshness checking and the complete v4.3 historical custody chain. A deterministic test-only resolver and transport allow negative security regressions without contacting live external services.

## Important boundaries

This guarded transport **does not automatically replace the older v4.4 standalone retrieval function**. Consumers must explicitly choose the v4.5 governed entrypoint and enforce deny-by-default invocation policy. Real deployments must also enforce kernel/firewall egress restrictions and an independently managed root store: userland DNS/IP filtering is not a complete network sandbox. External archive domains, public IP allowlists, SPKI pins, archive/governance trust roots, revocation lists, and trustworthy evaluation time **have not been independently enrolled in production**.

An accepted remote response still represents a signed **archive claim**. The module does not prove that the claimed observation time is objectively correct, that all external archive custodians were queried, that the signer truly held the bytes at a historical instant, or that the published historical record is globally complete.

Every result retains `rfc3161_validated: false`, `historical_signing_time_proven: false`, `authorization_granted: false`, and `release_gate: HOLD`. No live archive requests are executed by the unit-test workflow.

## Regression tests

`python -m unittest discover -s tests -p test_rfc3161_remote_archive_egress_assurance.py -v`

Nine new tests exercise a two-governor signed policy and two archive freshness responses; rejection of private, loopback, link-local, multicast and reserved IPs; mixed malicious DNS and rebinding; unsupported or malformed DNS answers; forged and wrongly pinned governance; revoked, duplicated or colluding governors; substitution of endpoint, archive signing key or SPKI pin; signed private-IP policies and unauthorized revocation substitution; and tampered or missing remote freshness claims.

The specialized GitHub Actions workflow runs all v1.7–v4.5 security regressions. Offline transport tests validate this policy and code path but do **not** substitute for live end-to-end TLS/network egress integration testing.
