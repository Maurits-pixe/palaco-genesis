# PALACO INDUSTRIE v3.6 — Independent TSA Time Policy & Historical Chronology Review

**GO-13: DRAFT / HOLD / DENY.** No release, merge, deployment, trust-root promotion, permission escalation or automatic recovery.

## Built

`tools/rfc3161_tsa_time_policy_review.py` introduces
`verify_independent_tsa_time_policy`. It re-verifies the full v3.5
cryptographically authenticated witness-signature-set RFC 3161 message
imprint, exact historical v3.3 governance and witnesses, TSA ECDSA
P-256 CMS signature, direct-CA TSA certificate, signed CRL, and
issuer-signed OCSP response.

After the cryptographic checks succeed, the module extracts the
signed TSTInfo **policy OID** and **genTime** from the exact TSA token.
It requires the policy OID to match an externally authenticated
policy pin and its canonical dotted representation. It verifies
that genTime encodes a valid Gregorian UTC date rather than accepting
the syntactically valid but impossible dates allowed by the narrow
v2.6 structural preflight.

The claimed generation time must fall inside an independently
authenticated observation window with a maximum duration of 24 hours,
and inside the TSA leaf certificate's validity interval. A separate,
domain-separated SHA-256 anchor commits to the policy OID, window start
and end, TSA certificate pin, and witness-signature-set imprint.
Those pins and the external observation interval **MUST** be obtained
from authenticated rollback-resistant custody rather than computed
from untrusted evidence at verification time.

The review quarantines a missing or mismatched policy, altered time
window or anchor, invalid time policy inputs, a claimed time outside
the externally approved window, expired certificate, broken upstream
CMS/OCSP/CRL checks or inconsistent historical witness registry.

## Explicit chronology limits

Passing this check says only that a cryptographically signed TSA
claim is **consistent with an externally supplied review policy and
window**. An externally supplied window is not a trusted UTC witness
or an authenticated time source on its own. This is a conservative
subset of RFC 3161, not full RFC 3161 or RFC 5280 compliance.

The generation time in a signed timestamp about the *set of witness
signatures* does **not** reveal exactly when any individual witness
signed, and it cannot independently prove that a witness signed
before its key was revoked. Historical revocation and trust chronology
must still be evaluated with independently corroborated publication,
key custody, archived CRL/OCSP history and trustworthy time sources.

All outcomes retain:
`rfc3161_validated: false`,
`historical_signing_time_proven: false`,
`authorization_granted: false`, and `release_gate: HOLD`.

## Regression verification

`python -m unittest discover -s tests -p test_rfc3161_tsa_time_policy_review.py -v`

Nine cases cover a signed policy-and-window match without authority,
wrong policy OID, wrong independently pinned policy digest,
wrong window anchor, out-of-window genTime, invalid/Boolean/oversized
time windows, altered message imprint, untrusted OCSP evidence and
tampered historical trust. The dedicated workflow now includes the
v3.6 suite beside all v1.7–v3.5 regressions.
