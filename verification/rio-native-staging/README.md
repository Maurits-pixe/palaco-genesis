# RIO native transaction verification

This isolated verification slice checks the existing RIO revocation writer, transaction-outcome coordinator, receipt guard and HTTP inspection route. It uses synthetic identities, disposable PostgreSQL databases and ephemeral fixture credentials. It does not connect to PALACO services or implement a PALACO One login.

The native parallel suite checks two physical writer backends contending on the same idempotency key, exact payload conflicts, atomic rollback, unknown COMMIT outcomes, read-only reconciliation, least-privilege SCRAM logins, receipt/key revocation, stale snapshots and clean restart persistence. The lost-application-reply scenario injects an exception after an actual COMMIT; it does not simulate a real network acknowledgement loss. The private Unix socket does not verify remote TLS. Clean restart does not prove power-loss durability.

## Run

Use Linux x64 as a non-root user with Node.js 24 and permission to create a private Unix socket. The standalone PostgreSQL check needs no socket. Dependencies are locked; installation scripts are disabled. The inspected binary helper restores only package-contained symlinks before native execution.

```sh
npm ci --prefix staging --ignore-scripts --no-audit --no-fund
npm ci --prefix native-staging --ignore-scripts --no-audit --no-fund
npm run test:ci
```

`test:ci` executes regression/PGlite tests, native standalone assertions, the native multi-connection suite and the One source/composition/statement-issuer/software-signer/lifecycle/handover/key-and-registry/cancellation/reporting/controller/history/service/draining checks described below. Any failed phase, incomplete scenario count or missing evidence fails the process. `evidence/CI-RESULT-v340.json` binds results to the PR source head, source-file hashes and transcript hashes. CI uploads only synthetic result files and test transcripts; no database directory, passwords or private keys are uploaded. The fixture's permissive single-tenant RLS policies are unsuitable for production.

## Source continuity and status

`BASELINE-v281.json` lists byte-identical files imported from the v279 transaction/native staging candidate. The v281 parallel harness adds a bounded parent-test timeout and rejects early completion of the first writer instead of waiting forever for a lock barrier. The original v279 harness remains preserved. This focused repository slice does not replace the separate RIO frontend or archive/governance candidates.

The workflow checks out the exact PR head with read-only repository permissions and no retained credentials. It does not merge, deploy, migrate a remote database or issue authority. PASS is limited to the named synthetic checks in the recorded environment. Real PALACO One authentication, remote TLS, production policy and release acceptance remain unverified; acceptance is HOLD and authorization is NONE.

AI review through three lenses: TRIAS limits this change to disposable verification; ORACLE requires the exact-head run, scenario evidence and transcripts before a PASS claim; MENTOR keeps one documented command and a failing exit status for incomplete evidence. These are three review lenses applied by one assistant, not independent approvals.

## One session source preparation (v295)

`rio-palaco-one-session-reader-v295.mjs` prepares the trusted-host session boundary for RIO. The current PALACO One v16.0 gateway returns no authenticated session; its base session route refuses access. The separate One v9.9 SQL module records **pending intents**. Neither source can authenticate RIO today. `ONE-SOURCE-CONTRACT-v295.json` records the reviewed source-byte hashes and this compatibility gap. No existing One file is replaced.

The new host port deliberately requires a future, authenticated One service to implement `palaco-one-authenticated-host-session-v295-DRAFT`. Its callback is injected by trusted server configuration. Format labels and `SERVER_AUTHENTICATED` are a host contract, not cryptographic proof. Never implement that callback by reading browser claims, a public cookie selector, a pending-intent row, local storage or a self-reported review bundle. No network endpoint or credential handler is added here.

For each check, the reader:

- Gets the existing session from that trusted One service, requires active state, bounded fresh observation, exact tenant and compatible identifiers, and refuses excess privilege fields.
- Acquires an exclusively owned database reader connection and begins READ COMMITTED READ ONLY. The connection must use a direct least-privilege login: no superuser, BYPASSRLS, ownership, or DML rights on the three source tables; all three tables must have ENABLE/FORCE RLS.
- Reads the original One column contract with parameterized SQL: verified PP/credential ownership and registry revision, active subject epoch, active credential/session epoch, revocation revision and device binding. Safe-integer bounds prevent lossy bigint coercion.
- Rolls back the read-only transaction, releases the connection, and checks expiry again. Any provider, SQL, clock or cleanup failure refuses the session without returning private details.
- Pins the complete security tuple to the exact Fetch Request object. Every later host recheck repeats the source read; a changed PP revision cannot hide behind an unchanged session epoch. Observations may refresh; identity and security tuples cannot change mid-inspection.

Use the resulting callback as the existing v267 host adapter's `authenticateHostRequest` dependency:

```js
const sessionPort = createRioOneSessionReaderV295({
  tenantRef, authenticateOneRequest, acquireOneReadConnection, now,
});
const host = createRioReceiptHostAdapterV267({
  ...trustedReceiptServices, tenantRef,
  authenticateHostRequest: sessionPort.authenticateHostRequest,
});
```

The authenticated callback, database pool, receipt policies, original request ledger and key pins remain independently configured trusted services. There is no usable callback in the current One gateway. Unsupported One identifiers are refused rather than silently rewritten. Sequential rechecks do not provide atomic authorization for any later action.

The six new native scenarios use minimal synthetic tables with selected One column names and dedicated tenant RLS policies. They verify the reader's actual SQL, fresh physical connections, committed revocation, registry changes, another tenant's denial and unsafe source configuration. They **do not execute the original One login/session/revocation functions**, verify the full migration chain or prove a real IdP. Contract unit tests separately simulate the trusted session service and adverse database replies. Real One authentication and remote TLS remain NOT EXECUTED.

`run-ci-v295.mjs` adds `one-session-reader-v295.test.mjs`, requires all six scenario records, and writes `evidence/CI-RESULT-v295.json`. The earlier runners remain preserved; the current command entry point is documented in Run above. AI review: TRIAS keeps pending intents outside authentication; ORACLE limits native evidence to the selected SQL contract; MENTOR provides an explicit callback integration point while retaining HOLD until a genuine One session service exists.

## Signed source preparation (v296)

`run-ci-v296.mjs` adds real Ed25519 source-message verification and seven native composition scenarios, producing `evidence/CI-RESULT-v296.json`. See [the v296 source contract](ONE-SIGNED-SESSION-CONTRACT-v296.md) for the independent issuer pin, per-call server challenge, exact request/audience/tenant binding, key-state rechecks and integration with the unchanged v295 reader and original RIO route. Earlier runners remain preserved. The last reviewed One gateway supplies no real authenticated issuer; no live sign-in is enabled.

## Central inspection entry point (v297)

Use `createRioSignedOneInspectionRouteV297` from `rio-signed-one-inspection-route-v297.mjs` to assemble all three existing layers in one trusted-server entry point. Its exact configuration refuses alternate authentication callbacks or a second tenant/clock hidden in receipt services. Source-message keys and receipt-signing keys must have different independent SPKI pins. This is key separation; it does not add a signed domain to the older v242 receipt format.

```js
const route = createRioSignedOneInspectionRouteV297({
  tenantRef, allowedOrigin, issuerKey, requestSignedSession, readIssuerKeyState,
  acquireOneReadConnection, now, requestTimeoutMs, maxConcurrentInspections,
  receiptServices: {
    keyPins, readInspectionPolicy, readOriginalRevocationRequest,
    confirmCurrentRevocation, queryVerificationKeys,
  },
});
// Trusted server handler: return route.handle(fetchRequest).
```

Every dependency remains an explicitly configured trusted server service. Construction performs only structural validation and public-key parsing; it does not call providers or prove their readiness. A missing or unsigned source refuses inspection before One SQL or receipt policy. There is no public fixture-cookie fallback, listener, configured real issuer or enabled sign-in.

`run-ci-v297.mjs` adds two native central-entry scenarios: successful synthetic signed-source/One SQL/original-route composition, and refusal after One revocation during that inspection. Its evidence is written to `evidence/CI-RESULT-v297.json`. Earlier verifier modules, native suites and runners remain preserved.

AI review: TRIAS keeps the original read-only route and HOLD/NONE boundary; ORACLE requires native evidence for the central entry point rather than inferring its behavior from separately tested components; MENTOR replaces manual wiring with one explicit constructor and rejects ambiguous overrides. A real authenticated One issuer, original One transaction chain and production transport still require separate integration and evidence.

## Existing-session statement producer (v298)

`createRioOneSessionStatementIssuerV298` in `rio-one-session-statement-issuer-v298.mjs` implements the producer side of the unchanged v296 signed-message protocol. It produces a short-lived statement about an **already authenticated existing One session**. It does not create a session, log in a person, register PP, issue an identity or grant authority. No listener, cookie handler or network endpoint is provided.

```js
const issuer = createRioOneSessionStatementIssuerV298({
  tenantRef, allowedOrigin, issuerKey, readAuthenticatedOneSession,
  readIssuerKeyState, signSessionStatement, now,
});
const route = createRioSignedOneInspectionRouteV297({
  ...trustedRouteConfiguration,
  requestSignedSession: issuer.requestSignedSession,
});
```

The trusted One backend must implement `readAuthenticatedOneSession(request)` by authenticating the existing user session and returning the exact active v295 host-session contract. This dependency is not implemented here and must never copy self-reported labels, a pending-intent row or browser identity fields. The One backend and RIO verifier require independently approved issuer-key configuration. The issuer accepts only a pinned public Ed25519 key; a private key is not a configuration option.

`signSessionStatement({purpose,issuerId,keyId,payload})` is a separately configured server/HSM signer restricted to the read-only RIO review purpose. It returns a canonical base64url Ed25519 signature. This is not a public arbitrary-message signing API. The module verifies the returned signature against the independent public pin before exposing any envelope.

The producer validates the request/challenge and current signing-key state before requesting authentication. It requires a source observation made during this lookup, preserves its timestamp, and bounds the statement's lifetime by five seconds, the existing session expiry and key expiry. It checks the existing session again after signing and re-reads the key state; changed identity, epochs, PP revision, device binding, session expiry or key state withholds the statement. Only the observation time may refresh. Cached facts are never relabeled as fresh, and failures return no statement or private diagnostic.

The v298 native fixture pairs this implemented producer with the unchanged verifier, One reader, central entry point and original receipt route. A private synthetic server binding simulates the unavailable user-authentication service; actual PostgreSQL queries check selected One column contracts. Four scenarios cover missing authentication, the complete paired chain, One revocation during signing and One revocation during receipt inspection. Real user authentication, registered WebAuthn, the original One SQL transaction chain, approved real signing keys and remote TLS remain unverified.

`run-ci-v298.mjs` requires all four producer scenarios and writes `evidence/CI-RESULT-v298.json`. Earlier modules and runners remain preserved. AI review: TRIAS distinguishes a session statement from session/identity issuance; ORACLE records synthetic authentication separately from real cryptographic/native SQL checks; MENTOR provides the producer callback needed by the existing central entry point. Acceptance HOLD; authorization NONE; no live login or deployment.

## Restricted local software signer (v299)

`createRioOneRestrictedSoftwareSignerV299` implements the issuer's signing port with a host-supplied, sign-only Ed25519 WebCrypto CryptoKey whose `extractable` flag is false. It generates no keys, reads no key files, persists no keys and exposes no key-export method. It verifies every produced signature against the independently configured public SPKI pin. A private-key PEM, exportable handle, different algorithm or handle/public-pin mismatch cannot produce a result through this API.

```js
const backend = createRioOneRestrictedSoftwareSignerV299({
  tenantRef, allowedOrigin, issuerKey, privateSigningKey,
  readIssuerKeyState, now, maxConcurrentSignatures: 1,
});
const issuer = createRioOneSessionStatementIssuerV298({
  tenantRef, allowedOrigin, issuerKey, readAuthenticatedOneSession,
  readIssuerKeyState, signSessionStatement: backend.signSessionStatement, now,
});
```

Instantiate the backend once per configured key/service instance. Its concurrency bound is per instance, with no background queue. Calls above capacity, stale jobs, malformed/noncanonical messages, wrong purpose/issuer/tenant/request scope, pending session facts, expired validity or key-state changes return no signature. The signing port is for the trusted issuer; it is not a public arbitrary-message signing endpoint or a user authenticator.

**Key protection is deliberately limited.** In the local Node v24.22.3 probe, `subtle.exportKey` refused an `extractable:false` private key, while `KeyObject.from(...).export(...)` could export it through a deprecated Node API. The module therefore records `hostKeyIsolation: NOT_PROVIDED` and `hardwareProtection: NOT_VERIFIED`. The WebCrypto flag must not be described as protection from a privileged Node host or as HSM custody.

| Surface | Evidence/limit |
| --- | --- |
| Module API | No private-key or export method is returned |
| WebCrypto export API | Rejected for the supplied private signing handle |
| Privileged Node host | Remains trusted; the runtime probe records whether Node conversion/export succeeds |
| Hardware custody / managed cloud signing | Not implemented or verified |
| Key enrollment and restart persistence | Not supplied by this backend |

The native fixture generates its ephemeral source key through WebCrypto without exporting that source private key. A separate disposable probe key tests Node-host export behavior; any returned probe buffer is wiped and never printed or retained. The probe does not test an enrolled/user key. Native evidence records the limitation rather than requiring a future Node runtime to remain exportable.

Six new native scenarios run the software backend through the unchanged issuer, verifier, One reader and central RIO route: key-protection scope, missing synthetic authentication, the complete paired chain, real issuer-key revocation between signer registry reads, One revocation during signing and One revocation during receipt inspection. The selected-column SQL fixtures and synthetic authentication remain distinct from an actual One IdP or the original One transaction chain.

`ONE-COMPATIBILITY-v299.json` records hashes of the reviewed One v16.7 package/readme. That source still declares no real authentication or sessions; its actual RIO signed-session protocol compatibility is not established. This record does not assess later One gateway versions. The preserved v299 runner requires all six software-backend scenarios, with source-bound evidence in `evidence/CI-RESULT-v299.json`.

AI review: TRIAS retains HOLD/NONE and makes no hardware/identity-authority claim; ORACLE records the observed Node export bypass and confines cryptographic/native evidence to the tested software fixture; MENTOR supplies a usable bounded local signer while keeping the trusted-host requirement visible. Real One authentication, approved production key custody/enrollment and remote transport remain unconnected.

## One-way signer shutdown (v300)

`createRioOneDrainableSoftwareSignerV300` preserves the v299 signing restrictions and adds `stop()` and `getStatus()` for one backend instance. Instantiate it once per configured key/service instance and give its signing callback to the existing v298 issuer. The previous v299 module remains unchanged.

```js
const backend = createRioOneDrainableSoftwareSignerV300({
  tenantRef, allowedOrigin, issuerKey, privateSigningKey,
  readIssuerKeyState, now, maxConcurrentSignatures: 1,
});
// Configure the existing issuer with backend.signSessionStatement.
const drained = backend.stop(); // synchronously refuses new signing work
const status = backend.getStatus(); // DRAINING while admitted work remains
await drained; // STOPPED only after that backend's admitted work has settled
```

| State | Signing behavior |
| --- | --- |
| OPEN | Accepts valid work within the per-instance capacity |
| DRAINING | Refuses new work and withholds results from admitted work |
| STOPPED | No admitted work remains; later signing requests are refused |

`stop()` is idempotent and always returns the same completion promise. There is no resume operation. Status is a frozen snapshot with only state, in-flight count, capacity, availability and HOLD/NONE labels. A stop during input validation is checked again before admission. A stop during either registry lookup or asynchronous cryptography withholds the result; capacity stays occupied until the actual operation settles. Provider errors also release the occupied slot and can complete the drain.

Shutdown does not forcibly cancel a provider or cryptographic operation. A provider that never settles leaves the instance DRAINING; hosts must not claim STOPPED based on an unrelated timeout. A provider must not await this same instance's stop promise from within its own admitted signing call, because that would wait on itself. Completion covers only this backend's admitted signing operations, not all upstream issuer/route requests or another instance/process.

After draining, this backend drops its own signing-handle and registry-callback references. This is not a guarantee of memory zeroization, private-key destruction or removal of references held by the host. It does not revoke issuer keys, One sessions or authority. The trusted Node-host/software-only protection limit documented for v299 still applies. A new backend needs separate explicit trusted configuration; stopped instances cannot reopen.

The v300 contract suite covers concurrent drain barriers, stops during both registry lookups, provider failure, synchronous/reentrant stop, admission validation and producer/verifier use before and after stop. Three additional native scenarios run real Ed25519 cryptography and selected One PostgreSQL column checks through the existing issuer/verifier/reader/route: successful OPEN operation, stop after signing with no exposed result, and later refusal while the fixture's key/session state remains active. Authentication remains a synthetic server binding; the original One SQL function chain and real authentication are not executed.

The preserved `run-ci-v300.mjs` requires all three lifecycle scenarios alongside the earlier suites and writes `evidence/CI-RESULT-v300.json`. AI review: TRIAS distinguishes stopping one software instance from revocation or authority; ORACLE requires observed DRAINING/STOPPED transitions and a withheld cryptographic result in the native chain; MENTOR supplies an idempotent completion signal and documents nonreturning providers. These are three lenses applied by one assistant. Acceptance HOLD; authorization NONE.

## Explicit same-key backend handover (v301)

`createRioOneSignerHandoverV301` owns successive v300 software-backend instances behind one stable `signSessionStatement` callback. This lets an existing v298 issuer keep its callback while a trusted host explicitly replaces a completely retired software instance. Tenant, HTTPS origin, issuer/public-key pin, clock and capacity remain fixed for this controller. Replacement is not key rotation, key enrollment, a new session, or revocation.

```js
const host = createRioOneSignerHandoverV301({
  tenantRef, allowedOrigin, issuerKey, privateSigningKey,
  readIssuerKeyState, now, maxConcurrentSignatures: 1,
});
// Configure the existing issuer once with host.signSessionStatement.
const expectedGeneration = host.getStatus().generation;
const drained = host.retireGeneration({expectedGeneration});
if (drained !== null) {
  await drained;
  const installed = host.installReplacement({
    expectedGeneration, privateSigningKey: replacementHandle,
    readIssuerKeyState: replacementRegistryReader,
  });
  // null means refused; a receipt reports structural installation only.
}
// Final service shutdown: irreversible for this controller.
await host.close();
```

| Controller state | Meaning |
| --- | --- |
| SERVING | Current backend is OPEN; signing readiness has not been proved by this label |
| RETIRING | Admitted work is draining and its result will be withheld |
| RETIRED | Current backend is STOPPED; explicit replacement may be attempted |
| CLOSED | Terminal admission gate; inspect backendState/inFlight for drain completion |

Generation numbers start at one and advance only after installation. A stale expected generation, extra configuration fields, accessors, an OPEN/DRAINING backend or a closed controller refuse installation. Concurrent/reentrant install attempts cannot install two generations. An invalid constructor configuration leaves the retired generation in place. `close()` synchronously closes admission, returns the current backend's idempotent stop promise and prevents all later installations. A frozen status contains no signing handle or registry callback.

The controller invokes no authentication, registry or signing providers during construction/installation. Its installation receipt explicitly reports `readiness: NOT_CHECKED`. A well-shaped private handle for a different key can be structurally installed, but subsequent signing fails the unchanged independent public-pin verification and returns no signature; there is no fallback to a retired instance. Trusted hosts must supply the approved same-key handle and registry service. A new public signing key requires separate coordinated issuer/verifier configuration outside this controller.

Drain completion still covers only this controller's admitted backend signing work. A nonreturning provider remains pending; there is no forced cancellation or background queue. Other controllers/processes and external key references remain outside the boundary. CLOSED may have backendState DRAINING until the provider settles. This does not destroy/zeroize a key, revoke an already exposed statement, cancel all upstream inspections or provide hardware isolation. The v299 software-key protection limits and the requirement for genuine One authentication remain unchanged.

Fifteen contract cases exercise real Ed25519 signing across generations, drain barriers, stale/duplicate commands, invalid/mismatched handles, immutable scope, accessor/reentrant configuration, terminal close and the unchanged producer/verifier callback. Four new native scenarios reuse one actual RIO route instance: generation-one success; retirement during the post-sign registry lookup; explicit generation-two installation with stale-command refusal and successful inspection; terminal close with active fixture key/session state unchanged. SQL uses selected One columns and a synthetic authenticated-server binding, not the original One function chain or a real IdP.

The preserved `run-ci-v301.mjs` requires the four handover records alongside earlier suites and writes `evidence/CI-RESULT-v301.json`. AI review: TRIAS separates backend generation from identity/key authority; ORACLE requires the same route to succeed across explicit replacement and refuses to infer readiness from construction; MENTOR provides a stable callback and expected-generation checks. These are three lenses applied by one assistant, not independent approvals. Acceptance HOLD; authorization NONE.

## Key-correspondence check before installation (v302)

`createRioOneKeyCheckedSignerHandoverV302` rejects a mismatched private handle before returning the initial controller or installing a replacement generation. Both construction and `installReplacement` are asynchronous. It retains v301's fixed configuration scope, stable signing callback, explicit generation comparison, full retirement barrier and terminal close. Earlier v301/v300 implementations remain unchanged.

```js
const host = await createRioOneKeyCheckedSignerHandoverV302({
  tenantRef, allowedOrigin, issuerKey, privateSigningKey,
  readIssuerKeyState, now, maxConcurrentSignatures: 1,
});
// Configure the existing issuer with host.signSessionStatement once.
const expectedGeneration = host.getStatus().generation;
const drained = host.retireGeneration({expectedGeneration});
if (drained !== null) {
  await drained;
  const installed = await host.installReplacement({
    expectedGeneration, privateSigningKey: replacementHandle,
    readIssuerKeyState: replacementRegistryReader,
  });
  // null means refused; no failed candidate replaces the retired generation.
}
await host.close();
```

After the unchanged v300 constructor validates the handle type and independent public SPKI pin, the candidate signs an internally generated message beginning with `RIO_ONE_SOFTWARE_KEY_CHECK_V302` and a NUL byte. Its JSON suffix binds tenant, origin, issuer, key identifier and a fresh 32-byte random nonce. Node crypto verifies the real Ed25519 result against the fixed public key. No caller controls the proof bytes; the proof is not a v296 session statement and neither its signature nor a private key is returned. This adds no key export, generation, enrollment, file storage or network endpoint.

| Observation | Meaning |
| --- | --- |
| `keyCorrespondence: VERIFIED_AT_INSTALL` | The supplied handle signed a fresh local challenge verified by the fixed public key at installation |
| `registryReadiness: NOT_CHECKED` | Proof construction/installation invokes no registry, session or clock provider; key revocation/expiry checks remain on every actual signing request |
| `CHECKING_REPLACEMENT` | One candidate check is pending; no new signing or second installation is admitted |
| `CLOSED` with `keyChecksInFlight: 1` | Terminal admission gate is closed while the pending proof is still settling |

A failed, malformed or wrong-key candidate leaves the retired generation unchanged and returns null without private diagnostics. An invalid initial configuration or failed initial proof rejects construction with no usable controller. The fixed issuer/public pin cannot be changed by a replacement command. There is no automatic fallback, background retry or public-key rotation. SERVING still describes the local lifecycle and capacity; it does not promise registry, service, database or user-authentication readiness.

Terminal close now also waits for an admitted candidate check to settle. A close during proof permanently withholds installation, stops the candidate and resolves the one idempotent close promise only when current backend work and the candidate check have finished. This does not forcibly cancel cryptography; a nonreturning runtime operation leaves completion pending. The completion scope still excludes upstream route requests, other instances/processes, host-held references and previously exposed statements. Memory zeroization, key destruction, hardware isolation and production authority are not supplied.

Sixteen contract cases use real Ed25519 signing, including fresh internal challenge domains/nonces, wrong initial/replacement handles, bad pins, blocked admission during proof, close/proof races, crypto failure, revoked registry, immutable scope and unchanged issuer/verifier use. A test-only WebCrypto scheduling interception controls pending/failing operations and is restored after each case; successful proofs delegate to actual WebCrypto. Five new native scenarios reuse one original route with PostgreSQL selected One columns: checked generation-one success; retirement after real signing; mismatched-handle refusal; checked same-key replacement success; close during actual asynchronous proof with installation withheld and fixture key/session state unchanged. The native suite does not intercept crypto.

The preserved `run-ci-v302.mjs` requires all five key-check scenarios alongside earlier suites and writes `evidence/CI-RESULT-v302.json`. Authentication remains a synthetic server binding; original One SQL functions, real user authentication, production key custody and remote TLS remain unverified. AI review: TRIAS distinguishes a local key-pair proof from authority or authenticated identity; ORACLE records successful real verification and close barriers without inflating readiness; MENTOR refuses a wrong handle before service installation and retains the stable callback. These are three lenses applied by one assistant. Acceptance HOLD; authorization NONE.

## Bounded key-and-registry installation checks (v303)

`createRioOneRegistryCheckedSignerHandoverV303` checks the trusted issuer registry before and after the real private/public-key proof, for initial construction and replacement. It preserves the stable signing callback, immutable scope, expected-generation checks and full retirement barrier. Previous v302 and earlier modules remain unchanged. Construction and replacement remain asynchronous:

```js
const host = await createRioOneRegistryCheckedSignerHandoverV303({
  tenantRef, allowedOrigin, issuerKey, privateSigningKey,
  readIssuerKeyState, now, maxConcurrentSignatures: 1,
});
// Configure the existing issuer once with host.signSessionStatement.
const expectedGeneration = host.getStatus().generation;
const retired = host.retireGeneration({expectedGeneration});
if (retired !== null) {
  await retired;
  const installed = await host.installReplacement({
    expectedGeneration, privateSigningKey: replacementHandle,
    readIssuerKeyState: replacementRegistryReader,
  });
  // null means refused; the old generation stays retired.
}
await host.close();
```

The trusted registry callback must return exactly `state`, `issuerId`, `keyId`, `revision`, `notBefore` and `notAfter` as own enumerable data properties. ACTIVE state, the configured issuer/key, a positive safe-integer revision and canonical ISO validity timestamps are required. Each record is copied immediately after its lookup; a callback cannot mutate the first observation in place to conceal a later change. Both records must match in every field and remain valid through the completed check. No source callback, registry or network endpoint is configured by this module.

All sampled host-clock values must be valid and nondecreasing, and the completed check must fit within 1,000 milliseconds from its initial clock observation. A stale first lookup is refused before cryptography. Expiry, revision/window changes, revocation, malformed data, clock rollback or provider/crypto failure return no installation. The cryptographic challenge uses the separate internal `RIO_ONE_SOFTWARE_KEY_CHECK_V303` plus NUL domain and a fresh nonce; it is not a session statement, and no proof signature or private key is exposed.

| Status or receipt field | Scope |
| --- | --- |
| `keyCorrespondence: VERIFIED_AT_INSTALL` | Actual key-pair verification completed for this installed generation |
| `registryReadiness: VERIFIED_AT_INSTALL` | Two matching active registry observations passed within the bounded check |
| `registryRevisionAtInstall` / `installationCheckedAt` | The observed installation revision/time; not a live registry view |
| `candidateChecksInFlight` | An admitted candidate assessment, including registry waits and cryptography, has not settled |

These installation observations do not grant continuous readiness. The unchanged v300 signer still rechecks current registry state/expiry around every actual signature, and the existing One/session/receipt checks still run. A key revoked after installation must fail subsequent signing even while the status retains its historical installation revision. Sequential reads do not provide atomic authorization or rule out a change between/after observations. A registry service is still a separately trusted dependency; this module does not prove its backing transport or database.

Close during either registry lookup or cryptography withholds the candidate and waits for the actual admitted assessment to settle. A close after the first registry lookup prevents unnecessary key proof and the second lookup. The one-second acceptance bound is not forced cancellation: a nonreturning provider keeps completion pending and occupies the candidate slot. CLOSED can therefore still have `candidateChecksInFlight: 1`. There is no automatic retry, fallback, new public key, authority grant, key destruction or memory-zeroization guarantee.

Seventeen contract cases cover invalid/revoked/expired/misbound records, copied mutable observations, actual key mismatch, changed revision/windows during real crypto, clock bounds/rollback, provider failure, both close/registry races, immutable scope, duplicate/stale commands, per-request revocation and the unchanged issuer/verifier callback. Test-only crypto scheduling interception is restored after each case; successful crypto uses real WebCrypto.

Six new native scenarios reuse one actual route and selected One PostgreSQL columns: verified initial generation; retirement after signing; committed issuer-key revocation before installation; committed revocation between the two candidate observations; successful same-key replacement at the new active registry revision; close during a real registry query with candidate withheld. The fixture intentionally revokes/restores its disposable key registry through revisions 1 to 5. The reviewer session remains ACTIVE with its original epoch/revocation revision. Native cryptography is not intercepted, and the original One SQL function chain and real user authentication remain unexecuted.

The preserved `run-ci-v303.mjs` requires all six registry-check records alongside earlier suites and writes `evidence/CI-RESULT-v303.json`. AI review: TRIAS separates installation observations from continuous authority; ORACLE requires committed native registry changes and bounds the evidence to sampled observations; MENTOR rejects an invalid candidate before service installation while retaining the stable callback. These are three lenses applied by one assistant, not independent approvals. Software/Node-host key-isolation limits, synthetic authentication and unverified remote TLS remain unchanged. Acceptance HOLD; authorization NONE.

## Cancellation bound to one replacement attempt (v304)

`createRioOneCancellableSignerHandoverV304` retains the v303 key/registry checks and adds `cancelReplacement({expectedGeneration,attemptId})` for an admitted replacement attempt. Construction remains asynchronous and must finish before this control API is available. The earlier v303 module remains unchanged. The existing issuer/route still receives one stable `signSessionStatement` callback.

```js
const host = await createRioOneCancellableSignerHandoverV304(trustedConfiguration);
const expectedGeneration = host.getStatus().generation;
const retired = host.retireGeneration({expectedGeneration});
if (retired !== null) {
  await retired;
  const work = host.installReplacement({
    expectedGeneration, privateSigningKey: replacementHandle,
    readIssuerKeyState: replacementRegistryReader,
  });
  const status = host.getStatus();
  if (status.candidateAttemptId !== null) {
    const acknowledgement = host.cancelReplacement({
      expectedGeneration: status.generation, attemptId: status.candidateAttemptId,
    });
    // null means refused; an acknowledgement means only cancellation requested.
  }
  const result = await work; // null after an accepted cancellation has settled
}
await host.close();
```

An attempt identifier increases for every admitted candidate, including a candidate that later fails or is cancelled. It is not reused by this controller. This keeps a delayed cancellation for an earlier attempt from affecting a later attempt in the same retired generation. Generation and attempt must both match. Identifiers are local to one controller, are not persisted across process restarts and are not authentication tokens or transferable authority. These methods are trusted host controls; no public endpoint is added.

| Observation | Meaning |
| --- | --- |
| `CANCELLATION_REQUESTED` acknowledgement | This matching attempt is marked to withhold installation; its operation may still be running |
| `CANCELLING_REPLACEMENT` / `candidateChecksInFlight: 1` | The marked candidate still occupies its slot while actual work/cleanup settles |
| `candidateAttemptId: null` with RETIRED | No pending attempt remains; a trusted host may explicitly submit a new attempt |
| Successful installation receipt `attemptId` | The attempt that installed the new generation; later cancellation cannot undo it |

Cancellation is idempotent for the pending attempt and returns the same frozen acknowledgement. Wrong/stale generations or attempt IDs, malformed/extra/accessor fields, idle/serving states, a completed installation or a closed controller return null. There is no background retry or automatic reopening. Attempt/generation counter exhaustion refuses further installation.

An accepted cancellation prevents installation even if it arrives after the final assessment has completed but before the installation continuation commits it. During a registry wait or actual asynchronous key proof, the slot remains occupied until the operation really settles. A cancelled first registry observation skips the key proof and later lookup; a cancellation during proof skips later lookup after proof returns. No query or crypto operation is forcibly aborted or signalled, and a nonreturning provider keeps the installation promise pending. The one-second observation acceptance bound remains separate from completion.

Cancellation leaves the old generation retired and grants no identity/key authority. It does not revoke an installed generation, destroy a key, cancel all upstream requests or affect other controllers/processes. Terminal `close()` still prevents all future installations and waits for admitted candidate work even when cancellation was already requested. Installation-time registry metadata remains historical; per-request registry/session/receipt checks are unchanged. The internal key-check challenge retains the separate v303 domain and is not a One session statement.

Thirteen contract cases cover cancellation at both registry lookups, during real cryptography, immediately before installation commit, from a trusted clock, across failed/duplicate/stale attempts, after completion, through provider failure and terminal close, plus unchanged issuer/verifier use. Test-only scheduling interception is restored after each case; successful cryptography uses real WebCrypto. Six new native scenarios reuse one actual route and selected One PostgreSQL columns: checked initial success, full retirement, cancellation after the first registry query, stale-command refusal with cancellation after actual key proof, explicit successful retry, and terminal close during a candidate query. Native crypto/SQL is not intercepted. The fixture's key and reviewer session remain active with their original registry/epoch/revocation values.

The preserved `run-ci-v304.mjs` requires all six cancellation records alongside earlier suites and writes `evidence/CI-RESULT-v304.json`. AI review: TRIAS distinguishes withholding a candidate from revocation or authority; ORACLE requires stale-attempt refusal and real completion barriers; MENTOR provides an idempotent acknowledgement without falsely freeing occupied work. These are three lenses applied by one assistant. Synthetic authentication, unexecuted original One SQL functions, software/Node-host key-isolation limits and unverified remote TLS remain unchanged. Acceptance HOLD; authorization NONE.

## Last completed replacement result (v305)

`createRioOneReportingSignerHandoverV305` keeps v304's cancellation and installation controls and adds `getLastAttemptResult()`. It returns null until an admitted replacement attempt has completed its assessment and candidate cleanup. A cancellation acknowledgement remains a request acknowledgement; it is never copied into the completion record while work is pending. Earlier v304 and older modules remain unchanged.

```js
const host = await createRioOneReportingSignerHandoverV305(trustedConfiguration);
const expectedGeneration = host.getStatus().generation;
const retired = host.retireGeneration({expectedGeneration});
if (retired !== null) {
  await retired;
  const work = host.installReplacement({
    expectedGeneration, privateSigningKey: replacementHandle,
    readIssuerKeyState: replacementRegistryReader,
  });
  const attemptId = host.getStatus().candidateAttemptId;
  await work;
  const completed = host.getLastAttemptResult();
  if (completed?.attemptId === attemptId) {
    // This is the completed result for this attempt, not a pending acknowledgement.
  }
}
```

Each frozen record contains only format, attempt ID, expected/resulting generation, `completion: COMPLETED`, outcome, cancellation-request flag and HOLD/NONE labels. Status exposes `lastCompletedAttemptId` separately from the pending `candidateAttemptId`. Reading either result/status invokes no provider, clock, storage or network operation. No keys, signatures, session/tenant/subject identifiers, SQL diagnostics or provider error messages are included.

| Outcome | Meaning at completion |
| --- | --- |
| INSTALLED | This attempt installed its new backend generation |
| WITHHELD_AFTER_CLOSE | Terminal close was set before completion and the candidate was not installed |
| WITHHELD_AFTER_CANCELLATION | Cancellation was requested before installation commit and the candidate was withheld |
| CHECK_FAILED | An admitted assessment did not pass, with no close/cancellation flag at completion |

Installed outcome takes precedence for an actual installation; otherwise terminal close takes precedence over cancellation, and `cancellationRequested` preserves whether that request also occurred. These outcomes describe the controlled result at completion. They do not identify an independent failure's root cause or prove that a query/crypto operation was forcibly cancelled. CHECK_FAILED deliberately does not expose a more specific provider diagnostic.

Commands rejected before admission, initial construction, idle retirement, late cancellation and idle close do not fabricate or rewrite a result. The controller retains only its latest completed record. While a later attempt is pending, `getLastAttemptResult()` still returns the previous completed record with its previous ID; callers must match IDs before treating it as the new attempt's result. When the new admitted attempt completes, it replaces that one reference. There is no growing history, persistence, durable audit ledger, cryptographic receipt or cross-process authority.

Publication occurs after the candidate assessment and any candidate stop/cleanup have settled, alongside clearing its occupied slot. Terminal close resolves after publishing a matching candidate result. A nonreturning provider still leaves the candidate pending; an earlier completed result remains historical and does not claim that current work is done. A successful result likewise remains historical if the service later closes or a key is revoked. It does not prove continuous readiness, global quiescence, upstream-request completion, key destruction or user authentication.

Twelve contract cases cover minimized immutable records, rejected/unadmitted commands, generic provider failure, pending registry/crypto barriers, cancellation versus terminal close, bounded previous-result retention, late cancellation, the final installation-continuation race and unchanged issuer/verifier use. Test-only scheduling interception is restored per case; successful cryptography uses real WebCrypto. Six new native scenarios reuse one original route and selected One PostgreSQL columns: checked initial success, full retirement, completed withholding after a real registry query, an actual missing-relation query error (42P01) producing a generic CHECK_FAILED record, successful explicit retry, and terminal close publishing the matching completed candidate record. Native SQL/crypto is not intercepted. The disposable key and reviewer session retain their original active states/revisions/epochs.

The preserved `run-ci-v305.mjs` requires all six reporting scenarios alongside earlier suites and writes `evidence/CI-RESULT-v305.json`. AI review: TRIAS separates local operational completion from authority or durable evidence; ORACLE requires actual completion barriers and a real SQL failure without diagnostic leakage; MENTOR distinguishes a request acknowledgement from one completed-attempt result using explicit IDs. These are three lenses applied by one assistant, not independent approvals. Synthetic authentication, original One SQL-function limits, software-key isolation limits and unverified remote TLS remain unchanged. Acceptance HOLD; authorization NONE.

## Control commands bound to one controller instance (v306)

`createRioOneScopedSignerHandoverV306` adds a freshly generated controller correlation identifier. Two independently created controllers can otherwise both be at generation one, attempt one, even with identical tenant, issuer and private-handle configuration. The new controller requires its own `controllerId` on data-driven retirement, replacement and cancellation commands. A command carrying another instance's identifier is refused even when its local numbers match. Previous v305 and earlier modules remain unchanged.

```js
const host = await createRioOneScopedSignerHandoverV306(trustedConfiguration);
const status = host.getStatus();
const control = {controllerId: status.controllerId, expectedGeneration: status.generation};
const retired = host.retireGeneration(control);
if (retired !== null) {
  await retired;
  const work = host.installReplacement({
    ...control, privateSigningKey: replacementHandle,
    readIssuerKeyState: replacementRegistryReader,
  });
  const pending = host.getStatus();
  // Optional trusted-host cancellation of this exact controller/attempt:
  // host.cancelReplacement({...control, attemptId: pending.candidateAttemptId});
  await work;
  const completed = host.getLastAttemptResult();
  if (completed?.controllerId === control.controllerId &&
      completed.attemptId === pending.candidateAttemptId) {
    // Matching completed result for this controller and attempt.
  }
}
await host.close();
```

The identifier is generated once from 32 cryptographically random bytes and encoded as canonical base64url. It remains constant across generations for that controller; another construction generates another value. It cannot be supplied through configuration. This is a public correlation label for one local lifetime, not an authentication secret, user/tenant identity, key identifier, capability or authority grant. A trusted host that knows an identifier still needs all existing service configuration and controls. No public management endpoint or authenticated One service is added.

| Surface | Binding |
| --- | --- |
| Status | Own `controllerId`, current generation, pending/last-completed attempt IDs |
| retireGeneration | Exact own `controllerId` plus expected generation |
| installReplacement | Exact own `controllerId`, expected generation and trusted replacement ports |
| cancelReplacement | Exact own `controllerId`, expected generation and pending attempt ID |
| Installation/cancellation/completion results | Own `controllerId` attached to the existing minimized result |

Missing, foreign, wrong-type, accessor or extra configuration fields are refused without implicit fallback to earlier command shapes. Foreign replacement commands reach neither registry lookup nor candidate admission. Same-controller stale attempt/generation checks still apply. Status and new v306 result formats are frozen. Callers correlating results must match controller and attempt IDs together; local numbers alone are insufficient across instances. `close()` remains bound to the host object reference and returns that host's scoped status; it is not a data-driven command.

The v306 status, installation, cancellation and completed-result format identifiers are distinct from earlier versions. One's signed-session formats and the internal v303 key-check domain remain unchanged. Key/registry observations, completion barriers, bounded result retention and the stable issuer/route signing callback are preserved. A cancelled/closed controller does not revoke the host-held key: a separately configured fresh controller can reuse that approved handle while receiving a fresh control scope. This does not establish durable restart state, real process-restart safety, cross-process coordination or authentication.

Twelve contract cases cover independent scopes for identical configuration, refusal of foreign/missing control data, simultaneous equal local numbers, scoped results, a closed/new instance sequence, invalid types/accessors, stale local commands, final-continuation cancellation, close completion and unchanged issuer/verifier use. Six new native scenarios use three controllers and reuse one original route with selected One PostgreSQL columns. They verify foreign retirement/installation refusal, matching-scope drain, simultaneous equal generation/attempt numbers with foreign cancellation refusal, explicit same-route retry and a fresh instance refusing the closed instance's command. Real SQL and Ed25519 are used; callback barriers control scheduling without intercepting SQL or crypto. This tests new instances within one process, not an operating-system restart.

The preserved `run-ci-v306.mjs` requires all six controller-scope scenarios alongside earlier suites and writes `evidence/CI-RESULT-v306.json`. AI review: TRIAS separates correlation scope from identity or authority; ORACLE requires equal-number cross-controller tests and matching result identifiers; MENTOR refuses stale routing context while retaining explicit trusted-host control. These are three lenses applied by one assistant. Synthetic authentication, original One SQL-function limits, software-key isolation limits and unverified remote TLS remain unchanged. Acceptance HOLD; authorization NONE.

## Observed completion required for replacement admission (v307)

`createRioOneHistoryBoundSignerHandoverV307` requires the last completed attempt observed by the caller when admitting a replacement. After a cancelled or failed assessment, the controller can return to RETIRED with the same generation. An earlier cached command would still match that generation and controller. The added `expectedLastCompletedAttemptId` must match the current completed result, so that cached command is refused before registry work or admission. Earlier v306 and older modules remain unchanged.

```js
const host = await createRioOneHistoryBoundSignerHandoverV307(trustedConfiguration);
const initial = host.getStatus();
const retired = host.retireGeneration({
  controllerId: initial.controllerId, expectedGeneration: initial.generation,
});
if (retired !== null) {
  await retired;
  const observed = host.getStatus();
  const result = await host.installReplacement({
    controllerId: observed.controllerId,
    expectedGeneration: observed.generation,
    expectedLastCompletedAttemptId: observed.lastCompletedAttemptId,
    privateSigningKey: replacementHandle,
    readIssuerKeyState: replacementRegistryReader,
  });
  // After a completed failed/cancelled attempt, read a fresh status before retrying.
}
```

| Marker | Admission behavior |
| --- | --- |
| Explicit null | Accepted only while this controller has no completed replacement attempt |
| Current positive safe-integer attempt ID | Accepted only when it equals this controller's last completed attempt |
| Older/future ID, missing field, undefined, zero or malformed type | Refused before provider work or candidate admission |

The controller scope, expected generation, completed-attempt marker and full retirement barrier are checked together. The completed marker does not replace the other checks. A duplicate command is refused while an attempt is pending and remains stale after that attempt completes unsuccessfully, even if generation and RETIRED state are unchanged. A trusted host must observe the new completion marker and explicitly construct a new command. There is no automatic retry or implicit server substitution of the current marker.

Only an admitted completed attempt advances the marker. Cancellation acknowledgement alone does not advance it while a provider/crypto operation remains pending. Rejected commands and invalid handles refused before admission do not create a result, consume an attempt or invalidate a current marker. All existing cancellation, terminal-close, registry/key validity and per-request checks remain in place.

Installation receipts and completed-attempt records include `previousCompletedAttemptId`, the observed marker accepted for that attempt. New v307 status/result formats retain controller/attempt IDs and HOLD/NONE. The controller still retains only its latest completed record; this extra number does not create a persistent chain, audit ledger, cryptographic proof, approval, user identity or authority. The One statement formats and internal v303 key-check domain are unchanged. No new provider call, clock sample, network endpoint or storage is introduced by the marker check.

Twelve contract cases cover explicit initial null, invalid/stale/future markers, unchanged-generation cancellation/failure, busy duplicates, multiple completed attempts, unadmitted commands, later generations, completion barriers, controller binding, final-continuation cancellation and unchanged issuer/verifier use. Six new native scenarios reuse one original route with selected One PostgreSQL columns: initial success, full retirement, cancellation plus cached-command refusal, actual PostgreSQL query error 42P01 plus stale-marker refusal, successful retry from a fresh observation, and close completion retaining its admitted predecessor. Stale native commands perform zero registry lookups and do not create results. SQL/Ed25519 are real and are not intercepted; the key and reviewer session retain their original active values.

The preserved `run-ci-v307.mjs` requires all six history-admission records alongside earlier suites and writes `evidence/CI-RESULT-v307.json`. AI review: TRIAS separates observed operation context from authority; ORACLE requires refusal after actual cancellation/SQL failure while generation remains unchanged; MENTOR requires a fresh explicit observation before retry. These are three lenses applied by one assistant, not independent approvals. Synthetic authentication, original One SQL-function limits, software-key isolation limits and unverified remote TLS remain unchanged. Acceptance HOLD; authorization NONE.

## One inspection service with separate host control (v308)

`createRioOneInspectionServiceV308` assembles the v307 signer controller, v298 statement issuer, v296 signed source, v295 One reader and original v269 inspection route in one asynchronous construction. A trusted host previously had to connect these components manually. The new factory returns a frozen inspection port and a separate frozen signer-control port without exposing raw signing or session-statement callbacks. Earlier modules and their public APIs remain unchanged.

```js
const service = await createRioOneInspectionServiceV308({
  tenantRef, allowedOrigin, issuerKey, privateSigningKey,
  readIssuerKeyState, readAuthenticatedOneSession, acquireOneReadConnection,
  receiptServices, now,
  limits: {requestTimeoutMs: 5000, maxConcurrentInspections: 2, maxConcurrentSignatures: 2},
});
// Pass only this port to the host's existing inspection HTTP adapter.
const response = await service.inspection.handle(request);

// Keep this separate port inside trusted host administration.
const control = service.signerControl;
const observed = control.getStatus();
const retired = control.retireGeneration({
  controllerId: observed.controllerId, expectedGeneration: observed.generation,
});
if (retired !== null) {
  await retired;
  const current = control.getStatus();
  await control.installReplacement({
    controllerId: current.controllerId,
    expectedGeneration: current.generation,
    expectedLastCompletedAttemptId: current.lastCompletedAttemptId,
    privateSigningKey: replacementHandle,
  });
}
await control.close(); // Stops this signer; not a whole-host or connection-pool shutdown.
```

| Configuration / port | Contract |
| --- | --- |
| issuerKey | Exact issuerId, keyId, publicKeyPem and spkiSha256; copied before asynchronous work |
| receiptServices | Exact keyPins, readInspectionPolicy, readOriginalRevocationRequest, confirmCurrentRevocation and queryVerificationKeys; independent receipt pins remain required |
| limits | Exact requestTimeoutMs, maxConcurrentInspections and maxConcurrentSignatures |
| readAuthenticatedOneSession | Mandatory trusted server authentication callback for an already authenticated session; no login fallback |
| readIssuerKeyState | One captured callback shared by issuer, verifier and signer, including replacement |
| inspection | handle, path, purpose and HOLD/NONE; no signer administration or raw signature method |
| signerControl | getStatus, getLastAttemptResult, retireGeneration, installReplacement, cancelReplacement and close, plus HOLD/NONE |

The root configuration and named nested records require exact own enumerable data fields. Getters, extra fields and sparse/accessor pin arrays are refused without evaluating those accessors. Receipt pins are a dense array of 1–32 exact keyId/algorithm/spkiSha256 records. Public scope, key descriptions, pin records, callbacks and limits are captured synchronously before the first await. Later caller mutation does not redirect the assembled service. The host-provided private key remains a software handle with the earlier isolation limitations; copying configuration provides no key isolation or protection against malicious host code.

Static issuer/route validation runs before any register or authentication callback. Only after structural validation does construction await the existing actual private/public correspondence proof and two bounded registry observations. A failed initial assessment rejects construction without returning a partial service. Construction does not authenticate a user, issue a session, start a listener or run receipt policy/One-reader SQL.

The service's replacement command is narrower than the standalone v307 controller: exactly controllerId, expectedGeneration, expectedLastCompletedAttemptId and privateSigningKey. It cannot select another readIssuerKeyState callback; the factory injects its original shared callback. Caller scope, completion observation and retirement barriers still apply. A different registry configuration requires a separately assembled service. Cancellation acknowledges a request and waits for actual provider/crypto settlement under the preserved controller rules; it does not forcibly cancel that work.

`signerControl.close()` closes the signer controller only. It does not close the inspection route, stop upstream authentication/registry callbacks, drain every HTTP operation or dispose host-owned database connections. A later authenticated inspection is refused when signing is unavailable, while earlier route deadlines and in-flight limits retain their original behavior. The host still owns HTTP admission, whole-service shutdown, authentication, provider cancellation policy and pool lifecycle. The two returned JavaScript ports help the host distribute references deliberately; they do not establish an operating-system security boundary or implement management authentication.

Twelve contract tests cover frozen ports, exact configuration, missing authentication dependency, separated source/receipt pins, accessor refusal, absent authenticated session refusal, origin/path guards, snapshots during pending initialization, fixed-registry replacement, revoked initial registry, observed-context cancellation/retry and signer-scoped close. Six native scenarios exercise the single constructor through real Ed25519 and selected One PostgreSQL columns: missing existing authentication, complete receipt inspection, cancellation, stale/alternate-registry refusal without registry work, fresh same-port replacement and signer-only close with unchanged session/key authority. Authentication in that fixture is a synthetic server binding, not a real One identity provider. The existing v242 unsigned-domain limitation is unchanged.

The preserved `run-ci-v308.mjs` requires six service records alongside earlier suites and writes `evidence/CI-RESULT-v308.json`. AI review through three lenses by one assistant: TRIAS keeps inspection and trusted control references distinct without claiming authority; ORACLE requires the complete SQL/crypto chain and rejects alternate registry injection; MENTOR requires an explicit host authentication dependency and documents signer-only shutdown. These are not independent approvals. Real One authentication, original One functions, remote TLS, production key custody and release acceptance remain unverified. Acceptance HOLD; authorization NONE; productionReady false.

## Terminal service admission and real-work completion (v309)

An HTTP timeout or client abort can return a response while an inspection provider is still running. Awaiting only the HTTP handler, or closing only the signer, therefore cannot establish that the assembled inspection service has finished its work. `createRioManagedInspectionServiceV309` combines the existing source/issuer/One reader/signer with a drainable route derived from v269. It returns an inspection port and a trusted control port. The original v269 route and v308 factory remain unchanged.

```js
const service = await createRioManagedInspectionServiceV309(trustedConfiguration);
// Same exact configuration contract as v308, including all three explicit limits.
const response = await service.inspection.handle(request);

const status = service.control.getStatus();
// Signer management uses the nested status.signer controller/generation/history fields.
// Keep service.control inside trusted host administration.
const completion = service.control.close();
// Admission is already blocked here. Repeated close() returns this same promise.
const completed = await completion;
// completed.state === 'CLOSED'; tracked inspection/signing work has settled.
```

| Service state | Admission and completion |
| --- | --- |
| OPEN | Original origin, input, capacity, authentication, SQL and crypto controls apply; explicit signer management is available |
| DRAINING | New inspection requests receive no-store 503 INSPECTION_SERVICE_CLOSING before body reads or providers; new retirement/replacement/cancellation commands return null |
| CLOSED | Terminal; route jobs, tracked body-reader cancellation callbacks and signer completion have settled; new work remains refused |

`control.close()` synchronously blocks route admission, requests signer close and waits for both real completion barriers. The route counts execution jobs until they actually settle, including adapter authentication, SQL callbacks and connection-release work. A previously returned 504/408 does not remove its running job from that barrier. Body-reader cancellation promises are counted separately until settlement, even when the pending read has already ended. The route status exposes both counts, and the service status reports inFlightInspections, readerCancellationsInFlight, inspectionCapacity and the nested signer status. Status objects and the completion result are frozen and retain HOLD/NONE.

Close starts signer shutdown immediately. An admitted inspection may therefore fail as signing becomes unavailable; this is not a guarantee that admitted requests complete successfully. Results returned from a still-running handler after closing begins are minimized 503 responses, including a late otherwise-successful inspection. A response already returned to its caller is not retracted. The service does not force SQL, registry, authentication, stream or crypto operations to terminate. Existing jobs may continue callbacks while draining. A nonreturning provider or cancellation callback keeps completion pending; there is no artificial deadline that marks it CLOSED.

Unresolved body-reader cancellation also occupies admission capacity while OPEN, preventing repeated timed-out streams from accumulating unlimited cancellation callbacks. Admission uses the sum of route jobs and pending cancellations; while both are active for one request this is deliberately conservative. Deadline timers and abort listeners are detached before a settled route job releases the drain barrier, so later client aborts cannot start cancellation work after terminal completion.

The managed control port exposes getStatus, getLastAttemptResult, retireGeneration, installReplacement, cancelReplacement and close. Its signer commands retain the v308 narrow replacement contract and shared registry, using controller/generation/completion values from getStatus().signer. Closing prevents further management admission and asks an already pending replacement to withhold installation under the existing v307 close semantics. Service completion waits for that admitted assessment even if no inspection request is running. The signer controller's own CLOSED flag is terminal admission state; the managed service remains DRAINING until the controller's actual completion promise and route barrier resolve.

This barrier covers the assembled service's tracked work. It does not stop a host's HTTP listener, dispose an externally owned connection pool, cancel work the host starts independently, revoke sessions/keys, destroy private keys or establish operating-system isolation. The host should stop its listener and dispose host-owned pools around the completed service barrier as appropriate. Real One authentication remains an explicit external dependency, not a service implemented here. The separate source/receipt pins, initial real key/registry assessment, no raw signing methods and static-before-provider configuration checks are preserved.

Twelve focused tests cover crypto success, frozen/structural state, idle terminal close, late result withholding, provider timeout/abort, asynchronous stream cancellation, multiple admitted jobs, provider failure, invalid service configuration, post-close provider/management refusal and pending replacement assessment. Six native scenarios exercise the managed constructor through real SQL/Ed25519, same-port replacement, a returned HTTP deadline while a One connection release callback is deliberately held, refusal of new provider work, release followed by completion, and a held SQL registry assessment with withheld replacement. The release/registry barriers control callback scheduling; SQL and crypto are not simulated or intercepted. Fixture authentication is synthetic and tables cover selected One column contracts, not original One functions.

The preserved `run-ci-v309.mjs` requires six managed-service records and earlier suites, and writes `evidence/CI-RESULT-v309.json`. AI review through three lenses applied by one assistant: TRIAS keeps terminal admission separate from authority or revocation; ORACLE requires actual connection/provider settlement after a returned timeout and retains the separate cancellation barrier; MENTOR provides one idempotent close promise with observable pending counts and explicit host ownership of listener/pool disposal. These are not independent approvals. Original receipt-domain limits, software-key isolation limits and unverified production authentication/TLS remain. Acceptance HOLD; authorization NONE; productionReady false.

## Host admission, actual service drain and registered resource release (v310)

`createRioInspectionHostLifecycleV310` connects an already constructed v309 service to explicit trusted host callbacks. It returns separate frozen inspection and lifecycle-control ports. It forwards the original Fetch Request and Response without cloning or consuming the body, preserving the signal and existing server-side request binding. It does not implement IncomingMessage conversion, URL/proxy trust, TLS or authentication.

```js
const host = createRioInspectionHostLifecycleV310({
  service: await createRioManagedInspectionServiceV309(trustedConfiguration),
  stopHttpAdmission: () => new Promise((resolve, reject) => {
    server.close(error => error ? reject(error) : resolve());
  }),
  releaseHostResources: async () => { await hostOwnedPool.end(); },
});
const response = await host.inspection.handle(request);
const completion = host.control.close();
const status = await completion; // Check CLOSED versus HELD.
```

Configuration is exactly service, stopHttpAdmission and releaseHostResources, with own enumerable data fields and no getters. The service and its two ports must have the existing v309 shapes and HOLD/NONE boundaries. Construction snapshots callbacks without invoking providers or host effects. Port validation is a contract check for trusted dependencies, not code-provenance verification or OS isolation. The host retains the original managed service reference for signer administration.

Close synchronously blocks new logical inspection requests, invokes transport shutdown first and requests service drain immediately without awaiting transport completion. This concurrent start avoids making service drain wait for HTTP connections that themselves need service completion. Resource release starts only when both stages complete and the service result confirms CLOSED with zero inspection, cancellation, signing and replacement work. Repeated or reentrant close returns one stable completion promise. The inspection port exposes no lifecycle or signing methods.

| State | Meaning |
| --- | --- |
| RUNNING | Same Fetch Request reaches the existing service |
| STOPPING | New host admission is blocked; transport and service completion are pending |
| RELEASING_RESOURCES | Both prior barriers completed; registered release callback is pending |
| CLOSED | All three stages completed successfully |
| HELD | A callback failed or service result was invalid; overall completion is not confirmed |

Status reports httpAdmissionStop, serviceDrain and hostResourceRelease as NOT_STARTED, PENDING, COMPLETED or NOT_CONFIRMED. Status and issue arrays are frozen. Transport stop failure still permits the independently started service drain to settle but skips resource release. Failed, malformed or still-busy service results also skip release. Disposal failure may follow actual partial effects; NOT_CONFIRMED does not mean no change. Responses disclose only fixed issue codes, not exception diagnostics. No automatic retry or reopening follows uncertainty. A nonreturning callback leaves the relevant stage pending; no deadline invents completion.

Callbacks must reflect completion of the host's actual registered work and must not await the same outer completion promise. Callback fulfillment is a trusted host observation, not independent network verification or cryptographic evidence. Unregistered resources, independently started work, proxy admission, upgraded connections and transport-to-Fetch security remain host responsibilities. The adapter does not create a listener, force query/crypto/socket cancellation, revoke sessions/keys or issue authority.

Twelve focused tests cover static/accessor refusal, frozen ports, unchanged request/signal/body/Response, concurrent ordered shutdown, callback reentry, both pending barriers, stop failure, malformed/busy service result, pending/failed disposal, captured configuration and actual v309 key-checked service drain. Six native scenarios use actual PostgreSQL and Ed25519 plus a temporary loopback-only HTTP listener: full inspection; HTTP 504 while a real One release callback holds its connection; listener stop and new connection refusal; resource release after actual drain; failed stop skipping disposal; and actual partial disposal followed by rejection without retry. Callback barriers control scheduling; SQL and crypto are not intercepted.

The fixture wire is plain loopback HTTP, with a fixed logical HTTPS Fetch Request and a synthetic trusted session binding. It is not a production IncomingMessage bridge, real One login or TLS test. Production authentication, original One functions, remote TLS, key custody and later gateway compatibility remain unverified. The Node 24 server.close contract is described by the [official HTTP API](https://nodejs.org/download/release/v24.22.3/docs/api/http.html#serverclosecallback). Forced socket cleanup is restricted to fixture failure cleanup.

The preserved `run-ci-v310.mjs` requires six host records alongside earlier suites and writes `evidence/CI-RESULT-v310.json`. AI review through three lenses by one assistant: TRIAS separates lifecycle from authority and host trust; ORACLE requires real listener/database observations and preserves uncertainty after partial disposal; MENTOR provides one observable close operation with explicit failure stages and no automatic retry. These are not independent approvals. Acceptance HOLD; authorization NONE; productionReady false. A production transport/authentication adapter remains a separate engineering and acceptance step.

## Direct HTTPS request context and bounded transport (v311)

`createRioDirectHttpsInspectionBridgeV311` connects native Node IncomingMessage/ServerResponse objects to the existing Fetch inspection port. It accepts direct TLS 1.3 and HTTP/1 only, one configured HTTPS origin, its exact Host/port and the exact receipt-inspection target. Absolute/protocol-relative targets, queries, encoded aliases, duplicate headers and Forwarded/X-Forwarded-* headers are refused. There is no proxy trust fallback or plaintext origin synthesis. Source and route authentication remain explicit host services.

Configuration is exactly allowedOrigin, inspection and maxConcurrentRequests (1–16), with own enumerable data fields. The inspection port retains its existing exact handle/path/purpose/HOLD/NONE shape. Construction snapshots configuration and calls no provider. Returned transport, context and control ports are frozen and should be distributed deliberately: the HTTP listener receives handleIncoming; only trusted authentication code receives readRequestContext.

```js
// Configure the actual HTTPS server and known public origin before listening.
let bridge;
const service = await createRioManagedInspectionServiceV309({
  ...trustedConfiguration,
  readAuthenticatedOneSession: request =>
    hostSessionVerifier(request, bridge.context.readRequestContext(request)),
});
const host = createRioInspectionHostLifecycleV310({
  service,
  stopHttpAdmission: () => Promise.all([
    new Promise((resolve, reject) => server.close(e => e ? reject(e) : resolve())),
    bridge.control.close(),
  ]),
  releaseHostResources: async () => { await hostOwnedPool.end(); },
});
bridge = createRioDirectHttpsInspectionBridgeV311({
  allowedOrigin: trustedConfiguration.allowedOrigin,
  inspection: host.inspection,
  maxConcurrentRequests: 2,
});
// server.on('request', bridge.transport.handleIncoming); then listen.
// hostSessionVerifier must verify actual current server-side session state.
```

Each admitted native request becomes one Fetch Request with a streaming body and abort signal. A private WeakMap binds that exact object to a frozen transport snapshot containing origin, method, target, TLS protocol and copied raw header values. Context states sessionAuthentication NOT_PROVIDED: transport/cookie metadata is not an authenticated session or authority. A fabricated/cloned Fetch Request has no binding. Header snapshots can contain credentials, remain inside the trusted process and must not be logged or exposed. Status contains counts/capacity only. Context is not deleted merely because HTTP returned: original route jobs may still need their bound context after timeout/disconnect; weak retention ends when the Request is no longer reachable.

The bridge refuses mismatched native request/response pairs, unsupported TLS, method/origin/media/declared-length violations and consumed bodies before invoking the Fetch port. Raw headers are limited to 64 unique fields and 16 KiB of name/value bytes. The Node-to-Web stream uses byte-based backpressure; existing route byte limits/deadlines remain. Responses are bounded to 16 KiB and known inspection statuses, must retain HOLD/NONE/productionReady false, and are sent with fixed no-store/same-origin headers and Connection close. Unsafe response headers such as cookies/CORS are not copied. The trusted Fetch port still owns report minimization and inspection policy.

Native request completion is not treated as a disconnect. Incomplete incoming close or unfinished outgoing close propagates abort. Response finish/close and any awaited response-reader cancellation are included in the admitted transport operation. Transport close blocks further admission immediately and resolves after its admitted operations settle. This is distinct from actual source/SQL job completion: a returned HTTP timeout can release its transport operation while the v309 service still retains its provider job. Host v310 close coordinates listener/transport completion, service drain and registered resource release. Admission-refused responses are outside the admitted transport counter and remain covered by the host listener close barrier. A response already delivered is not retracted, and finish does not prove peer receipt.

The bridge creates no listener/certificate/session and performs no forced provider termination. The host must configure strict HTTP parsing, TLS handshake policy, header/body/socket timeouts, header size limits and listener/upgraded-connection handling; reverse proxies and HTTP/2 are unsupported. Native socket/request objects and in-process host code are trusted dependencies. Context snapshots provide no OS isolation, credential storage or code-provenance proof.

Twelve focused tests use native stream objects with synthetic socket traits for configuration, request pairing, TLS/Host/target guards, duplicate/proxy headers, body guards, immutable context, captured ports, capacity, terminal close, disconnect propagation and pending response cancellation. Six new native scenarios use actual TLS 1.3 with a temporary OpenSSL certificate explicitly trusted by the client and actual PostgreSQL/Ed25519: complete inspection; absent context/session plus unsafe transport/TLS 1.2 refusal; real peer disconnect; HTTP timeout retaining connection/context; composed shutdown; and unchanged authority/minimized terminal status. The session source uses a runtime-generated token matched against synthetic server state, not a real One IdP. Certificate/private key stay in a temporary directory outside source/evidence and are removed.

Local TLS verification is limited to this client/server certificate and loopback environment. Public certificate deployment, remote TLS, real One login, original One functions and production key custody remain unverified. Existing signed-source, receipt-domain and software-key isolation limits remain. The implementation uses the official [Node stream bridge](https://nodejs.org/api/stream.html#streamreadabletowebstreamreadable-options), [HTTP lifecycle](https://nodejs.org/api/http.html) and [HTTPS server](https://nodejs.org/api/https.html) APIs.

The preserved `run-ci-v311.mjs` requires six direct-HTTPS records alongside earlier suites and writes `evidence/CI-RESULT-v311.json`. AI review through three lenses by one assistant: TRIAS separates transport context from session authority; ORACLE requires actual certificate-checked TLS, SQL and disconnect evidence; MENTOR keeps transport closure separate from provider drain and gives authentication code one immutable request-bound context. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false. Real host session verification/enrollment remains a separate integration and acceptance step.

## Request-bound existing server-session lookup (v312)

`createRioOneExistingSessionLookupV312` supplies the managed service's readAuthenticatedOneSession port from an already authenticated server-session register. A cookie alone is insufficient: the exact Request must have frozen v311 direct-HTTPS context, matching origin/Host/path/guard headers and the same cookie snapshot. The context remains sessionAuthentication NOT_PROVIDED. The trusted register must independently hold the existing authenticated session; this module creates no login, cookie, identity, token, role or session.

Configuration is exactly tenantRef, allowedOrigin, readRequestContext, readExistingServerSession, now and maxConcurrentLookups (1–16). Own data fields and callbacks are captured without invoking providers. Connect readRequestContext to the bridge's private context port, readExistingServerSession to a server-side scoped query and the resulting readAuthenticatedOneSession to the v309 service. Initial service key assessment invokes no session callback, so the bridge reference can be assigned during host construction before requests are admitted.

| Boundary | Contract |
| --- | --- |
| Cookie | Exact name __Host-palaco_one; canonical unpadded base64url representing 32 bytes; header at most 4096 ASCII bytes |
| Ambiguity | Duplicate names, case-variant identity aliases, quoted/invalid values, trailing empty segments and noncanonical token encodings are refused |
| Store lookup | Frozen format, tenantRef, origin and tokenSha256; no clear token, Cookie header, request body or claimed identity |
| Store record | Exact format/state/tenantRef/origin/tokenSha256/recordRevision/session; ACTIVE, matching scope/hash and positive safe revision |
| Session | Exact v295 existing authenticated-session fields; canonical live timestamps and fresh source observation; no owner/role extensions |
| Request continuity | Same frozen context object and unchanged cookie/guard headers before and after the awaited store read |

The digest is SHA-256 over UTF-8 RIO_ONE_HTTP_SESSION_LOOKUP_V312, one zero byte, then UTF-8 JSON.stringify({tenantRef, origin, token}) in that property order. This is a scoped register index, not a substitute credential or signature. Host enrollment must use the same contract and create tokens securely outside this module. The exact cookie name is an integration contract; Cookie headers do not attest Secure, HttpOnly, Path or expiry attributes. The server register and transport enforce their own checks; see [RFC 6265 section 4.2](https://www.rfc-editor.org/rfc/rfc6265.html#section-4.2).

Every accepted authentication call performs a fresh store read. The provider must return an observation from this lookup, at or after its start and no later than completion. The complete lookup must take at most 1000 ms between observed clock samples, time may not move backwards, and the session must remain unexpired. Supplied observedAt is preserved without relabeling cached facts as fresh. This is not an atomic transaction across all future policy/session actions.

The first successful result pins digest, register revision and all stable session fields to the Request; observedAt may advance on recheck. A changed revision or tuple withholds authentication even if other epoch values did not change. Refusal is sticky for that Request; there is no implicit retry/recovery on the same object. A fresh transport-bound Request can observe current register state. Cloning or fabricating a Request does not copy the private context binding. Headers/context changed during a pending lookup, provider exceptions or abort also cause refusal.

Only one lookup can be pending per Request. Concurrent reuse poisons that Request rather than launching another store operation. Global lookup capacity is retained until the actual awaited provider settles, including after client abort or an HTTP timeout. Capacity refusal is also per-Request and does not create an account-wide denial. Status returns in-flight count, capacity and HOLD/NONE limits; no raw token, digest, session tuple or diagnostic is exposed. Weak per-Request pins do not create durable history. JavaScript string erasure or OS credential isolation is not claimed.

Twelve focused cases cover immutable exact configuration, independent digest calculation, source timestamps, missing/cloned context, cookie ambiguity/canonicalization, scoped/revoked/privileged records, revision/tuple continuity, stale/expired/backwards/delayed observations, accessor/provider failures, mutation, abort, capacity/concurrent reuse and captured ports. Six native scenarios run through actual certificate-checked TLS 1.3, PostgreSQL and Ed25519 with a private forced-RLS session-register fixture. The register uses scoped digest parameters and read-only SCRAM connections; a fresh SQL observation is returned. Tests include absent context/cookie, duplicate identity cookie, unknown token, actual server-row revocation, revision change between checks, fresh-request recovery, and a store connection held beyond returned HTTP 504 until actual release/host shutdown. Fixture mutations use only the disposable owner connection. Original One credential/key authority remains unchanged.

The native register is synthetic and is not a migration or enrollment path for the current One gateway. Production schema compatibility, real One authentication/enrollment, public deployment and remote TLS remain unverified. Earlier One SQL/security rechecks, signed statement verification, host/bridge completion, receipt-domain limits and software-key custody limits remain intact. Production integration requires an independently authenticated server register implementing this read-only record contract and its own review evidence.

The preserved `run-ci-v312.mjs` requires six new lookup records alongside all preserved suites and writes `evidence/CI-RESULT-v312.json`. AI review through three lenses by one assistant: TRIAS keeps cookie/context separate from authenticated register facts and issuance authority; ORACLE requires actual scoped SQL observations, revision-change refusal and completion after timeout; MENTOR exposes one explicit lookup port with minimized status and per-Request denial. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Read-only PostgreSQL session projection (v313)

createRioOnePostgresSessionSourceV313 supplies v312's trusted register port with a fixed, parameterized PostgreSQL reader. Configuration is exactly tenantRef, allowedOrigin, readRequestContext, acquireSessionReadConnection, now and maxConcurrentLookups. The frozen public surface exposes readAuthenticatedOneSession, minimized getStatus and DRAFT limits; it does not expose a raw store lookup or create credentials. Construction captures its ports without acquiring a connection.

The host must supply a fresh, exclusive, idle PostgreSQL lease with query and asynchronous release methods. The lease must belong to a dedicated direct LOGIN reader, not the table owner, a superuser, a role with BYPASSRLS/CREATEDB/CREATEROLE/REPLICATION, or a connection switched with SET ROLE. Checking current_user/session_user cannot prove exclusive ownership, idle acquisition or a trustworthy database/driver. The host owns those prerequisites, connection timeouts and discard semantics. The adapter returns no session if rollback or awaited release fails.

| Projection | Required contract |
| --- | --- |
| Fixed relation | Ordinary table rio_host_session_v313.existing_sessions; no inherited child rows |
| Scope columns | tenant_ref text, origin text, token_sha256 text; exact tenant/origin/scoped digest parameters |
| State and revision | state ACTIVE; record_revision bigint converted from canonical positive text to a safe integer |
| Session payload | session_data jsonb with exactly the 15 stable v295 fields, excluding observedAt; strings and four positive safe epoch/revision numbers; at most 8192 UTF-8 bytes |
| Fresh observation | clock_timestamp() from the actual row SELECT supplies observedAt; a stored observedAt extension is refused |
| Row uniqueness | Query fetches at most two rows and accepts exactly one; row tableoid must match the security-checked table OID |

Stable payload fields are format, state, assurance, tenantRef, subjectId, sessionRef, credentialId, ppReference, deviceBindingSha256, subjectEpoch, sessionEpoch, revocationRevision, ppRegistryRevision, issuedAt and expiresAt. v312 still validates their canonical session format, lifetime, request binding, source timing and per-Request continuity. A new SQL observation concerns the selected projection row; it does not independently prove when an upstream identity provider last verified those facts.

Each lookup begins READ COMMITTED READ ONLY, sets a transaction-local pg_catalog search path, checks the connection role and projection security, reads the scoped record, and repeats all security checks before ROLLBACK and awaited release. The security snapshots must agree, including table/owner OIDs. ENABLE and FORCE RLS, nonowner SELECT, no mutation privileges, no reader CREATE on the schema/database, no table grant to PUBLIC and no effective table access for existing anon/authenticated roles are required. No account/session writes, COMMIT, DDL, credential issuance or migration are performed by the adapter. Failed security/query paths request discard and roll back an open transaction before release.

These are observed security conditions, not a certificate of RLS-policy meaning, all indirect role capabilities, trusted database code or atomic future authorization. The host must review schema ownership, actual tenant policies, functions/triggers and administrative control. READ ONLY limits SQL operations as defined by PostgreSQL; it does not promise zero physical writes or eliminate every possible function side effect. PostgreSQL 17+ is required for the inspected MAINTAIN privilege. See the official [privilege inquiry functions](https://www.postgresql.org/docs/17/functions-info.html) and [transaction modes](https://www.postgresql.org/docs/17/sql-set-transaction.html).

Capacity includes pending acquisition, SQL and actual lease release. Request abort or a returned HTTP deadline withholds authentication while unfinished work still occupies its slot. v309/v310 retain their service/resource barrier until that work settles; the source itself has no forced termination mechanism. Status contains only counts, capacity, read mode and HOLD/NONE limits, without role name, OIDs, raw token, digest or session facts.

Twelve focused tests cover the exact surface, transaction order/scoped parameters, security rejection before data, changed snapshots/OIDs, duplicate/malformed rows, JSON extensions, query/rollback/release failures, accessor refusal, pending acquisition after abort and captured configuration. Six additional native scenarios execute the actual fixed SQL on disposable PostgreSQL through certificate-checked local TLS 1.3 and the signed One/receipt chain. They verify distinct reader connections and both security probes; real owner-role, disabled-RLS and PUBLIC-grant refusals; an actual BYPASSRLS role change after SELECT detected by the second probe; withholding after a release callback error; timeout/host close waiting for a genuinely retained backend; and unchanged One/key/projection state.

The disposable fixture alone creates the projection and mutates its temporary permissions through an admin connection. It is not a production schema migration, current One gateway compatibility test, real One IdP or enrollment implementation. The release-error scenario injects a host callback failure after an actual disconnect; it does not claim to reproduce every pool failure. Public deployment, remote TLS, real One login and production key custody remain unverified. Earlier receipt-domain and software-key isolation limits persist.

The preserved run-ci-v313.mjs requires all six new native records and preserves all earlier suites. It writes evidence/CI-RESULT-v313.json, binding phase transcripts and source hashes to the exact PR head. AI review through three lenses by one assistant: TRIAS separates stored session observations from issuance authority and verifies least-privilege boundaries; ORACLE requires actual SQL permission changes and retained-backend evidence; MENTOR keeps one explicit host lease port and withholds facts until cleanup settles. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Terminal PostgreSQL source drain (v314)

createRioDrainablePostgresSessionSourceV314 wraps the preserved v313 reader with one terminal lifetime. It accepts exactly the same six trusted configuration fields; construction still calls no provider. It creates its own private source rather than accepting a caller-supplied source/status substitute. The frozen authentication port contains only readAuthenticatedOneSession plus HOLD/NONE markers. The separate frozen control port contains getStatus and close. Only trusted host lifecycle code should receive control.

| Source state | New authentication calls | Already admitted calls | close completion |
| --- | --- | --- | --- |
| OPEN | Run the preserved v313/v312 checks | May return current validated session facts | Not requested |
| DRAINING | Resolve null before context, clock, acquisition or SQL callbacks | Finish their actual awaited work and cleanup; session facts are withheld | Pending |
| CLOSED | Resolve null before providers | No tracked calls/lookups/database reads remain | One stable fulfilled promise |

close changes admission synchronously and always returns the same promise for that instance. Closing an idle source is immediately terminal. There is no reopen operation, reset, forced timeout or automatic replacement. A separate constructed source is a different lifetime and still requires its own valid configuration/current session evidence. Closing one instance does not close another.

The barrier counts admitted authentication calls and checks the private reader's lookup/database counts before terminal completion. Pending acquisition, SQL and awaited lease release remain tracked even after Request abort, returned HTTP timeout or repeated close. An operation admitted before close may still acquire a connection and run its read-only transaction after draining starts; its facts are withheld and its actual cleanup is awaited. The wrapper does not cancel its trusted host callbacks. Facts returned before shutdown began are not retractable.

Host composition must include source close as well as transport and service drain before disposing shared resources. In the native example, the managed service receives source.authentication.readAuthenticatedOneSession; the v310 stopHttpAdmission callback starts listener close, bridge.control.close() and source.control.close() together. v310 starts the service drain concurrently and disposes registered host resources only after both stop/service barriers complete. Source close alone does not close a listener, other services, a pool or a foreign source instance.

CLOSED confirms settlement of the tracked callbacks, not independent proof that a faulty release callback actually freed its underlying resource. v313 still withholds authentication after rollback/release failure. If a trusted provider rejects, the settled call can finish draining without authenticating; host pool/discard correctness and resource disposal remain separate obligations. If a provider never settles, the source and composed host drain remain pending. No synthetic deadline substitutes for completion.

Status reports state, inFlightAuthentications, inFlightLookups, activeDatabaseReads, capacity, read mode and existing HOLD/NONE/no-issuance limits. It contains no token, scoped digest, session, role name, OIDs or provider diagnostic. The wrapper preserves exact bound Request identity, the existing projection security/freshness checks and v312 continuity/denial rules.

Ten focused tests check port separation/exact configuration, unchanged validated session observations, idle terminal close, pending acquisition, pending release, acquisition rejection, rollback/release errors, abort/repeated close, busy/capacity refusal and captured configuration/minimized status. Six native scenarios add actual certificate-checked local TLS/PostgreSQL evidence: complete inspection; a closed idle lifetime unable to invoke providers while a separate source still works; delayed acquisition continuing through actual SQL cleanup with its session withheld; a retained real backend plus injected release callback error; HTTP 504 and host close waiting for source/backend settlement; and terminal counts/private status with unchanged One/key/projection state.

The private projection is still created only by the disposable v313 fixture. This adds no real One IdP, enrollment, production schema compatibility, migration, public deployment or remote TLS evidence. Source drain is not an authorization or OS isolation boundary. Earlier SQL policy/lease trust, signed-source freshness, receipt-domain and software-key custody limits remain unchanged.

The preserved run-ci-v314.mjs requires all six new native records and all preserved suites, and writes evidence/CI-RESULT-v314.json. AI review through three lenses by one assistant: TRIAS separates authentication facts from source lifecycle control and issuance; ORACLE requires actual backend settlement and refusal before providers; MENTOR gives the host one terminal completion promise without confusing source drain with pool disposal. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Fixed PostgreSQL inspection-host assembly (v315)

createRioPostgresInspectionHostV315 composes the existing v314 PostgreSQL session source, v309 managed inspection service, v310 host lifecycle and v311 direct HTTPS bridge. It binds the source to the private bridge context itself and gives its authenticated-session callback to the managed service. Caller-supplied source/context/authentication/inspection substitutes are not accepted. The asynchronous constructor completes actual signer key/registry assessment before returning; session/One SQL leases and host stop/disposal callbacks are not invoked during successful construction.

| Configuration | Contract |
| --- | --- |
| Root, exactly 12 own data fields | tenantRef, allowedOrigin, issuerKey, privateSigningKey, readIssuerKeyState, acquireSessionReadConnection, acquireOneReadConnection, receiptServices, now, limits, stopHttpAdmission, releaseHostResources |
| Limits, exactly five fields | requestTimeoutMs 10–30000; maxConcurrentInspections, maxConcurrentSignatures, maxConcurrentSessionLookups and maxConcurrentTransportRequests each 1–16 |
| Shared dependencies | One tenant/origin/clock and issuer register; preserved independent source/receipt key pins and exact receipt-service contract |
| External host ownership | Caller configures the actual HTTPS listener, strict parsing/certificate/timeouts and dedicated SQL leases/pools; its stop and disposal callbacks confirm those external actions |

Root data/callbacks and nested limits are captured before asynchronous assessment. v309 snapshots issuer/receipt/pin data before its first await. Configuration accessors and unexpected override fields are refused. Failed assembly closes any privately constructed source/service/bridge before rejecting with a fixed message; it does not dispose caller-owned resources or create a listener. The temporary root private-key configuration reference is cleared after the assembly attempt; software signer custody limits remain unchanged.

| Public port | Available operations |
| --- | --- |
| transport | handleIncoming for a paired native IncomingMessage/ServerResponse |
| control | getStatus and one stable aggregate close promise |
| signerControl | getStatus, getLastAttemptResult, retireGeneration, installReplacement and cancelReplacement |
| Internal only | Bound Fetch inspection route, transport context, raw authenticated-session source and source/service/bridge close ports |

The listener should receive only transport.handleIncoming. Trusted management code receives the control/signerControl ports. There is no raw signing operation or signer-only close path. Selected management preserves controller/history binding, key correspondence, shared-registry checks and generation retirement. Once aggregate close begins, mutation commands are refused before command getters or providers, including reentrant commands from a host callback.

Aggregate close first makes host admission terminal, closes owned bridge/source admission and invokes the trusted external listener-stop callback. It starts the managed service drain concurrently. The combined admission barrier uses allSettled: a rejected external stop cannot bypass still-pending bridge/source completion. All barriers must settle, and owned source/transport counts must be zero before admission stop is confirmed. v310 then confirms service/signer drain before invoking releaseHostResources once.

The aggregate completion resolves with frozen host/source/service/transport status. A failed external stop produces HELD and skips disposal after owned drains settle. A failed disposal produces HELD with resource release unconfirmed. Repeated or reentrant close shares the same completion; there is no automatic retry. Own source CLOSED confirms tracked callback settlement, and external stop/disposal confirmations still rely on trusted host callback semantics. A never-settling callback keeps completion pending. No forced timeout, universal pool-release proof or OS isolation is supplied.

Twelve focused tests cover exact/static/accessor rejection; assessed frozen port surfaces; initial registry failure without host-resource effects; native transport and missing-session guards; capture across asynchronous initialization; terminal close and management refusal; pending external stop; stop/disposal failures; reentrant close; pending replacement assessment; and shared-registry/history-preserving signer management.

Six additional native scenarios use the single new factory with actual certificate-checked local TLS 1.3, the private PostgreSQL projection, One SQL reader, signed source and Ed25519 receipt chain. They verify complete inspection; transport/cookie refusal before projection acquisition; real SQL-registry signer replacement through the same transport; external listener-stop failure while an actual backend is retained; returned HTTPS 504 followed by source/service/transport drain before real resource disposal; and private terminal status with unchanged One/key/projection state. The stop-failure helper deliberately leaves the disposable listener running, while its owned bridge refuses further HTTP requests with 503; the main host is restored for normal shutdown. This tests the distinction between owned admission closure and unconfirmed external listener stop.

The session projection and existing One column contracts are still synthetic disposable fixtures. The factory adds no One login, enrollment, production migration, public listener/certificate deployment or remote TLS evidence. Real current One compatibility and production key custody remain unverified. Earlier lease/policy trust, session freshness/continuity, receipt-domain and software-key limits are preserved.

The preserved run-ci-v315.mjs requires all six new native records and all preserved suites, and writes evidence/CI-RESULT-v315.json. AI review through three lenses by one assistant: TRIAS binds the private context/source to the selected transport and separates lifecycle/signer ports from authentication authority; ORACLE requires actual SQL-registry replacement and retained-backend evidence after a failed external stop; MENTOR gives the host one assembly and completion while preserving HELD for unconfirmed external effects. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Owned loopback HTTPS listener (v316)

startRioLoopbackHttpsServerV316 creates and owns the actual Node HTTPS listener around v315. It binds only the literal IPv4 loopback address 127.0.0.1. This is a local staging runtime, not a public deployment. The asynchronous constructor assesses the existing host signer/register before binding. It returns only after listen succeeds, with one canonical origin, aggregate control and selected signerControl. The native server, transport dispatch and private context/source are not exposed.

Configuration is exactly port, tls and hostConfiguration. Port is a fixed integer 1–65535; zero/automatic allocation is deliberately not accepted, so origin is known before asynchronous host assessment and no listener is left bound while that assessment is pending. A fixture may reserve/release an ephemeral port to select a candidate; bind races remain possible and fail explicitly without automatic retry.

TLS configuration contains exactly key and cert. Each is a nonempty string or Buffer of at most 65536 bytes, copied before asynchronous work. Callers retain ownership of their original PEM material. TLS options, addresses, admission-stop callbacks and authentication/context substitutes cannot be injected.

hostConfiguration contains exactly tenantRef, issuerKey, privateSigningKey, readIssuerKeyState, acquireSessionReadConnection, acquireOneReadConnection, receiptServices, now, limits and releaseHostResources. These are the preserved v315 contracts without allowedOrigin or stopHttpAdmission: the runtime derives origin from its literal address/port and supplies its own actual listener-stop callback. Nested host configuration is captured by v315 before its first await.

The listener fixes TLS 1.3, HTTP/1 ALPN, strict HTTP parsing, a 16384-byte parser header limit, 5000-ms handshake timeout, 10000-ms headers timeout, 35000-ms request/socket timeouts, 1000-ms keep-alive timeout and 64 accepted connections. Header-count truncation is disabled; the preserved bridge still rejects more than 64 raw fields, duplicates and forwarded aliases. CONNECT and protocol upgrades destroy the socket; Expect requests receive 417 before inspection. Parser/TLS client errors close their connection without exposing diagnostics. These limits are transport guards, not SQL/provider completion deadlines.

Actual raw connections are tracked from the native connection event through their close event, including sockets that have not completed TLS or sent HTTP. Aggregate close blocks host/source/bridge admission, calls native server.close, disconnects HTTP clients and destroys tracked native sockets, then waits the server-close callback and zero tracked connections. This intentionally disconnects native clients during shutdown. It does not force SQL/provider completion: v315 still waits actual source/service/signer settlement before invoking registered host-resource disposal.

A listener runtime error observed after successful binding requests aggregate close and leaves terminal status HELD with a fixed listener issue. There is no automatic restart. That unexpected-error path is defensive and is not certified by the native scenarios. Failed TLS setup occurs before host-provider assessment. Failed bind after host construction closes that host and invokes its configured resource disposal; the fixed startup error exposes only cleanupState. A failed assembly before host construction does not dispose caller-owned resources. A nonreturning initial registry callback still keeps startup pending, but no socket is bound at that point.

Status contains canonical loopback origin, listener state/counts/fixed limits, fixed listener issues and existing aggregate host status. It omits TLS material, session tokens/digests and private authentication ports. Clearing temporary JavaScript references does not prove memory zeroization or isolated key custody. Configured disposal still depends on trusted host semantics; no universal guarantee of a faulty callback's external effects is added.

Six focused tests cover exact/accessor root rejection; invalid or automatic port refusal; bounded PEM material and TLS override rejection; caller origin/context/stop override refusal; required trusted callbacks; and fixed TLS-parse failure before any provider/resource action. Six native scenarios add certificate-checked local TLS and real PostgreSQL evidence: owned complete inspection; TLS 1.2/CONNECT/upgrade/session/header refusal; actual EADDRINUSE startup cleanup without replacing an existing listener; raw incomplete-handshake plus authenticated idle-TLS tracking; socket/listener stop while SQL remains genuinely held after returned HTTP 504; and drained private status with unchanged One/key/projection state. The startup scenario also mutates caller-owned TLS bytes, limits, clock and disposal references during initial registry assessment to check prior capture.

Native evidence proves only the disposable loopback certificate/listener and selected One/projection contracts. It adds no real One login/IdP/enrollment, production schema compatibility, public certificate deployment or remote TLS verification. The existing session, lease/policy, receipt-domain and software-key limits remain. Implementation follows the official Node [HTTPS server](https://nodejs.org/download/release/latest-v24.x/docs/api/https.html), [HTTP close/timeout](https://nodejs.org/download/release/latest-v24.x/docs/api/http.html) and [TLS server](https://nodejs.org/download/release/latest-v24.x/docs/api/tls.html) contracts.

The preserved run-ci-v316.mjs requires all six new native records and all preserved suites, and writes evidence/CI-RESULT-v316.json. AI review through three lenses by one assistant: TRIAS binds the real listener to the selected private inspection host without granting identity/issuance authority; ORACLE requires actual port conflict, socket-close and retained-SQL evidence; MENTOR separates native client disconnection from provider drain and reports startup cleanup explicitly. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Runtime-scoped listener failure observation (v317)

startRioLoopbackHttpsServerV317 preserves v316's exact listener configuration and native/provider shutdown, adding a bounded first-failure record. Every constructed runtime gets a fresh random 32-byte runtimeId, encoded as canonical base64url and visible in metadata/status. This is a lifetime guard, not an authentication credential, durable restart identity or authorization token.

Trusted runtime owners may call control.reportListenerFailure with exactly runtimeId and reason HOST_LISTENER_FAILURE. The matching live lifetime records a fixed report and requests aggregate close synchronously. A foreign runtimeId, unexpected fields, arbitrary diagnostic/reason or accessor property is refused before phase/close callbacks. The listener and authentication flow do not receive this control port. No public fault endpoint, raw server or native event emitter is exposed.

The first accepted report is immutable and retained. Repeated valid reports return the same object without new close/phase work. The native post-bind HTTPS error handler uses the same latch with source NATIVE_LISTENER_EVENT; owner reports use source TRUSTED_HOST_REPORT. Raw Error objects, messages and stacks are never retained. Native TLS/parser client errors remain connection errors and do not become listener-failure reports.

The report contains format, runtimeId, source, phase, fixed issue and HOLD/NONE markers. Phase is LISTENING, STOPPING or STOPPED; an unavailable trusted phase callback is minimized to UNKNOWN. A synchronous close-request callback exception is recorded only as closeRequestThrew; it is not misrepresented as confirmed shutdown. Actual shutdown confirmation still comes from the existing listener/host barriers.

When a failure report exists, completed aggregate shutdown reports HELD even if underlying host/resource disposal completes. A failure reported while manual close is waiting for provider/resource settlement is retained in that final result. Listener readiness is marked synchronously in the native listening callback so a post-bind error cannot be hidden by the asynchronous startup continuation. The first fault is never overwritten by a later notification.

Immediately before aggregate close resolves, the latch is sealed. A sealed lifetime refuses further notifications before command getters, while status retains the first report. It does not retroactively alter an already fulfilled immutable close result. A new explicitly constructed runtime has a different runtimeId and rejects old commands; no automatic restart or report replay is provided. Reports remain in-process observations, not signed audit evidence or proof that an external monitor's diagnosis is correct.

Eight focused tests cover exact/canonical configuration; trusted report and immutable capture; foreign/malformed/accessor refusal; bounded duplicate/native notification handling; late-close report retention; sealing before command evaluation; minimized phase/close exceptions; and configuration capture with reentrant notification.

Six native scenarios use the new runtime with actual certificate-checked TLS and PostgreSQL. They verify complete inspection; invalid reports without provider work; automatic listener/socket shutdown from a trusted host report while SQL remains held after HTTP 504; new explicit runtime scope plus stale-command refusal; a report arriving after socket stop but before manual-close provider settlement; and sealed private reports with unchanged One/key/projection state and actual registered-resource release.

These native fault signals are explicit trusted host reports. No OS listener failure is induced and no raw Node error event is injected. The common latch's native-observation mapping is covered by focused tests; native OS event delivery remains unverified. Each runtime owns a separately registered fixture resource connection, closed after its own drain; the shared receipt-query connection belongs to the surrounding fixture and is closed after both runtime lifetimes. This evidence does not certify every possible host resource/pool.

All prior local-listener, session/lease/policy, receipt-domain and software-key limits persist. There is still no real One IdP/login/enrollment, production schema compatibility, public deployment or remote TLS evidence. The preserved run-ci-v317.mjs requires all six new native records and preserved suites, and writes evidence/CI-RESULT-v317.json.

AI review through three lenses by one assistant: TRIAS binds fault notification to one runtime lifetime without granting identity/issuance authority; ORACLE distinguishes a trusted notification from an induced OS fault and requires actual socket/provider settlement; MENTOR preserves one first report and terminal completion without stale commands or silent late-close success. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Controllable asynchronous startup (v318)

createRioLoopbackStartupV318 returns a frozen controller synchronously after root/TLS validation and starts the existing host assessment in an internal tracked task. Its ready promise, aggregate control and selected signerControl are available while that assessment is pending. The exact port/TLS/host configuration and local listener limits remain the v316/v317 contracts. This is a new API; earlier asynchronous constructors are preserved.

| Startup outcome | Meaning of ready | Listener/resource handling |
| --- | --- | --- |
| PENDING | Promise not yet fulfilled; actual startup task is still running | Host assessment or listener bind is pending |
| STARTED | Fixed immutable startup result confirms a successful listen | Current operational state is read from control.getStatus |
| CANCELLED | Close was requested before ready; admitted startup work and cleanup have settled | A stop during assessment skips listener bind and closes the constructed host |
| FAILED | Initialization failed; fixed startup result includes cleanupState | No raw exception diagnostic; constructed host is closed, unassembled caller resources remain caller-owned |

The ready promise resolves once with STARTED, CANCELLED or FAILED; asynchronous provider/bind failures are represented as data rather than rejected promises. Invalid root/port/TLS configuration still throws synchronously before provider work. Nested host validation is performed by the preserved assembly and can produce FAILED. Status exposes startup outcome, phase, inFlight, closeRequestedBeforeReady, failureObserved and cleanupState, plus existing listener/host/failure status.

control.close sets admission/cancellation intent synchronously and always returns one aggregate completion promise. While initial registry/key assessment is pending, startup remains tracked and close remains pending until the actual callback and private construction settle. A successful assessment after that stop request closes its constructed host without invoking listen. There is no forced provider abort, artificial timeout or abandoned startup promise. A never-returning callback keeps both readiness and close pending, while status shows STOPPING and no listener binding.

If listen was already requested before close, its actual listening/error result is awaited and then the listener is stopped. A brief loopback bind can therefore occur in that race; authentication dispatch is blocked while startup is pending or close is requested, and completion still waits actual socket/host drain. This bind-in-progress cancellation timing is not separately exercised by the native scenarios. No successful readiness is reported after a pre-ready stop.

Selected signer mutation and host fault reports are refused before readiness without command getters or provider work. After STARTED, v317 runtime-scoped fault reporting and v315 management remain available. A runtime fault does not rewrite the historical STARTED ready result; live/terminal status can become HELD while ready retains its original startup observation. Fault reports are sealed before aggregate close resolves.

Construction failures set fixed HTTPS_RUNTIME_STARTUP_FAILED and terminal HELD. cleanupState distinguishes CLOSED/HELD for an assembled host, NOT_ASSEMBLED when no host was returned, and NOT_CONFIRMED if cleanup itself cannot be confirmed. Caller-owned resources are not disposed merely because an assembly that never returned a host failed. Registered host resources are disposed only after their own constructed host drain.

Six focused tests cover synchronous exact/accessor/port/PEM/callback validation and fixed TLS parsing errors before provider/resource effects. Six native scenarios add a reachable synchronous controller while an actual SQL-backed issuer-register callback retains its backend; stop before readiness with no bind and actual deferred cleanup; an injected provider exception after real register SQL, yielding a fixed FAILED result without unassembled resource disposal; successful readiness and actual certificate-checked TLS/projection/One/receipt inspection; runtime fault shutdown while SQL is held after HTTP 504 without rewriting STARTED; and settled private startup outcomes with unchanged One/key/projection state.

The failed-provider scenario injects a host callback exception after successful SQL, not a PostgreSQL engine fault. Each constructed host has a separately registered fixture resource connection. The fixture explicitly disposes the unassembled failed startup's caller-owned connection, and owns the shared receipt-query connection until all startup lifetimes finish. No native OS listener fault is induced. Existing session/lease/policy, receipt-domain, local-only and software-key limits persist; real One login/IdP/enrollment, production schema compatibility, public deployment and remote TLS remain unverified.

The preserved run-ci-v318.mjs requires all six new native records and preserved suites, and writes evidence/CI-RESULT-v318.json. AI review through three lenses by one assistant: TRIAS withholds transport and mutation admission before readiness without issuing authority; ORACLE requires a real held registry backend, no bind before cancelled assessment settlement and explicit cleanup ownership; MENTOR separates startup observations from operational status and gives the owner a usable stop control while actual work remains pending. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Cooperative issuer-provider stop (v319)

createRioLoopbackStartupV319 preserves the v318 startup controller and adds a private abortable issuer-read port. Root/host configuration fields stay unchanged. The configured readIssuerKeyState callback now receives one frozen context with exactly format rio-issuer-key-read-context-v319, runtimeId, purpose and signal. Purpose is INITIAL_HOST_ASSESSMENT before readiness or RUNTIME_ISSUER_CHECK afterward. Existing zero-argument callbacks may ignore this new argument; cancellation-aware providers can use its AbortSignal.

One private AbortController belongs to each runtime lifetime. control.close sets close intent and signals it synchronously. All issuer reads in that lifetime share the signal, while separately constructed runtimes have independent signals. Already-stopped ports suppress new provider calls. No raw read port, AbortController, callback facts or stop reason is exposed through runtime status.

Signal delivery does not settle a callback. The private port counts initial/runtime issuer calls until the actual awaited provider promise, including its own cleanup, resolves or rejects. A provider should release its own connection/resource before using signal.throwIfAborted to acknowledge stop. The implementation uses the Node [AbortSignal reason/throwIfAborted contract](https://nodejs.org/download/release/latest-v24.x/docs/api/globals.html#abortsignalthrowifaborted). Providers should remove abort listeners or use once handlers. The runtime cannot force a noncooperative provider or correct a provider that reports settlement before its resource cleanup.

| Initial call after stop intent | Recorded disposition | Startup outcome |
| --- | --- | --- |
| New call suppressed before provider invocation | NOT_STARTED_AFTER_STOP | CANCELLED when stop was requested before ready |
| Provider throws this lifetime signal's exact reason after cleanup | ABORT_ACKNOWLEDGED | CANCELLED |
| Provider resolves despite stop | RESULT_WITHHELD_AFTER_STOP; returned facts discarded | CANCELLED |
| Provider throws any unrelated exception | initialCallbackFailed; no cancellation acknowledgement | FAILED and HELD |

CANCELLED is a stopped startup observation, not validation of ignored provider facts or a health approval. Cancellation is recognized only for pre-ready close intent with recorded initial cancellation settlement, no unrelated initial callback failure and no listener-failure report. A different AbortError object is not automatically treated as an acknowledgement: use the context signal's throwIfAborted or exact reason. This prevents a concurrent unrelated failure from being hidden by stop intent.

Withheld/acknowledged initial reads cannot finish private host assembly, so cleanupState can be NOT_ASSEMBLED. Unassembled caller-owned resources remain with the caller, as in v318; constructed hosts still dispose only their registered resources after real drain. Actual provider release is awaited before either ready or close completes. During later runtime checks, acknowledgement is tracked separately and current receipt/signature checks still refuse missing/late issuer facts.

Status adds a frozen issuerReads summary: stopRequested, readsInFlight, initial/runtime counts, initial cancellation disposition, fixed callback-failure flags and runtime acknowledgement. It contains neither AbortSignal/reason/context nor provider data/diagnostics. The existing immutable ready result remains a startup observation and can remain STARTED after a later operational HELD state.

Eight focused tests cover exact/canonical configuration, scoped purpose contexts, one signal per lifetime, abort notification before actual cleanup, ignored abort with withheld late facts, unrelated post-stop failure, suppression after stop, captured configuration/independent runtimes, and private runtime acknowledgement. Six native scenarios add a real held initial PostgreSQL register callback and signal context; cooperative wakeup while cleanup stays genuinely pending; both ignored abort and unrelated exception after stop; successful TLS/projection/One/receipt inspection with initial/runtime purposes; runtime issuer stop after HTTP 504 retaining its real registry backend until cleanup; and explicit resource ownership with unchanged One/key/projection state.

The native provider reacts to AbortSignal after real SQL but intentionally waits a separate fixture cleanup gate before releasing its PostgreSQL client. This proves stop delivery and actual callback settlement are distinct. A cooperative and an ignored initial cancellation leave no assembled host; the fixture explicitly disposes those caller-owned connections. The unrelated-error startup is also unassembled and fixture-owned. The one constructed runtime releases its registered connection through normal host drain; the shared receipt-query connection remains fixture-owned.

No PostgreSQL engine fault or OS listener fault is induced. Prior local-only listener, bind-in-progress timing, session/lease/policy, receipt-domain and software-key limits persist. There is still no real One IdP/login/enrollment, production schema compatibility, public deployment or remote TLS evidence. The preserved run-ci-v319.mjs requires all six new native records and preserved suites, and writes evidence/CI-RESULT-v319.json.

AI review through three lenses by one assistant: TRIAS binds cooperative stop to the configured issuer provider and one runtime without granting authority; ORACLE requires a real backend to remain held after signal delivery and distinguishes ignored stop from unrelated failure; MENTOR exposes stop cooperation without claiming forced cancellation or hiding ownership obligations. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Immutable listener bind outcome (v320)

createRioLoopbackStartupV320 preserves the v319 startup controller and records one bounded listener-bind attempt. The frozen report is scoped to runtimeId, literal 127.0.0.1 and the configured fixed port. It is included in current status and the immutable ready result. It is a historical observation, not current listener health, readiness by itself or authority.

| Bind report state | Meaning |
| --- | --- |
| NOT_ATTEMPTED | No call to listen has been made |
| PENDING | One listen call has begun, without its terminal event yet |
| BOUND | Native listening event was observed |
| FAILED | Native listen failure was observed; fixed issue retained |

Only one attempt may begin. The first terminal result is retained; later success/failure callbacks cannot overwrite it and there is no reset/retry. closeRequestedAtOutcome records stop intent at the terminal bind event, not later control activity. Earlier frozen snapshots are not mutated by a transition.

Native EADDRINUSE maps to HTTPS_ADDRESS_IN_USE and EACCES to HTTPS_BIND_PERMISSION_DENIED. Unknown codes map to HTTPS_BIND_NOT_CONFIRMED. No raw Error, code, message or stack is retained. The permission/unknown mappings are covered by focused tests; native evidence induces the occupied-port case only. See the official Node [listen/error contract](https://nodejs.org/download/release/latest-v24.x/docs/api/net.html#serverlisten).

The runtime captures both asynchronous error events and synchronous listen exceptions through this mapping. A failed bind explicitly excludes cancellation classification, so later stop intent cannot erase a genuine bind failure. Startup still ends FAILED/HELD after actual constructed-host disposal. The record remains visible during SETTLING while registered resource release is pending; ready and aggregate close still await that real cleanup.

A ready result with BOUND records successful binding at startup. After normal close the historical report remains BOUND while current listener state is STOPPED and new connections are refused. Callers must inspect current status for operational health. A stop during assessment that prevents listen retains NOT_ATTEMPTED and can yield CANCELLED; it does not invent a failed or successful bind.

Eight focused tests cover exact/canonical scope, one pending attempt and immutable prior snapshot, historical bound retention, fixed failure categories, failed-result retention after later stop/success, malformed/out-of-order callbacks, close intent recorded without readiness authority, and captured scope without evaluating unknown diagnostic objects.

Six native scenarios use an actual occupied loopback port and PostgreSQL: normalized bind failure while a registered resource backend is deliberately retained; close during that failed-start cleanup preserving FAILED readiness and the same report; fresh successful runtime with actual certificate-checked TLS/projection/One/receipt inspection; normal listener stop while SQL remains held after HTTP 504 with immutable BOUND history; cancellation before bind retaining NOT_ATTEMPTED; and private terminal reports with unchanged One/key/projection state and explicit resource ownership.

The close-after-failure scenario requests stop while disposal is pending after the native bind failure. It does not claim to schedule a stop in the interval before the native error event. Bind-in-progress cancellation timing and post-bind OS listener faults remain unverified. The fixture reserves a real loopback TCP port for the collision and releases it after failed-attempt cleanup; it is not an existing production service.

No forced provider completion, automatic retry or authority is added. Constructed hosts release their registered fixture connections after drain; the cancelled unassembled attempt's connection remains fixture-owned. Existing local-only, session/lease/policy, receipt-domain and software-key limits persist. Real One login/IdP/enrollment, production schema compatibility, public deployment and remote TLS remain unverified.

The preserved run-ci-v320.mjs requires all six new native records and preserved suites, and writes evidence/CI-RESULT-v320.json. AI review through three lenses by one assistant: TRIAS binds the observation to one listener attempt without authorizing runtime actions; ORACLE requires a real occupied port and actual delayed resource release rather than inferred completion; MENTOR separates historical binding from live listener health and preserves the original failure through close. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Observable startup budget without premature completion (v321)

createRioDeadlineStartupV321 supervises the preserved v320 controller with configuration exactly startupTimeoutMs and runtimeConfiguration. The timeout is an integer 10–30000 ms; runtimeConfiguration is the existing fixed-port/TLS/host configuration. Root/TLS errors remain synchronous. The wrapper returns a frozen controller, ready promise, aggregate control and selected signerControl. The underlying controller and private timer are not exposed.

The budget uses process performance.now independently from the caller's authentication clock. A scheduled check requests cooperative close when elapsed startup time reaches the budget. The stop observation is immediately visible, but ready and close remain pending until the actual underlying startup/provider/cleanup work settles. A nonreturning provider is still not force-completed.

| Budget observation | Meaning |
| --- | --- |
| ARMED | Startup result has not been observed and no owner stop has disarmed the budget |
| EXCEEDED | Elapsed startup budget was observed; cooperative stop requested |
| OWNER_STOPPED | Owner requested close before expiry; automatic expiry is disarmed |
| SETTLED_WITHIN_BUDGET | An underlying startup result arrived within budget; this does not assert that it succeeded |
| CLOCK_FAILED | Trusted elapsed-time observation could not be confirmed; stop requested with a fixed issue |

Readiness observation checks elapsed time again, so a delayed timer callback cannot silently accept an over-budget result. Owner close before ready disarms a still-armed budget and waits actual closure; an already observed exceeded budget is not erased by a later owner close. Pending signer mutations/fault commands are withheld until the wrapper has reported STARTED.

The wrapper ready result contains its own outcome, underlyingOutcome, final cleanupState, historical binding report and budget snapshot. A clean underlying cancellation after budget expiry becomes TIMED_OUT only after actual cleanup. Underlying FAILED, unconfirmed/HELD cleanup or a failed clock/close request has failure priority and becomes FAILED alongside the deadline observation. Unexpected provider exceptions are therefore not relabeled as ordinary timeouts. Manual pre-ready owner stop becomes CANCELLED after real drain. A successful STARTED result remains historical during later normal runtime close.

Status separates budget observation, readyResultAvailable, closeCompletionConfirmed and current underlying runtime state. An exceeded budget stays STOPPING while actual work is pending and becomes HELD once its real close/result barriers settle. No deadline observation claims provider completion, valid identity or authorization. Fixed budget/clock issues contain no provider Error diagnostics.

This is scheduled supervision, not a hard real-time execution boundary. Node timers can be delayed by event-loop work. If the underlying runtime has already bound before the wrapper observes a late result, it is closed and its original binding evidence is retained. That delayed-observation/bind timing is not separately exercised by native evidence. Existing bind-in-progress timing and trusted host callback limits also remain. See official Node [timers](https://nodejs.org/download/release/latest-v24.x/docs/api/timers.html) and [performance timing](https://nodejs.org/download/release/latest-v24.x/docs/api/perf_hooks.html) contracts.

Eight focused budget tests cover exact/canonical configuration, exact threshold and single stop request, owner disarm, elapsed recheck at readiness, timely settlement disarm, minimized clock/close exceptions without fabricated cleanup, captured metadata and reentrant observation. Six native scenarios add a real 1500-ms startup budget while a PostgreSQL registry backend is held; delayed TIMED_OUT readiness after actual cooperative cleanup; unexpected provider failure after expiry retaining FAILED; owner stop before a 2000-ms budget with real cleanup still pending; timely readiness and actual certificate-checked TLS/projection/One/receipt inspection followed by normal SQL drain; and private terminal outcomes with explicit resource ownership and unchanged One/key/projection state.

The native budget expires during initial SQL-backed assessment, before binding. Provider cleanup is held separately after its AbortSignal is observed. Three unassembled attempts remain fixture-owned and are explicitly disposed; the one constructed host releases its own registered fixture connection. A provider exception after real SQL is injected; no engine or post-bind OS listener fault is induced. Successful readiness disarms this startup-only budget; an inspection HTTP 504 and later close do not reactivate it.

There is no automatic restart, forced provider cancellation, real One IdP/login/enrollment, production schema compatibility, public deployment or remote TLS evidence. Prior local-only, session/lease/policy, receipt-domain and software-key limits persist. test:ci uses run-ci-v321.mjs, requires all six new native records and preserved suites, and writes evidence/CI-RESULT-v321.json.

AI review through three lenses by one assistant: TRIAS treats deadline observation as operational evidence without granting identity/issuance authority; ORACLE requires a real backend to remain held after the budget expires and keeps unrelated failure separate; MENTOR makes stalled startup visible without pretending that stop delivery completed actual work. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Stop budget observes actual drain without replacing it (v322)

createRioStopBudgetStartupV322 adds a separate stop budget to the v321 supervisor behavior over the preserved v320 runtime. Configuration has exactly startupTimeoutMs, stopTimeoutMs and runtimeConfiguration. Both budgets are integer 10–30000 ms and use private monotonic performance timing independently of the caller's authentication clock.

The startup budget remains unchanged. The stop budget is idle during startup and healthy operation. It begins once when this supervisor requests underlying close: owner close, automatic startup-budget expiry, failed-start readiness observation or an accepted trusted-host fault report. For owner/automatic startup stop it is armed before the underlying close dispatches issuer abort. Repeated close calls return the same aggregate promise and never restart the budget.

| Stop observation | Meaning |
| --- | --- |
| IDLE | This supervisor has not requested underlying close |
| WAITING | Close was requested; actual startup/close barriers have not both settled |
| OVERDUE | Stop elapsed time reached the budget; actual completion is still pending |
| SETTLED_WITHIN_BUDGET | Both real barriers settled before the observed threshold |
| SETTLED_OVERDUE | Both real barriers eventually settled; the original overdue observation remains |
| CLOCK_FAILED | Stop timing could not be confirmed; settlementObserved separately records actual barrier settlement |

The first overdueAtElapsedMs is retained across drain stages. settledAtElapsedMs records later actual aggregate settlement. settlementObserved is false during overdue work and true only when underlying close and the supervisor's ready result are both available. Settlement itself checks elapsed time, so delayed timer delivery cannot silently turn a late close into an in-budget result. Budget observations include fixed HTTPS_STOP_BUDGET_EXCEEDED or HTTPS_STOP_CLOCK_NOT_CONFIRMED issues, runtimeId and bounded timing metadata, without raw provider errors or callbacks.

An overdue timer only records an observation. It does not resolve readiness/close, repeat stop, detach work, destroy extra resources, restart the runtime or force cancellation. Live status remains STOPPING while work is pending. After actual late settlement the supervisor is HELD with closeCompletionConfirmed true and the underlying runtime's independent terminal status. A clean timely close remains CLOSED. Operational timing concerns never become identity/issuance authority.

The current status includes stopBudget alongside the existing startup deadline and underlying runtime counters. This lets the owner distinguish a held initial registry callback, pending source/service drain and pending registered resource release without treating any single counter as universal resource proof. The immutable startup ready result remains historical: STARTED stays STARTED through a later overdue close, and unexpected pre-ready provider failures stay FAILED. An already observed startup expiry remains separate from a stop-budget overrun.

The budget measures supervisor-initiated stop observation, not every internal OS event or provider action. An accepted trusted-host fault report is supervised when the wrapper receives the report result; native internal post-bind listener faults are not independently detected by this new timer until this supervisor requests close. No native OS listener fault is induced by this increment. Existing failure-latch/native listener limitations remain. Scheduled timing is not a hard real-time cutoff; event-loop delay can postpone the overdue observation. A nonreturning provider keeps aggregate completion pending indefinitely, with the overdue observation visible once JavaScript can run.

Eight focused cases cover exact/canonical configuration without accessor effects, idle state without fabricated work, one start and exact threshold/first-observation retention, timely disarm, elapsed recheck at settlement, late settlement history, minimized clock failure and captured private configuration. Six new native scenarios use real PostgreSQL and HTTPS:

1. Automatic startup expiry arms the stop budget before issuer abort, while an actual registry backend stays held beyond the stop budget and both completion barriers remain pending.
2. Actual cooperative cleanup precedes TIMED_OUT readiness and SETTLED_OVERDUE; both startup and stop observations remain visible.
3. Owner stop with a held registry callback becomes overdue; an unrelated provider exception after release stays FAILED, with unassembled resources still caller-owned.
4. A healthy TLS/projection/One/receipt inspection is followed by HTTP 504 and a held SQL release. The same overdue stop budget spans that actual drain and a subsequent held registered-resource callback without reset.
5. A fresh runtime closes before its separate stop budget, with actual registered resource release preceding SETTLED_WITHIN_BUDGET.
6. All four scoped lifetimes settle with private bounded status, explicit resource ownership and unchanged One/key/projection state.

The disposable fixture explicitly owns two unassembled resource connections and the shared receipt-query connection. Two constructed hosts release only their registered connections after their real source/service/transport drain. Host callback settlement is still a trusted boundary; no universal pool proof, real One IdP/login/enrollment, production schema compatibility, public deployment or remote TLS is claimed. Prior receipt-domain, local-only and software-key limitations persist.

The preserved run-ci-v322.mjs requires all six v322 native records plus earlier suites, and writes evidence/CI-RESULT-v322.json. AI review through three lenses by one assistant: TRIAS binds stop timing to one runtime without creating authority; ORACLE requires a real backend and actual registered resource to remain held across overdue stages; MENTOR separates a useful overdue signal from actual completion and retains startup history and provider failure priority. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Internal stop notices start supervision before cleanup finishes (v323)

createRioObservedStopStartupV323 keeps the exact v322 configuration: startupTimeoutMs, stopTimeoutMs and runtimeConfiguration. It uses createRioLoopbackStartupV323, an additive version of the preserved v320 runtime with a first-stop observation. Earlier modules and runners remain unchanged.

This closes a concrete timing gap. The v322 supervisor observed its own close requests, but an autonomous native bind failure could start underlying disposal and leave ready pending without starting the supervisor's stop budget. The v323 core now publishes one immutable stop-intent notice before its own issuer stop and owned cleanup. Its observation promise does not wait for readiness or cleanup and cannot resolve either of those completion barriers.

| First stop source | Core trigger | Observation timing |
| --- | --- | --- |
| OWNER_CLOSE | Configured public close control | First close intent, before issuer abort dispatch |
| STARTUP_FAILURE | Core initialization catch, including native bind failure | Before core owned cleanup is awaited |
| LISTENER_FAILURE | Preserved listener-failure latch requests close | Before core-owned listener/service shutdown |

The frozen notice contains runtimeId, fixed source, startup phase and observedAtMonotonicMs from the process performance clock, plus HOLD/NONE markers. It contains no Error, provider facts, signal or close capability. The first valid notice is retained; later owner close or secondary failure never overwrites it. This is an in-process observation, not durable signed proof or a causal diagnosis of every underlying fault.

The core returns a stopInitiated observation promise and exposes the retained notice in its status. The supervisor keeps that lower controller private, observes the promise and begins awaiting the same real aggregate close automatically. For an internally initiated stop, its elapsed stop clock starts from the core's captured monotonic timestamp, so delay in delivering the promise observation does not reset elapsed time. The observer never marks an internal failure as owner cancellation.

For supervisor-initiated owner/startup-budget close, the stop budget is still armed before calling core close. The later core notice enriches status without restarting that budget. An accepted trusted-host fault report relies on the same core notice rather than a separate wrapper close request. Current supervisor status includes stopInitiation, stopBudget, startup deadline and the preserved runtime counters. Historical STARTED readiness and failure priority remain unchanged.

All actual work is still awaited. Overdue core cleanup leaves ready/close pending, then eventually produces SETTLED_OVERDUE after real settlement. A native occupied-port failure remains FAILED. A trusted listener-failure report remains HELD after drain, with its original report. A clean timely owner close remains CLOSED. Stop observation and timer expiry do not force callbacks, retry startup or issue authority.

Eight focused cases cover exact canonical scope/accessors, pending notice without fabricated cleanup, malformed event refusal, synchronous first-report visibility and promise identity, first-source/timestamp retention, immutable older snapshots and ignored later diagnostic objects, all three fixed sources and independent captured scopes.

Six native scenarios add a real occupied loopback port and held registered-resource disposal with no owner close before overdue observation; later owner close preserving the internal startup-failure notice through actual cleanup; successful certificate-checked TLS/projection/One/receipt inspection followed by HTTP 504 and a trusted-host listener-failure signal while real SQL stays held; the same fault notice and overdue timestamp through SQL release and a subsequent held registered resource; an independent timely owner close; and private scoped terminal reports with unchanged One/key/projection state.

The listener-failure scenario uses the explicit trusted-host signal and is labeled accordingly. No post-bind native OS listener fault is induced, and event-loop delay remains possible. The new core catch observes failures only when they reach that catch: private host assembly can perform its own cleanup before propagating a failure, and this increment does not observe every earlier assembly-internal operation. Static root/TLS errors remain synchronous before a returned runtime. The occupied port belongs to the disposable fixture.

Three constructed hosts release their own registered fixture connections after actual drain. The shared receipt-query connection remains fixture-owned. Trusted callback settlement, selected synthetic One schema, receipt-domain, local-only and software-key limits persist; real One IdP/login/enrollment, production schema compatibility, public deployment and remote TLS remain unverified.

The preserved run-ci-v323.mjs retains earlier suites and requires all six v323 native records, writing evidence/CI-RESULT-v323.json. AI review through three lenses by one assistant: TRIAS binds first-stop observations to a runtime without adding authority; ORACLE requires a real occupied port and live resource during autonomous cleanup before any owner close; MENTOR preserves the first cause and historical readiness while giving useful stop supervision before completion. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Closure settlement is separate from confirmed drain (v324)

createRioClosureAssessedStartupV324 keeps the exact v323 configuration and uses the preserved v323 core. It adds a frozen closureAssessment to current and aggregate-close status. That field stays null until readiness and actual close barriers have both settled. The original closeCompletionConfirmed flag remains a statement about those returned barriers, not independent proof that every resource was released.

The assessment examines the settled startup/issuer/listener counters, source/service/transport/signer drain facts and the registered host-resource release disposition. It accepts the fixed status formats, consistent canonical runtime scope and HOLD/NONE markers. Missing/mismatched terminal scope or pending barriers produce no assessment. Incomplete known drain facts produce fixed issues rather than a successful drain result. No input callback, provider Error or private object is copied into the assessment.

| Assessment drain | Meaning |
| --- | --- |
| CONFIRMED | Known tracked components are closed with zero work and registered release callback completed successfully |
| NOT_CONFIRMED | One or more required drain/release facts could not be confirmed, even if close returned |
| NOT_ASSEMBLED | No host was returned; unassembled caller-owned resources remain outside this assessment |

registeredResourceRelease separately reports CALLBACK_CONFIRMED, NOT_CONFIRMED or NOT_ASSEMBLED. resourceScope is REGISTERED_HOST_RESOURCES_ONLY and physicalResourceVerification is always NOT_PROVIDED. This module reads runtime facts; it does not inspect every actual connection, pool or resource. A successful trusted release callback remains a trust boundary. The native fixture can inspect its own PostgreSQL backend separately without granting the module universal physical-resource verification.

operationalState remains separate from drain. A trusted listener failure or earlier overdue stop can leave operational HELD after all tracked drain and registered release have been confirmed. Conversely, a settled release callback that throws yields NOT_CONFIRMED, even when source/service/transport/signer are already closed. A callback that physically disconnects its fixture connection and then throws still leaves its registered release unconfirmed. Settlement and a subset of disconnected resources do not override the failed callback contract.

The first final assessment is captured after actual aggregate settlement and remains frozen. Repeated close returns the same completion promise and never retries resource disposal. Later fixture/manual cleanup does not rewrite a recorded unconfirmed assessment. Historical STARTED readiness also remains unchanged. This increment adds no resource-repair authority or automatic recovery.

Unassembled cancellation reports NOT_ASSEMBLED with UNASSEMBLED_CALLER_RESOURCES_OUTSIDE_SCOPE. It waits actual initial-provider cleanup before recording that disposition. It does not dispose or confirm caller-owned resources merely because no host was assembled.

Eight focused cases cover pending-barrier refusal, complete scoped callback-confirmed drain without physical-pool proof, operational HELD with confirmed drain, failed resource release without diagnostic leakage, every tracked outstanding counter, unassembled caller resources, malformed/misbound/accessor/authority-marker refusal and immutable minimized snapshots.

Six native scenarios add a healthy certificate-checked TLS/projection/One/receipt inspection and actual normal closure; a registered resource callback throwing before disconnect with its real backend still live; repeated close without a second disposal call and explicit fixture cleanup that cannot rewrite the assessment; a callback throwing after actual PostgreSQL disconnect yet remaining conservatively unconfirmed; unassembled cancellation while the initial registry callback and caller resource stay held until explicit cleanup; and an automatically closed trusted-host listener-failure runtime that remains operationally HELD after confirmed drain.

The fixture uses five independent runtimes. Four registered release callbacks run once each: two complete successfully and two throw; the unassembled attempt has no callback invocation. Three resource connections are physically released inside callbacks, including the callback that throws afterward. Two connections are explicitly disposed by the fixture: the failed-before-release connection and the unassembled caller-owned connection. All these ownership and backend observations belong to the synthetic fixture.

A resource callback exception is injected, not a PostgreSQL engine fault. The listener failure uses the explicit trusted-host signal; no native OS listener fault is induced. The shared receipt-query connection remains fixture-owned. Earlier stop timing and private assembly limitations persist. Real One IdP/login/enrollment, production schema compatibility, public deployment and remote TLS remain unverified; receipt-domain, local-only and software-key limits are unchanged.

The preserved run-ci-v324.mjs retains earlier suites and requires all six v324 native records, writing evidence/CI-RESULT-v324.json. AI review through three lenses by one assistant: TRIAS prevents settled cleanup metadata from granting authority or universal pool assurance; ORACLE requires a real live backend after failed-before-release and distinguishes failed-after-disconnect; MENTOR separates operational hold, callback settlement and confirmed tracked drain while preserving the original assessment. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Overdue closure cross-checks (v325 verification increment)

This increment adds native integration coverage and strict evidence checks for the existing createRioClosureAssessedStartupV324 runtime. It does not change the runtime, assessment helper or stop-budget implementation. It closes the verification gap between the separately tested overdue-stop and closure-assessment contracts.

The new fixture crosses a real 100 ms stop budget while registered resource callbacks or initial provider cleanup remain deliberately held. The original overdue timestamp must survive actual later callback settlement. closureAssessment stays null and closeCompletionConfirmed stays false until the actual barriers settle; physical disconnect alone cannot substitute for callback settlement.

| Native path after stop becomes overdue | Final assessment | Operational state |
| --- | --- | --- |
| Registered release callback later throws before disconnect | NOT_CONFIRMED; actual backend remains live until fixture cleanup | HELD |
| Backend disconnects but callback stays pending, then throws | No early assessment; afterward NOT_CONFIRMED | HELD |
| Registered callback eventually completes actual release | CONFIRMED tracked drain; original stop-budget issue retained | HELD |
| Initial callback cleanup eventually acknowledges cancellation; no host assembled | NOT_ASSEMBLED; caller-owned connection stays outside scope | HELD |

All four final assessments retain stopBudgetState SETTLED_OVERDUE. A successful late drain does not erase the operational budget hold. A failed late release does not become confirmed merely because the stop deadline or close callback has settled. Repeated close never retries disposal, and later explicit fixture cleanup cannot rewrite a recorded unconfirmed assessment. Historical STARTED readiness is retained for the three constructed hosts; the unassembled attempt remains CANCELLED.

Six native scenarios cover actual certificate-checked TLS/projection/One/receipt inspection followed by a live held registered resource beyond the stop budget; failed-before-release after overdue, no retry and immutable assessment through manual fixture cleanup; actual backend disconnect followed by a still-pending callback beyond the budget and conservative failure afterward; successful late release with operational HELD separated from confirmed drain; overdue initial cancellation with actual registry cleanup awaited and caller resource excluded; and scoped terminal outcomes with private bounded status and unchanged One/key/projection state.

The disposable fixture uses four independent runtimes. Three registered release callbacks run once each and the unassembled attempt has zero invocations. Two callbacks throw and one completes successfully. Two connections are physically disconnected inside callbacks; two are explicitly released by the fixture. The shared receipt-query connection remains fixture-owned. A gate after disconnect demonstrates that actual callback settlement is still awaited even when the fixture can already observe its one backend has disappeared.

Callback exceptions are injected; no PostgreSQL engine, native bind collision or post-bind OS listener fault is induced by this suite. There is no trusted-host listener-failure signal in this increment. The successful late close is held by its stop budget alone. Scheduled timing is not a hard real-time cutoff. The assessment still verifies known runtime facts and callback confirmation only: physicalResourceVerification remains NOT_PROVIDED and resourceScope stays REGISTERED_HOST_RESOURCES_ONLY.

Earlier runtime/private assembly, local-only binding, session/lease/policy, receipt-domain and software-key limits persist. There is no new real One IdP/login/enrollment, production schema compatibility, public deployment or remote TLS evidence. The preserved run-ci-v325.mjs preserves earlier checks and requires six v325 native records, writing evidence/CI-RESULT-v325.json.

AI review through three lenses by one assistant: TRIAS keeps overdue timing, recorded closure and resource authority distinct without changing runtime powers; ORACLE requires a real live backend before failed release and a real disappeared backend while the later callback remains pending; MENTOR gives the same operational HELD state distinct useful drain dispositions and preserves the original assessment. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Closure assessment binds the complete first-stop context (v326)

createRioContextBoundStartupV326 keeps the exact v324 configuration and preserved v323 core/stop behavior. It uses assessRioContextBoundClosureV326 to strengthen the closure-assessment input contract. The previous assessor checked the root notice's runtime scope and source but did not compare the complete root and runtime notices. The new layer requires both copies to contain the same full first-stop context before calling the preserved v324 drain rules.

A notice must have exactly format, runtimeId, source, phase, observedAtMonotonicMs, acceptance and authorization as enumerable own data fields. The format is rio-stop-initiation-report-v323; source is OWNER_CLOSE, STARTUP_FAILURE or LISTENER_FAILURE; phase is ASSESSING_HOST, BINDING_LISTENER, SETTLING or SETTLED. The monotonic number must be finite and nonnegative; negative zero is refused. Both copies must match every field, including runtime scope and HOLD/NONE markers. Missing fields, unknown fields, accessors or different valid source/phase/time values are refused.

The layer snapshots required root/runtime fields without evaluating their accessors and adapts those captured facts to the preserved v324 assessor. Its output format is rio-context-bound-closure-assessment-v326. The assessment retains the original drain/resource/operational classifications, adds stopContextBinding ROOT_AND_RUNTIME_MATCH and includes its own frozen minimized copy of the complete first stopInitiation. Later mutation of source objects cannot rewrite that recorded copy.

A null assessment still means no usable assessment is available: the context may be incomplete/mismatched or actual completion barriers may remain pending. A context match does not imply confirmed drain. Resource callback failures remain NOT_CONFIRMED, and unassembled caller-owned resources remain NOT_ASSEMBLED. The old v324 module and its evidence remain preserved.

This is structural consistency within one trusted in-process producer. The two notice copies are not independent witnesses. Matching supplied copies do not prove their origin, real time or causal truth, and do not authenticate an untrusted export or resist a compromised JavaScript host. The monotonic value remains local to its process. No signature, durable audit chain, universal pool verification or runtime authority is added.

Eight focused cases cover a complete matching frozen context; different otherwise valid source/phase/time values; missing/extra/invalid fields and invalid monotonic values; scope/authority-marker mismatch; all supported fixed sources/phases including a zero origin; preserved pending and failed-release dispositions; root/nested accessor refusal; and immutable minimized snapshots through later mutation.

Six native scenarios exercise the new factory with real PostgreSQL and HTTPS: native occupied-port failure while registered disposal is held; later owner close preserving the original STARTUP_FAILURE/BINDING_LISTENER notice through actual cleanup; successful certificate-checked TLS/projection/One/receipt inspection followed by a trusted-host listener-failure signal while real SQL stays held; the same LISTENER_FAILURE/SETTLED context through later resource hold and owner close; a clean timely OWNER_CLOSE/SETTLED runtime; and actual pre-ready cancellation with OWNER_CLOSE/ASSESSING_HOST, no assembled host and explicit caller-resource disposal, followed by scoped privacy/authority checks.

The native results require each final assessment's copied notice to equal both the root and underlying runtime notice. Pending cleanup still has no assessment. Three constructed hosts release their registered fixture resources through real drain. The cancelled unassembled attempt's connection remains fixture-owned and is explicitly disposed. One/key/projection state remains unchanged.

The listener-failure path is the explicit trusted-host signal; no post-bind native OS listener fault is induced. A real occupied disposable loopback port provides the native bind failure. Existing scheduled timing, private assembly, callback trust, receipt-domain, local-only and software-key limits persist; real One IdP/login/enrollment, production schema compatibility, public deployment and remote TLS remain unverified.

The preserved run-ci-v326.mjs preserves earlier checks and requires six v326 native records, writing evidence/CI-RESULT-v326.json. AI review through three lenses by one assistant: TRIAS binds the assessment to complete consistent stop metadata without adding authority; ORACLE requires agreement of actual native root/runtime/assessment facts while rejecting malformed or mixed synthetic notices; MENTOR preserves the first context in a frozen useful record without implying independent witnesses. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Coherent settled stop-budget facts (v327)

createRioBudgetConsistentStartupV327 keeps the existing startupTimeoutMs/stopTimeoutMs/runtimeConfiguration contract and preserved v323 runtime. Its assessment layer assessRioBudgetConsistentClosureV327 adds complete stop-budget consistency checks before the preserved v326 context binding and v324 drain assessment.

The previous assessment consumed the settled stop-budget state and settlementObserved marker without checking every associated flag/time/issue. The new layer requires the exact eleven own enumerable data fields of rio-stop-budget-status-v322, the same runtime scope and HOLD/NONE markers. timeoutMs remains an integer 10–30000. Elapsed numbers must be finite, nonnegative and not negative zero. Unknown fields, accessors and numeric strings are refused.

| Settled budget state | Required coherent facts |
| --- | --- |
| SETTLED_WITHIN_BUDGET | exceeded false; no overdue timestamp/issue; actual settled elapsed time below timeout |
| SETTLED_OVERDUE | exceeded true; first overdue elapsed at/above timeout; settled elapsed at/after that observation; fixed overdue issue |
| CLOCK_FAILED | fixed clock issue; no invented settled elapsed time; retained overdue observation only if already exceeded |

settlementObserved must be true. Overdue or clock-failed budget facts require operational HELD. A CLOSED root also requires a CLOSED underlying runtime and cannot carry FAILED/TIMED_OUT readiness. Valid HELD outcomes remain distinct from tracked drain: a late successful release can have CONFIRMED drain while timing holds operation, and failed release stays NOT_CONFIRMED.

The output format is rio-budget-consistent-closure-assessment-v327. It retains the full v326 first-stop context, adds stopBudgetFacts COHERENT and its own frozen minimized stopBudget snapshot. stopBudgetState remains consistent with that snapshot. Later source-object changes cannot rewrite it. Pending completion or inconsistent input facts produce no usable assessment; this metadata refusal does not prevent actual resource cleanup.

COHERENT describes the relationship among supplied runtime facts. It is not proof that the clock worked, a real-time guarantee, independent testimony or authorization. CLOCK_FAILED can be coherently reported while timing itself remains unconfirmed. The layer does not read a new clock, retry disposal, force callbacks or issue resource-recovery authority. Existing physicalResourceVerification NOT_PROVIDED and REGISTERED_HOST_RESOURCES_ONLY boundaries remain.

Eight focused cases cover timely immutable capture; within-budget contradictions; valid overdue drain with a retained hold; invalid threshold/elapsed ordering and issue; clock failure before/after overdue without fabricated time; malformed clocks/threshold/scope/authority facts; pending/accessor-controlled/contradictory CLOSED facts; and failed resource release despite coherent timing.

Six native scenarios exercise the new factory with real PostgreSQL and HTTPS: actual TLS/projection/One/receipt inspection and a live registered resource held beyond 100 ms; late callback failure before disconnect without retry or assessment rewrite; actual disconnect followed by a still-pending callback that later fails; successful late drain retaining timing HELD; overdue cancellation during held initial-provider cleanup with caller resources excluded; and an additional independent timely close, followed by scoped checks of all five final frozen budget copies.

Each native final assessment's stopBudget copy must equal the actual controller budget; the first-stop copy must still match. Four final budgets are SETTLED_OVERDUE and the fifth is SETTLED_WITHIN_BUDGET. Three connections are physically disconnected inside callbacks; two are explicitly released by the fixture. The unassembled attempt has no registered release invocation. Two resource callbacks throw, one late callback succeeds and one timely callback succeeds.

Clock-failure inputs are focused synthetic cases, not native clock-fault induction. Callback exceptions are injected; no engine fault, bind collision, native OS listener fault or trusted-host listener-failure signal is induced by this suite. The shared receipt-query connection stays fixture-owned. Earlier scheduled timing/private assembly, callback trust, receipt-domain, local-only and software-key limits persist; real One IdP/login/enrollment, production schema compatibility, public deployment and remote TLS remain unverified.

The preserved run-ci-v327.mjs preserves earlier checks and requires six v327 native records, writing evidence/CI-RESULT-v327.json. AI review through three lenses by one assistant: TRIAS prevents contradictory time/operation labels from becoming usable assessment metadata without adding powers; ORACLE requires actual callback settlement and agreement with every captured budget fact, with native clock faults explicitly unverified; MENTOR preserves a complete useful timing snapshot while keeping clock uncertainty, operational hold and resource drain distinct. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Coherent startup outcome and host cleanup disposition (v328)

createRioCleanupCoherentStartupV328 keeps the existing configuration and v323 runtime. Its assessor assessRioCleanupCoherentClosureV328 checks the current runtime startup/host cleanup disposition before delegating to the preserved v327 budget, v326 context and v324 drain rules.

The current seven-field runtime startup record must be complete own enumerable data: format, outcome, phase, inFlight, closeRequestedBeforeReady, failureObserved and cleanupState. It must be settled with zero work and a known STARTED/CANCELLED/FAILED outcome. Failure flags must agree with FAILED; CANCELLED requires an actual pre-ready stop marker. An underlying FAILED startup cannot be relabeled as STARTED, CANCELLED or TIMED_OUT readiness.

The new record keeps wrapper readiness and underlying startup distinct. A pre-wrapper owner stop can legitimately leave the underlying outcome STARTED while wrapper readiness becomes CANCELLED. A later listener fault can leave historical readiness STARTED and operational HELD while actual host cleanup is CLOSED. A failed bind can retain FAILED startup and operational HELD after its constructed host was fully closed. These valid combinations are preserved.

| Returned host / cleanup state | Assessment handling |
| --- | --- |
| Host returned, cleanup CLOSED | Host must report CLOSED; preserved drain facts still decide confirmation |
| Host returned, cleanup HELD | Host and runtime must report HELD; failed resource release stays unconfirmed |
| No host returned, cleanup NOT_ASSEMBLED | Underlying startup cannot be STARTED; caller resources remain outside scope |
| Host close NOT_CONFIRMED | Runtime must remain HELD; aggregate drain is forced to NOT_CONFIRMED |

A no-host close may itself be NOT_CONFIRMED, for example if listener shutdown could not be confirmed. That uncertainty is retained rather than converted to a clean unassembled result. For any NOT_CONFIRMED host-close disposition, the assessment adds HOST_CLOSE_COMPLETION_NOT_CONFIRMED and never reports aggregate confirmed drain, even when individual component/resource callback facts already look closed. A registered callback may separately remain CALLBACK_CONFIRMED; it is not universal proof of aggregate closure.

The output format is rio-cleanup-coherent-closure-assessment-v328. It adds cleanupFacts COHERENT, a frozen runtimeStartup snapshot and hostAssembly ASSEMBLED/NOT_ASSEMBLED (meaning a host was or was not returned). Existing startupOutcome remains the historical wrapper outcome. Full first-stop and budget snapshots remain preserved. A contradictory/malformed record produces no usable assessment; cleanup actions are unchanged.

COHERENT describes the relationship of supplied facts, not healthy operation, identity authority or independently authenticated evidence. Actual callback settlement remains trusted; physicalResourceVerification stays NOT_PROVIDED and resourceScope stays REGISTERED_HOST_RESOURCES_ONLY. The layer does not repair resources, retry callbacks or rewrite earlier observations.

Eight focused cases cover normal frozen capture; held resource release; distinct unassembled failure/cancellation; refusal to mask underlying failure; host/cleanup contradictions; conservative NOT_CONFIRMED host close with otherwise closed components or no returned host; malformed/accessor-controlled startup fields; and legitimate pre-wrapper cancellation with immutable captured facts.

Six native scenarios exercise the new factory with real PostgreSQL and HTTPS: actual certificate-checked TLS/projection/One/receipt inspection and normal closure; failed registered release with the actual backend still live and no retry; an unrelated initial registry callback exception after real SQL, retaining FAILED with no host and explicit caller-resource disposal; owner cancellation with actual registry cleanup awaited; real occupied-port bind failure retaining FAILED after confirmed constructed-host cleanup; and an explicit trusted-host listener fault retaining STARTED history with CLOSED host cleanup, followed by scoped checks of all six dispositions.

Four constructed runtimes invoke registered release once each: three complete successfully and one throws before disconnect. Three resource connections are physically disconnected by those callbacks; three are explicitly disposed by the fixture (failed callback resource and the two unassembled attempts). The shared receipt-query connection remains fixture-owned. One/key/projection state is unchanged.

The NOT_CONFIRMED host-close exceptional branch is covered by focused synthetic status inputs, not native rejection of the preserved host close promise. Native resource callback failure produces the known HELD disposition. The initial callback and resource exceptions are injected after real SQL; no PostgreSQL engine fault is induced. The native bind failure uses a disposable occupied loopback port. The listener-failure path is the explicit trusted-host signal; no post-bind native OS fault is induced.

Earlier timing/private assembly, callback trust, receipt-domain, local-only and software-key limits persist; real One IdP/login/enrollment, production schema compatibility, public deployment and remote TLS remain unverified. The preserved run-ci-v328.mjs preserves earlier checks and requires six v328 native records, writing evidence/CI-RESULT-v328.json.

AI review through three lenses by one assistant: TRIAS prevents unknown cleanup or startup failure from becoming a healthy aggregate result without adding powers; ORACLE distinguishes actual failed initialization, real bind failure, held resource release and explicit host-close uncertainty inputs; MENTOR preserves historical readiness and current cleanup separately so failure, cancellation and drained-but-held states remain understandable. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Coherent sealed listener-failure record (v329)

createRioListenerCoherentStartupV329 keeps the existing configuration and v323 runtime. Its assessor assessRioListenerCoherentClosureV329 checks the final listener-failure latch before delegating to the preserved v328 cleanup, v327 budget, v326 context and v324 drain rules.

The complete seven-field rio-listener-failure-latch-status-v317 must be present in the same runtime scope with sealed true, a boolean closeRequestThrew flag and HOLD/NONE markers. report must be null or the exact seven-field rio-listener-failure-report-v317. A retained report has the same scope, one fixed TRUSTED_HOST_REPORT/NATIVE_LISTENER_EVENT source, a bounded LISTENING/STOPPING/STOPPED/UNKNOWN phase and HTTPS_LISTENER_ERROR_OBSERVED.

The retained report must agree with the listener errorObserved boolean. A recorded failure requires both root and underlying runtime operational HELD. A close-request exception cannot appear without a retained report. A first-stop source LISTENER_FAILURE likewise requires the report to remain present. Unsealed, incomplete, misbound, accessor-controlled or contradictory facts produce no usable assessment; resource cleanup actions are unchanged.

The output format is rio-listener-coherent-closure-assessment-v329. It adds listenerFacts COHERENT, listenerFault RECORDED/NOT_RECORDED and its own frozen minimized listenerFailure snapshot, including a separately frozen report when present. Existing current startup, historical readiness, first-stop and budget facts remain preserved.

NOT_RECORDED means this specific latch has no retained post-bind listener-failure report. It is not a claim that no other error occurred. A native occupied-port bind failure can retain FAILED startup and operational HELD with a null listener-failure report; binding evidence remains separate. A failed resource release also remains NOT_CONFIRMED even when no listener report exists.

The seal is the preserved in-process latch state that refuses later reports. It is not a cryptographic signature, independent testimony or proof against a compromised host. COHERENT checks relationships among supplied facts, not healthy operation or authority. A retained closeRequestThrew observation remains explicit alongside the report; later confirmed tracked cleanup does not erase it. physicalResourceVerification stays NOT_PROVIDED and the resource scope stays registered host resources only.

Eight focused cases cover sealed no-report capture; recorded failure with operational HELD after confirmed drain; unsealed/incomplete/extra latch fields; inconsistent report/error/first-stop/CLOSED labels; exact report scope/source/phase/issue/markers; both fixed sources and all supported phases with a retained close-request exception; pending/accessor-controlled data; and frozen report retention without overriding held resource cleanup.

Six native scenarios exercise the new factory with real PostgreSQL and HTTPS: actual certificate-checked TLS/projection/One/receipt inspection and normal closure; failed registered resource release; unrelated initial registry callback failure; owner cancellation during held initial cleanup; native occupied-port bind failure with no post-bind listener-failure report; and an explicit trusted-host listener fault with confirmed tracked cleanup, a captured sealed report and refusal of a later fault report.

All six final assessments require their captured latch to equal the actual underlying runtime latch. Five contain no retained listener-failure report; the sixth contains exactly one trusted-host report. Every final latch is sealed. A late host report after closure is refused, and the original frozen assessment remains unchanged. The prior startup/cleanup, budget and first-stop checks remain required.

Four constructed runtimes invoke registered release once each: three complete and one throws. Three resource connections are physically disconnected inside callbacks; three are explicitly disposed by the fixture. The shared receipt-query connection remains fixture-owned. One/key/projection state is unchanged.

Native post-bind OS listener faults, UNKNOWN report phases and close-request callback exceptions are not induced in this suite; their bounded data forms have focused checks only. The native occupied port belongs to the disposable fixture, and the listener fault is the explicit trusted-host signal. Earlier timing/private assembly, callback trust, receipt-domain, local-only and software-key limits persist; real One IdP/login/enrollment, production schema compatibility, public deployment and remote TLS remain unverified.

The preserved run-ci-v329.mjs preserves all earlier checks and requires six new native records, writing evidence/CI-RESULT-v329.json. AI review through three lenses by one assistant: TRIAS prevents a retained or unsealed listener-failure record from becoming a healthy aggregate result without adding powers; ORACLE binds the captured latch to actual native status and distinguishes bind failure from a recorded post-bind listener fault; MENTOR preserves a complete useful fault record without calling an empty latch universal health or a cryptographic seal. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Coherent historical bind outcome and local origin (v330)

createRioBindingCoherentStartupV330 keeps the existing configuration and v323 runtime. Its assessor assessRioBindingCoherentClosureV330 validates the historical bind report before delegating to the preserved v329 listener, v328 cleanup, v327 budget, v326 context and v324 drain checks. It adds no network or cleanup operation.

The complete nine-field rio-listener-bind-outcome-v320 is required with the same runtime scope, literal address 127.0.0.1, an integer fixed port from 1 through 65535 and HOLD/NONE markers. The runtime listener must retain that exact address and port, LOOPBACK_ONLY binding and a boolean everListened. Root and underlying runtime origins must both equal the canonical HTTPS origin generated from that address and port. Port 443 has no explicit port in the canonical origin; alternate spelling, localhost, another port or another address is refused.

A final NOT_ATTEMPTED report requires null issue and null closeRequestedAtOutcome, no observed listening, and an underlying outcome other than STARTED. It can describe failed initial assessment or cancellation before binding. BOUND requires a null issue and observed listening; FAILED requires no observed listening, an underlying and wrapper FAILED outcome, and exactly HTTPS_ADDRESS_IN_USE, HTTPS_BIND_PERMISSION_DENIED or HTTPS_BIND_NOT_CONFIRMED. Attempted outcomes require a returned host and a boolean close-request observation. A true close-request observation requires a stop before underlying readiness; BOUND with that observation cannot claim underlying STARTED. Pending or unknown bind states cannot produce a final assessment.

BOUND records that this one historical bind attempt succeeded. It does not assert that a listener is currently listening or healthy. It remains meaningful after normal shutdown, failed resource release, cancellation after binding or a retained listener failure. A failed bind remains distinct from the separate post-bind failure latch. Earlier cleanup uncertainty, first-stop causes and elapsed stop-budget observations cannot be cleared by a coherent binding record.

The output format is rio-binding-coherent-closure-assessment-v330. It adds bindingFacts COHERENT, bindingOrigin and its own frozen minimized binding snapshot, retaining all prior listener/startup/cleanup/timing/context findings. Accessor-controlled required data and malformed, extra-field or contradictory binding reports produce no usable assessment without executing getters. Later input mutation cannot rewrite the captured binding.

Eight focused cases cover frozen historical BOUND capture after STOPPED; distinct unassembled failure/cancellation and refusal of false STARTED; every bounded failed-bind issue and failure priority; legitimate bound cancellation or startup listener failure; pending, malformed, extended and contradictory report/close-intent data; exact local origin/port/address matching including canonical port 443; pending barriers and accessor refusal; and immutable capture without promoting failed resource cleanup.

Six native scenarios use the new factory with real PostgreSQL and HTTPS: certificate-checked TLS/projection/One/receipt inspection and normal closure; failed registered resource release; unrelated initial registry callback failure; owner cancellation during held initial cleanup; native occupied-port bind failure; and an explicit trusted-host listener fault. The final assessments copy the exact underlying bind report and canonical origin. Three retain BOUND, two NOT_ATTEMPTED and one FAILED with native HTTPS_ADDRESS_IN_USE. All listeners have actually stopped; the trusted-host listener failure retains BOUND history while current operation stays HELD.

Earlier latch, cleanup, budget, first-stop, resource ownership, unchanged One/key/projection state and privacy checks remain required. Four constructed runtimes invoke registered release once each: three complete and one throws. Three resource connections are physically disconnected by callbacks and three by the fixture. The shared receipt-query connection remains fixture-owned. No callback retry or authority change is added.

EACCES and generic bind issues, bound cancellation and listener failure during startup, alternate malformed origins and port 443 have focused status-input tests; this native suite does not bind privileged port 443, induce EACCES, force an unknown OS bind error or induce a post-bind native OS listener fault. Its real port conflict uses a disposable occupied loopback port and its listener fault uses the explicit trusted-host signal. COHERENT is structural agreement of trusted producer facts, not independent OS attestation, identity authority or proof of arbitrary physical pool closure. physicalResourceVerification stays NOT_PROVIDED and the resource scope stays registered host resources only.

The preserved run-ci-v330.mjs preserves all earlier checks and requires six new native records and exact binding/origin relationships, writing evidence/CI-RESULT-v330.json. Earlier timing/private assembly, callback trust, receipt-domain, local-only and software-key limits persist; real One IdP/login/enrollment, production schema compatibility, public deployment and remote TLS remain unverified.

AI review through three lenses by one assistant: TRIAS prevents a failed or incomplete bind history from supporting a successful final disposition without adding powers; ORACLE distinguishes a real occupied-port failure, actual local inspection, no-attempt initialization and historical binding after a trusted-host fault; MENTOR keeps historical binding separate from current listener health and preserves failure versus cancellation. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Coherent settled issuer-read facts (v331)

createRioIssuerCoherentStartupV331 keeps the existing configuration and v323 runtime. Its assessor assessRioIssuerCoherentClosureV331 validates the complete issuer-read status before the preserved v330 binding, v329 sealed-listener, v328 cleanup, v327 budget, v326 context and v324 drain assessment. It adds no provider invocation, cancellation signal or cleanup action.

The exact thirteen-field rio-abortable-issuer-read-status-v319 must match the runtime scope and HOLD/NONE markers. stopRequested must be true. Total, initial and runtime in-flight counts must all be actual zero, excluding negative zero. Initial cancellation settlement, initial callback failure, runtime callback failure and runtime abort acknowledgement are explicit booleans. Missing, extended, accessor-controlled, malformed or contradictory data produces no usable final assessment.

initialCancellationSettled must agree with the presence of the bounded initialCancellationDisposition: null, ABORT_ACKNOWLEDGED, RESULT_WITHHELD_AFTER_STOP or NOT_STARTED_AFTER_STOP. A settled initial cancellation requires stop before underlying readiness, a non-STARTED underlying result, NOT_ATTEMPTED binding and no returned host. An initial callback exception requires underlying and wrapper FAILED, NOT_ATTEMPTED binding and no returned host. These relationships follow this fixed v323 composition: its sequential initial registry assessment must succeed before a host can be returned or the listener bound.

Runtime callback failure and runtime abort acknowledgement are separate historical flags. They require a returned host, historical underlying STARTED and BOUND history. They can coexist after multiple runtime calls. A failed runtime registry check refuses the affected request; the preserved runtime does not automatically turn every historical runtime callback error into an operational HELD state after tracked cleanup. This assessment captures that fact without rewriting startup or adding a new automatic hold policy.

The output format is rio-issuer-coherent-closure-assessment-v331. It adds issuerReadFacts COHERENT and its own frozen minimized issuerReads snapshot, preserving all prior binding/listener/startup/cleanup/timing/context facts. Later source mutation cannot erase historical flags. Stop signalling alone never settles a callback; counters and actual lifecycle barriers remain required. Confirmed issuer settlement cannot override failed host-resource release.

Eight focused cases cover complete frozen capture; all three bounded initial cancellation dispositions; initial callback failure priority; separate runtime failure/abort flags and their possible coexistence; exact counters/flags/scope/markers including negative-zero refusal; cancellation/host/binding contradictions; pending barriers and accessor refusal; and immutable history without promoting failed cleanup.

Eight native scenarios use the new factory with real PostgreSQL and HTTPS. The first six retain prior coverage: certificate-checked TLS/projection/One/receipt inspection and normal closure; failed registered resource release; unrelated initial registry callback failure; owner cancellation during held initial cleanup; native occupied-port bind failure; and an explicit trusted-host listener fault. The seventh performs an actual issuer SELECT during a TLS request and injects an unrelated callback exception afterwards: the request is refused, runtimeCallbackFailed remains true, runtimeAbortAcknowledged stays false, initial history remains STARTED and actual tracked closure completes. The eighth holds the real runtime registry callback after SQL, starts closure, and observes its private abort signal while the database backend and read counter remain live. Its assessment stays null until fixture-gated callback cleanup actually settles; only then does runtimeAbortAcknowledged become true.

All eight final assessments require their captured thirteen-field issuer status to equal the underlying runtime status. Every final stop is observed and every tracked read count is zero. Only the initial-failure case has initialCallbackFailed; only the initial-cancellation case has initialCancellationSettled/ABORT_ACKNOWLEDGED; only the runtime-failure case has runtimeCallbackFailed; only the held runtime-stop case has runtimeAbortAcknowledged. Historical binding counts are five BOUND, two NOT_ATTEMPTED and one FAILED. Exactly one trusted-host listener-failure report remains captured.

Six constructed runtimes invoke registered release once each: five complete and one throws. Five resource connections are physically disconnected by callbacks and three by the fixture. The shared receipt-query connection remains fixture-owned. One session/key state and projection record revision stay unchanged; status/evidence excludes raw credentials, scoped token digest and provider diagnostics. Earlier release failure remains HELD/NOT_CONFIRMED with no disposal retry.

RESULT_WITHHELD_AFTER_STOP and NOT_STARTED_AFTER_STOP have focused final-status tests here and retain the earlier v319 provider tests. This native suite directly exercises acknowledged initial/runtime cancellation and unrelated initial/runtime callback exceptions after real SQL. No PostgreSQL engine fault, forced query cancellation or post-bind native OS listener fault is induced. Its registry callback exception and cleanup gate are explicit fixture controls. Callback settlement and host reports remain trusted, rather than independent physical resource or OS attestation.

The preserved run-ci-v331.mjs preserves every earlier phase and requires eight new native records and exact issuer/binding/lifecycle relationships, writing evidence/CI-RESULT-v331.json. COHERENT is structural agreement of trusted producer facts, not identity authority, a signed audit ledger or arbitrary pool proof. physicalResourceVerification stays NOT_PROVIDED and the resource scope stays registered host resources only. Earlier timing/private assembly, callback trust, receipt-domain, local-only and software-key limits persist; real One IdP/login/enrollment, production schema compatibility, public deployment and remote TLS remain unverified.

AI review through three lenses by one assistant: TRIAS prevents incomplete issuer settlement or an initial callback exception from becoming a successful final disposition without adding powers; ORACLE distinguishes actual pending SQL-provider cleanup, exact-reason abort acknowledgement and unrelated callback failure; MENTOR preserves historical startup and each cancellation/failure flag instead of calling every runtime error startup failure. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Coherent historical startup budget (v332)

createRioStartupBudgetCoherentStartupV332 keeps the existing configuration and v323 runtime. Its assessor assessRioStartupBudgetCoherentClosureV332 validates the complete historical v321 startup-budget observation before the preserved v331 issuer, v330 binding, v329 listener, v328 cleanup, v327 stop-budget, v326 context and v324 drain checks. It adds no timer, stop request, provider invocation or cleanup action.

The exact ten-field rio-startup-budget-status-v321 is required in the same runtime scope with HOLD/NONE markers and an integer timeout from 10 through 30000 ms. exceeded and closeRequestThrew are actual booleans. A final assessment accepts only SETTLED_WITHIN_BUDGET, OWNER_STOPPED, EXCEEDED or CLOCK_FAILED; ARMED and unknown states cannot support a final result.

SETTLED_WITHIN_BUDGET and OWNER_STOPPED require exceeded false, null observedElapsedMs, null issue and no close-request exception. OWNER_STOPPED must retain CANCELLED unless actual startup or cancellation cleanup failed, in which case FAILED takes priority. Timely startup retains STARTED or a supported FAILED result; it cannot masquerade as TIMED_OUT. The v321 timely record does not store a numeric completion elapsed time, and this layer does not invent one.

EXCEEDED requires exceeded true, a finite observedElapsedMs at least the configured threshold, HTTPS_STARTUP_BUDGET_EXCEEDED and operational HELD. It retains TIMED_OUT after actual successful cancellation cleanup, but underlying startup failure, HELD/NOT_CONFIRMED cancellation cleanup or a recorded close-request exception requires FAILED. CLOCK_FAILED requires exceeded false, null elapsed observation, HTTPS_STARTUP_CLOCK_NOT_CONFIRMED, FAILED and operational HELD. Clock failure and exceeded-budget stop exceptions remain explicit supplied facts.

The output format is rio-startup-budget-coherent-closure-assessment-v332. It adds startupBudgetFacts COHERENT and its own frozen minimized startupBudget snapshot. Malformed, extended, accessor-controlled, contradictory or pending budget facts produce no usable assessment. Prior issuer/binding/listener/startup/cleanup/timing/context facts remain preserved.

Historical startup and later host cleanup remain distinct. A runtime that started within budget can retain historical STARTED when a later resource-release callback fails and current operation becomes HELD. The new layer does not relabel that historical successful start as failed. Conversely, completed resource cleanup cannot erase a retained startup timeout or clock failure.

Eight focused cases cover timely frozen capture; cooperative timeout after settled unassembled cleanup; actual failure/unknown cleanup priority over timeout; owner-stopped readiness; clock failure and recorded stop exceptions; pending/malformed/extended/misbound facts and elapsed threshold contradictions; accessor refusal; and immutable timeout history plus timely STARTED with later failed cleanup.

Ten native scenarios use the new factory with real PostgreSQL and HTTPS. The first eight retain prior inspection/resource/initial failure/cancellation/bind/listener/runtime failure/runtime abort coverage. Two additional runtimes use a 250 ms startup budget while holding a real initial registry callback after SQL. The budget requests cooperative stop; while the callback and its database backend remain live, readiness and closure remain pending and the closure assessment stays null. One callback later acknowledges the exact private stop reason, yielding historical TIMED_OUT over underlying CANCELLED after actual cleanup. The other throws an unrelated injected exception after the stop, retaining FAILED over underlying FAILED. Both remain operational HELD and exclude unassembled caller-owned resources.

All ten final assessments copy the exact root startup budget and historical readiness budget. Seven retain SETTLED_WITHIN_BUDGET, one OWNER_STOPPED and two EXCEEDED. Their independent stop budgets complete within budget. The two exceeded startup budgets therefore remain visible even after timely stop cleanup. Initial/runtime cancellation and failure flags remain separately captured. Binding history remains five BOUND, four NOT_ATTEMPTED and one FAILED; exactly one trusted-host listener report remains captured.

Six constructed runtimes invoke registered release once each: five complete and one throws. Five resource connections are physically disconnected by callbacks and five by the fixture, including the two unassembled deadline attempts. The shared receipt-query connection remains fixture-owned. One session/key state and projection revision remain unchanged; status/evidence excludes raw credentials, scoped token digest and provider diagnostics. Failed disposal is not retried and fixture cleanup cannot rewrite a captured assessment.

Clock failure, a throwing startup stop callback, privileged bind failures and exceptional host-close uncertainty are focused supplied-status checks, not induced native operating-system or clock faults. Native callback exceptions and cleanup gates are explicit fixture controls after real SQL. No PostgreSQL engine fault or forced query cancellation is induced. The listener fault remains the explicitly labeled trusted-host signal and the bind conflict uses a disposable occupied port.

The preserved run-ci-v332.mjs preserves every earlier phase and requires ten new native records and exact startup-budget/issuer/binding/lifecycle relationships, writing evidence/CI-RESULT-v332.json. COHERENT is structural agreement of trusted producer facts, not an independently authenticated clock, a signed audit ledger or authority. Observed expiry never substitutes for provider settlement. physicalResourceVerification stays NOT_PROVIDED and the resource scope stays registered host resources only. Earlier timing/private assembly, callback trust, receipt-domain, local-only and software-key limits persist; real One IdP/login/enrollment, production schema compatibility, public deployment and remote TLS remain unverified.

AI review through three lenses by one assistant: TRIAS prevents a retained startup timeout or clock uncertainty from becoming healthy operation after cleanup without adding powers; ORACLE distinguishes actual pending initial SQL-provider cleanup, cooperative deadline cancellation and unrelated post-stop callback failure; MENTOR preserves historical startup separately from later resource failure and keeps timeout versus failure understandable. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Coherent shutdown context and first-stop provenance (v333)

createRioShutdownContextCoherentStartupV333 keeps the existing configuration and v323 runtime. Its assessor assessRioShutdownContextCoherentClosureV333 validates final owner-stop observation, the retained first-stop source/phase and the deadline diagnostic envelope before the preserved v332 startup-budget and earlier closure checks. It adds no timer, listener, provider, stop request or cleanup action.

ownerStopRequested must be an actual boolean. It records an explicit call to this wrapper's close control; it does not replace the first cause already retained by the underlying runtime. The preserved core also uses its OWNER_CLOSE path for automatic startup-budget closure. That source label alone is therefore not proof of human intent. OWNER_CLOSE with ownerStopRequested false requires a retained startup budget alarm. OWNER_STOPPED budget state requires ownerStopRequested true. A later explicit owner close can coexist with an earlier STARTUP_FAILURE or LISTENER_FAILURE first cause. The captured owner flag is the observation at assessment time. Under the preserved wrapper, a close call after completion can advance the live ownerStopRequested flag to true without rewriting the existing captured assessment; later live status and that historical observation are therefore compared at their respective times.

The supported first-stop source/phase/binding relationships follow this fixed v323 composition. STARTUP_FAILURE must retain underlying FAILED and an ASSESSING_HOST or BINDING_LISTENER first phase. LISTENER_FAILURE requires historical BOUND and BINDING_LISTENER or SETTLED. OWNER_CLOSE supports ASSESSING_HOST, BINDING_LISTENER or SETTLED. A first ASSESSING_HOST stop retains NOT_ATTEMPTED binding; BINDING_LISTENER requires an attempted BOUND/FAILED outcome; SETTLED requires underlying historical STARTED. SETTLING can be a later deadline observation, but cannot be the first-stop phase in this producer.

A retained startup alarm requires a bounded deadlineObservedPhase: ASSESSING_HOST, BINDING_LISTENER, SETTLING or SETTLED. An unknown/null phase is allowed only with an explicitly retained close-request exception. Without an alarm the observation must be null. The deadline observation is not forced to equal the first-stop phase: a deadline may expire after a different cause already started cleanup.

deadlineIssues is an exact ordinary data array of at most two items, matching the retained startup-budget issue followed by STARTUP_BUDGET_CLOSE_REQUEST_THREW only when that exception is retained. Sparse, extended, accessor-controlled, reordered, wrong-content or otherwise malformed arrays cannot support an assessment. The captured diagnostic array is copied without reading accessors and is separately frozen. No arbitrary provider diagnostic is admitted.

The output format is rio-shutdown-context-coherent-closure-assessment-v333. It adds shutdownContextFacts COHERENT and its own frozen rio-shutdown-context-v333 snapshot: runtime scope, explicit owner-stop flag, first source/phase, deadline observation phase, exact frozen diagnostic list and HOLD/NONE markers. Prior startup budgets, issuer/readiness/binding/listener/cleanup/budget/context findings remain preserved. Later source mutation cannot rewrite the capture.

Eight focused cases cover normal owner closure; automatic deadline closure without falsely asserting an explicit owner stop; earlier bind failure followed by deadline expiry during existing cleanup; later explicit owner close preserving the first source; impossible source/phase/binding/startup combinations; exact flags/diagnostic shape/content; pending barriers and accessor refusal; and frozen clock/stop-exception diagnostics retaining an unknown phase without inventing evidence.

Eleven native scenarios use the new factory with real PostgreSQL and HTTPS. The first ten retain prior inspection/resource/initial failure/cancellation/bind/listener/runtime failure/runtime abort/deadline coverage. An eleventh runtime encounters a real occupied loopback port and starts closing with STARTUP_FAILURE at BINDING_LISTENER before its 500 ms startup budget expires. Its registered resource callback is explicitly held after the source/service drained. The budget later expires during SETTLING, while the actual registered backend is still live, resource release is PENDING, readiness/closure are pending and the assessment is null.

After the fixture releases the callback gate, actual resource disconnection completes. The final result stays FAILED/HELD over the failed bind with confirmed tracked drain, captured EXCEEDED startup budget, first source STARTUP_FAILURE at BINDING_LISTENER and deadlineObservedPhase SETTLING. ownerStopRequested remains false. The later deadline does not rewrite the original first-stop report or turn it into owner intent.

Every final assessment requires its frozen shutdown context to match its captured root owner flag, first-stop report and diagnostic envelope. The native cases also retain the original assessment-time flag when a later idempotent close call advances only the live owner flag. Startup-budget counts are seven SETTLED_WITHIN_BUDGET, one OWNER_STOPPED and three EXCEEDED; all stop budgets finish within budget. Binding history remains five BOUND, four NOT_ATTEMPTED and two FAILED. Exactly one sealed trusted-host listener report remains captured. Earlier timeout/failure priority, initial/runtime cancellation distinctions and actual callback settlement remain required.

Seven constructed runtimes invoke registered release once each: six complete and one throws. Six resource connections are physically disconnected by callbacks and five by the fixture. The shared receipt-query connection remains fixture-owned. One session/key state and projection record revision stay unchanged; status/evidence excludes raw credentials, scoped token digest and provider diagnostics. Failed disposal is not retried and fixture cleanup cannot rewrite prior observations.

Clock failure and close-request exceptions remain focused supplied-status checks. Native gates and callback exceptions are explicit fixture controls after real SQL. No PostgreSQL engine fault, forced query cancellation or post-bind native OS listener fault is induced. The listener fault remains the labeled trusted-host signal and both actual bind conflicts use a disposable occupied port.

The preserved run-ci-v333.mjs preserves every earlier phase and requires eleven new native records and exact shutdown/startup-budget/issuer/binding/lifecycle relationships, writing evidence/CI-RESULT-v333.json. COHERENT is structural agreement of trusted producer facts, not an independently authenticated clock, a signed audit ledger or authority. Observed expiry does not settle a provider or prove human intent. physicalResourceVerification stays NOT_PROVIDED and the resource scope stays registered host resources only. Earlier timing/private assembly, callback trust, receipt-domain, local-only and software-key limits persist; real One IdP/login/enrollment, production schema compatibility, public deployment and remote TLS remain unverified.

AI review through three lenses by one assistant: TRIAS prevents automatic close-path labels from implying explicit owner intent and preserves earlier failure without adding powers; ORACLE distinguishes actual bind-failure initiation from later deadline observation during a live held resource callback; MENTOR keeps the first cause, later owner action and diagnostic observation separate and understandable. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Offline closure-evidence export and replay (v334)

The preserved v333 runtime is unchanged. The new rio-closure-evidence-v334.mjs provides createRioClosureEvidenceV334 and verifyRioClosureEvidenceV334. It performs bounded data projection, SHA-256 integrity checking and fresh v333 assessment. It has no network, file, timer, key generation, signing, enrollment, resource-management or persistence operation.

createRioClosureEvidenceV334 requires exact own data properties {snapshot, assessment}. Supply the complete snapshot from the same observation at which the claimed assessment was captured. The exporter selects only closure-consumed root/runtime/host fields, detaches those facts, recomputes the preserved v333 assessment and requires the complete supplied assessment to match. It never silently replaces a mismatched claim with a newly generated one. Missing required projection facts return null; the exporter does not invent unknown components.

The minimized snapshot includes historical readiness, explicit owner observation, first-stop report, both budgets, deadline diagnostics, current startup/issuer/listener/binding/latch facts and selected host/source/service/transport/signer lifecycle facts. It excludes unrelated status fields, listener TLS settings and arbitrary diagnostic properties. The complete claimed assessment remains included after exact recomputation. Selected scalar facts remain producer-supplied; omission of unrelated fields is not a guarantee against a malicious producer putting private data into a permitted scalar value.

A successful export returns a frozen rio-closure-evidence-export-v334 containing runtimeId, recordJson and sha256 with sourceAuthenticity NOT_VERIFIED and HOLD/NONE markers. recordJson is a rio-closure-evidence-record-v334 with exactly format, runtimeId, minimized snapshot and recomputed assessment. The returned string and hash cannot be rewritten by later source-object mutation.

verifyRioClosureEvidenceV334 requires exact own data properties {recordJson, expectedSha256}. The lowercase SHA-256 pin is supplied separately by the caller. The verifier checks the bounded text against that pin, parses only canonical records, requires exact record scope and minimized source shape, recomputes the v333 assessment and compares the entire claimed assessment. Hash agreement alone cannot make a forged or contradictory assessment valid. REFUSED reports contain bounded CONFIGURATION_INVALID, PIN_MISMATCH, RECORD_INVALID or ASSESSMENT_MISMATCH issues rather than raw diagnostics.

A PASS report is frozen, marks pinMatch and recomputed true, contains the freshly derived frozen assessment, and keeps sourceAuthenticity NOT_VERIFIED, acceptance HOLD, authorization NONE and productionReady false. This proves consistency with the caller-supplied pin and supplied facts; it does not authenticate the producer, authorize an action or independently prove physical resource closure.

Keep the expected pin outside an untrusted evidence bundle or obtain it through a separately trusted route. The sha256 included with the export is a convenient reference, not an independent trust anchor. If an attacker can replace both a coherent source/assessment pair and the trusted expected pin, this verifier does not establish their original provenance. Native fixture pins are locally retained test references, not independent signatures or witnesses. No durable audit ledger or signed receipt is added.

The format uses lexically sorted object keys, fixed array order, JSON scalar encoding and exact canonical text. The verifier rejects noncanonical whitespace, duplicate-key encodings, extended records and wrong runtime scope even with a matching supplied hash. Data capture rejects selected accessors, cycles, unsupported values, non-JSON object prototypes, serializer hooks, sparse/extended arrays and negative-zero/non-finite numbers. Fixed limits are 65536 UTF-8 bytes per record, depth 12, 2048 visited nodes, 128 members per object/array and 2048 UTF-8 bytes per string. It is this version's deterministic format, not a claim of implementing an external JSON canonicalization standard.

The assessment-time tuple is essential. Under the preserved wrapper, a later idempotent close call can advance live ownerStopRequested after a context has been frozen. Pairing that later live status with the old assessment is refused. Retain the original completion snapshot to export that historical assessment; the exporter does not rewrite it or imply an authenticated human action.

Eight focused cases cover deterministic complete replay; altered bytes against an original retained pin; forged claims and contradictory sources even after rehashing; assessment-time owner pairing; noncanonical/duplicate/extra/wrong-scope records; omitted ignored diagnostics and selected/configuration/claim getter refusal; bounded cycles/types/serializer hooks/oversized/pending inputs; and held resource cleanup with explicit pin-selection limits.

The new native suite preserves the eleven v333 PostgreSQL/HTTPS runtime scenarios and their captured assessments. A twelfth evidence scenario exports all eleven captured dispositions, replays each against its initially retained pin, rejects an authorization mutation against that original pin, and rejects the same forged assessment even when supplied with its newly computed hash. All original startup/cleanup/issuer/binding/listener/shutdown findings remain equal after replay, including held and unassembled dispositions.

The suite then calls the already completed last runtime's existing idempotent close control to observe the late owner flag. The historical assessment remains unchanged, and export of that later live status paired with the old claim is refused. The new module itself performs only data/hash/recomputation work. Seven constructed runtimes still invoke registered release once each: six complete and one throws. Six resource connections are physically disconnected by callbacks and five by the fixture. The shared receipt-query connection remains fixture-owned. One/key/projection state and earlier privacy/ownership assertions remain required.

The new evidence file retains all eleven minimized canonical records and reference hashes alongside the synthetic fixture results. Co-locating those references in a CI artifact does not make them independently trusted pins. The workflow report separately binds source hashes and transcripts to its exact source head; the portable record does not claim independently verified GitHub provenance.

The preserved run-ci-v334.mjs preserves every earlier phase and requires twelve native scenarios, eleven complete replay records and both mutation/reforged-claim refusal counts, writing evidence/CI-RESULT-v334.json. Source authenticity, privileged-host integrity, callback trust and arbitrary pool proof remain outside the record's guarantees. Earlier timing/private assembly, receipt-domain, local-only and software-key limits persist; real One IdP/login/enrollment, production schema compatibility, public deployment and remote TLS remain unverified.

AI review through three lenses by one assistant: TRIAS prevents exported PASS or a self-included digest from granting identity/execution authority; ORACLE replays exact captured facts and distinguishes byte changes from a semantically forged assessment; MENTOR keeps historical owner observations and separately trusted pin selection explicit. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Caller-scoped closure references (v335)

The preserved v333 runtime and v334 record format/replay are unchanged. The new rio-closure-reference-v335.mjs provides createRioClosureReferenceV335 and verifyRioClosureReferenceV335. It binds a caller's independently expected context to one exact pinned closure record and its expected runtime, local origin and assessment disposition. It adds no network, file, timer, random-ID generation, signing, enrollment, persistence, execution or resource-management behavior.

createRioClosureReferenceV335 requires exact own data properties {recordJson, expectedSha256, contextId}. contextId is supplied by the caller as a canonical 32-byte base64url value, not generated by this module. The function first requires a full v334 PASS against the supplied pin. It then returns a frozen thirteen-field rio-closure-reference-v335: contextId, runtimeId, canonical loopback HTTPS origin, recordSha256, expected assessment format, operational state, historical startup outcome, drain disposition and explicit sourceAuthenticity NOT_VERIFIED/HOLD/NONE/productionReady false markers. Invalid input or refused evidence returns null.

verifyRioClosureReferenceV335 requires exact own data properties {recordJson, reference, expectedContextId}. The independently expected context must match the captured reference. The reference's exact SHA-256 pin is then passed to preserved v334 replay. After full evidence verification, runtimeId, origin, assessment format and operational/startup/drain dispositions must all equal the reference. Swapping in another valid runtime record, changing only a reference's pin to its hash, or changing the expected disposition cannot silently redirect the result.

A PASS is frozen, marks contextMatched and referenceMatched true, and includes its own captured frozen reference plus the fresh v334 evidence/assessment. It retains sourceAuthenticity NOT_VERIFIED, acceptance HOLD, authorization NONE and productionReady false. REFUSED uses bounded CONFIGURATION_INVALID, REFERENCE_INVALID, CONTEXT_MISMATCH, EVIDENCE_REFUSED or SCOPE_MISMATCH issues. A refused underlying replay includes only its bounded evidenceIssue.

The reference accepts the current fixed v333 assessment format, CLOSED/HELD operation, STARTED/CANCELLED/FAILED/TIMED_OUT historical readiness and CONFIRMED/NOT_CONFIRMED/NOT_ASSEMBLED drain. Its origin is the exact canonical HTTPS 127.0.0.1 origin. References with missing/extra/accessor-controlled fields, noncanonical IDs/origins, unsupported states or unexpected trust/authority markers are refused without executing property getters. Later input mutation cannot rewrite the captured verification result.

Retain the reference outside an untrusted evidence bundle and supply expectedContextId from the caller's active workflow, rather than copying it blindly from the incoming reference. The creator verifies consistency against the supplied pin; it does not authenticate that pin or the originating host. If an attacker can coherently replace the trusted reference and the independently expected context, the module does not establish original provenance. A co-located reference/pin in a fixture artifact is not an independent signature, witness, approval or trust anchor.

Context IDs are caller correlations, not authenticated human identities, fresh execution grants or consumed tokens. Repeated read-only verification of the same reference is supported. The module has no uniqueness registry, durable replay ledger, expiry clock or anti-replay consumption policy. Callers may deliberately create a different reference under the same context; that does not make it interchangeable with an already retained reference.

Eight focused cases cover frozen JSON-roundtripped reference capture; independently expected context mismatch; another fully valid runtime record; pin-only reference redirection; exact origin/operational/startup/drain expectations; malformed/missing/extra/accessor-controlled inputs and invalid source pins; immutable captured reference after source mutation; and repeated held-disposition replay with explicit no-authentication/no-consumption boundaries.

The new native suite preserves the eleven v333 PostgreSQL/HTTPS runtime attempts and the v334 export/mutation scenario. A thirteenth scenario creates references for all eleven historical exports under caller-generated fixture contexts. Every reference replays to the complete original assessment. For each record, the suite refuses a different expected context, another valid record, a pin-only redirection to that other record and a changed expected drain disposition. A second valid replay still succeeds, demonstrating that no resource action or context consumption is added.

The fixture stores eleven references and their expected context inputs beside the existing synthetic records for reproducibility. Their co-location does not make those context inputs independently trusted. Seven constructed runtimes still invoke registered release once each: six complete and one throws. Six resource connections are physically disconnected by callbacks and five by the fixture. The shared receipt-query connection remains fixture-owned. One/key/projection state and earlier privacy/ownership/callback assertions remain required.

The preserved run-ci-v335.mjs preserves every earlier phase and requires thirteen native scenarios, eleven complete reference matches and all four refusal counts, writing evidence/CI-RESULT-v335.json. All earlier evidence bounds, source-authentication limits, historical owner tuple requirements, callback trust, timing/private assembly, receipt-domain, local-only and software-key limits persist; real One IdP/login/enrollment, production schema compatibility, public deployment and remote TLS remain unverified.

AI review through three lenses by one assistant: TRIAS prevents a context match or a self-selected reference from granting execution/identity authority; ORACLE distinguishes a valid foreign record from the exact retained caller reference and expected disposition; MENTOR keeps separately retained references, independently expected caller context and repeated read-only verification explicit. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Separately pinned canonical reference envelopes (v336)

The preserved v333 runtime, v334 evidence record/replay and v335 scoped reference are unchanged. The new rio-closure-reference-envelope-v336.mjs provides createRioClosureReferenceEnvelopeV336 and verifyRioClosureReferenceEnvelopeV336. It gives a transferred reference its own exact byte representation and independently supplied expected SHA-256 pin, then reuses full v335/v334 verification. It adds no network, file, timer, signing, random-ID generation, persistence, execution or resource-management behavior.

createRioClosureReferenceEnvelopeV336 requires exact own data properties {recordJson, reference, expectedContextId}. The complete v335 verification must first PASS. The function captures that validated thirteen-field reference in a canonical rio-closure-reference-envelope-v336 with exactly format and reference. Object keys are lexically sorted and only the reference's scalar fields are encoded; no serializer hook is consulted.

A successful export is frozen and contains referenceJson, referenceSha256, contextId and runtimeId with NOT_VERIFIED/HOLD/NONE/productionReady false markers. Invalid input or refused reference verification returns null. Later mutation of input references cannot rewrite the returned text or digest. The version's canonical format has a fixed 8192 UTF-8 byte limit. It is not a claim of implementing an external JSON canonicalization standard.

verifyRioClosureReferenceEnvelopeV336 requires exact own data properties {recordJson, referenceJson, expectedReferenceSha256, expectedContextId}. The expected envelope hash is supplied separately by the caller. The verifier checks the bounded reference text against that hash, requires exact canonical envelope structure and then runs full v335 caller-context/runtime/origin/disposition verification, including v334 record-pin and assessment recomputation. Hash agreement alone cannot approve malformed, elevated, wrong-context or wrong-record references.

A PASS is frozen, marks referencePinMatched true and includes the complete fresh referenceVerification and its evidence/assessment while retaining sourceAuthenticity NOT_VERIFIED, acceptance HOLD, authorization NONE and productionReady false. REFUSED uses bounded CONFIGURATION_INVALID, REFERENCE_PIN_MISMATCH, ENVELOPE_INVALID or REFERENCE_REFUSED issues. Refused inner verification contributes only its bounded referenceIssue and evidenceIssue.

The original v335 contract treats the supplied reference as trusted caller input. This layer makes that trust assumption explicit for reference transfer: retain expectedReferenceSha256 outside an untrusted incoming bundle, and obtain expectedContextId from the caller's active workflow. A coherent replacement record plus matching changed reference can satisfy their own consistency checks, but cannot satisfy the originally retained envelope pin. If the expected envelope pin is also replaced through the caller's trusted route, source provenance is not established by this module.

An included referenceSha256 is a convenient reference, not an independent trust anchor. Fixture pins are locally retained test references, and their co-location with envelopes in a CI artifact does not make them signatures, independent witnesses or approvals. No source authentication, authenticated human action or execution permission is added. Repeated read-only verification remains supported; there is no context consumption, durable replay ledger, uniqueness registry or expiry policy.

The canonical envelope rejects whitespace/order variants, duplicate-key encodings, extra or missing fields, wrong version format and oversized text even when the supplied hash matches the altered text. The fixed reference schema admits only string/boolean scalar values before preserved v335 validation. Selected configuration/reference getters are refused without execution. A correct envelope pin still requires the intended record, independently expected caller context and original reference's scope/disposition/trust markers.

Eight focused cases cover deterministic frozen envelope/replay; changed reference bytes against the original pin; coherent replacement record/reference bundles against the original envelope pin; wrong record/context after a correct envelope pin; noncanonical/duplicate/extra/wrong-format/oversized envelopes; accessor-controlled or mismatched creation inputs; elevated trust/authority markers despite a matching hash; and repeated immutable replay with explicit expected-pin/source-authentication boundaries.

The new native suite preserves the eleven v333 PostgreSQL/HTTPS runtime attempts, v334 record export/mutation scenario and v335 scoped-reference scenario. A fourteenth scenario creates envelopes for all eleven original references and requires the complete replayed assessment to remain equal. For each, it creates a coherent foreign record/reference pair under the same caller context, confirms that pair's internal v335 consistency, then refuses it against the original envelope pin.

For all eleven originals, the suite also refuses a foreign record with the original envelope, an independently wrong caller context, and noncanonical envelope whitespace despite supplying that altered text's matching digest. A second original replay still succeeds. The fixture retains eleven canonical envelopes with their reference hashes for reproducibility; these co-located fixture values are not separately authenticated trust anchors.

Seven constructed runtimes still invoke registered release once each: six complete and one throws. Six resource connections are physically disconnected by callbacks and five by the fixture. The shared receipt-query connection remains fixture-owned. One/key/projection state and all earlier privacy/ownership/callback assertions remain required.

The preserved run-ci-v336.mjs preserves every earlier phase and requires fourteen native scenarios, eleven complete envelope matches and all four refusal counts, writing evidence/CI-RESULT-v336.json. All earlier evidence bounds, source-authentication limits, historical owner tuple requirements, callback trust, timing/private assembly, receipt-domain, local-only and software-key limits persist; real One IdP/login/enrollment, production schema compatibility, public deployment and remote TLS remain unverified.

AI review through three lenses by one assistant: TRIAS prevents a matching envelope digest or coherent substituted bundle from implying authenticated origin or execution permission; ORACLE distinguishes complete replacement consistency from agreement with the caller's originally retained reference pin; MENTOR keeps the separate expected envelope pin, record pin, caller context and read-only replay boundaries explicit. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.


## Bounded ordered closure sets (v337)

The preserved v333 runtime and v334-v336 evidence/reference/envelope verification remain unchanged. The new rio-closure-set-v337.mjs provides createRioClosureSetV337 and verifyRioClosureSetV337. It checks an exact ordered collection of closure records against a separately retained manifest pin and independently expected set ID. It adds no network, file, timer, signing, random-ID generation, persistence, execution or resource-management behavior.

createRioClosureSetV337 requires exact own data properties {setId, entries}. setId is a caller-supplied canonical 32-byte base64url value. entries is a dense own-data array of 1 through 32 exact member inputs, each {recordJson, referenceJson, expectedReferenceSha256, expectedContextId}. The combined record/reference text payload is capped at 1048576 UTF-8 bytes. Missing, sparse, extended or accessor-controlled input cannot silently drop members.

Every member must fully PASS preserved v336/v335/v334 verification before export. A set contains at most one member for each context ID, runtime ID, reference-envelope hash and record hash. Duplicate values are refused rather than silently removed or merged. This version deliberately models one captured closing assessment per runtime within a set; other historical observations of the same runtime require a different set.

A successful export is frozen and contains setId, count, manifestJson and manifestSha256 with NOT_VERIFIED/HOLD/NONE/productionReady false markers. The thin rio-closure-set-manifest-v337 has exactly count, entries, format and setId. Each manifest entry has exactly contextId, recordSha256, referenceSha256 and runtimeId. Object keys are lexically sorted; member array order is preserved and pinned. Record/reference texts remain separate inputs. Canonical manifest text is capped at 16384 UTF-8 bytes. This is the version's own deterministic format, not a claim of implementing an external JSON canonicalization standard.

verifyRioClosureSetV337 requires exact own data properties {entries, manifestJson, expectedManifestSha256, expectedSetId}. The caller supplies the expected manifest hash and set identity independently. Verification requires matching pinned bytes, exact canonical manifest shape, matching set ID/count, full individual member verification, uniqueness and exact ordered membership. Missing/additional members, duplicates, reordered payloads, a replaced manifest or an independently wrong set identity cannot satisfy the original set.

A PASS is returned only after every member and the complete ordered manifest agree. The frozen result includes count, membershipMatched true and a separately frozen members array containing the fresh complete v336 verification reports. A single refused member refuses the whole set; no partially successful members array or accepted subset is returned. This is an all-member data-verification verdict, not a database transaction, resource rollback or execution gate.

REFUSED uses bounded CONFIGURATION_INVALID, MANIFEST_PIN_MISMATCH, MANIFEST_INVALID, SET_MISMATCH, MEMBERSHIP_MISMATCH, MEMBER_REFUSED or DUPLICATE_MEMBER issues. A member error may include its numeric memberIndex and bounded underlying memberIssue, without raw record or provider diagnostics. Missing required input, unknown fields, oversized payload, sparse arrays and selected getters are refused without executing property getters.

A set PASS means pinned membership and individual supplied facts agree. It may legitimately contain HELD, NOT_CONFIRMED or NOT_ASSEMBLED dispositions and does not claim that every runtime closed cleanly. Source authenticity stays NOT_VERIFIED, acceptance HOLD, authorization NONE and productionReady false. Repeated read-only set verification is supported without consuming a set or context.

Retain expectedManifestSha256 outside an untrusted incoming bundle and obtain expectedSetId from the caller's active workflow. An included manifestSha256 is a convenient reference, not an independent trust anchor. A caller may deliberately create a differently ordered set under the same ID and independently choose its new pin; the module has no global uniqueness registry, durable ledger, expiry clock or anti-replay consumption policy. If the trusted expected pin and set identity are coherently replaced, original provenance is not established by this module.

Eight focused cases cover deterministic complete frozen replay; missing/additional/reordered/duplicate members, including duplicate contexts across distinct runtimes and duplicate runtimes across distinct contexts; a later refused member with no partial result; manifest pin and independent set identity; noncanonical/duplicate/extra/inconsistent manifests even with matching altered hashes; accessor/sparse/extra/over-count/oversized input; immutable completed results; and 1-through-32-member bounds with held-disposition/repeated-replay semantics.

The new native suite preserves the eleven v333 PostgreSQL/HTTPS runtime attempts and the v334-v336 record/reference/envelope scenarios. A fifteenth scenario builds one pinned manifest over all eleven original entries, replays the full set and requires every member assessment to equal the historical original. It then refuses a missing member, duplicate member, reordered members, a coherent replacement manifest against the original pin, a mismatched member record, an independently wrong set ID and noncanonical manifest whitespace despite its matching altered digest. Every refused overall result lacks a partial members field. A second original replay still succeeds.

The fixture retains its canonical set manifest, expected set ID, ordered verified runtime IDs and bounded refusal issues for reproducibility. Their co-location with pins in the CI artifact does not make them signatures, independent witnesses, approvals or authenticated human actions. The new module itself performs only bounded data/hash/recomputation work. Seven constructed runtimes still invoke registered release once each: six complete and one throws. Six resource connections are physically disconnected by callbacks and five by the fixture. The shared receipt-query connection remains fixture-owned. One/key/projection state and all earlier privacy/ownership/callback assertions remain required.

test:ci now uses run-ci-v337.mjs, preserves every earlier phase and requires fifteen native scenarios, eleven complete set members, exact ordered manifest entries and all seven negative verdicts, writing evidence/CI-RESULT-v337.json. All earlier evidence bounds, source-authentication limits, historical owner tuple requirements, callback trust, timing/private assembly, receipt-domain, local-only and software-key limits persist; real One IdP/login/enrollment, production schema compatibility, public deployment and remote TLS remain unverified.

AI review through three lenses by one assistant: TRIAS prevents aggregate membership PASS from overriding HELD member facts or granting execution authority; ORACLE binds the exact ordered set and all individual checks to actual captured records without partial success; MENTOR bounds work and makes missing, duplicate, reordered and refused membership explicit. These are not independent approvals. DRAFT; acceptance HOLD; authorization NONE; productionReady false.

## Portable complete closure bundle (v338)

`rio-closure-bundle-v338.mjs` transfers a complete v337 set in one deterministic JSON text. The preserved runtime, records, references, envelopes and ordered-set formats remain unchanged. The new module performs only bounded data capture, SHA-256 and full earlier replay. It adds no I/O, signing, random identity generation, persistence or resource action.

`createRioClosureBundleV338({setId, entries})` accepts the exact v337 inputs, captures own enumerable data properties without selected getters, and requires full set creation to succeed. Every captured entry must contain exactly recordJson, referenceJson, expectedReferenceSha256 and expectedContextId. Dense own-data arrays contain 1–32 entries. Combined record/reference text is capped at 1048576 UTF-8 bytes. Caller-supplied setId remains a canonical 32-byte base64url identity. Failed, duplicate or invalid membership yields null.

The canonical `rio-closure-bundle-v338` text has exactly entries, format and manifestJson in that lexical key order. Each ordered entry contains exactly recordJson and referenceJson, in lexical order, preserving original inner strings byte-for-byte. The existing manifest retains context IDs, runtime IDs and both hash domains. JSON.stringify supplies string escaping; member order is preserved. The complete escaped bundle is separately capped at 2097152 UTF-8 bytes, while the embedded manifest remains capped at 16384. JSON escaping can make otherwise valid inner payload exceed the outer cap; export then returns null.

The frozen export contains format rio-closure-bundle-export-v338, setId, count, bundleJson and bundleSha256, with sourceAuthenticity NOT_VERIFIED, acceptance HOLD, authorization NONE and productionReady false. Expected per-entry pins are not duplicated as separate outer fields; they are reconstructed from the pinned manifest for full v337 replay.

`verifyRioClosureBundleV338({bundleJson, expectedBundleSha256, expectedSetId})` requires exact own data configuration and independently supplied expected values. It checks the outer UTF-8 cap and caller pin before parsing. It then requires exact canonical outer bytes, bounded member data and manifest structure, reconstructs member inputs and invokes the full preserved v337/v336/v335/v334 verification chain. The embedded manifest digest is computed from its included text; trust in that text derives only from the caller-held outer pin. This computed inner digest is not a second independent anchor.

PASS returns a frozen complete setVerification only after every member and expected set identity agree. REFUSED returns no members or setVerification prefix, even if a later member fails after earlier successful checks. Bounded issues are CONFIGURATION_INVALID, BUNDLE_PIN_MISMATCH, BUNDLE_INVALID and SET_REFUSED. The last carries the bounded earlier setIssue, memberIndex and memberIssue. No raw provider diagnostics are returned. Malformed outer text/schema/count may be refused as BUNDLE_INVALID before member replay; it is not interpreted as an accepted smaller set.

Ten focused regressions cover deterministic complete frozen export/replay; original-pin refusal of truncation, mutation and coherent replacement; independent set identity; duplicate/extra/reordered outer fields and malformed entries; noncanonical/inconsistent embedded manifests; missing, duplicate, reordered and later mismatched member bytes with no partial result; UTF-8 and count limits including the 32-member positive boundary and exact 2 MiB parse boundary; selected accessors/symbols/sparse arrays; captured-result immutability; and repeated held-disposition replay.

The new native suite preserves all eleven actual PostgreSQL/HTTPS runtime attempts and the four record/reference/envelope/set cases. Its sixteenth scenario packages all eleven original entries, checks exact historical assessments and requires ten negative inputs to fail: truncation, coherent reversed replacement under the original pin, omitted entry, duplicate entry, reordered entries, changed final record, independently wrong set ID, noncanonical outer whitespace, noncanonical embedded manifest and unexpected root field. Later-member refusal is checked at index 10. Every refused result lacks both members and setVerification. Original replay still passes afterward. This is read-only replay, not one-time consumption.

`npm run test:closure-bundle-native` runs this fixture; `test:ci` now uses run-ci-v338.mjs and adds its phase/evidence without replacing prior runners or suites. The strict runner rechecks all inherited native facts, full bundle replay, exact captured member bytes, ordered runtime IDs, ten bounded refusals and unchanged authority markers. CI-RESULT-v338.json binds the source head and complete source/transcript inventory. Run evidence and source authenticity require separate review; green CI does not authorize runtime execution.

Retain expectedBundleSha256 outside an untrusted incoming bundle and obtain expectedSetId from the caller's active workflow. An included export digest or colocated CI fixture does not establish independent authenticity. If the caller replaces both payload and trusted expected pin coherently, original provenance is not established. No signature, independent witness, signer identity, global uniqueness ledger, expiry or replay-consumption policy is added. Reusing the set ID with another caller-selected pin is possible and is not an authenticated succession event.

Aggregate PASS means exact pinned data agreement. HELD, NOT_CONFIRMED and NOT_ASSEMBLED findings remain present in individual assessments. Source authenticity remains NOT_VERIFIED and real One login/enrollment remains unverified. All previous SQL, native-fault, callback-trust, software-key, session/policy, source-contract, local TLS and private runtime limitations persist.

AI review through three lenses by one assistant, not independent approvals: TRIAS preserves the difference between data agreement and execution authority; ORACLE binds the complete transferred bytes and every historical assessment to the external expected inputs; MENTOR bounds transfer and makes partial-success refusal explicit. DRAFT; acceptance HOLD; authorization NONE. The next valid transition is review of the caller-held bundle pin and its source-authentication evidence; runtime activation remains blocked.

## Detached closure-bundle attestation (v339)

`rio-closure-attestation-v339.mjs` verifies an actual detached Ed25519 signature over a complete v338 bundle's public claims. It adds verification evidence under an explicitly caller-pinned public key. It does not independently authenticate the key's owner or grant authority. The earlier runtime, bundle and all earlier formats remain unchanged. The production module has no signing function, private-key input, random identity generation, I/O, persistence or resource action.

`createRioClosureAttestationStatementV339({bundleSha256, setId, signerSpkiSha256})` accepts exactly those own enumerable data properties: lower-case SHA-256 pins and a canonical 32-byte base64url set identity. It returns a frozen statement export with attestationJson and unchanged NOT_VERIFIED/HOLD/NONE/productionReady false markers. It only constructs claims and does not attest that a bundle or signer exists.

The statement is canonical JSON with exactly bundleSha256, format, setId and signerSpkiSha256 in lexical order. Format is rio-closure-attestation-statement-v339. UTF-8 bytes to sign are the exported RIO_CLOSURE_ATTESTATION_DOMAIN_V339 string, `PALACO_RIO_CLOSURE_BUNDLE_ATTESTATION_V339` followed by one NUL byte, immediately followed by attestationJson. Node Ed25519 signing/verifying uses the null algorithm selector; no prehash or alternative domain is accepted. Statement text is capped at 1024 UTF-8 bytes.

`verifyRioClosureAttestationV339` requires exactly bundleJson, expectedBundleSha256, expectedSetId, attestationJson, signatureBase64url, publicKeySpkiBase64url and expectedSignerSpkiSha256. The expected bundle pin, set identity and signer SPKI pin are caller-selected external inputs. Public key bytes must be canonical unpadded base64url containing exactly 44 bytes of DER Ed25519 SPKI; the SHA-256 must equal the caller pin. Native key parsing must identify Ed25519 and export exactly the same DER. The signature must be canonical unpadded base64url containing exactly 64 bytes. No PEM, private key or alternative key algorithm is accepted.

Verification order is bounded configuration, public key encoding/pin/parse, exact canonical statement, claim-to-expectation binding, real domain-separated Ed25519 verification, then full preserved v338 bundle and member replay. The existing 2 MiB bundle cap remains; encoded public-key and signature text are additionally capped at 172 and 128 characters before decoding. A cryptographically valid signature over invalid member evidence cannot produce overall PASS.

PASS is frozen, includes signatureVerification VALID, signerSpkiSha256, keyTrust CALLER_PINNED_NOT_INDEPENDENTLY_AUTHENTICATED, bundleSha256, setId, count and the complete frozen bundleVerification. Source authenticity remains NOT_VERIFIED, acceptance HOLD, authorization NONE and productionReady false. REFUSED returns no bundleVerification or members prefix and signatureVerification NOT_ESTABLISHED for the complete protocol. Bounded issues are CONFIGURATION_INVALID, PUBLIC_KEY_INVALID, SIGNER_PIN_MISMATCH, STATEMENT_INVALID, STATEMENT_MISMATCH, SIGNATURE_ENCODING_INVALID, SIGNATURE_INVALID and BUNDLE_REFUSED. Earlier bounded bundle/set/member issues and index may be retained, without raw provider errors.

Twelve focused regressions perform genuine signing with ephemeral fixture keys and cover full frozen replay; caller signer-pin binding and coherent key substitution; signature mutation/missing/wrong domain; canonical signature encoding and decoded length; malformed/extended/non-Ed25519 public keys; signed noncanonical/duplicate/extra/reordered/wrong-version statements; validly signed mismatched claims; valid signatures over refused bundles with no partial result; caller-selected alternative bundles; configuration bounds/selected accessors/symbols; immutable/repeated held replay; and the deterministic statement helper.

The new native suite preserves the earlier sixteen cases and adds a seventeenth. It signs the complete original eleven-member bundle with a separate ephemeral Ed25519 fixture key, explicitly distinct from the receipt key. Every full replayed assessment must equal its original captured record. Ten negatives cover wrong expected signer pin, coherent replacement key/signature, corrupted signature, missing domain, signed wrong set identity, signed noncanonical statement, padded signature, changed bundle under the original pin, validly signed coherently repinned final-member corruption at index 10, and malformed DER with its matching altered key pin. Refused results expose no successful bundle prefix. Original replay still passes afterward.

The result retains only public statement, public SPKI, signature, caller fixture pin, verified runtime IDs and bounded refusal issues. Fixture private keys are never serialized to evidence. They are test-generated software keys, not independent witnesses or production identities. Co-locating these public values and their expected pins in CI proves the named cryptographic test, not independently authenticated source provenance.

`npm run test:closure-attestation-native` runs this fixture. The v339 strict runner adds its phase and fully re-verifies signature plus all member data, while retaining every earlier suite and inherited check. CI-RESULT-v339.json binds exact source head, source inventory and transcripts.

Caller-held expectedSignerSpkiSha256 must be authenticated outside the incoming attestation. This module does not supply that authentication, signer enrollment, authorized role, key rotation/revocation policy, expiry, freshness, trusted time, quorum, append-only registry or one-time consumption. A signature remains mathematically valid after an external revocation unless the caller enforces such a policy separately. Replacing the signer pin, bundle pin and matching signed payload coherently can pass and is not authorized succession. It makes no claim about human intent or original production ownership. No inferred permission follows from signature VALID.

All earlier HELD/NOT_CONFIRMED/NOT_ASSEMBLED findings, source-contract, native fault, callback-trust, software-key, local TLS and real One login/enrollment limitations remain. AI review through three lenses by one assistant, not independent approvals: TRIAS prevents a valid fixture signature from becoming authority; ORACLE requires actual Ed25519 verification plus complete pinned data replay; MENTOR keeps public claims bounded and refuses partial results. DRAFT; acceptance HOLD; authorization NONE. The next valid transition is independent review and authentication of the caller-held signer pin and its applicable trust/revocation policy; runtime activation remains blocked.

## Caller-pinned closure signer policy (v340)

`rio-closure-signer-policy-v340.mjs` evaluates an externally pinned signer-policy snapshot before full v339 signature and bundle verification. A mathematically valid signature from a revoked or unlisted signer cannot pass this policy check. The module checks the expected policy identity, caller minimum revision and exact set scope. It adds no signing, private-key input, enrollment, network I/O, clock, persistence, resource action or execution permission. Earlier runtime, evidence, bundle and attestation formats remain unchanged.

`createRioClosureSignerPolicyV340({policyId, revision, setId, signers})` requires exactly those own enumerable data properties. policyId and setId are canonical 32-byte base64url identities; revision is an integer from 1 through Number.MAX_SAFE_INTEGER. signers is a dense own-data array of 1–64 exact {signerSpkiSha256, state} entries. Pins are lower-case SHA-256; state is ACTIVE or REVOKED. Duplicate pins, including conflicting active/revoked entries, are refused. Selected accessors, symbols, sparse/extended arrays and unexpected fields are refused without invoking selected getters.

The creator captures data, sorts unique signer entries lexically by fingerprint and emits canonical rio-closure-signer-policy-v340 JSON. Root fields are exactly format, policyId, revision, setId and signers in lexical order; each entry has signerSpkiSha256 then state. Policy text is capped at 16384 UTF-8 bytes. Export is frozen with policyJson, policySha256, policyId, revision, setId, signerCount and NOT_VERIFIED policy/source authenticity, HOLD/NONE/productionReady false markers. It creates a candidate snapshot, not an authenticated policy decision.

`verifyRioClosureSignerPolicyV340({attestation, policyJson, expectedPolicySha256, expectedPolicyId, minimumPolicyRevision})` requires exactly these own data properties. attestation contains the exact seven v339 input properties. The verifier captures that input, checks the external policy pin before parsing, exact canonical bytes/schema/uniqueness, independent expected policy ID, revision at or above the caller floor and scope equal to the attestation's independently expected set ID. The expected signer SPKI pin must be listed as ACTIVE. Only then does the full preserved v339/v338/v337/v336/v335/v334 verification chain execute.

A successful result is frozen with policyDecision ALLOWED_BY_CALLER_SNAPSHOT, policyId, policyRevision, policySha256, setId, signerState ACTIVE, signerSpkiSha256, signatureVerification VALID, count and the complete attestationVerification. Policy and source authenticity remain NOT_VERIFIED, acceptance HOLD, authorization NONE and productionReady false. This checks supplied policy consistency and cryptographic/data validity; it does not establish who issued or approved the policy.

Refusal returns no attestationVerification or members prefix and signatureVerification NOT_ESTABLISHED for the complete refused protocol. Bounded issues are CONFIGURATION_INVALID, POLICY_PIN_MISMATCH, POLICY_INVALID, POLICY_ID_MISMATCH, POLICY_ROLLBACK, POLICY_SCOPE_MISMATCH, SIGNER_NOT_LISTED, SIGNER_REVOKED and ATTESTATION_REFUSED. Earlier bounded attestation/bundle/set/member issues and a numeric index may be retained, without raw provider errors. A later member failure still refuses the whole result after policy admission and valid signature verification.

Twelve focused regressions cover active full frozen replay; revoked yet mathematically valid signatures; absent signers; original policy pin, independent ID and minimum revision; exact set scope; noncanonical/duplicate/extra/wrong-version/unordered/malformed policy text; conflicting duplicate signer states; 1–64 entry bounds, safe integers and UTF-8 caps; selected getters/symbols/sparse arrays; bad signatures and validly signed later-member failure without partial success; captured immutability and repeated held replay; and the explicit limit that a caller-selected newer active snapshot is not permanent revocation history.

The new native suite preserves all seventeen earlier cases and adds an eighteenth. Its original eleven-member signed bundle passes an exact two-active-signer policy. One signer belongs to the existing public attestation; a separate ephemeral negative fixture key is also explicitly listed so a genuinely signed, coherently repinned corrupt final member can pass the signer check and still be refused by complete data replay at index 10. Only public evidence is retained; no private fixture key is serialized.

Ten native negatives cover altered policy under the original pin, matching pinned revocation, absent signer, older revision than the caller floor, wrong expected policy ID, wrong set scope, noncanonical whitespace, conflicting duplicate signer pin, invalid signature and validly signed final-member corruption. Every refusal lacks a successful attestation prefix. Original replay still passes afterward. This is read-only evaluation, not one-time consumption or a state transition.

`npm run test:closure-signer-policy-native` runs this fixture. The v340 strict runner adds its phase and complete policy/signature/member replay while retaining every previous runner, suite and inherited check. CI-RESULT-v340.json binds the exact source head, source inventory and transcripts.

Authenticate expectedPolicySha256, expectedPolicyId, minimumPolicyRevision and the v339 expected inputs outside incoming evidence. This module does not authenticate these external inputs, policy ownership, signer identity, authorized roles, trusted time or human approval. A colocated CI policy and expected pin are test fixtures, not independent trust anchors. The caller must durably retain and advance the minimum revision; this stateless module does not remember a higher revision from a previous call and proves no global anti-rollback history.

REVOKED applies to the selected pinned snapshot. No irreversible revocation ledger, signed policy succession or key rotation history is implemented. A caller that independently chooses a new pin for a higher-revision ACTIVE snapshot can accept that snapshot; the module cannot establish whether such reactivation was authorized. Keeping the original expected pin refuses that coherent replacement. The focused regression makes this limit explicit. Policy revision is not a timestamp or freshness proof. Neither elapsed time nor repeated verification changes authority.

All earlier HELD/NOT_CONFIRMED/NOT_ASSEMBLED findings, source-contract, native fault, callback-trust, software-key, local TLS and real One login/enrollment limits persist. AI review through three lenses by one assistant, not independent approvals: TRIAS prevents a caller snapshot or valid signature from granting execution authority; ORACLE binds exact policy bytes, identity, minimum revision and scope to complete cryptographic/data replay; MENTOR makes revocation/absence explicit and refuses partial results. DRAFT; acceptance HOLD; authorization NONE. The next valid transition is independent authentication/review of the selected policy inputs and durable minimum-revision/revocation history; runtime activation remains blocked.
