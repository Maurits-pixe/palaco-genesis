# PALACO-CJSON-v0 — deterministic contract digests (Draft / HOLD)

This is a **project-local canonical encoding**, not RFC 8785 / JCS, not a
digital signature, and not a trusted provenance or authorization system.

Use `tools/contract_digest.py` to calculate a **review-only SHA-256 integrity
digest** of design-time JSON contracts. Input from files is validated by the
bounded strict JSON reader before encoding.

## Encoding profile

- JSON objects are ordered lexicographically by Python Unicode string keys.
- Output uses UTF-8, no insignificant whitespace, and unescaped valid Unicode.
- The strict Python reader's pre-parse structural guard now checks matching
  array/object delimiters and unterminated strings, ignoring delimiters inside
  quoted JSON strings. The standard JSON decoder still performs full grammar
  validation; the structural guard is not an independent JSON parser.
- In-memory canonicalization accepts only ordinary JSON-compatible container
  shapes. Python requires exact built-in `dict` and `list` types (and exact
  `str` keys/values), while Node.js accepts plain objects with
  `Object.prototype` and arrays with the standard `Array.prototype`.
  Custom JavaScript Array subclasses and altered array prototypes fail closed.
  **All JavaScript Proxy instances are rejected**, including nested proxies,
  array proxies and revoked proxies, using Node's `util.types.isProxy`
  before any value prototype, key or property descriptor inspection.
  Regression tests assert that hostile `get`, `getPrototypeOf`, `ownKeys`
  and `getOwnPropertyDescriptor` traps are never invoked.
  Ordinary accepted arrays still snapshot `length` through their own data
  descriptor rather than an ordinary property read. This is a restricted
  in-memory verification profile, not a sandbox for arbitrary JavaScript
  execution or protection against changes before verifier initialization.
- Both Python and Node.js canonicalizers enforce at most **64 levels** of
  array/object nesting, including for in-memory objects; a 65th level fails.
- Non-NFC Unicode strings are **rejected**, not silently normalized.
- For Node's in-memory strings and object keys, the raw UTF-8 input is
  checked against the 1 MiB budget **before** NFC normalization or JSON
  quoting. Encoded JSON bytes (including escape expansion, delimiters and
  member separators) remain separately budgeted. Oversized malformed Unicode
  must fail with a byte-budget error, while smaller malformed Unicode is still
  rejected by the NFC/surrogate checks. This early bound reduces unnecessary
  work; it does not imply constant-time processing or a sandbox.

- Node captures the permitted plain-object and ordinary-array prototype
  identities and the `WeakSet` constructor at initialization, rather than
  resolving mutable global `Object`, `Array` and `WeakSet` names during
  encoding. The regression test replaces these global constructors after
  initialization and verifies unchanged canonical bytes, cycle rejection
  and non-JSON value denial. This does not protect against modification
  of the underlying prototype objects themselves or a compromised startup.
- Node object-key validation, descriptor snapshot collection, sorting and
  output traversal now use index-based array access (including internal
  key/value tuple fields), rather than invoking mutable
  `Array.prototype[Symbol.iterator]`. Regression tests replace the iterator
  with a silent empty generator, confirming that JSON members cannot
  disappear, invalid values remain rejected, and canonical bytes/digests
  are unchanged. This covers post-initialization iterator replacement,
  not mutation of the actual JavaScript runtime before startup.
- Node internally builds descriptor/key snapshots by defining **own dense
  indexed properties** with a captured `Object.defineProperty`, rather than
  calling `Array.prototype.push`. A previously captured `push` can still
  invoke an inherited numeric setter installed later on `Array.prototype`
  when the next index does not yet exist. A regression adds a throwing
  setter for index `0` and confirms that no setter executes, exact
  canonical bytes and SHA-256 remain stable, and inherited state is
  restored after testing. As with other protections, this applies only to
  mutations after verifier initialization.
- The Node verifier captures `WeakSet.prototype.has`, `add` and
  `delete` at startup for its ancestor-cycle guard. A late override of
  publicly mutable WeakSet methods cannot disable cycle detection or
  change an acyclic digest. Regression tests replace all three methods
  with throwing functions and assert both array/object cycles still fail.
  This does not protect against a compromised runtime before startup.
- The independent Node verifier also pins `Buffer.prototype.writeBigUInt64BE`,
  the `BigInt` converter, and the `update`/`digest` instance methods of
  Node's SHA-256 Hash implementation. Digest framing therefore uses captured
  64-bit length encoding and hash methods even if their public properties
  are replaced *after* initialization. A regression verifies the digest
  remains byte-for-byte unchanged when these methods are temporarily replaced
  with throwing implementations. This is not cryptographic authentication,
  a protected runtime, or resistance to tampering before initialization.
- The Node verifier also pins `Buffer.byteLength`, `Buffer.from` and
  `Buffer.alloc` at initialization for canonical UTF-8 byte metering, output
  construction and digest-length framing. Regression checks replace the
  public Buffer methods after initialization and confirm that both exact
  canonical bytes and digest results remain unchanged; the existing 1 MiB
  byte budget must still reject oversized output. This protects against
  *later* method replacement, not a compromised Node runtime at startup.
- The independent Node verifier pins string normalization, surrogate and
  Unicode code-point helpers at initialization. Scalar-key ordering is
  performed without `Array.from`; later monkeypatches of mutable
  `String.prototype` helpers do not alter these canonicalization rules.
  This does not protect against tampering *before* verifier initialization.

- The bounded Python contract reader also rejects **nonzero decimal values
  that underflow to floating-point zero** (for example `1e-999`).
  Genuine zeros such as `0e-999` and signed zero are still accepted.
  Nonzero finite values that round to other nonzero floats are not thereby
  guaranteed exact; this guard only prevents complete underflow to zero.
- The bounded strict reader accepts UTF-8 without a byte-order mark and
  explicitly refuses UTF-8, UTF-16 and UTF-32 BOM prefixes. Invalid
  UTF-8 byte sequences (including overlong encodings) fail UTF-8 decoding;
  unmarked UTF-16 input fails JSON grammar validation. These are
  design-time input rules, not a claim that all JSON decoders enforce them.
- The bounded Python JSON reader enforces a **1,024-character numeric-token
  ceiling** before integer or floating-point conversion, separately from
  the 1 MiB document limit. A finite decimal token at the boundary is
  accepted, while longer numeric tokens fail closed. This is an input
  resource guard, not a claim of exact binary floating-point precision.
- The bounded Python contract reader now rejects integer literals outside
  **±(2^53−1)** during JSON decoding, using a lexically bounded check
  before constructing large Python integers. Safe boundary values and
  `-0` remain valid. This aligns design-time admission with the existing
  restricted CJSON digest profile; it does not assert that Node.js's
  general-purpose JSON parser is a strict untrusted-input reader.
- The bounded Python contract reader rejects decimal exponent overflows
  (e.g. `1e400`) that would decode as Infinity. Finite JSON floats are
  still accepted by the design-time reader when allowed by the contract
  schema, but PALACO-CJSON-v0 canonicalization explicitly **rejects floats**.
- The bounded Python contract loader also refuses non-NFC decoded keys and values
  **before** structural contract validation. Escaped aliases of the same key
  are rejected as duplicates after JSON decoding; accepted NFC data is not
  silently rewritten. This applies to design-time contracts, not live traffic.
- Floating-point values, nonstring dictionary keys, and lone Unicode surrogates
  are rejected. Booleans, null, arrays and objects are supported. Integers are
  permitted only in the inclusive safe range **-9007199254740991 through
  9007199254740991** (±(2^53−1)); values outside this range are rejected.
- Both reference canonicalizers now enforce an **in-memory expansion budget**:
  at most **100,000 visited JSON values** (including object keys), and at most
  **1 MiB of canonical UTF-8 output**. Shared acyclic subtrees remain valid,
  but their repeated occurrences count independently against the budget.
  This prevents compact shared-object DAGs from expanding exponentially into
  very large digest inputs. Both implementations count each object key **and**
  its corresponding value as separate visits, and preflight direct collection
  fanout before allocating large traversal snapshots. The byte budget applies to the encoded output,
  including escaped JSON characters; it is separate from the strict file
  reader's 1 MiB *input* bound. These are review-only resource limits and do
  not grant authorization or assert complete adversarial resource isolation.
- The digest is SHA-256 over `b"PALACO-CJSON-v0\\x00"`, an eight-byte
  big-endian payload length, and the encoded payload.

These rules are suitable for a local reference implementation only. Cross-language
interoperability requires separately specified test vectors and review of integer
ranges, Unicode ordering, and encoding behavior. The digest does not prove a
signer's identity or permission, protect against storage rollback, or authorize
execution. No existing canonical envelope format is replaced.

## Pinned reference vectors

`verification/contract-digest-v0-vectors.json` is a versioned corpus of nine
review-only reference cases. Each case pins an input value, canonical UTF-8
bytes as hexadecimal, and the expected domain-separated SHA-256 digest.
The fixture includes empty objects, nested key sorting, NFC Unicode,
integers within the exact interoperable range ±(2^53−1), arrays containing
a HOLD state, escaped control characters, line separators (U+2028/U+2029),
astral-plane/BMP Unicode key ordering, and numeric-looking object keys. `tests/test_contract_digest_vectors.py` checks all three outputs.

The four new vectors were checked using separately executed Python and Node.js
serialization and SHA-256 computations before being committed. They help catch
mismatches in string escaping and Unicode ordering, but do not constitute a
complete cross-language proof.

The corpus is an independent comparison target, **not proof** of implementation
correctness or interoperability in languages other than Python. Implementations
must explicitly agree on UTF-8, Unicode key ordering, integer ranges, string
normalization policy, and rejection rules. The Python encoder now rejects integers beyond ±(2^53−1), but consumers must
still independently verify parser behavior, including duplicate members,
Unicode handling, safe integer parsing and floating-point rejection.

The hash input is the literal UTF-8 domain label `PALACO-CJSON-v0` followed
by a single zero byte, then the canonical byte length as eight unsigned
big-endian bytes, then the canonical bytes.

Both independent verifiers now pin **negative SHA-256 framing tests**:
omitting the domain's trailing NUL, substituting another domain, changing
the eight-byte length, encoding that length little-endian, or changing a
same-size JSON payload must produce a different digest. A multibyte Unicode
fixture additionally verifies that the framing length counts **UTF-8 bytes**,
not Unicode characters. These deterministic regression checks protect the
project-local wire-format convention; they do not authenticate the origin
of a payload or establish collision resistance by testing.

## Independent implementation check

`tools/verify_contract_vectors.mjs` is a standalone Node.js verifier that
does not import or execute the Python canonicalization module. It independently
serializes supported JSON values, orders object keys by Unicode code points,
verifies NFC and lone surrogate handling, enforces the safe integer range,
and computes the domain-separated SHA-256 digest.

The CI contract workflow runs this verifier with Node.js 22 and compares
its output against the nine pinned byte-and-digest vectors. A passing check
establishes agreement **for this finite corpus only**; it does not establish
full cross-language compatibility, cryptographic authenticity, or permission.
The Node path reads the version-controlled fixture with JSON.parse; it does
not claim to validate adversarial JSON files for duplicate object keys.

The inherited-array-setter regression also covers numeric indexes `1` and `2` with three-element arrays and three-member objects, verifies unchanged canonical UTF-8 bytes and SHA-256 framing, and requires invalid third-member data to fail closed. Modified prototype descriptors are restored in `finally`. These checks apply only to mutations introduced after intrinsic capture, not hostile initialization environments.

The follow-up regression additionally installs numeric getter/setter accessors on `Object.prototype` (which ordinary arrays inherit through `Array.prototype`). It verifies that internal snapshots do not invoke either accessor, canonical bytes and digests remain stable, and sparse input arrays continue to fail closed. Prototype modifications are reverted in `finally`; this is not protection against tampering before verifier initialization.

The Node verifier now captures `Reflect.apply` at initialization and uses it to call pinned string, array-sort, weak-set, buffer and hash methods. An additional regression replaces `Function.prototype.call` after initialization and checks canonical bytes, SHA-256 digest and fail-closed rejection of invalid input. This limits late prototype-mutation exposure in the review-only verifier; it does not protect an environment compromised before initialization.

The follow-on regression mutates both `Reflect.apply` and `Function.prototype.apply` after intrinsic capture, then verifies that neither hostile replacement is invoked by canonicalization. The expected canonical bytes, digest equality, unsupported-value rejection, and descriptor restoration are checked independently after the prototype changes are reverted. This checks late mutation only; it is not a sandbox or an attestation of the initialization environment.

The next negative regression replaces `Object.defineProperty`, `Object.getOwnPropertyDescriptor` and `Reflect.ownKeys` *after* the Node verifier captures the corresponding intrinsic references. The regression requires that no hostile override is called, valid canonical JSON bytes and the domain-framed SHA-256 digest remain stable, and invalid object values and sparse arrays still fail closed. The original property descriptors are restored in `finally` before test assertions. This is post-initialization tampering resistance for review-only verification, **not** a sandbox or proof about a compromised initialization environment.

The follow-on **shape-guard mutation** regression replaces `Object.getPrototypeOf`, `Object.hasOwn`, `Array.isArray` and `Number.isSafeInteger` after the verifier has captured their original function references. It verifies canonical JSON byte equality, stable domain-framed SHA-256 digests, rejection of unsupported object members and sparse arrays, and zero calls to the hostile replacement functions. Property descriptors are restored in `finally`. This evaluates only post-initialization tampering in a review-only verifier and does not attest or sandbox hostile initialization.

The v203 regression installs throwing replacements for `String.prototype.normalize`, `String.prototype.charCodeAt`, and `String.prototype.codePointAt` after the verifier has captured their original methods. Canonicalization must retain Unicode scalar key ordering, exact canonical bytes and digest equality; non-NFC strings and lone surrogates must still fail closed. The test restores all original method descriptors before assertions. The claim is limited to post-initialization mutations of a review-only verifier, not compromise before intrinsic capture.

The v204 regression replaces the public `node:util.types.isProxy` export after the Node verifier captures the original classifier. Both a nested hostile Proxy (with throwing inspection traps) and a revoked Proxy must still be rejected before any traps are called, while ordinary canonical JSON bytes and the domain-framed SHA-256 digest remain stable. The original property descriptor is restored in `finally`. This demonstrates post-initialization classifier-reference integrity only, not process isolation or resistance to compromise before initialization.

The v206 regression replaces the public `Buffer.from`, `Buffer.byteLength`, `Buffer.alloc`, and `Buffer.prototype.writeBigUInt64BE` methods after intrinsic capture. It compares exact canonical UTF-8 bytes and domain-framed SHA-256 digests with pre-mutation references, requires rejection of unsafe integers, verifies none of the hostile methods were invoked, and restores original property descriptors in `finally`. This establishes only post-initialization method-reference resilience for the review-only verifier; it does not isolate a compromised Node process or establish trust in intrinsics modified before initialization.

The v207 negative regression replaces `update` and `digest` on the Node `Hash` instance prototype after the verifier has captured both original method references. It verifies that neither hostile replacement is executed and that canonical UTF-8 bytes, domain-framed SHA-256 digest and fail-closed rejection of non-integer data remain unchanged. The original method descriptors are restored in `finally`. This tests post-initialization method substitution only; it does not authenticate the SHA-256 implementation or isolate a compromised Node process.

The v208 negative regression replaces `WeakSet.prototype.has`, `add` and `delete` after the verifier has captured their original methods. It verifies that the hostile replacements are never called, shared acyclic references retain identical canonical bytes and SHA-256 digests, and cycles and unsupported JSON members are still rejected. Original property descriptors are restored in `finally` before assertions. The test only covers post-initialization prototype mutations in a review-only verifier and does not provide complete isolation against compromised JavaScript runtimes.

The v209 regression replaces public `JSON.stringify` and `Math.max` after the Node verifier captures the original serialization and byte-budget helper references. It verifies that neither hostile replacement runs, canonical JSON escaping and ordering retain exact bytes and SHA-256 digests, and unsupported JSON members and non-NFC Unicode still fail closed. Both property descriptors are restored in `finally` before assertions. The test addresses post-initialization mutable globals only; it is not a sandbox or proof about a compromised initialization environment.

The v210 regression replaces the global `String` and `BigInt` converters after the Node verifier captures their original references. It checks canonical integer and indexed-array UTF-8 bytes, stable domain-framed SHA-256 digests (including the eight-byte big-endian length), rejection of integers outside the safe interoperable range, and zero calls to the hostile converters. Original global property descriptors are restored in `finally` before assertions. The test only addresses post-initialization mutations of a review-only verifier and does not establish process isolation or trust in pre-initialization globals.

The v211 regression replaces the global `WeakSet` constructor after the Node verifier captures the original constructor. It requires zero calls to the replacement, unchanged canonical UTF-8 bytes and SHA-256 digests for repeated shared (acyclic) data, and fail-closed rejection of cyclic references and unsupported JSON members. The global property descriptor is restored in `finally` before assertions. The test addresses post-initialization replacement of the constructor binding, not a compromised initialization environment or complete process isolation.

The v212 regression installs throwing inherited `toJSON` getters on `Object.prototype` and `Array.prototype` after verifier initialization. Descriptor-based canonicalization must avoid both getters, preserve exact canonical bytes and the SHA-256 digest, reject an own executable `toJSON` member as unsupported JSON data, and reject an own `toJSON` accessor without executing it. Original prototype descriptors are restored in `finally`. This demonstrates post-initialization resilience of the review-only verifier, not isolation from hostile code running in the same process.

The v213 regression installs throwing inherited `Symbol.toPrimitive` getters on `Object.prototype` and `Array.prototype` after verifier initialization. Canonicalization must neither invoke them nor change canonical bytes or the domain-framed SHA-256 digest. An own executable `Symbol.toPrimitive` member must fail closed as a symbol-named key rather than disappear from the digest. The test restores original prototype descriptors in `finally` before assertions. The scope remains a review-only verifier, not a sandbox or proof about hostile code executing before initialization.

The v214 regression installs throwing inherited `toString` and `valueOf` getters on `Object.prototype` and `Array.prototype` after verifier initialization. Descriptor-based canonicalization must not invoke them, must preserve exact JSON bytes and the SHA-256 digest, must reject an own executable `valueOf` as non-JSON data and must reject an own `toString` accessor without calling it. All prototype descriptors are restored in `finally` before assertions. The test only covers this review-only verifier and does not create process isolation against other JavaScript executing in the same realm.

The v215 regression installs throwing inherited `Symbol.toStringTag` getters on `Object.prototype` and `Array.prototype` after verifier initialization. Descriptor-based canonicalization must not invoke either getter, must preserve canonical UTF-8 bytes and the domain-framed SHA-256 digest, and must continue rejecting cyclic references. A non-enumerable *own* `Symbol.toStringTag` member must be rejected as a symbol-named key rather than silently removed from the digest. The test restores original prototype descriptors in `finally` before assertions. The scope is post-initialization resilience of the review-only verifier, not process isolation.

The v216 verifier change captures `Buffer.prototype.toString` at initialization and uses the pinned method via captured `Reflect.apply` when comparing canonical vector bytes and domain bytes in hexadecimal. The regression replaces the mutable prototype method after initialization; it requires unchanged canonical hex, SHA-256 digest and fail-closed rejection of invalid input, with zero calls to the replacement. Its original descriptor is restored in `finally`. This hardens read-only vector comparison against post-initialization tampering only; it is not complete Node-process isolation.

The v217 regression closes five remaining direct `Buffer.prototype.toString('utf8')` calls in canonical-vector assertions by invoking the initialization-pinned `Buffer.prototype.toString` reference via the captured `Reflect.apply`. It installs a silent forged-text replacement after initialization and checks that no forged method runs, UTF-8 bytes decode to the same exact text, and domain-framed SHA-256 remains unchanged. The original property descriptor is restored in `finally`. This test covers post-initialization tampering with review-only vector comparison; it does not certify the initialization environment or isolate untrusted JavaScript.

The v218 regression silently replaces `Array.prototype.sort` with a no-op after verifier initialization. It checks that the original captured sort still orders JSON object keys by Unicode scalar value, including BMP and astral keys, without invoking the replacement; canonical UTF-8 bytes and domain-framed SHA-256 digests must match pre-mutation references. Non-enumerable hidden members must still fail closed. The original property descriptor is restored in `finally`. This test covers post-initialization tampering in a review-only verifier, not full Node-process isolation.

The v219 regression installs throwing inherited getters for `constructor`, `__proto__`, and `prototype` on `Object.prototype` after verifier initialization. It checks that an object with those names as *own* JSON data fields retains its exact canonical UTF-8 bytes and domain-framed SHA-256 digest; no hostile getter may execute, unsupported JSON data must still fail closed, and no global prototype pollution may occur. All original property descriptors are restored in `finally` before assertions. The test addresses post-initialization prototype changes in a review-only verifier, not full Node process isolation.

The v220 regression silently overrides the public `Reflect.ownKeys`, `Object.getOwnPropertyDescriptor` and `Object.hasOwn` functions after the Node verifier captures their original references. It verifies zero invocations of the forgeries, exact canonical bytes and domain-framed SHA-256 digests for nested JSON, and fail-closed rejection of hidden properties, symbol-named properties, and sparse arrays. Original global method descriptors are restored in `finally` before assertions. This protects the review-only verifier against post-initialization introspection spoofing; it does not isolate a compromised Node process or establish trust in pre-initialization globals.

The v221 regression silently overrides `Array.isArray`, `Object.getPrototypeOf`, and `Number.isSafeInteger` after the verifier captured the original references. It verifies zero invocations of the forgeries, exact canonical bytes and domain-framed SHA-256 digests for mixed array/object and safe-boundary integer data, and fail-closed rejection of unsafe integers and non-index array members. All original property descriptors are restored in `finally` before assertions. The test only addresses post-initialization spoofing in a review-only verifier, not full Node process isolation or trust in pre-initialization globals.

The v222 regression silently replaces `String.prototype.normalize`, `charCodeAt`, and `codePointAt` with plausible but incorrect responses after verifier initialization. It checks that none of the replacements run, that Unicode canonical bytes and domain-framed SHA-256 digests retain the exact pre-mutation values, and that decomposed NFC text and unpaired high/low surrogates continue to fail closed. Original descriptors are restored in `finally` before assertions. The test only covers post-initialization spoofing in the review-only Node verifier; it does not isolate a compromised runtime.

The v223 regression silently replaces public `Array.prototype.entries`, `keys`, and `values` after Node verifier initialization. Descriptor-based traversal must neither call the replacements nor omit indexed or nested JSON members: pre-mutation canonical UTF-8 bytes and domain-framed SHA-256 digests must match exactly. Sparse arrays and non-index array properties must continue to fail closed. All original method descriptors are restored in `finally` before assertions. The test only covers post-initialization spoofing in the review-only verifier, not complete Node process isolation.

The v224 regression replaces public `Object.defineProperty` with a silent no-op and `Array.prototype.push` with a silent length-only return after verifier initialization. Because internal canonical snapshots must be populated through the initialization-pinned `Object.defineProperty`, the replacements must never run and no JSON field or array entry may be dropped. Exact canonical UTF-8 bytes and domain-framed SHA-256 digests are compared with pre-mutation references, while sparse arrays and symbol-named members must still fail closed. Both original descriptors are restored in `finally` before assertions. The test only addresses post-initialization tampering in the review-only verifier and does not provide complete Node process isolation.

The v225 regression replaces the global `Proxy` constructor after constructing a live hostile Proxy and a revoked Proxy. The independent Node verifier must still use its initialization-pinned native `node:util.types.isProxy` classifier, reject both Proxies before invoking JavaScript inspection traps, preserve canonical UTF-8 bytes and domain-framed SHA-256 digests for ordinary data, and never invoke the forged constructor. It restores the original global descriptor in `finally`. This tests post-initialization constructor substitution in a review-only verifier, not complete Node process isolation or pre-initialization integrity.

The v226 regression silently overrides `WeakSet.prototype.has`, `add`, and `delete` after the verifier has captured their original methods. It verifies zero invocations of the forgeries, exact canonical bytes and domain-framed SHA-256 digests for repeated shared (acyclic) data, and fail-closed rejection of both direct and indirect cyclic references. The original property descriptors are restored in `finally` before assertions. The test addresses post-initialization spoofing in the review-only Node verifier; it does not isolate a compromised runtime or establish trust in intrinsics changed before initialization.

The v227 regression silently replaces the Node `Hash` prototype's `update` and `digest` methods after the verifier has captured their original references. It simulates an `update` that drops the input bytes and a `digest` that returns a plausible all-zero 64-character hexadecimal string. The verifier must never invoke either forged method; canonical UTF-8 bytes and the domain-framed SHA-256 digest must remain identical to pre-mutation values, and unsafe integers must still fail closed. Both original descriptors are restored in `finally` before assertions. The test only addresses post-initialization method spoofing in this review-only verifier, not full Node process isolation or cryptographic assurance against compromised initialization.

The v228 regression replaces the global `Buffer` constructor after the Node verifier has captured its required native Buffer methods. It verifies that no forged constructor invocation occurs, canonical UTF-8 bytes and length-framed domain-separated SHA-256 digests match pre-mutation references, and unsafe integers and unpaired surrogates still fail closed. The original global property descriptor is restored in `finally` before assertions. The test addresses post-initialization global substitution in the review-only verifier, not full Node process isolation, pre-initialization trust, or a runtime authority decision.

The v229 regression silently replaces the public `Buffer.from`, `Buffer.byteLength`, `Buffer.alloc`, and `Buffer.prototype.writeBigUInt64BE` functions after initialization with implementations returning plausible but incorrect byte data, lengths, or offsets. It verifies zero invocations of the forgeries, exact canonical UTF-8 bytes and eight-byte big-endian domain-framed SHA-256 digests, and fail-closed rejection of unsafe integers and non-NFC Unicode. All original property descriptors are restored in `finally` before assertions. The test only addresses post-initialization spoofing in this review-only Node verifier; it does not isolate a compromised runtime or establish pre-initialization trust.

The v230 regression silently replaces the global `String` and `BigInt` conversion functions after initialization with implementations returning plausible but incorrect index text or length integers. It verifies zero invocations of the forgeries, exact canonical JSON bytes for indexed and nested arrays, identical eight-byte big-endian domain-framed SHA-256 digests, and fail-closed rejection of sparse arrays and unsafe integers. Both global property descriptors are restored in `finally` before assertions. The test only addresses post-initialization spoofing in the review-only Node verifier; it does not isolate a compromised runtime or establish pre-initialization trust.

The v231 regression silently replaces public `JSON.stringify` with an incorrect quoted JSON value and `Math.max` with a zero-returning budget helper after the verifier has captured their original methods. It verifies zero invocations of the forgeries, exact canonical bytes for quoted and nested Unicode data, identical domain-framed SHA-256 digests, and fail-closed rejection of unsupported and hidden JSON members. Both original property descriptors are restored in `finally` before assertions. The test only covers post-initialization method substitution in the review-only verifier, not isolation against compromised JavaScript runtime initialization or an authorization decision.

The v232 regression silently replaces the global `WeakSet` constructor after the verifier has captured the native constructor. The replacement returns an apparently usable tracker whose `has`, `add`, and `delete` methods silently disable reference tracking. The verifier must never invoke that constructor, must preserve the exact canonical UTF-8 bytes and domain-framed SHA-256 digest of shared but acyclic JSON data, and must reject both direct and indirect cyclic references. The original global descriptor is restored in `finally` before assertions. The test only covers post-initialization spoofing in this review-only Node verifier; it does not isolate a compromised runtime or establish pre-initialization trust.

The v233 regression silently replaces the global `Object`, `Array`, and `Number` constructors after initialization with implementations returning plausible but incorrect values. The Node review verifier must not invoke any forged constructor; its descriptor-based canonical UTF-8 bytes and length-framed SHA-256 digest for nested array/object data must match pre-mutation references. Unsafe integers, sparse arrays, and objects with custom prototypes must remain denied. Original global property descriptors are restored in `finally` before assertions. The test addresses post-initialization global substitution only; it does not isolate a compromised Node process or establish trust in pre-initialization intrinsics.

The v234 regression tests the exact 1 MiB (`1048576`-byte) canonical UTF-8 output boundary using ASCII text, four-byte astral Unicode scalars, and JSON newline escaping. For each category, the test verifies the accepted near-limit or exact-limit representation and fail-closed rejection on adding one more scalar or escape. Byte counts include JSON quotation marks and escaping rather than JavaScript UTF-16 code units; the astral test uses an integral scalar count. These are bounded review-verifier interoperability checks, not authorization or runtime isolation controls.

The v235 regression checks the exact 1 MiB (`1048576`-byte) canonical UTF-8 output boundary for **object keys**, extending v234's string-value checks. A one-member object with value `0` has six emitted framing bytes (braces, key quotation marks, colon, and the digit). ASCII keys and escaped-newline keys are accepted at the exact limit and rejected after one additional character; astral Unicode keys use integral four-byte UTF-8 scalar counts, with an additional scalar exceeding the limit. The budget is applied to the complete emitted object, not raw source key length or UTF-16 code units. This is a bounded interoperability test for the review-only verifier, not a runtime authority decision.

The v236 regression verifies the exact **100,000-node** PALACO-CJSON-v0 traversal budget independently of the 1 MiB emitted-byte budget. A dense array containing 99,999 zero-valued elements plus its root array counts as exactly 100,000 nodes, is accepted, and has exactly 199,999 canonical UTF-8 bytes. Adding one element yields 100,001 nodes and must fail closed with the node-budget error during array preflight. The accepted bytes are checked for matching opening and closing brackets. These are bounded interoperability checks of the review-only verifier, not an authorization or deployment decision.

The v237 regression exercises the shared 100,000-node budget across nested JSON containers, extending v236's flat-array boundary. An object with an `items` key and an array of 99,997 zeros contains exactly 100,000 nodes (object root + member name + child array + elements) and must serialize successfully below the independent 1 MiB byte cap. An additional zero must trigger the node-budget failure during preflight. The emitted UTF-8 byte count includes the object key framing, array punctuation and the final object brace, and the accepted payload's outer braces are checked. These are review-only interoperability tests, not runtime authority decisions.

The v238 regression checks **sibling-branch node accounting** in PALACO-CJSON-v0. A root object, two property names (`a`, `z`), and two nested arrays consume five nodes before their combined elements. An `a` array with 99,995 zero-valued elements and an empty `z` array therefore totals exactly 100,000 nodes, and must be accepted. Adding one element to `a` exceeds the shared node budget and must fail closed even though the second array is empty. The accepted canonical byte count includes both array brackets and the full object framing. This is a review-only interoperability boundary test, not an authorization decision.

The v239 regression strengthens v238's sibling-array node-budget coverage by distributing the accepted 99,995 elements across **two nonempty branches** (`a`: 49,998 zeros; `z`: 49,997 zeros). The root object, two property names, and two arrays contribute five additional nodes, totaling the 100,000-node maximum. Adding one element only to the second branch must fail during its preflight because the first branch has already consumed its share of the traversal budget; neither array independently reaches the limit. The test checks the complete canonical UTF-8 byte count and canonical `a`-before-`z` order. This remains a review-only interoperability regression under GO-13 HOLD/DENY.

The v240 regression enforces the exact 64-container nesting-depth boundary for **alternating objects and arrays**, tested once with an outer array and once with an outer object. A 64-container chain around an integer scalar must serialize successfully in both orientations, while 65 containers must be rejected specifically for excessive nesting depth rather than exhausting the independent byte or node budgets. Distinct outer container types must yield distinct domain-framed SHA-256 digests. These remain review-only interoperability checks under GO-13 HOLD/DENY; they are neither an authorization gate nor runtime isolation.

The v241 regression extends v240's exact 64-container mixed object/array depth boundary to the validity of the **leaf scalar**. With both outer-array and outer-object orientations, a malformed leaf (unsafe integer, non-integral number, non-NFC Unicode, or an unpaired high/low surrogate) must fail closed for its specific content defect rather than being accepted or misclassified as a nesting failure. A valid astral Unicode leaf remains accepted at the same depth in both orientations. This tests that scalar validation survives maximum-depth traversal and preserves GO-13 DRAFT/HOLD/DENY; it is not an authorization or deployment gate.

The v242 regression extends the exact 64-container mixed object/array boundary to **non-JSON leaf types**, using both outer-container orientations. Undefined, bigint, symbol, function and Date leaves must be rejected for unsupported canonical JSON types. Both an active Proxy and a revoked Proxy must be rejected as noncanonical before inspecting the Proxy; traps for property reads, own keys, descriptors and prototypes must remain uninvoked. These tests complement v241's invalid scalar-value cases and do not imply safety against a runtime compromised before intrinsic capture. GO-13 remains DRAFT/HOLD/DENY.

The v243 correction addresses a regression-helper defect uncovered by the v242 CJSON CI review: the `buildMixedDepthBoundary(..., leaf = 0)` default parameter silently replaced an **explicit** `undefined` test leaf with `0`, creating a false negative in the test itself. The helper now defaults to `0` only when its third argument is omitted (`arguments.length < 3`), preserving explicit `undefined` for the expected fail-closed validation at the maximum nesting depth. The v242 failure was in test fixture construction; the correction does not change the canonical encoder or authorize release. Require independent CI success on the repaired commit before considering the regression validated. GO-13 remains DRAFT/HOLD/DENY.

The v244 regression locks down the v243 test-fixture correction across container depths **0, 1, 63 and 64** and both outer-container orientations. For each combination, omitting the helper's third argument must generate the same canonical bytes as explicitly passing the valid integer `0`. In contrast, explicitly passing `undefined` must be rejected both by canonical JSON byte serialization and by domain-framed SHA-256 digest computation. These checks ensure that fixture argument substitution cannot silently hide unsupported JSON values at shallow or maximal depth. They are review-only regressions; GO-13 remains DRAFT/HOLD/DENY.

The v245 regression exercises descriptor-safe inspection of **object accessors, array accessors and sparse arrays** at the deepest permitted container layer. A fixture with 63 surrounding alternating object/array containers places the candidate leaf container at depth 63, within the 64-container limit. Both outer orientations must reject object or array accessor data and sparse arrays when generating canonical bytes and when calculating the domain-framed SHA-256 digest. Neither accessor getter may execute; getter invocation is explicitly counted and must remain zero. This verifies fail-closed data-shape inspection without conflating the result with a nesting-depth violation. The checks are review-only and retain GO-13 DRAFT/HOLD/DENY.

The v246 regression checks that non-enumerable own data properties and symbol-keyed own properties cannot silently disappear from canonical JSON when their object or array occurs at the deepest supported container depth (63, beneath 63 surrounding alternating containers). It covers non-enumerable object fields, non-enumerable indexed array slots, symbol-keyed object fields, and symbol-keyed array properties, testing both outer-container orientations. Each invalid candidate must be rejected independently by canonical-byte generation and domain-framed SHA-256 digest computation. The regression complements v245's accessor and sparse-array cases; it neither changes the encoder nor authorizes deployment. GO-13 remains DRAFT/HOLD/DENY.

The v247 regression validates active-reference cycle rejection close to the maximum supported mixed object/array nesting depth. A directly self-referential array placed beneath 62 surrounding containers and an indirect object-array-object cycle placed beneath 61 containers must both fail explicitly with `cyclic JSON reference`, rather than merely reaching a depth limit. The rejection is exercised through both canonical byte generation and domain-framed SHA-256 digest computation, under both outer-container orientations. In contrast, a shared but acyclic array subtree beneath 61 containers must serialize deterministically, and its canonical bytes and digest must remain stable after the cyclic inputs are rejected. The checks concern the independent review-only verifier, without extending runtime authority. GO-13 remains DRAFT/HOLD/DENY.

The v248 regression checks that object identity does not alter canonical data semantics for a deeply nested DAG. The same `{gate: 'HOLD', revision: 7}` object is reachable through two independent sibling branches under 61 alternating containers, and must produce the same canonical bytes and domain-framed SHA-256 digest as independent copies of that object. Adding a self-reference to the shared object must cause both canonical-byte generation and digest generation to reject the cycle. Removing the back-reference in `finally` must restore exactly the original bytes and digest, demonstrating that a rejected cycle does not poison later independent traversals. Both outer array and outer object orientations are exercised. These are review-only regressions; GO-13 remains DRAFT/HOLD/DENY.

The v249 regression validates Unicode object-key ordering at the deepest supported container layer (63 surrounding alternating object/array containers) for both outer-container orientations. Two objects holding identical members in reversed insertion order, including accented BMP and supplementary-plane keys, must produce byte-for-byte identical canonical UTF-8 payloads and domain-framed SHA-256 digests. A non-NFC key and lone high- or low-surrogate keys must be rejected by both canonicalization and digest generation rather than normalized or omitted. These tests are confined to the independent review verifier; they do not grant runtime authorization. GO-13 remains DRAFT/HOLD/DENY.

The v250 regression pins canonical Unicode-scalar ordering for **numeric-looking object keys** despite JavaScript's special enumeration order for array-index-like property names. It compares exact UTF-8 bytes against the expected order `-1`, `0`, `01`, `10`, `2`, `🚀`, using JSON objects constructed with reversed insertion histories. The same objects are embedded beneath 63 alternating containers with both outer orientations, where canonical bytes and domain-framed SHA-256 digests must match. This prevents JS property enumeration quirks from changing cross-language canonicalization and preserves GO-13 DRAFT/HOLD/DENY; it does not authorize runtime execution.

The v251 regression explicitly distinguishes **Unicode scalar order** from JavaScript UTF-16 lexical order at the BMP/supplementary-plane boundary. A U+E000 private-use BMP key must sort before the U+10000 key, followed by U+1F680, despite UTF-16 code-unit comparisons potentially ordering the supplementary key first. Two JSON objects with reversed member insertion histories must produce the exact reference canonical UTF-8 bytes and the same domain-framed SHA-256 digest. The same property is tested beneath 63 alternating containers with either outer orientation. This is a review-only interoperability regression under GO-13 DRAFT/HOLD/DENY, not a release authorization.

The v252 regression pins canonical **Unicode scalar order before JSON escaping** for object keys containing U+0000 NUL, U+0009 tab, U+000A newline, ASCII `A`, and astral U+1F680. The expected UTF-8 bytes contain JSON escapes for the control keys, but the canonical member order follows the original code points: NUL, tab, newline, `A`, rocket. Reversed insertion histories must yield byte-identical canonical JSON and equal domain-framed SHA-256 digests, including beneath 63 alternating containers with either outer orientation. It tests review-only canonicalization; GO-13 remains DRAFT/HOLD/DENY.

The v253 regression pins the exact canonical UTF-8 bytes for object keys and string values containing quotation marks, backslashes, unescaped solidus (`/`), U+2028 line separators, and U+2029 paragraph separators. In this profile, quotations and backslashes must use their JSON escapes; solidus and U+2028/U+2029 retain their literal UTF-8 representation. Insertion histories are reversed to test ordering independence, and both forms are nested under 63 alternating containers with each outer orientation. Byte-for-byte canonical representation and domain-framed SHA-256 digest equality must hold. The change adds review-only tests, not runtime authority. GO-13 remains DRAFT/HOLD/DENY.

The v254 regression extends reserved JavaScript property-name handling to the deepest supported object depth. Two independently parsed JSON objects with reversed member insertion histories contain own data fields `__proto__`, `constructor`, `prototype`, and `z`, and must yield the exact expected canonical UTF-8 bytes in Unicode key order. Embedding the objects beneath 63 alternating containers with either outer orientation must preserve byte and domain-framed SHA-256 digest equality. The parsed `__proto__` member must remain an own field, while the actual prototype stays `Object.prototype` and a `polluted` property never appears on ordinary objects. The regression does not change the encoder or grant authority; GO-13 remains DRAFT/HOLD/DENY.

The v255 regression reinforces the **all-keys-before-descriptors** preflight at the deepest supported object depth. Each test object places an executable accessor on an earlier key (`a`) and an invalid later own key: decomposed non-NFC Unicode, an unpaired high surrogate, or a symbol. Canonicalization and domain-framed SHA-256 digest computation must reject the invalid key for its specific reason before any accessor getter executes; a getter-call counter must remain zero. Both outer array and outer object orientations are exercised beneath 63 alternating containers. The checks concern the independent review-only verifier and do not authorize runtime execution. GO-13 remains DRAFT/HOLD/DENY.

The v256 correction repairs a v254 reserved-member regression fixture that was still failing in v255. The earlier test nested the parsed reserved-name object beneath 63 alternating containers, but the object itself contains a nested `__proto__` data object: **63 outer containers + reserved-name object + nested data object = 65 containers**, exceeding `MAX_DEPTH = 64`. The verifier correctly rejected that fixture for excessive nesting, preventing the intended anti-prototype-pollution assertion from being tested. The corrected fixture uses 62 outer containers, so both JSON objects fit at exactly 64 containers and the canonical-byte, framed SHA-256, and no-pollution checks can execute. No canonicalization policy or production encoder change is implied. The historical v254/v255 CJSON workflow failures remain in GitHub; validate v256 on its exact new commit before reporting success. GO-13 remains DRAFT/HOLD/DENY.

The v257 regression establishes that valid JSON graphs with frozen, sealed, or non-extensible plain objects and arrays canonicalize exactly like mutable graphs with the same values. Byte-for-byte canonical UTF-8 output and domain-framed SHA-256 digests are checked at the root and beneath 61 alternating containers, counting the object/array/object graph as three additional containers to remain within the 64-container limit. The review verifier must inspect input data descriptors without mutating these graphs. This is a review-only interoperability test; GO-13 remains DRAFT/HOLD/DENY.

Integration status note (8 December 2026): the prior v256 PR-head CJSON review was successful, but the PALACO Integration Registry Contract workflow failed two RFC 3161 authenticated replica recovery extension tests (`test_extension_nonce_pin_and_signature_substitution_denied` and `test_full_signed_third_publication_descendant_stays_hold`). Their merged-checkout fixture constructs a successor witness roster with a revision increment but no substantive roster change; the verifier returns `no-op-witness-roster-succession`. Those tests are present in the synthesized pull-request merge checkout, not in this draft head tree. Preserve the rejection and HOLD until the responsible upstream test fixture is corrected and the exact PR-head workflow succeeds; do not weaken the no-op roster security guard or claim 4/4 PASS.

The v258 regression extends the immutable-graph acceptance coverage from v257 with a **negative shape-integrity matrix**. `Object.freeze`, `Object.seal`, and `Object.preventExtensions` cannot make sparse arrays into valid JSON; frozen and sealed objects or arrays with own accessor properties must likewise remain invalid. All seven invalid inputs must fail both canonical UTF-8 encoding and domain-framed SHA-256 digest generation at the root and beneath 63 alternating containers with either outer orientation, while an accessor-call counter remains zero. The guard preserves the distinction between acceptable immutable data descriptors and rejected sparse or executable descriptors. Review-only; GO-13 DRAFT/HOLD/DENY.

The v259 regression extends locked-shape fail-closed behavior to **hidden and symbol property extras**. Freezing, sealing or preventing extension does not make an otherwise invalid JSON member legal: non-enumerable own object fields, symbol-keyed object fields, named array extras, and symbol-keyed array extras must be rejected during canonical UTF-8 byte generation and domain-framed SHA-256 digest generation. Seven fixture variants are tested at the root and beneath 63 alternating containers with each outer orientation, leaving the canonicalizer and admission rules unchanged. The review-only regressions do not authorize execution; GO-13 remains DRAFT/HOLD/DENY.

The v260 regression distinguishes **canonical dense array indices** from pseudo-index own keys on locked arrays. Keys `01`, `-0`, `4294967295`, and `1e0` are ordinary additional properties, never JSON array elements, and must be rejected even when the array is frozen, sealed, or non-extensible. The twelve lock-mode/key combinations are each checked by canonical UTF-8 byte generation and domain-framed SHA-256 digest computation at the root and under 63 alternating object/array containers with both outer orientations. For contrast, legitimate dense arrays `[0,1]` remain serializable and digest-identical under each lock mode. This is a review-only fail-closed regression and does not change policy or authorize execution; GO-13 remains DRAFT/HOLD/DENY.

The v261 regression targets **balanced own-key count substitution** in canonical JSON arrays. A sparse array can carry an extra pseudo-index `01` so that `Reflect.ownKeys` has exactly `length + 1` members, passing a naïve aggregate-count gate while still lacking an actual index descriptor. A second fixture combines an own accessor at index 1, an absent index 2, and an extra `-0` property to preserve the same misleading count. Both must fail closed on their specific missing-index/accessor paths, and no getter may execute. Each case is tested after freeze, seal, and preventExtensions at the root and beneath 63 alternating containers with either outer orientation. The existing per-index descriptor validation remains mandatory; the review-only test grants no execution authority. GO-13 remains DRAFT/HOLD/DENY.

The v262 regression verifies **array-length node-budget preflight before indexed descriptor inspection**. A declared array length of 100,001 or the maximum valid JavaScript array length 4,294,967,295 must fail with a node-budget error before attempting to enumerate or encode array elements. Each oversized array carries an executable getter at index 0, and the getter-call counter must remain zero. The six cases (two lengths across freeze, seal and preventExtensions) are tested at the root and beneath 63 alternating containers with each outer orientation, for both canonical UTF-8 bytes and domain-framed SHA-256 digest computation. The runtime encoder and resource limits are unchanged; GO-13 remains DRAFT/HOLD/DENY.

The v263 regression enforces **object-key byte-budget preflight before descriptor access**, even on frozen, sealed or non-extensible objects. It compares two invalid key classes: a raw key of 1,048,577 ASCII bytes and a 524,288-character newline key whose JSON-escaped representation exceeds the 1 MiB canonical UTF-8 budget. Each object also contains an earlier enumerable accessor, which must not run while all keys are validated. The six cases (two invalid key types by three lock modes) are checked at the root and beneath 63 alternating containers with either outer orientation, for both canonical bytes and domain-framed SHA-256 digest generation. The getter count must remain zero; this is review-only and GO-13 remains DRAFT/HOLD/DENY.

The v264 regression exercises **cumulative JSON-escaped object-key byte budgeting before descriptor inspection**. Two distinct keys containing 300,000 newline characters each are individually below the 1 MiB canonical UTF-8 byte budget after escaping, but their combined quoted/escaped bytes exceed the shared budget. An earlier enumerable accessor must not execute while the verifier validates the complete key set. Frozen, sealed and non-extensible object variants are tested at the root and beneath 63 alternating containers with either outer orientation, and both canonical UTF-8 encoding and domain-framed SHA-256 digest computation must reject the combined budget overrun. The strict 1 MiB limit remains unchanged; this is a review-only regression under GO-13 DRAFT/HOLD/DENY.

The v265 regression pins the **inclusive 1,048,576-byte canonical JSON budget across two array string elements**. The first ASCII value has 524,284 bytes and the second 524,285 bytes; their serialized array consumes exactly 1,048,576 bytes, including brackets, commas and quotation marks. Adding one byte to the second value must reject canonical bytes and domain-framed SHA-256 digest computation. Frozen, sealed and non-extensible arrays must behave identically to mutable arrays at both sides of this exact boundary. Overflow is also checked beneath 63 alternating containers with each outer orientation, and a smaller nested array confirms legitimate below-budget data stays admissible. Review-only; GO-13 remains DRAFT/HOLD/DENY.

The v266 regression pins the **inclusive 1 MiB UTF-8 array budget when JavaScript source-length and canonical wire-length differ**. Two independent first-element fixtures use either a four-byte U+1F680 astral scalar or a newline serialized as a two-byte `\\n` escape. Each first value occupies exactly 524,286 UTF-8 bytes including its surrounding quotes, and a 524,285-byte second ASCII value yields a total array payload of exactly 1,048,576 bytes after brackets, quotation marks, and comma. Appending one ASCII byte must reject canonical encoding and the domain-framed SHA-256 digest. Frozen, sealed and non-extensible arrays must match the mutable boundary bytes/digest and also reject the one-byte overflow. These are review-only regressions; the 1 MiB limit and GO-13 DRAFT/HOLD/DENY remain unchanged.

The v267 regression verifies that the **1,048,576-byte inclusive canonical JSON budget counts the entire deeply nested wire representation**, including all delimiters and object member names from 63 alternating array/object containers. For both outer array and outer object orientations, the test measures the wrapper overhead using the same structure with an empty string leaf, then fills the remaining UTF-8 byte budget exactly. Two independent leaf encodings are tested: raw ASCII and JSON-escaped newline strings. The exact-limit payload must encode successfully and match an independently framed SHA-256 reference with the pinned eight-byte big-endian length `0000000000100000`; appending one ASCII byte must reject both canonical bytes and digest. The review-only regression does not change budgets, signatures, or runtime authorization. GO-13 remains DRAFT/HOLD/DENY.

The v268 review-only regression distributes the canonical wire budget across an array containing astral UTF-8 scalars and escaped newlines, and a sibling object under an astral Unicode key. Independently serialized canonical-order fixtures pin 1 MiB minus one, exactly 1 MiB, and 1 MiB plus one. The first two must match canonical bytes and independently length-framed SHA-256; the overflow must reject both encoding and digest. Reverse insertion order exercises canonical sorting. GO-13 remains DRAFT/HOLD/DENY; no runtime or authorization changes.

The v269 review-only regression verifies that a shared acyclic object reachable through an object member and a sibling array consumes the canonical UTF-8 byte budget once per serialized occurrence, not once per object identity. Mutable and frozen shared objects containing astral scalars and escaped newlines are compared against independent copies at 1 MiB minus one, exactly 1 MiB, and 1 MiB plus one. Accepted cases must match independently serialized canonical-order bytes and length-framed SHA-256; overflow must reject encoding and digest for both representations. No production logic, limits or authorization change. GO-13 remains DRAFT/HOLD/DENY.

The v270 review-only regression expands three levels of repeated acyclic references (eight serialized leaf occurrences) in mutable and frozen object graphs. An independently expanded JSON tree supplies canonical-order reference bytes. ASCII tail padding pins the inclusive 1 MiB boundary and adjacent byte lengths; accepted cases must match independently length-framed SHA-256, while one-byte overflow must reject encoding and digest for both representations. The regression changes no production code, limits or authority. GO-13 remains DRAFT/HOLD/DENY.

The v271 review-only regression counts eight serialized leaf occurrences in an asymmetric acyclic graph with shared references at unequal depths. Mutable and frozen variants are compared with an independently expanded canonical-order JSON tree at 1 MiB minus one, exactly 1 MiB, and 1 MiB plus one. Accepted cases must match independently length-framed SHA-256; overflow must reject encoding and digest for both representations. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v272 review-only regression combines the inclusive 64-container depth limit with the inclusive 1 MiB canonical UTF-8 byte budget. A shared mutable or frozen object is first visited in a shallow member and then through 62 alternating array/object wrappers, with both wrapper orientations. Independently serialized canonical-order bytes and length-framed SHA-256 pin the adjacent byte boundaries. Adding a 63rd wrapper must reject encoding and digest for nesting depth even when the payload is below the byte limit. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v273 review-only regression counts repeated array references per serialized occurrence, including the root, member names and containers. Two occurrences of a 49,996-element array and a tail of zero, one or two elements produce exactly 99,999, 100,000 or 100,001 node visits. Mutable and frozen shared arrays are compared with independent copies; accepted cases must match independently serialized canonical-order bytes and length-framed SHA-256, while overflow must reject encoding and digest specifically for the node budget, with wire size below 1 MiB. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v274 review-only regression crosses 99,999, 100,000 and 100,001 node visits with 1,048,575, 1,048,576 and 1,048,577 canonical UTF-8 bytes. A frozen shared 49,995-element array is serialized twice, with a tail array containing an independently sized padding string. Four combinations satisfy both limits and must match independently serialized canonical-order bytes and length-framed SHA-256; five must reject encoding and digest. Single-limit violations must identify the applicable budget; dual violations may report either budget. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v275 review-only regression crosses container depths 63, 64 and 65 with node counts 99,999, 100,000 and 100,001 and canonical UTF-8 byte lengths 1,048,575, 1,048,576 and 1,048,577. Two occurrences of a frozen 49,900-element array, alternating deep wrappers and independently sized tail padding pin all 27 combinations. Eight valid combinations must match independently serialized canonical-order bytes and length-framed SHA-256; nineteen invalid combinations must reject encoding and digest with a reason corresponding to at least one violated limit. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v276 review-only regression independently audits all 27 expanded v275 fixtures before checking verifier outcomes. An iterative traversal of the parsed reference bytes counts every value and member name, measures maximum container depth, and reports the reference byte length without using the verifier's metering or reference identity. Five small pinned examples calibrate the audit, including scalar roots, empty containers, nested member names and repeated array contents. Every measured resource dimension must equal the intended matrix coordinate. This is a test-fixture audit, not a general untrusted-input validator. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v277 review-only regression calibrates the independent fixture audit against seven pinned JSON representations. ASCII, astral Unicode and escaped newline substitutions isolate wire-byte changes; additional scalar and container mutations independently vary node count and maximum depth. A same-length ASCII substitution preserves all three resource measurements but must change the independently framed SHA-256 digest. The audit measures resources, not content identity. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v278 review-only regression constructs four distinct canonical payloads at the simultaneous limits of 100,000 nodes, 64 containers and 1,048,576 UTF-8 bytes. Four-byte suffix substitutions (two ASCII sequences and two supplementary-plane scalars) preserve all independently audited resource coordinates while changing content. Each payload must match independently serialized canonical-order bytes and SHA-256 framed with the pinned eight-byte length; all four digests must differ. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v279 review-only regression replaces a root member name with four distinct four-byte UTF-8 keys: two ASCII sequences and two supplementary-plane scalars. Padding compensates for the three additional key bytes relative to v278. Each fixture retains independently audited totals of 100,000 nodes, 64 containers and 1,048,576 bytes. Explicitly ordered independent copies and shared-reference candidates must match canonical bytes and independently length-framed SHA-256, with four distinct digests. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v280 review-only regression compares double newline, double tab, supplementary-plane and private-use-plus-ASCII member names, each occupying four bytes after JSON escaping and excluding quotation marks. Explicit reference ordering places control-character keys before ASCII members and the other keys after them. Two insertion orders per variant must match independently audited triple-limit payloads and independently framed SHA-256; four distinct digests are required. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v281 review-only regression combines control, ASCII, BMP private-use and supplementary-plane keys in one object at all three exact resource limits. Forward and reverse insertion order must match an explicitly scalar-ordered reference and its independently framed SHA-256. A deliberately UTF-16-ordered reference retains the same audited resource coordinates but must yield a different digest. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v282 review-only regression combines eight member names with empty and shared prefixes, escaped control characters, BMP private-use and supplementary-plane scalars at all three exact resource limits. Three insertion orders must match an explicitly scalar-ordered reference and its independently framed SHA-256. A deliberately misordered reference preserves resource coordinates but must produce a different digest. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v283 review-only regression combines eight numeric-looking member names, including leading-zero, negative and array-index boundary names, at all three exact resource limits. The reference wire member list is explicitly assembled in scalar order rather than relying on JavaScript object enumeration. Three insertion orders must match that reference and independently framed SHA-256; native JSON enumeration retains the same audited resource coordinates but must produce different bytes and digest. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v284 review-only regression nests two occurrences of an eight-member numeric-key map under numeric outer keys at all three exact resource limits. Mutable and frozen shared maps and independently expanded copies must match explicitly ordered wire bytes and independently framed SHA-256. Three deliberately misordered references isolate outer ordering and each inner occurrence independently, preserving resource coordinates while changing bytes and digest. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v285 review-only regression places the eight-member numeric-key map at the 64th container level, alternating array and object wrappers in both orientations. Four candidate fixtures must match independently assembled scalar-ordered wire bytes and length-framed SHA-256 at all three exact resource limits. Native integer-index enumeration at the deepest object preserves resource coordinates but must change the reference digest. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v286 review-only regression compares depth 64 and 65 with exactly 100,000 nodes and 1,048,576 canonical reference bytes in both alternating-wrapper orientations. An extra array wrapper is compensated by removing one tail scalar and independently adjusting padding. Legal fixtures must match explicit numeric-key wire ordering and framed SHA-256; excessive-depth fixtures must reject encoding and digest specifically for nesting depth. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v287 review-only regression compares 99,999, 100,000 and 100,001 nodes at exactly 64 containers and 1,048,576 canonical reference bytes, in both alternating-wrapper orientations. Tail scalar counts and independently adjusted padding isolate the node budget. Four legal fixtures must match explicit numeric-key wire ordering and framed SHA-256; two excessive-node fixtures must reject encoding and digest specifically for node budget. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v288 review-only regression compares 1,048,575, 1,048,576 and 1,048,577 canonical reference bytes at exactly 100,000 nodes and 64 containers, in both alternating-wrapper orientations. Three-, four- and five-byte ASCII/supplementary-plane suffixes change wire width without changing node count. Four legal fixtures must match explicit numeric-key wire ordering and independently length-framed SHA-256; two excessive-byte fixtures must reject encoding and digest specifically for byte budget. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v289 review-only regression interleaves independently audited depth, node and wire-byte overflow fixtures with repeated verification of the same legal triple-limit payload. After each rejected encoding and each rejected digest invocation, both canonical bytes and independently framed SHA-256 must recover to the exact reference result. Seven legal verification pairs and six expected rejection calls exercise invocation-local budget isolation with shared references. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v290 review-only regression retains the same mutable root and tail identities across a same-width content mutation, isolated wire-byte overflow, isolated node overflow and restoration. Independent resource audits pin each coordinate; valid mutations must match current canonical bytes and independently framed SHA-256, while restored content must reproduce the original digest. Excessive resource states must reject both encoding and digest without stale identity-based acceptance. Four valid verification pairs and four expected rejection calls exercise this sequence. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v291 review-only regression mutates the same previously accepted root into an independently audited depth-65 fixture at fixed maximum node and byte budgets, then restores it. Direct root and tail-array cycles must also reject both encoding and digest; each restoration must reproduce the original canonical bytes and independently framed SHA-256. Cyclic graphs have no finite canonical wire representation and are not passed to the JSON fixture audit. Four valid verification pairs and six expected rejection calls exercise structural revalidation. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v292 review-only regression mutates previously accepted root and array-element descriptors into enumerable accessors and hidden data properties. Both encoding and digest must reject each invalid descriptor without invoking any getter. Each descriptor is restored in a finally block, and five valid verification pairs must reproduce the original triple-limit canonical bytes and independently framed SHA-256. Eight expected rejection calls and a zero getter-call counter exercise descriptor revalidation without identity-based caching. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v293 review-only regression replaces the prototypes of a previously accepted root object and tail array with null and custom prototypes carrying an inherited toJSON getter. Both encoding and digest must reject each unsupported prototype without executing inherited hooks. Restoration in a finally block must reproduce the original triple-limit canonical bytes and independently framed SHA-256. Five valid verification pairs and eight expected rejection calls exercise prototype revalidation. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v294 review-only regression mutates previously accepted root and tail identities by adding symbol-keyed and extra named array accessors, deleting an array index, and substituting a named accessor to preserve the own-key count despite the missing index. Both encoding and digest must reject each invalid state without invoking any getter. Finally-block restoration must reproduce the original triple-limit canonical bytes and independently framed SHA-256. Five valid verification pairs and ten expected rejection calls exercise own-key revalidation, including the distinction between key-count and index-continuity checks. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v295 review-only regression replaces an existing root member name and mutates an existing tail string with non-NFC text and isolated high and low UTF-16 surrogates. Both encoding and digest must reject each invalid state for the specific Unicode violation. Replacing rather than adding a member preserves key count, and shortened string padding avoids a competing byte-budget error. Finally-block restoration must reproduce the original triple-limit canonical bytes and independently framed SHA-256. Seven valid verification pairs and twelve expected rejection calls exercise Unicode revalidation without changing root or tail identity. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v296 review-only regression mutates a previously accepted root member and tail array element into seven invalid numeric values: integers beyond both safe bounds, positive and negative fractions, NaN and both infinities. Encoding and digest must reject each invalid number for the specific numeric-domain violation. Restoration in a finally block must reproduce the original triple-limit canonical bytes and independently framed SHA-256. Negative zero must retain the canonical spelling and digest of zero. Nineteen valid verification pairs and twenty-eight expected rejection calls exercise numeric revalidation without changing root or tail identity. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v297 review-only regression replaces an existing scalar in a previously accepted root member and tail array element with ten non-JSON values, including undefined, BigInt, symbols, functions, boxed numbers, dates, maps, object and array proxies, and a revoked proxy. Both encoding and digest must reject each state for its specific type or proxy violation without executing instrumented functions or traps. Finally-block restoration must reproduce the original triple-limit canonical bytes and independently framed SHA-256. Twenty-one valid verification pairs and forty expected rejection calls exercise type revalidation without changing root or tail identity. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v298 review-only regression retains two references to the same mutable array at the exact triple-resource boundary. A same-width scalar mutation must change both expanded occurrences and the digest; a one-byte scalar expansion must consume two additional wire bytes and reject until both bytes are compensated. Appending one scalar must consume two additional nodes even when four wire bytes are compensated. Restoration in finally blocks must recover the original canonical bytes and independently framed SHA-256. Five valid verification pairs and four expected rejection calls exercise occurrence-based accounting and revalidation without changing shared array identity. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

The v299 review-only regression places the same numeric-key object at shallow and maximum-depth positions, in both canonical traversal orders. Independently assembled reference bytes and resource audits pin all three limits. Adding one deep array wrapper while removing one tail scalar preserves node and byte budgets but must reject depth 65 in both encoding and digest. Restoring the original graph must reproduce the original bytes and independently framed SHA-256. Four valid verification pairs and four expected rejection calls exercise occurrence-local depth checks. No production code, limits or authority change. GO-13 remains DRAFT/HOLD/DENY.

## Shared negative interoperability corpus

`verification/contract-digest-v0-negative.json` defines ten invalid
canonicalization cases shared by Python and Node.js: fractional and
out-of-safe-range numbers, nested integer overflow, non-NFC keys and
values, unpaired Unicode surrogates, and array/object nesting deeper
than 64 levels. The fixture stores in-memory value descriptions;
it is **not** an adversarial JSON-parser or duplicate-member test suite.

`tests/test_contract_digest_negative.py` and
`tools/verify_contract_vectors.mjs` each construct the same cases
and assert failure categories. The checks demonstrate rejection
parity on the finite corpus, **not** full cross-language equivalence,
cryptographic authentication or runtime authorization.

## Curated raw JSON escape variants

`verification/contract-digest-v0-raw-variants.json` defines six alternative
serialized input forms that must yield the same pinned canonical bytes and
digest as their semantic reference objects. These include escaped versus
literal NFC Unicode, escaped surrogate pairs, escaped numeric-looking key
names, reordered object members, escaped U+2028/U+2029 and control characters,
and escaped versus literal slashes.

The Python check uses the **strict bounded loader** and also covers duplicate
decoded member names (including escaped key aliases) and invalid `\\x`
escapes. The Node.js check uses `JSON.parse` only for trusted version-controlled
valid fixtures; it is **not** a duplicate-key-resisting raw JSON parser.
Agreement here is limited to the curated cases, not arbitrary inputs.

## Validate

```sh
python3 -m unittest discover -s tests -p 'test_contract_digest*.py' -v
node tools/verify_contract_vectors.mjs
```

**GO-13 HOLD · authorization DENY · no signing, merge or deployment.**
