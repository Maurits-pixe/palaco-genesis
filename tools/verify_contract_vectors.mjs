#!/usr/bin/env node
/**
 * Independent Node.js reference verifier for PALACO-CJSON-v0 fixed vectors.
 * REVIEW ONLY. Not JCS, signature authentication, or an authority decision.
 */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { runCheckpointCas367 } from './verify_budget_checkpoint_cas.mjs';
import { runCheckpointCrash368 } from './verify_budget_checkpoint_crash.mjs';
import { runWriterSuccession369 } from './verify_budget_writer_succession.mjs';
import { runSuccessionLedger370 } from './verify_budget_succession_ledger.mjs';
import { runWitnessRotation371, runHistoricalChronology372, runDualTimeWitness373 } from './verify_budget_witness_rotation.mjs';
import { readFileSync, mkdtempSync, openSync, closeSync, fstatSync, readSync,
  writeFileSync, fsyncSync, renameSync, unlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { types as nodeTypes } from 'node:util';
import { createContext as createReplayContext, runInContext as runReplayInContext } from 'node:vm';

await runCheckpointCas367();
await runCheckpointCrash368();
runWriterSuccession369();
runSuccessionLedger370();
runWitnessRotation371();
runHistoricalChronology372();
runDualTimeWitness373();

const fixturePath = new URL('../verification/contract-digest-v0-vectors.json', import.meta.url);
const fixture = JSON.parse(readFileSync(fixturePath, 'utf8'));
const DOMAIN = Buffer.from('PALACO-CJSON-v0\0', 'utf8');
const MAX_DEPTH = 64;
// Capture the sorter before any test can modify shared Array.prototype.
const intrinsicArraySort = Array.prototype.sort;
const intrinsicDefineProperty = Object.defineProperty;
// Preserve invocation semantics even if Function.prototype.call changes later.
const intrinsicReflectApply = Reflect.apply;
const MAX_CANONICAL_NODES = 100_000;
const MAX_CANONICAL_BYTES = 1024 * 1024;
 // Capture review-verifier intrinsics before later mutable globals can change.
const intrinsicJSONStringify = JSON.stringify;
const intrinsicOwnKeys = Reflect.ownKeys;
const intrinsicGetPrototypeOf = Object.getPrototypeOf;
const intrinsicGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
const intrinsicHasOwn = Object.hasOwn;
const intrinsicArrayIsArray = Array.isArray;
const intrinsicIsProxy = nodeTypes.isProxy;
const intrinsicWeakSetHas = WeakSet.prototype.has;
const intrinsicWeakSetAdd = WeakSet.prototype.add;
const intrinsicWeakSetDelete = WeakSet.prototype.delete;
const intrinsicWeakSetConstructor = WeakSet;
const intrinsicObjectPrototype = Object.prototype;
const intrinsicArrayPrototype = Array.prototype;
const intrinsicNormalize = String.prototype.normalize;
const intrinsicCharCodeAt = String.prototype.charCodeAt;
const intrinsicCodePointAt = String.prototype.codePointAt;
const intrinsicStringConverter = String;
const intrinsicNumberIsSafeInteger = Number.isSafeInteger;
const intrinsicMathMax = Math.max;
const intrinsicBufferByteLength = Buffer.byteLength;
const intrinsicBufferFrom = Buffer.from;
const intrinsicBufferToString = Buffer.prototype.toString;
const intrinsicBufferAlloc = Buffer.alloc;
const intrinsicWriteBigUInt64BE = Buffer.prototype.writeBigUInt64BE;
const intrinsicBigIntConverter = BigInt;
// The Node crypto hash prototype also exposes mutable instance methods.
// Capture their original implementations for review-only digest verification.
const hashMethodProbe = createHash('sha256');
const intrinsicHashUpdate = hashMethodProbe.update;
const intrinsicHashDigest = hashMethodProbe.digest;

// Compare Unicode scalar values directly, without Array.from or mutable
// string prototype methods consulted after initialization.
function compareCodepoints(a, b) {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const left = intrinsicReflectApply(intrinsicCodePointAt, a, [i]);
    const right = intrinsicReflectApply(intrinsicCodePointAt, b, [j]);
    if (left !== right) return left < right ? -1 : 1;
    i += left > 0xffff ? 2 : 1;
    j += right > 0xffff ? 2 : 1;
  }
  if (i < a.length) return 1;
  if (j < b.length) return -1;
  return 0;
}

function assertValidString(s) {
  if (intrinsicReflectApply(intrinsicNormalize, s, ['NFC']) !== s) throw new Error('non-NFC Unicode text');
  for (let i = 0; i < s.length; i += 1) {
    const code = intrinsicReflectApply(intrinsicCharCodeAt, s, [i]);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = intrinsicReflectApply(intrinsicCharCodeAt, s, [i + 1]);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new Error('unpaired Unicode surrogate');
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new Error('unpaired Unicode surrogate');
    }
  }
}

// Append an own dense index without consulting inherited numeric setters.
// Even the original Array.prototype.push can invoke an inherited setter when
// an internal snapshot array has no own element at its next index.
function appendSnapshotEntry(snapshot, entry) {
  intrinsicDefineProperty(snapshot, intrinsicStringConverter(snapshot.length), {
    value: entry, writable: true, enumerable: true, configurable: true,
  });
}

function encode(value, depth = 0, active = new intrinsicWeakSetConstructor(), budget = { nodes: 0, bytes: 0 }) {
  function charge(bytes) {
    budget.bytes += bytes;
    if (budget.bytes > MAX_CANONICAL_BYTES) {
      throw new Error('canonical JSON byte budget exceeded');
    }
  }
  budget.nodes += 1;
  if (budget.nodes > MAX_CANONICAL_NODES) {
    throw new Error('canonical JSON node budget exceeded');
  }
  // A JavaScript Proxy can execute arbitrary traps even during prototype,
  // own-key or descriptor inspection. Deny it before any such inspection.
  if (value !== null && typeof value === 'object' && intrinsicIsProxy(value)) {
    throw new Error('Proxy is not canonical JSON data');
  }
  if (value === null) { charge(4); return 'null'; }
  if (value === true) { charge(4); return 'true'; }
  if (value === false) { charge(5); return 'false'; }
  if (typeof value === 'number') {
    if (!intrinsicNumberIsSafeInteger(value)) {
      throw new Error('integer outside interoperable safe range or non-integer');
    }
    const encoded = intrinsicStringConverter(value);
    charge(intrinsicBufferByteLength(encoded, 'utf8'));
    return encoded;
  }
  if (typeof value === 'string') {
    // Deny oversized input before the more expensive Unicode normalization
    // and surrogate checks. JSON escaping is budgeted separately below.
    if (intrinsicBufferByteLength(value, 'utf8') > MAX_CANONICAL_BYTES) {
      throw new Error('canonical JSON byte budget exceeded');
    }
    assertValidString(value);
    const encoded = intrinsicJSONStringify(value);
    charge(intrinsicBufferByteLength(encoded, 'utf8'));
    return encoded;
  }
  if (intrinsicArrayIsArray(value)) {
    // Only a native array with the standard prototype represents a JSON
    // array. Custom array prototypes can carry executable behavior.
    if (intrinsicGetPrototypeOf(value) !== intrinsicArrayPrototype) {
      throw new Error('unsupported array prototype');
    }
    if (intrinsicReflectApply(intrinsicWeakSetHas, active, [value])) throw new Error('cyclic JSON reference');
    if (depth >= MAX_DEPTH) throw new Error('JSON nesting depth exceeds limit');
    // Read and pin the array's own data descriptor rather than value.length:
    // a Proxy may trap ordinary property gets, including repeated length reads.
    const lengthDescriptor = intrinsicGetOwnPropertyDescriptor(value, 'length');
    if (!lengthDescriptor || !intrinsicHasOwn(lengthDescriptor, 'value') ||
        !intrinsicNumberIsSafeInteger(lengthDescriptor.value) || lengthDescriptor.value < 0) {
      throw new Error('invalid array length descriptor');
    }
    const length = lengthDescriptor.value;
    if (length > MAX_CANONICAL_NODES - budget.nodes) {
      throw new Error('canonical JSON node budget exceeded');
    }
    // An array must own the non-enumerable length plus exactly its indexed
    // entries. Individual slots are checked below for sparse/accessor data.
    const ownKeys = intrinsicOwnKeys(value);
    if (ownKeys.length !== length + 1) {
      throw new Error('sparse array or unsupported array property');
    }
    const entries = [];
    for (let i = 0; i < length; i += 1) {
      const descriptor = intrinsicGetOwnPropertyDescriptor(value, intrinsicStringConverter(i));
      if (!descriptor) throw new Error('sparse array entry is not a JSON value');
      if (!intrinsicHasOwn(descriptor, 'value') || !descriptor.enumerable) {
        throw new Error('array accessor or hidden property is not JSON data');
      }
      // Read the descriptor, not value[i] or value.map: inherited methods
      // must never execute while verifying a canonical JSON digest.
      appendSnapshotEntry(entries, descriptor.value);
    }
    charge(2 + intrinsicMathMax(0, entries.length - 1));
    intrinsicReflectApply(intrinsicWeakSetAdd, active, [value]);
    try {
      let result = '[';
      for (let i = 0; i < entries.length; i += 1) {
        if (i !== 0) result += ',';
        result += encode(entries[i], depth + 1, active, budget);
      }
      return result + ']';
    } finally {
      intrinsicReflectApply(intrinsicWeakSetDelete, active, [value]);
    }
  }
  if (typeof value === 'object' && intrinsicGetPrototypeOf(value) === intrinsicObjectPrototype) {
    if (intrinsicReflectApply(intrinsicWeakSetHas, active, [value])) throw new Error('cyclic JSON reference');
    if (depth >= MAX_DEPTH) throw new Error('JSON nesting depth exceeds limit');
    const keys = intrinsicOwnKeys(value);
    // Object keys are JSON values too. Reserve one visit per key, and
    // conservatively preflight each corresponding direct child value.
    if (keys.length * 2 > MAX_CANONICAL_NODES - budget.nodes) {
      throw new Error('canonical JSON node budget exceeded');
    }
    budget.nodes += keys.length;
    // A key may itself expand greatly when escaped. Validate and charge
    // its canonical bytes before collecting or serializing object values.
    charge(2 + intrinsicMathMax(0, keys.length - 1));
    // Two passes: validate ALL keys and their byte cost before consulting
    // ANY data descriptor. A malformed later key must fail before an earlier
    // descriptor can trigger an untrusted Proxy inspection trap.
    // Use indexed traversal and indexed tuple reads: Array.prototype's
    // mutable Symbol.iterator must never drop or reorder JSON members.
    const encodedKeys = [];
    for (let keyIndex = 0; keyIndex < keys.length; keyIndex += 1) {
      const key = keys[keyIndex];
      if (typeof key !== 'string') throw new Error('symbol object key is not JSON data');
      // Key escaping adds bytes, never removes them; reject oversized raw
      // keys before normalization or JSON quote construction.
      if (intrinsicBufferByteLength(key, 'utf8') > MAX_CANONICAL_BYTES) {
        throw new Error('canonical JSON byte budget exceeded');
      }
      assertValidString(key);
      const encodedKey = intrinsicJSONStringify(key);
      charge(intrinsicBufferByteLength(encodedKey, 'utf8') + 1);
      appendSnapshotEntry(encodedKeys, [key, encodedKey]);
    }
    const entries = [];
    for (let encodedIndex = 0; encodedIndex < encodedKeys.length; encodedIndex += 1) {
      const key = encodedKeys[encodedIndex][0];
      const encodedKey = encodedKeys[encodedIndex][1];
      const descriptor = intrinsicGetOwnPropertyDescriptor(value, key);
      if (!descriptor || !intrinsicHasOwn(descriptor, 'value') || !descriptor.enumerable) {
        throw new Error('object accessor or hidden property is not JSON data');
      }
      // Snapshot only validated data descriptors; no subsequent property
      // reads are necessary, even if the supplied object is a Proxy.
      appendSnapshotEntry(entries, [key, encodedKey, descriptor.value]);
    }
    intrinsicReflectApply(intrinsicWeakSetAdd, active, [value]);
    try {
      intrinsicReflectApply(intrinsicArraySort, entries, [(leftEntry, rightEntry) => compareCodepoints(leftEntry[0], rightEntry[0])]);
      let result = '{';
      for (let i = 0; i < entries.length; i += 1) {
        if (i !== 0) result += ',';
        const encodedKey = entries[i][1];
        const entry = entries[i][2];
        result += encodedKey + ':' + encode(entry, depth + 1, active, budget);
      }
      return result + '}';
    } finally {
      intrinsicReflectApply(intrinsicWeakSetDelete, active, [value]);
    }
  }
  throw new Error('unsupported canonical JSON value type');
}

function canonicalBytes(value) {
  const payload = intrinsicBufferFrom(encode(value), 'utf8');
  if (payload.length > MAX_CANONICAL_BYTES) {
    throw new Error('canonical JSON byte budget exceeded');
  }
  return payload;
}

function digest(value) {
  const payload = canonicalBytes(value);
  const length = intrinsicBufferAlloc(8);
  intrinsicReflectApply(intrinsicWriteBigUInt64BE, length, [intrinsicBigIntConverter(payload.length)]);
  const hash = createHash('sha256');
  intrinsicReflectApply(intrinsicHashUpdate, hash, [DOMAIN]);
  intrinsicReflectApply(intrinsicHashUpdate, hash, [length]);
  intrinsicReflectApply(intrinsicHashUpdate, hash, [payload]);
  return intrinsicReflectApply(intrinsicHashDigest, hash, ['hex']);
}

assert.equal(fixture.profile, 'PALACO-CJSON-v0');
assert.equal(intrinsicReflectApply(intrinsicBufferToString, DOMAIN, ['hex']), fixture.domain_hex);
assert.equal(fixture.vectors.length, 9);
for (const vector of fixture.vectors) {
  assert.equal(intrinsicReflectApply(intrinsicBufferToString, canonicalBytes(vector.value), ['hex']), vector.canonical_hex, vector.name + ' bytes');
  assert.equal(digest(vector.value), vector.sha256, vector.name + ' digest');
}
// Independently reconstruct the complete SHA-256 framed input from the
// pinned wire contract. These tests intentionally avoid the digest() helper.
const frameDigest = (domain, lengthBytes, content) =>
  createHash('sha256').update(domain).update(lengthBytes).update(content).digest('hex');
const gatePayload = Buffer.from('{"gate":"HOLD"}', 'utf8');
const exactLengthBE = Buffer.from('000000000000000f', 'hex');
const wrongLengthLE = Buffer.from('0f00000000000000', 'hex');
const wrongLengthBE = Buffer.from('000000000000000e', 'hex');
const actualGateDigest = digest({ gate: 'HOLD' });
assert.equal(gatePayload.length, 15, 'fixture payload byte count is pinned');
assert.equal(actualGateDigest, frameDigest(DOMAIN, exactLengthBE, gatePayload),
             'domain || eight-byte big-endian byte length || payload is exact');
assert.notEqual(actualGateDigest, frameDigest(DOMAIN, wrongLengthLE, gatePayload),
                'little-endian length is not accepted as canonical framing');
assert.notEqual(actualGateDigest, frameDigest(DOMAIN, wrongLengthBE, gatePayload),
                'incorrect payload byte length alters the digest');
assert.notEqual(actualGateDigest, frameDigest(Buffer.from('PALACO-CJSON-v0', 'utf8'),
                                             exactLengthBE, gatePayload),
                'omitted zero byte in domain separator alters the digest');
assert.notEqual(actualGateDigest, frameDigest(Buffer.from('OTHER-CJSON-v0\\0', 'utf8'),
                                             exactLengthBE, gatePayload),
                'cross-domain framing alters the digest');
assert.notEqual(actualGateDigest, frameDigest(DOMAIN, exactLengthBE,
                                             Buffer.from('{"gate":"DENY"}', 'utf8')),
                'modified payload with same byte count alters the digest');
const rocketPayload = Buffer.from('{"symbol":"🚀"}', 'utf8');
const rocketByteLength = Buffer.from('0000000000000011', 'hex');
assert.equal(rocketPayload.length, 17, 'astral Unicode is four UTF-8 bytes');
assert.equal(digest({ symbol: '🚀' }),
             frameDigest(DOMAIN, rocketByteLength, rocketPayload),
             'multibyte UTF-8 payload uses byte length, never code unit count');
assert.notEqual(digest({ symbol: '🚀' }),
                frameDigest(DOMAIN, Buffer.from('000000000000000f', 'hex'),
                            rocketPayload),
                'Unicode character-count framing must fail');

const names = fixture.vectors.map((vector) => vector.name);
assert.equal(new Set(names).size, names.length, 'reference vector names must be unique');
assert.ok(names.includes('escaped_controls'));
assert.ok(names.includes('unicode_key_order'));
assert.ok(names.includes('line_separators'));
assert.ok(names.includes('numeric_key_order'));
assert.throws(() => canonicalBytes({ invalid: Number.MAX_SAFE_INTEGER + 1 }), /safe range/);
assert.throws(() => canonicalBytes({ invalid: 1.5 }), /non-integer/);
assert.throws(() => canonicalBytes({ name: 'e\u0301' }), /non-NFC/);
assert.throws(() => canonicalBytes({ name: '\ud800' }), /surrogate/);
assert.equal(digest({ b: 2, a: 1 }), digest({ a: 1, b: 2 }));
let nested = 0;
for (let i = 0; i < MAX_DEPTH; i += 1) nested = [nested];
assert.ok(canonicalBytes(nested).length > 0);
nested = [nested];
assert.throws(() => canonicalBytes(nested), /nesting depth/);

// Additional independent edge checks. These intentionally do not rely on
// Python-generated fixture hashes: the expected bytes are constructed here.
const scalarSorted = { [String.fromCodePoint(0x1f680)]: 2, [String.fromCodePoint(0xe000)]: 1 };
const sortedExpected = Buffer.concat([
  Buffer.from('{"', 'utf8'), Buffer.from('ee8080', 'hex'),
  Buffer.from('":1,"', 'utf8'), Buffer.from('f09f9a80', 'hex'),
  Buffer.from('":2}', 'utf8'),
]);
assert.deepEqual(canonicalBytes(scalarSorted), sortedExpected,
                 'astral keys must sort after U+E000 by Unicode code point');
const astralText = { symbol: String.fromCodePoint(0x1f680) };
assert.deepEqual(canonicalBytes(astralText),
                 Buffer.from('7b2273796d626f6c223a22f09f9a80227d', 'hex'),
                 'astral scalar must be UTF-8, not surrogate escape');
const escapedAstral = JSON.parse('{"symbol":"' + String.fromCharCode(92) +
                                 'ud83d' + String.fromCharCode(92) + 'ude80"}');
assert.equal(digest(astralText), digest(escapedAstral),
             'literal and escaped astral text must digest identically');
const escapedControls = { control: String.fromCharCode(0, 10, 9) };
assert.deepEqual(canonicalBytes(escapedControls),
                 Buffer.from('7b22636f6e74726f6c223a225c75303030305c6e5c74227d', 'hex'),
                 'NUL, newline and tab must use canonical JSON escapes');

// JavaScript-reserved-looking member names must stay ordinary JSON data.
// JSON.parse creates an own "__proto__" property; object literal shorthand
// would have different semantics and is deliberately not used here.
const specialKeys = JSON.parse(
  '{"prototype":"HOLD","constructor":7,"__proto__":{"polluted":true}}'
);
const specialExpected = Buffer.from(
  '{"__proto__":{"polluted":true},"constructor":7,"prototype":"HOLD"}', 'utf8'
);
assert.ok(Object.hasOwn(specialKeys, '__proto__'));
assert.ok(Object.hasOwn(specialKeys, 'constructor'));
assert.equal(Object.getPrototypeOf(specialKeys), Object.prototype);
assert.equal(({}).polluted, undefined, 'no global prototype pollution');
assert.deepEqual(canonicalBytes(specialKeys), specialExpected,
                 'special names remain sorted JSON members');
assert.equal(digest(specialKeys), createHash('sha256')
  .update(DOMAIN)
  .update(Buffer.from('0000000000000042', 'hex'))
  .update(specialExpected).digest('hex'),
  'special names must use ordinary domain-framed digest');

// Frame length is the number of canonical UTF-8 bytes, not JavaScript
// UTF-16 code units or Unicode scalar values (the astral emoji differs).
const multibyteValue = { symbol: String.fromCodePoint(0x1f680) };
const multibytePayload = canonicalBytes(multibyteValue);
assert.equal(multibytePayload.length, 17, 'canonical UTF-8 byte length');
assert.equal(intrinsicReflectApply(intrinsicBufferToString, multibytePayload, ['utf8']).length, 15,
             'UTF-16 string length must not be used for SHA-256 framing');
const multibyteFrame = Buffer.from('0000000000000011', 'hex');
const manuallyFramedDigest = createHash('sha256')
  .update(DOMAIN).update(multibyteFrame).update(multibytePayload).digest('hex');
assert.equal(digest(multibyteValue), manuallyFramedDigest,
             'digest must use eight-byte big-endian UTF-8 byte length');
const incorrectCodeUnitFrame = Buffer.from('000000000000000f', 'hex');
assert.notEqual(digest(multibyteValue), createHash('sha256')
  .update(DOMAIN).update(incorrectCodeUnitFrame).update(multibytePayload).digest('hex'),
  'UTF-16 code-unit length must not be treated as byte length');

// The canonical digest is value-based: integer -0 and 0 both encode as 0.
// This is for trusted parsed values only; JSON.parse loses decimal syntax,
// so Python's strict file reader separately checks decimal/exponent tokens.
const negativeZero = JSON.parse('{"counter":-0}');
const positiveZero = JSON.parse('{"counter":0}');
assert.ok(Object.is(negativeZero.counter, -0),
          'fixture retains the JavaScript negative-zero value');
assert.equal(intrinsicReflectApply(intrinsicBufferToString, canonicalBytes(negativeZero), ['utf8']), '{"counter":0}');
assert.equal(digest(negativeZero), digest(positiveZero),
             'integer negative zero and zero must have matching digests');
assert.equal(intrinsicReflectApply(intrinsicBufferToString, canonicalBytes({ counter: 0 }), ['utf8']), '{"counter":0}');
assert.throws(() => canonicalBytes({ counter: -0.5 }), /non-integer/,
              'nonintegral negative decimals cannot enter the digest');
assert.deepEqual(canonicalBytes({ b: -Number.MAX_SAFE_INTEGER, a: -0 }),
                 Buffer.from('{"a":0,"b":-9007199254740991}', 'utf8'),
                 'safe negative boundary and zero are encoded deterministically');

// Arrays retain order, and JSON types are never conflated in the digest.
assert.notEqual(digest({ items: ['HOLD', 'DENY', 0] }),
                digest({ items: ['DENY', 'HOLD', 0] }),
                'array reordering changes the canonical digest');
assert.equal(intrinsicReflectApply(intrinsicBufferToString, canonicalBytes({ flag: true }), ['utf8']), '{"flag":true}');
assert.equal(intrinsicReflectApply(intrinsicBufferToString, canonicalBytes({ flag: 1 }), ['utf8']), '{"flag":1}');
assert.notEqual(digest({ flag: true }), digest({ flag: 1 }),
                'boolean true is not integer one');
assert.notEqual(digest({ flag: false }), digest({ flag: 0 }),
                'boolean false is not integer zero');
assert.notEqual(digest({ value: null }), digest({}),
                'null-valued member is not an omitted member');

// In-memory JavaScript sparse arrays cannot be represented as canonical
// JSON values; inherited indexed properties cannot fill a missing own slot.
const arrayWithHole = new Array(2);
arrayWithHole[1] = 1;
assert.throws(() => canonicalBytes(arrayWithHole), /sparse array/,
              'a missing first array entry must fail closed');
assert.throws(() => canonicalBytes([0, , 2]), /sparse array/,
              'an interior hole must fail closed');
assert.throws(() => canonicalBytes([[,]]), /sparse array/,
              'a nested array hole must fail closed');
assert.deepEqual(canonicalBytes([null, 1]), Buffer.from('[null,1]', 'utf8'),
                 'an explicit null slot is valid JSON');
assert.deepEqual(canonicalBytes([0, 1, 2]), Buffer.from('[0,1,2]', 'utf8'),
                 'fully populated arrays remain valid');

// Reject JavaScript-only object shapes rather than silently dropping state
// or executing getter functions while computing integrity digests.
const symbolObject = { gate: 'HOLD' };
symbolObject[Symbol('secret')] = 'GO';
assert.throws(() => canonicalBytes(symbolObject), /symbol object key/,
              'symbol-named data must not disappear from the digest');
const getterObject = {};
Object.defineProperty(getterObject, 'gate', {
  enumerable: true, get() { throw new Error('getter must not run'); },
});
assert.throws(() => canonicalBytes(getterObject), /object accessor/,
              'object getters must not run during canonicalization');
const hiddenObject = {};
Object.defineProperty(hiddenObject, 'hidden', { value: 1, enumerable: false });
assert.throws(() => canonicalBytes(hiddenObject), /hidden property/,
              'hidden named fields must not be silently ignored');
const extraArray = [0, 1];
extraArray.description = 'HOLD';
assert.throws(() => canonicalBytes(extraArray), /unsupported array property/,
              'extra array properties must not be silently ignored');
const getterArray = [0];
Object.defineProperty(getterArray, '0', {
  enumerable: true, get() { throw new Error('array getter must not run'); },
});
assert.throws(() => canonicalBytes(getterArray), /array accessor/,
              'array getters must not run during canonicalization');
assert.deepEqual(canonicalBytes({ gate: 'HOLD', count: 1 }),
                 Buffer.from('{"count":1,"gate":"HOLD"}', 'utf8'),
                 'ordinary JSON objects remain valid');

// Reject cycles explicitly, but permit ordinary acyclic sharing: a
// shared child is serialized by value in each position.
const selfReferentialObject = {};
selfReferentialObject.self = selfReferentialObject;
assert.throws(() => canonicalBytes(selfReferentialObject), /cyclic JSON reference/,
              'direct object cycles fail closed');
const selfReferentialArray = [];
selfReferentialArray.push(selfReferentialArray);
assert.throws(() => canonicalBytes(selfReferentialArray), /cyclic JSON reference/,
              'array cycles fail closed');
const objectArrayCycle = { child: [] };
objectArrayCycle.child.push(objectArrayCycle);
assert.throws(() => canonicalBytes(objectArrayCycle), /cyclic JSON reference/,
              'mixed object-array cycles fail closed');
const sharedChild = { gate: 'HOLD' };
assert.deepEqual(canonicalBytes([sharedChild, sharedChild]),
                 Buffer.from('[{"gate":"HOLD"},{"gate":"HOLD"}]', 'utf8'),
                 'acyclic shared references are encoded by value');
assert.throws(() => canonicalBytes({ item: undefined }), /unsupported canonical JSON/,
              'undefined object values cannot silently disappear');
assert.throws(() => canonicalBytes([undefined]), /unsupported canonical JSON/,
              'undefined array elements cannot turn into null');
assert.throws(() => canonicalBytes({ item: 1n }), /unsupported canonical JSON/,
              'BigInt is not a JSON numeric value');

// Inherited array slots and overridden array methods are not trusted data.
const arrayWithInheritedSlot = [, 1];
const inheritedSlotPrototype = Object.create(Array.prototype);
Object.defineProperty(inheritedSlotPrototype, '0', {
  configurable: true, enumerable: true, value: 99,
});
Object.setPrototypeOf(arrayWithInheritedSlot, inheritedSlotPrototype);
assert.throws(() => canonicalBytes(arrayWithInheritedSlot), /unsupported array prototype/,
              'nonstandard array prototype must be denied before inherited slots are read');
const arrayWithHostileMap = [0, 1];
const hostileMapPrototype = Object.create(Array.prototype);
hostileMapPrototype.map = () => { throw new Error('inherited map must not run'); };
Object.setPrototypeOf(arrayWithHostileMap, hostileMapPrototype);
assert.throws(() => canonicalBytes(arrayWithHostileMap), /unsupported array prototype/,
              'custom array prototypes must fail without invoking inherited methods');
const hiddenIndexArray = [0];
Object.defineProperty(hiddenIndexArray, '0', {
  value: 0, enumerable: false, configurable: true,
});
assert.throws(() => canonicalBytes(hiddenIndexArray), /hidden property/,
              'nonenumerable indexed array values must fail closed');
const symbolArray = [0];
symbolArray[Symbol('secret')] = 1;
assert.throws(() => canonicalBytes(symbolArray), /unsupported array property/,
              'symbol-named array properties must not be silently dropped');

// Even a Proxy with apparently harmless data can execute arbitrary code
// through its introspection traps. Reject before any trap is invoked.
let proxyTrapCalls = 0;
const hostileProxy = new Proxy({ gate: 'HOLD' }, {
  getPrototypeOf() { proxyTrapCalls += 1; throw new Error('prototype trap executed'); },
  ownKeys() { proxyTrapCalls += 1; throw new Error('ownKeys trap executed'); },
  getOwnPropertyDescriptor() { proxyTrapCalls += 1; throw new Error('descriptor trap executed'); },
  get() { proxyTrapCalls += 1; throw new Error('get trap executed'); },
});
assert.throws(() => canonicalBytes(hostileProxy), /Proxy/,
              'object Proxy must fail before JavaScript inspection traps run');
assert.throws(() => canonicalBytes({ nested: [hostileProxy] }), /Proxy/,
              'nested Proxy must be rejected before inspection');
assert.equal(proxyTrapCalls, 0, 'Proxy rejection did not execute any traps');
const revokedProxy = Proxy.revocable({ gate: 'HOLD' }, {});
revokedProxy.revoke();
assert.throws(() => canonicalBytes(revokedProxy.proxy), /Proxy/,
              'revoked Proxy must fail closed before prototype inspection');

// Non-JSON JavaScript objects must not be silently converted by
// JSON.stringify's special-case serialization or dropped as empty objects.
for (const [name, candidate] of [
  ['Date', new Date('2026-01-01T00:00:00Z')],
  ['Map', new Map([['gate', 'HOLD']])],
  ['Set', new Set([1])],
  ['RegExp', /HOLD/],
  ['Uint8Array', new Uint8Array([1, 2])],
  ['boxed Number', new Number(1)],
  ['boxed String', new String('HOLD')],
  ['boxed Boolean', new Boolean(false)],
]) {
  assert.throws(() => canonicalBytes(candidate), /unsupported canonical JSON/,
                name + ' must not be coerced into canonical JSON');
}
assert.throws(() => canonicalBytes({ value: Number.NaN }), /safe range/,
              'NaN must never enter a digest');
assert.throws(() => canonicalBytes({ value: Number.POSITIVE_INFINITY }), /safe range/,
              'Infinity must never enter a digest');
assert.throws(() => canonicalBytes({ value: Number.NEGATIVE_INFINITY }), /safe range/,
              'negative Infinity must never enter a digest');
assert.throws(() => canonicalBytes({ value: Number.MAX_SAFE_INTEGER + 1 }), /safe range/,
              'unsafe integers must never enter a digest');
assert.deepEqual(canonicalBytes({ value: Number.MAX_SAFE_INTEGER }),
                 Buffer.from('{"value":9007199254740991}', 'utf8'),
                 'positive interoperable safe integer remains supported');
assert.deepEqual(canonicalBytes({ value: -Number.MAX_SAFE_INTEGER }),
                 Buffer.from('{"value":-9007199254740991}', 'utf8'),
                 'negative interoperable safe integer remains supported');

// A compact shared DAG must not expand into unbounded serialized output.
let expansion = [0];
for (let i = 0; i < 18; i += 1) expansion = [expansion, expansion];
assert.throws(() => canonicalBytes(expansion), /node budget/,
              'exponential shared DAG must fail within the traversal budget');
assert.throws(() => canonicalBytes({ value: 'x'.repeat(MAX_CANONICAL_BYTES) }),
              /byte budget/,
              'oversized UTF-8 output must fail closed');
let smallShared = [0];
for (let i = 0; i < 8; i += 1) smallShared = [smallShared, smallShared];
assert.ok(canonicalBytes(smallShared).length > 0,
          'small acyclic shared DAG remains supported');

// Byte-budget metering must include every serialized key, colon, comma,
// bracket and escaped character; exact boundary succeeds and +1 fails.
const exactByteLimit = { v: 'x'.repeat(MAX_CANONICAL_BYTES - 8) };
assert.equal(canonicalBytes(exactByteLimit).length, MAX_CANONICAL_BYTES,
             'exactly 1 MiB of canonical UTF-8 is permitted');
assert.throws(() => canonicalBytes({ v: 'x'.repeat(MAX_CANONICAL_BYTES - 7) }),
              /byte budget/, 'one extra encoded byte is denied');
assert.throws(() => canonicalBytes({ v: String.fromCharCode(10).repeat(MAX_CANONICAL_BYTES / 2) }),
              /byte budget/, 'escaped JSON must be charged by encoded bytes');
let sharedObjectDAG = { value: 0 };
for (let i = 0; i < 18; i += 1) {
  sharedObjectDAG = { left: sharedObjectDAG, right: sharedObjectDAG };
}
assert.throws(() => canonicalBytes(sharedObjectDAG), /budget/,
              'shared object DAGs must share node and byte budgets');

// The full node budget includes object *keys* as well as their values.
assert.equal(canonicalBytes(Array(99_999).fill(0)).length, 199_999,
             'exact 100,000 visits including the array root are permitted');
assert.throws(() => canonicalBytes(Array(100_000).fill(0)), /node budget/,
              'collection fanout above the visit budget is rejected early');
const objectAtNodeLimit = Object.fromEntries(
  Array.from({ length: 49_999 }, (_, i) => [String(i), 0])
);
assert.ok(canonicalBytes(objectAtNodeLimit).length > 0,
          'one root and 49,999 key/value pairs fit the node budget');
const objectBeyondNodeLimit = Object.fromEntries(
  Array.from({ length: 50_000 }, (_, i) => [String(i), 0])
);
assert.throws(() => canonicalBytes(objectBeyondNodeLimit), /node budget/,
              'a 50,000-member object requires 100,001 node visits');

// Key validation remains strict for ordinary objects; Proxy objects are
// denied earlier rather than being inspected to discover an invalid key.
const hugeKey = 'k'.repeat(MAX_CANONICAL_BYTES);
assert.throws(() => canonicalBytes({ [hugeKey]: 0 }), /byte budget/,
              'oversized ordinary object key is denied');
const newlineKey = String.fromCharCode(10).repeat(MAX_CANONICAL_BYTES / 2);
assert.throws(() => canonicalBytes({ [newlineKey]: 0 }), /byte budget/,
              'escaped key growth counts actual serialized bytes');
const decomposedKey = 'e' + String.fromCharCode(0x301);
assert.throws(() => canonicalBytes({ [decomposedKey]: 0 }), /non-NFC/,
              'non-NFC ordinary object keys remain forbidden');
assert.throws(() => canonicalBytes({ gate: 'HOLD', [decomposedKey]: 1 }),
              /non-NFC/, 'later malformed key must be denied');
assert.throws(() => canonicalBytes({ gate: 'HOLD', [hugeKey]: 1 }),
              /byte budget/, 'later oversized key must be denied');
assert.deepEqual(canonicalBytes({ [String.fromCharCode(10)]: 0 }),
                 Buffer.from('7b225c6e223a307d', 'hex'),
                 'small escaped object key retains pinned canonical bytes');
const firstValidThenSymbol = { gate: 'HOLD' };
firstValidThenSymbol[Symbol('hidden')] = 1;
assert.throws(() => canonicalBytes(firstValidThenSymbol), /symbol object key/,
              'symbol keys remain fail-closed in the complete key pass');
assert.deepEqual(canonicalBytes({ z: 1, a: 2 }),
                 Buffer.from('{"a":2,"z":1}', 'utf8'),
                 'valid object order and canonical bytes remain unchanged');

// Align with Python's exact built-in-list rule: custom Array subclasses
// are not part of the restricted canonical JSON input profile.
class CustomJSONLikeArray extends Array {
  [Symbol.iterator]() {
    throw new Error('custom array iterator must not execute');
  }
}
assert.throws(() => canonicalBytes(new CustomJSONLikeArray(1, 2)),
              /unsupported array prototype/,
              'Array subclass must not be treated as a built-in JSON array');
const customArray = [0, 1];
Object.setPrototypeOf(customArray, null);
assert.throws(() => canonicalBytes(customArray), /unsupported array prototype/,
              'null-prototype arrays are not JSON inputs');
assert.deepEqual(canonicalBytes([0, { gate: 'HOLD' }]),
                 Buffer.from('[0,{"gate":"HOLD"}]', 'utf8'),
                 'standard plain arrays remain canonical');

// The reference encoder must not delegate canonical array/object traversal
// to mutable Array.prototype.map/filter/sort methods.
const originalMethods = {
  map: Array.prototype.map,
  filter: Array.prototype.filter,
  sort: Array.prototype.sort,
};
let encodedWithAlteredMethods;
try {
  const forbidden = () => { throw new Error('mutable Array.prototype method invoked'); };
  Array.prototype.map = forbidden;
  Array.prototype.filter = forbidden;
  Array.prototype.sort = forbidden;
  encodedWithAlteredMethods = canonicalBytes({ z: [2, 1], a: { y: true, x: null } });
} finally {
  Array.prototype.map = originalMethods.map;
  Array.prototype.filter = originalMethods.filter;
  Array.prototype.sort = originalMethods.sort;
}
assert.deepEqual(encodedWithAlteredMethods,
                 Buffer.from('{"a":{"x":null,"y":true},"z":[2,1]}', 'utf8'),
                 'canonical bytes unaffected by post-initialization prototype method overrides');
assert.equal(digest({ z: [2, 1], a: { y: true, x: null } }),
             digest({ a: { x: null, y: true }, z: [2, 1] }),
             'deterministic digest remains independent of object insertion order');

// Later global monkeypatches must not redirect the reference encoder's
// JSON quoting or own-property validation. Restore every builtin reliably.
const intrinsicMutationTargets = [
  [JSON, 'stringify'],
  [Reflect, 'ownKeys'],
  [Object, 'getPrototypeOf'],
  [Object, 'getOwnPropertyDescriptor'],
  [Object, 'hasOwn'],
  [Array, 'isArray'],
];
const originalIntrinsicMethods = intrinsicMutationTargets.map(([owner, name]) =>
  [owner, name, owner[name]]
);
let bytesWithMutatedIntrinsics;
try {
  for (const [owner, name] of intrinsicMutationTargets) {
    owner[name] = () => { throw new Error('mutated intrinsic must never execute'); };
  }
  bytesWithMutatedIntrinsics = canonicalBytes({ z: [1, null], a: 'HOLD' });
} finally {
  for (const [owner, name, original] of originalIntrinsicMethods) {
    owner[name] = original;
  }
}
assert.deepEqual(bytesWithMutatedIntrinsics,
                 Buffer.from('{"a":"HOLD","z":[1,null]}', 'utf8'),
                 'canonical output unaffected by late global intrinsic mutation');
assert.equal(digest({ z: [1, null], a: 'HOLD' }),
             digest({ a: 'HOLD', z: [1, null] }),
             'deterministic digest continues after restoring global functions');

// Later mutations to Unicode primitives must not relax NFC validation
// or change scalar-value ordering between BMP and astral object keys.
const originalUnicodeMethods = [
  [String.prototype, 'normalize', String.prototype.normalize],
  [String.prototype, 'charCodeAt', String.prototype.charCodeAt],
  [String.prototype, 'codePointAt', String.prototype.codePointAt],
  [Array, 'from', Array.from],
];
let unicodeBytesAfterMonkeypatch;
try {
  for (const [owner, name] of originalUnicodeMethods) {
    owner[name] = () => { throw new Error('mutable Unicode helper executed'); };
  }
  unicodeBytesAfterMonkeypatch = canonicalBytes({
    [String.fromCodePoint(0x1f680)]: 2,
    [String.fromCodePoint(0xe000)]: 1,
  });
  assert.throws(() => canonicalBytes({ invalid: 'e' + String.fromCharCode(0x301) }),
                /non-NFC/, 'NFC validation remains active after prototype mutation');
  assert.throws(() => canonicalBytes({ invalid: String.fromCharCode(0xd800) }),
                /surrogate/, 'surrogate checks remain active after prototype mutation');
} finally {
  for (const [owner, name, original] of originalUnicodeMethods) {
    owner[name] = original;
  }
}
assert.deepEqual(unicodeBytesAfterMonkeypatch, sortedExpected,
                 'Unicode scalar sorting remains deterministic after intrinsic mutation');

// Array Proxy traps can be equally hostile; deny before reading its length.
let arrayTrapCalls = 0;
const hostileArrayProxy = new Proxy([0, 1], {
  get() { arrayTrapCalls += 1; throw new Error('array get trap executed'); },
  getPrototypeOf() { arrayTrapCalls += 1; throw new Error('array prototype trap executed'); },
  getOwnPropertyDescriptor() { arrayTrapCalls += 1; throw new Error('array descriptor trap executed'); },
});
assert.throws(() => canonicalBytes(hostileArrayProxy), /Proxy/,
              'array Proxy must be denied before length inspection');
assert.throws(() => canonicalBytes({ nested: hostileArrayProxy }), /Proxy/,
              'nested array Proxy must be denied');
assert.equal(arrayTrapCalls, 0, 'array Proxy rejection did not execute traps');
const additionalArrayProperty = [0, 1];
Object.defineProperty(additionalArrayProperty, 'hidden', {
  value: 'surprise', enumerable: false,
});
assert.throws(() => canonicalBytes(additionalArrayProperty),
              /sparse array or unsupported array property/,
              'additional own properties on ordinary arrays are still denied');
assert.deepEqual(canonicalBytes([]), Buffer.from('[]', 'utf8'),
                 'empty standard arrays remain canonical');

// Late changes to number and length-related global helpers must not
// let unsafe numbers pass or alter canonical index/number serialization.
const savedNumericIntrinsics = {
  String: globalThis.String,
  safeInteger: Number.isSafeInteger,
  max: Math.max,
};
let numericBytesAfterMutation;
try {
  globalThis.String = () => { throw new Error('mutated String converter executed'); };
  Number.isSafeInteger = () => { throw new Error('mutated safe-integer check executed'); };
  Math.max = () => { throw new Error('mutated max helper executed'); };
  numericBytesAfterMutation = canonicalBytes({ items: [0, -1, 9007199254740991] });
  assert.throws(() => canonicalBytes({ n: Number.MAX_SAFE_INTEGER + 1 }),
                /safe range/, 'out-of-range number stays rejected');
  assert.throws(() => canonicalBytes({ n: 0.5 }),
                /non-integer/, 'fractional number stays rejected');
} finally {
  globalThis.String = savedNumericIntrinsics.String;
  Number.isSafeInteger = savedNumericIntrinsics.safeInteger;
  Math.max = savedNumericIntrinsics.max;
}
assert.deepEqual(numericBytesAfterMutation,
                 Buffer.from('{"items":[0,-1,9007199254740991]}', 'utf8'),
                 'numeric serialization and indexed arrays survive late global mutations');

// Buffer's UTF-8 byte counter and constructor are mutable static methods.
// A late override must never weaken canonical byte budgets or digest framing.
const savedBufferMethods = {
  byteLength: Buffer.byteLength,
  from: Buffer.from,
  alloc: Buffer.alloc,
};
const expectedBufferBytes = Buffer.from('{"emoji":"🚀","z":[0,1]}', 'utf8');
const expectedBufferDigest = digest({ z: [0, 1], emoji: '🚀' });
let bytesAfterBufferMutation;
let digestAfterBufferMutation;
try {
  Buffer.byteLength = () => { throw new Error('mutated Buffer.byteLength executed'); };
  Buffer.from = () => { throw new Error('mutated Buffer.from executed'); };
  Buffer.alloc = () => { throw new Error('mutated Buffer.alloc executed'); };
  bytesAfterBufferMutation = canonicalBytes({ z: [0, 1], emoji: '🚀' });
  digestAfterBufferMutation = digest({ emoji: '🚀', z: [0, 1] });
  assert.throws(() => canonicalBytes({ text: 'x'.repeat(MAX_CANONICAL_BYTES) }),
                /byte budget/, 'UTF-8 output limit remains enforced with mutated Buffer');
} finally {
  Buffer.byteLength = savedBufferMethods.byteLength;
  Buffer.from = savedBufferMethods.from;
  Buffer.alloc = savedBufferMethods.alloc;
}
assert.deepEqual(bytesAfterBufferMutation, expectedBufferBytes,
                 'canonical bytes remain stable despite late Buffer mutations');
assert.equal(digestAfterBufferMutation, expectedBufferDigest,
             'digest framing remains stable despite late Buffer mutations');

// Crypto hash methods, digest length framing and BigInt are also
// public mutable call sites; late changes must not alter SHA-256 results.
const hashMethodPrototype = Object.getPrototypeOf(createHash('sha256'));
const savedDigestMethods = {
  update: hashMethodPrototype.update,
  digest: hashMethodPrototype.digest,
  writeBigUInt64BE: Buffer.prototype.writeBigUInt64BE,
  BigInt: globalThis.BigInt,
};
const digestInput = { z: [0, 1], emoji: '🚀' };
const expectedDigestWithPinnedMethods = digest(digestInput);
let digestWithAlteredMethods;
try {
  const forbidden = () => { throw new Error('mutated digest method executed'); };
  hashMethodPrototype.update = forbidden;
  hashMethodPrototype.digest = forbidden;
  Buffer.prototype.writeBigUInt64BE = forbidden;
  globalThis.BigInt = forbidden;
  digestWithAlteredMethods = digest({ emoji: '🚀', z: [0, 1] });
} finally {
  hashMethodPrototype.update = savedDigestMethods.update;
  hashMethodPrototype.digest = savedDigestMethods.digest;
  Buffer.prototype.writeBigUInt64BE = savedDigestMethods.writeBigUInt64BE;
  globalThis.BigInt = savedDigestMethods.BigInt;
}
assert.equal(digestWithAlteredMethods, expectedDigestWithPinnedMethods,
             'digest and length frame must survive late hash prototype mutations');

// Cycle detection must retain the original WeakSet semantics even when
// third-party code replaces publicly mutable WeakSet prototype methods.
const originalWeakSetMethods = {
  has: WeakSet.prototype.has,
  add: WeakSet.prototype.add,
  delete: WeakSet.prototype.delete,
};
const directCycleAfterMutation = [];
directCycleAfterMutation[0] = directCycleAfterMutation;
const objectCycleAfterMutation = { gate: 'HOLD' };
objectCycleAfterMutation.child = objectCycleAfterMutation;
let weakSetMutationBytes;
try {
  const forbidden = () => { throw new Error('mutated WeakSet method executed'); };
  WeakSet.prototype.has = forbidden;
  WeakSet.prototype.add = forbidden;
  WeakSet.prototype.delete = forbidden;
  weakSetMutationBytes = canonicalBytes({ a: [1, 2], z: { gate: 'HOLD' } });
  assert.throws(() => canonicalBytes(directCycleAfterMutation), /cyclic JSON reference/,
                'array cycles still fail when WeakSet prototype methods are mutated');
  assert.throws(() => canonicalBytes(objectCycleAfterMutation), /cyclic JSON reference/,
                'object cycles still fail when WeakSet prototype methods are mutated');
} finally {
  WeakSet.prototype.has = originalWeakSetMethods.has;
  WeakSet.prototype.add = originalWeakSetMethods.add;
  WeakSet.prototype.delete = originalWeakSetMethods.delete;
}
assert.deepEqual(weakSetMutationBytes, Buffer.from('{"a":[1,2],"z":{"gate":"HOLD"}}'),
                 'acyclic encoding remains deterministic after WeakSet method overrides');

// Global constructors are mutable in JavaScript. The accepted container
// identity and fresh ancestor set must remain stable after initialization.
const originalContainerGlobals = {
  Object: globalThis.Object,
  Array: globalThis.Array,
  WeakSet: globalThis.WeakSet,
};
const expectedContainerBytes = Buffer.from('{"a":[0,1],"z":{"gate":"HOLD"}}');
let bytesWithReplacedConstructors;
try {
  const forbidden = () => { throw new Error('mutated global container constructor executed'); };
  globalThis.Object = forbidden;
  globalThis.Array = forbidden;
  globalThis.WeakSet = forbidden;
  bytesWithReplacedConstructors = canonicalBytes({ z: { gate: 'HOLD' }, a: [0, 1] });
  const cyclic = {};
  cyclic.self = cyclic;
  assert.throws(() => canonicalBytes(cyclic), /cyclic JSON reference/,
                'object cycles are rejected with constructor globals replaced');
  assert.throws(() => canonicalBytes([0, { invalid: undefined }]),
                /unsupported canonical JSON/,
                'non-JSON values remain denied after constructor replacement');
} finally {
  globalThis.Object = originalContainerGlobals.Object;
  globalThis.Array = originalContainerGlobals.Array;
  globalThis.WeakSet = originalContainerGlobals.WeakSet;
}
assert.deepEqual(bytesWithReplacedConstructors, expectedContainerBytes,
                 'canonicalization uses captured container identities and WeakSet constructor');

// A grossly oversized raw string/key must fail at the cheap UTF-8 input
// bound, before potentially expensive NFC normalization. The same malformed
// Unicode remains a non-NFC error when the value fits within that bound.
const oversizedDecomposedText = 'e' + String.fromCharCode(0x301) +
                                'x'.repeat(MAX_CANONICAL_BYTES);
assert.throws(() => canonicalBytes(oversizedDecomposedText), /byte budget/,
              'oversized string is refused before NFC normalization');
assert.throws(() => canonicalBytes({ [oversizedDecomposedText]: 0 }), /byte budget/,
              'oversized object key is refused before NFC normalization');
assert.throws(() => canonicalBytes('e' + String.fromCharCode(0x301)), /non-NFC/,
              'small non-NFC string is still rejected as Unicode invalid');
assert.throws(() => canonicalBytes({ ['e' + String.fromCharCode(0x301)]: 0 }),
              /non-NFC/, 'small non-NFC key is still rejected');

// Descriptor snapshots and validated key snapshots must not rely on the
// mutable Array.prototype.push method. Silent no-op overrides could
// otherwise omit JSON members or elements from the canonical digest.
const originalArrayPush = Array.prototype.push;
const pushRegressionInput = { z: [1, { gate: 'HOLD' }], a: 2 };
const expectedPushRegressionBytes = Buffer.from('{"a":2,"z":[1,{"gate":"HOLD"}]}', 'utf8');
const expectedPushRegressionDigest = digest(pushRegressionInput);
let bytesWithNoopPush;
let digestWithNoopPush;
try {
  Array.prototype.push = () => 0;
  bytesWithNoopPush = canonicalBytes(pushRegressionInput);
  digestWithNoopPush = digest({ a: 2, z: [1, { gate: 'HOLD' }] });
  assert.throws(() => canonicalBytes({ nested: [undefined] }),
                /unsupported canonical JSON/,
                'invalid array values remain rejected despite push replacement');
  assert.throws(() => canonicalBytes({ nested: [{ bad: undefined }] }),
                /unsupported canonical JSON/,
                'invalid object values remain rejected despite push replacement');
} finally {
  Array.prototype.push = originalArrayPush;
}
assert.deepEqual(bytesWithNoopPush, expectedPushRegressionBytes,
                 'canonical members and elements are retained despite a no-op push');
assert.equal(digestWithNoopPush, expectedPushRegressionDigest,
             'SHA-256 digest remains stable after late push replacement');

// A silent override of Array.prototype[Symbol.iterator] could previously
// drop object keys and tuple fields during serialization without throwing.
const originalArrayIterator = Array.prototype[Symbol.iterator];
const iteratorInput = { z: [{ gate: 'HOLD' }, 7], a: 2, empty: [] };
const iteratorExpectedBytes = Buffer.from('{"a":2,"empty":[],"z":[{"gate":"HOLD"},7]}', 'utf8');
const iteratorExpectedDigest = digest(iteratorInput);
let iteratorMutationBytes;
let iteratorMutationDigest;
let iteratorInvalidRejected = false;
try {
  Array.prototype[Symbol.iterator] = function* emptyArrayIterator() {};
  iteratorMutationBytes = canonicalBytes(iteratorInput);
  iteratorMutationDigest = digest({ empty: [], z: [{ gate: 'HOLD' }, 7], a: 2 });
  try {
    canonicalBytes({ gate: 'HOLD', ignored: undefined });
  } catch (error) {
    iteratorInvalidRejected = /unsupported canonical JSON/.test(error.message);
  }
} finally {
  Array.prototype[Symbol.iterator] = originalArrayIterator;
}
assert.deepEqual(iteratorMutationBytes, iteratorExpectedBytes,
                 'all keys and tuple fields survive a silent iterable override');
assert.equal(iteratorMutationDigest, iteratorExpectedDigest,
             'digest stays stable when array iterators are replaced');
assert.ok(iteratorInvalidRejected, 'invalid object member cannot disappear with a no-op iterator');

// Captured Array.prototype.push still consults inherited numeric setters.
// Canonical snapshots must create their own indexes without invoking them.
const inheritedZeroDescriptor = Object.getOwnPropertyDescriptor(Array.prototype, '0');
let inheritedSetterCalls = 0;
let inheritedSetterCanonical;
let inheritedSetterDigest;
try {
  Object.defineProperty(Array.prototype, '0', {
    configurable: true,
    set() {
      inheritedSetterCalls += 1;
      throw new Error('inherited array index setter executed');
    },
  });
  inheritedSetterCanonical = canonicalBytes({ z: [1, 2], a: { gate: 'HOLD' } });
  inheritedSetterDigest = digest({ a: { gate: 'HOLD' }, z: [1, 2] });
} finally {
  if (inheritedZeroDescriptor) {
    Object.defineProperty(Array.prototype, '0', inheritedZeroDescriptor);
  } else {
    delete Array.prototype[0];
  }
}
assert.equal(inheritedSetterCalls, 0,
             'canonical snapshot construction never calls inherited index setters');
assert.deepEqual(inheritedSetterCanonical,
                 Buffer.from('{"a":{"gate":"HOLD"},"z":[1,2]}', 'utf8'),
                 'snapshot construction preserves exact canonical bytes');
assert.equal(inheritedSetterDigest, digest({ a: { gate: 'HOLD' }, z: [1, 2] }),
             'snapshot construction preserves digest framing and payload');

// A setter beyond index zero must likewise be bypassed when multiple
// snapshot entries, object keys and descriptor tuples are collected.
const inheritedLaterIndexes = [1, 2];
const originalLaterDescriptors = inheritedLaterIndexes.map(
  (index) => Object.getOwnPropertyDescriptor(Array.prototype, String(index))
);
const laterIndexInput = { z: [1, 2, 3], b: { c: 4, a: 5, d: 6 }, a: 7 };
const laterIndexExpected = Buffer.from(
  '{"a":7,"b":{"a":5,"c":4,"d":6},"z":[1,2,3]}', 'utf8'
);
let laterIndexSetterCalls = 0;
let laterIndexCanonical;
let laterIndexDigest;
let laterIndexInvalidError;
try {
  for (const index of inheritedLaterIndexes) {
    Object.defineProperty(Array.prototype, String(index), {
      configurable: true,
      set() {
        laterIndexSetterCalls += 1;
        throw new Error('inherited later array index setter executed');
      },
    });
  }
  laterIndexCanonical = canonicalBytes(laterIndexInput);
  laterIndexDigest = digest(laterIndexInput);
  try {
    canonicalBytes({ a: 1, b: 2, c: undefined });
  } catch (error) {
    laterIndexInvalidError = error;
  }
} finally {
  for (let i = 0; i < inheritedLaterIndexes.length; i += 1) {
    const index = String(inheritedLaterIndexes[i]);
    const original = originalLaterDescriptors[i];
    if (original) Object.defineProperty(Array.prototype, index, original);
    else delete Array.prototype[index];
  }
}
assert.equal(laterIndexSetterCalls, 0,
             'neither inherited later numeric setter was executed');
assert.deepEqual(laterIndexCanonical, laterIndexExpected,
                 'multiple snapshot entries bypass inherited index 1/2 setters');
assert.equal(laterIndexDigest, createHash('sha256')
  .update(DOMAIN).update(Buffer.from('000000000000002b', 'hex'))
  .update(laterIndexExpected).digest('hex'),
  'index 1/2 setters cannot change digest payload or framing');
assert.match(laterIndexInvalidError?.message ?? '', /unsupported canonical JSON/,
             'invalid third member still fails closed with inherited setters');

// A numeric accessor inherited from Object.prototype reaches ordinary arrays
// through Array.prototype. Own descriptor snapshots must neither invoke that
// getter nor assign through the setter. Sparse array slots still fail closed.
const objectPrototypeZero = Object.getOwnPropertyDescriptor(Object.prototype, '0');
const objectPrototypeOne = Object.getOwnPropertyDescriptor(Object.prototype, '1');
const objectPrototypeInput = { z: [4, 5], a: { x: 1, y: 2 } };
let inheritedObjectGetterCalls = 0;
let inheritedObjectSetterCalls = 0;
let objectPrototypeBytes;
let objectPrototypeDigest;
let sparseObjectPrototypeError;
try {
  Object.defineProperty(Object.prototype, '0', {
    configurable: true,
    get() {
      inheritedObjectGetterCalls += 1;
      throw new Error('inherited Object.prototype numeric getter executed');
    },
  });
  Object.defineProperty(Object.prototype, '1', {
    configurable: true,
    set(_) {
      inheritedObjectSetterCalls += 1;
      throw new Error('inherited Object.prototype numeric setter executed');
    },
  });
  objectPrototypeBytes = canonicalBytes(objectPrototypeInput);
  objectPrototypeDigest = digest(objectPrototypeInput);
  try {
    canonicalBytes([, 7]);
  } catch (error) {
    sparseObjectPrototypeError = error;
  }
} finally {
  if (objectPrototypeZero) Object.defineProperty(Object.prototype, '0', objectPrototypeZero);
  else delete Object.prototype[0];
  if (objectPrototypeOne) Object.defineProperty(Object.prototype, '1', objectPrototypeOne);
  else delete Object.prototype[1];
}
assert.equal(inheritedObjectGetterCalls, 0,
             'canonical snapshots never read inherited Object.prototype numeric getters');
assert.equal(inheritedObjectSetterCalls, 0,
             'canonical snapshots never assign to inherited Object.prototype numeric setters');
const objectPrototypeExpected = Buffer.from('{"a":{"x":1,"y":2},"z":[4,5]}', 'utf8');
assert.deepEqual(objectPrototypeBytes, objectPrototypeExpected,
                 'inherited Object.prototype accessors cannot affect canonical bytes');
assert.equal(objectPrototypeDigest, digest(objectPrototypeInput),
             'inherited Object.prototype accessors cannot affect SHA-256 digest');
assert.match(sparseObjectPrototypeError?.message ?? '', /sparse array/,
             'inherited Object.prototype numeric accessors cannot fill sparse slots');

// Function.prototype.call may be mutated after verifier initialization.
// A captured Reflect.apply must preserve all canonicalization operations.
const originalFunctionCallDescriptor = Object.getOwnPropertyDescriptor(Function.prototype, 'call');
let callMutationCanonical;
let callMutationDigest;
let callMutationInvalidError;
let hostileCallInvocations = 0;
try {
  Object.defineProperty(Function.prototype, 'call', {
    configurable: true, writable: true,
    value: function hostileCall() {
      hostileCallInvocations += 1;
      throw new Error('mutated Function.prototype.call was executed');
    },
  });
  const sample = { z: [1, { gate: 'HOLD' }], a: 'é' };
  callMutationCanonical = canonicalBytes(sample);
  callMutationDigest = digest(sample);
  try { canonicalBytes({ invalid: undefined }); }
  catch (error) { callMutationInvalidError = error; }
} finally {
  Object.defineProperty(Function.prototype, 'call', originalFunctionCallDescriptor);
}
const callMutationExpected = Buffer.from('{"a":"é","z":[1,{"gate":"HOLD"}]}', 'utf8');
assert.deepEqual(callMutationCanonical, callMutationExpected,
                 'canonical bytes do not depend on mutable Function.prototype.call');
assert.equal(callMutationDigest, digest({ a: 'é', z: [1, { gate: 'HOLD' }] }),
             'digest remains stable after Function.prototype.call replacement');
assert.match(callMutationInvalidError?.message ?? '', /unsupported canonical JSON/,
             'invalid values continue to fail closed under Function.prototype.call mutation');
assert.equal(hostileCallInvocations, 0,
             'verifier did not invoke the hostile Function.prototype.call');

// A captured Reflect.apply must remain usable when the public reflection
// function and Function.prototype.apply are replaced after initialization.
// Mutate only during canonicalization; restore descriptors before assertions
// or diagnostics, because test frameworks may rely on these global methods.
const originalReflectApplyDescriptor = Object.getOwnPropertyDescriptor(Reflect, 'apply');
const originalFunctionApplyDescriptor = Object.getOwnPropertyDescriptor(Function.prototype, 'apply');
let hostileReflectApplyCalls = 0;
let hostileFunctionApplyCalls = 0;
let pinnedApplyBytes;
let pinnedApplyDigest;
let pinnedApplyInvalidError;
const pinnedApplyInput = { z: [{ gate: 'HOLD' }, 3], a: 'é' };
try {
  Object.defineProperty(Reflect, 'apply', {
    configurable: true, writable: true,
    value() {
      hostileReflectApplyCalls += 1;
      throw new Error('mutated Reflect.apply executed');
    },
  });
  Object.defineProperty(Function.prototype, 'apply', {
    configurable: true, writable: true,
    value() {
      hostileFunctionApplyCalls += 1;
      throw new Error('mutated Function.prototype.apply executed');
    },
  });
  pinnedApplyBytes = canonicalBytes(pinnedApplyInput);
  pinnedApplyDigest = digest(pinnedApplyInput);
  try { canonicalBytes({ invalid: undefined }); }
  catch (error) { pinnedApplyInvalidError = error; }
} finally {
  Object.defineProperty(Reflect, 'apply', originalReflectApplyDescriptor);
  Object.defineProperty(Function.prototype, 'apply', originalFunctionApplyDescriptor);
}
const pinnedApplyExpected = Buffer.from('{"a":"é","z":[{"gate":"HOLD"},3]}', 'utf8');
assert.equal(hostileReflectApplyCalls, 0,
             'canonicalizer did not consult mutable Reflect.apply after capture');
assert.equal(hostileFunctionApplyCalls, 0,
             'canonicalizer did not consult mutable Function.prototype.apply');
assert.deepEqual(pinnedApplyBytes, pinnedApplyExpected,
                 'canonical bytes are stable under public apply-method replacement');
assert.equal(pinnedApplyDigest, digest(pinnedApplyInput),
             'domain-separated digest stays stable under apply-method replacement');
assert.match(pinnedApplyInvalidError?.message ?? '', /unsupported canonical JSON/,
             'unsupported input still fails closed under apply-method replacement');

// A late replacement of object-reflection entry points must not affect
// the pinned descriptor snapshot path or silently omit JSON members.
// Hostile globals are restored before the test library is called.
const reflectionTargets = [
  [Object, 'defineProperty'],
  [Object, 'getOwnPropertyDescriptor'],
  [Reflect, 'ownKeys'],
];
const originalReflectionDescriptors = reflectionTargets.map(
  ([target, key]) => intrinsicGetOwnPropertyDescriptor(target, key)
);
const hostileReflectionCalls = [0, 0, 0];
const reflectionInput = { z: [3, { gate: 'HOLD' }], b: 2, a: 1 };
let reflectionCanonical;
let reflectionDigest;
let reflectionInvalidError;
let reflectionSparseError;
try {
  for (let i = 0; i < reflectionTargets.length; i += 1) {
    const [target, key] = reflectionTargets[i];
    intrinsicDefineProperty(target, key, {
      configurable: true, writable: true,
      value() {
        hostileReflectionCalls[i] += 1;
        throw new Error('mutated object reflection intrinsic executed');
      },
    });
  }
  reflectionCanonical = canonicalBytes(reflectionInput);
  reflectionDigest = digest(reflectionInput);
  try { canonicalBytes({ a: 1, hidden: undefined }); }
  catch (error) { reflectionInvalidError = error; }
  try { canonicalBytes([, 1]); }
  catch (error) { reflectionSparseError = error; }
} finally {
  for (let i = 0; i < reflectionTargets.length; i += 1) {
    const [target, key] = reflectionTargets[i];
    intrinsicDefineProperty(target, key, originalReflectionDescriptors[i]);
  }
}
const reflectionExpected = Buffer.from(
  '{"a":1,"b":2,"z":[3,{"gate":"HOLD"}]}', 'utf8'
);
assert.deepEqual(hostileReflectionCalls, [0, 0, 0],
                 'no late reflection override was called by the verifier');
assert.deepEqual(reflectionCanonical, reflectionExpected,
                 'late reflection replacement cannot omit or reorder members');
assert.equal(reflectionDigest, digest(reflectionInput),
             'SHA-256 framed digest is unchanged by late reflection replacements');
assert.match(reflectionInvalidError?.message ?? '', /unsupported canonical JSON/,
             'invalid object member cannot disappear under reflection mutation');
assert.match(reflectionSparseError?.message ?? '', /sparse array/,
             'sparse arrays remain rejected under reflection mutation');

// A late override of shape/type checks must not influence the pinned JSON
// classifier. Preserve the exact descriptors and restore them before asserts.
const shapeGuardTargets = [
  [Object, 'getPrototypeOf'],
  [Object, 'hasOwn'],
  [Array, 'isArray'],
  [Number, 'isSafeInteger'],
];
const shapeGuardDescriptors = shapeGuardTargets.map(
  ([target, key]) => intrinsicGetOwnPropertyDescriptor(target, key)
);
const shapeGuardCalls = [0, 0, 0, 0];
const shapeGuardInput = { z: [1, { gate: 'HOLD' }], a: 2 };
let shapeGuardCanonical;
let shapeGuardDigest;
let shapeGuardInvalidError;
let shapeGuardArrayError;
try {
  for (let i = 0; i < shapeGuardTargets.length; i += 1) {
    const [target, key] = shapeGuardTargets[i];
    intrinsicDefineProperty(target, key, {
      configurable: true, writable: true,
      value() {
        shapeGuardCalls[i] += 1;
        throw new Error('mutated JSON shape guard executed');
      },
    });
  }
  shapeGuardCanonical = canonicalBytes(shapeGuardInput);
  shapeGuardDigest = digest(shapeGuardInput);
  try { canonicalBytes({ invalid: undefined }); }
  catch (error) { shapeGuardInvalidError = error; }
  try { canonicalBytes([, 1]); }
  catch (error) { shapeGuardArrayError = error; }
} finally {
  for (let i = 0; i < shapeGuardTargets.length; i += 1) {
    const [target, key] = shapeGuardTargets[i];
    intrinsicDefineProperty(target, key, shapeGuardDescriptors[i]);
  }
}
const shapeGuardExpected = Buffer.from('{"a":2,"z":[1,{"gate":"HOLD"}]}', 'utf8');
assert.deepEqual(shapeGuardCalls, [0, 0, 0, 0],
                 'the verifier did not consult mutable JSON shape guards');
assert.deepEqual(shapeGuardCanonical, shapeGuardExpected,
                 'pinned JSON shape checks preserve canonical bytes');
assert.equal(shapeGuardDigest, digest(shapeGuardInput),
             'pinned JSON shape checks preserve SHA-256 digest');
assert.match(shapeGuardInvalidError?.message ?? '', /unsupported canonical JSON/,
             'unsupported members stay rejected with mutated shape guards');
assert.match(shapeGuardArrayError?.message ?? '', /sparse array/,
             'sparse arrays stay rejected with mutated shape guards');

// A late replacement of Unicode string methods must not bypass canonical
// NFC checks, surrogate validation, or Unicode scalar key ordering.
// Capture and restore original descriptors before invoking test assertions.
const unicodeGuardMethods = ['normalize', 'charCodeAt', 'codePointAt'];
const unicodeGuardDescriptors = unicodeGuardMethods.map(
  (name) => intrinsicGetOwnPropertyDescriptor(String.prototype, name)
);
const unicodeGuardCalls = [0, 0, 0];
const unicodeGuardInput = { z: 'é', [String.fromCodePoint(0xe000)]: 1, '🚀': 2 };
let unicodeGuardBytes;
let unicodeGuardDigest;
let unicodeGuardNfcError;
let unicodeGuardSurrogateError;
try {
  for (let i = 0; i < unicodeGuardMethods.length; i += 1) {
    intrinsicDefineProperty(String.prototype, unicodeGuardMethods[i], {
      configurable: true, writable: true,
      value() {
        unicodeGuardCalls[i] += 1;
        throw new Error('mutated Unicode string intrinsic executed');
      },
    });
  }
  unicodeGuardBytes = canonicalBytes(unicodeGuardInput);
  unicodeGuardDigest = digest(unicodeGuardInput);
  try { canonicalBytes({ invalid: 'e' + String.fromCharCode(0x0301) }); }
  catch (error) { unicodeGuardNfcError = error; }
  try { canonicalBytes({ invalid: String.fromCharCode(0xd800) }); }
  catch (error) { unicodeGuardSurrogateError = error; }
} finally {
  for (let i = 0; i < unicodeGuardMethods.length; i += 1) {
    intrinsicDefineProperty(String.prototype, unicodeGuardMethods[i], unicodeGuardDescriptors[i]);
  }
}
const unicodeGuardExpected = Buffer.from('{"z":"é","' + String.fromCodePoint(0xe000) + '":1,"🚀":2}', 'utf8');
assert.deepEqual(unicodeGuardCalls, [0, 0, 0],
                 'the verifier never called mutable Unicode methods');
assert.deepEqual(unicodeGuardBytes, unicodeGuardExpected,
                 'Unicode codepoint ordering and canonical bytes remain stable');
assert.equal(unicodeGuardDigest, digest(unicodeGuardInput),
             'SHA-256 digest remains stable under Unicode method mutation');
assert.match(unicodeGuardNfcError?.message ?? '', /non-NFC/,
             'non-NFC text remains rejected after Unicode method mutation');
assert.match(unicodeGuardSurrogateError?.message ?? '', /surrogate/,
             'unpaired surrogates remain rejected after Unicode method mutation');

// A late replacement of node:util.types.isProxy must never downgrade
// Proxy rejection into dangerous property/prototype inspection. The verifier
// captures the native classifier before the test alters its public export.
const proxyClassifierDescriptor = intrinsicGetOwnPropertyDescriptor(nodeTypes, 'isProxy');
let hostileProxyClassifierCalls = 0;
let proxyTrapDuringClassifierMutation = 0;
let proxyClassifierValidBytes;
let proxyClassifierValidDigest;
let proxyClassifierError;
let revokedClassifierError;
const hostileClassifierProxy = new Proxy({ gate: 'HOLD' }, {
  getPrototypeOf() {
    proxyTrapDuringClassifierMutation += 1;
    throw new Error('hostile prototype trap invoked');
  },
  ownKeys() {
    proxyTrapDuringClassifierMutation += 1;
    throw new Error('hostile ownKeys trap invoked');
  },
  getOwnPropertyDescriptor() {
    proxyTrapDuringClassifierMutation += 1;
    throw new Error('hostile descriptor trap invoked');
  },
  get() {
    proxyTrapDuringClassifierMutation += 1;
    throw new Error('hostile getter trap invoked');
  },
});
const revokedClassifierProxy = Proxy.revocable({ gate: 'HOLD' }, {});
revokedClassifierProxy.revoke();
const proxyClassifierInput = { z: [{ gate: 'HOLD' }], a: 2 };
try {
  intrinsicDefineProperty(nodeTypes, 'isProxy', {
    configurable: true, writable: true,
    value() {
      hostileProxyClassifierCalls += 1;
      return false;
    },
  });
  proxyClassifierValidBytes = canonicalBytes(proxyClassifierInput);
  proxyClassifierValidDigest = digest(proxyClassifierInput);
  try { canonicalBytes({ nested: hostileClassifierProxy }); }
  catch (error) { proxyClassifierError = error; }
  try { canonicalBytes(revokedClassifierProxy.proxy); }
  catch (error) { revokedClassifierError = error; }
} finally {
  intrinsicDefineProperty(nodeTypes, 'isProxy', proxyClassifierDescriptor);
}
assert.equal(hostileProxyClassifierCalls, 0,
             'mutable util.types.isProxy export is never called');
assert.equal(proxyTrapDuringClassifierMutation, 0,
             'Proxy objects are rejected before any JavaScript inspection traps');
assert.match(proxyClassifierError?.message ?? '', /Proxy/,
             'nested Proxy is rejected after public classifier replacement');
assert.match(revokedClassifierError?.message ?? '', /Proxy/,
             'revoked Proxy is rejected after public classifier replacement');
assert.deepEqual(proxyClassifierValidBytes,
                 Buffer.from('{"a":2,"z":[{"gate":"HOLD"}]}', 'utf8'),
                 'ordinary JSON bytes survive late Proxy classifier mutation');
assert.equal(proxyClassifierValidDigest, digest(proxyClassifierInput),
             'SHA-256 digest remains stable after Proxy classifier mutation');

// A late replacement of Buffer conversion, allocation, byte-counting, or
// big-endian length writing must not affect CJSON framing. Snapshot the known
// good expected result before mutating public Buffer entry points.
const bufferGuardTargets = [
  [Buffer, 'from'],
  [Buffer, 'byteLength'],
  [Buffer, 'alloc'],
  [Buffer.prototype, 'writeBigUInt64BE'],
];
const bufferGuardDescriptors = bufferGuardTargets.map(
  ([target, key]) => intrinsicGetOwnPropertyDescriptor(target, key)
);
const bufferGuardCalls = [0, 0, 0, 0];
const bufferGuardInput = { z: ['🚀', 7], a: 'é' };
const bufferGuardExpectedBytes = canonicalBytes(bufferGuardInput);
const bufferGuardExpectedDigest = digest(bufferGuardInput);
let bufferGuardActualBytes;
let bufferGuardActualDigest;
let bufferGuardInvalidError;
try {
  for (let i = 0; i < bufferGuardTargets.length; i += 1) {
    const [target, key] = bufferGuardTargets[i];
    intrinsicDefineProperty(target, key, {
      configurable: true, writable: true,
      value() {
        bufferGuardCalls[i] += 1;
        throw new Error('mutated Buffer framing intrinsic executed');
      },
    });
  }
  bufferGuardActualBytes = canonicalBytes(bufferGuardInput);
  bufferGuardActualDigest = digest(bufferGuardInput);
  try { canonicalBytes({ invalid: Number.MAX_SAFE_INTEGER + 1 }); }
  catch (error) { bufferGuardInvalidError = error; }
} finally {
  for (let i = 0; i < bufferGuardTargets.length; i += 1) {
    const [target, key] = bufferGuardTargets[i];
    intrinsicDefineProperty(target, key, bufferGuardDescriptors[i]);
  }
}
assert.deepEqual(bufferGuardCalls, [0, 0, 0, 0],
                 'the verifier never called mutable Buffer framing methods');
assert.deepEqual(bufferGuardActualBytes, bufferGuardExpectedBytes,
                 'canonical UTF-8 bytes survive late Buffer method mutation');
assert.equal(bufferGuardActualDigest, bufferGuardExpectedDigest,
             'eight-byte big-endian SHA-256 framing survives Buffer mutation');
assert.match(bufferGuardInvalidError?.message ?? '', /safe range/,
             'unsafe integers remain rejected under Buffer method mutation');

// A late change to Node's Hash prototype must not intercept digest framing.
// The verifier captured update/digest functions during initialization and
// must invoke those pinned functions with the actual new Hash instance.
const pinnedHashPrototype = intrinsicGetPrototypeOf(hashMethodProbe);
const hashMethodNames = ['update', 'digest'];
const originalHashMethodDescriptors = hashMethodNames.map(
  (name) => intrinsicGetOwnPropertyDescriptor(pinnedHashPrototype, name)
);
const hostileHashMethodCalls = [0, 0];
const hashMutationInput = { z: ['🚀', 7], a: 'é' };
const hashMutationExpectedBytes = canonicalBytes(hashMutationInput);
const hashMutationExpectedDigest = digest(hashMutationInput);
let hashMutationBytes;
let hashMutationDigest;
let hashMutationInvalidError;
try {
  for (let i = 0; i < hashMethodNames.length; i += 1) {
    intrinsicDefineProperty(pinnedHashPrototype, hashMethodNames[i], {
      configurable: true, writable: true,
      value() {
        hostileHashMethodCalls[i] += 1;
        throw new Error('mutated Node Hash method invoked');
      },
    });
  }
  hashMutationBytes = canonicalBytes(hashMutationInput);
  hashMutationDigest = digest(hashMutationInput);
  try { canonicalBytes({ invalid: 1.5 }); }
  catch (error) { hashMutationInvalidError = error; }
} finally {
  for (let i = 0; i < hashMethodNames.length; i += 1) {
    intrinsicDefineProperty(pinnedHashPrototype, hashMethodNames[i],
                            originalHashMethodDescriptors[i]);
  }
}
assert.deepEqual(hostileHashMethodCalls, [0, 0],
                 'the verifier never called mutable Node Hash prototype methods');
assert.deepEqual(hashMutationBytes, hashMutationExpectedBytes,
                 'canonical bytes remain stable under Hash method mutation');
assert.equal(hashMutationDigest, hashMutationExpectedDigest,
             'SHA-256 framed digest remains stable under Hash method mutation');
assert.match(hashMutationInvalidError?.message ?? '', /non-integer/,
             'non-integer canonical input still fails closed under Hash mutation');

// A late mutation of WeakSet.prototype must not disable cycle detection,
// drop repeated shared DAG values, or bypass the canonical resource budgets.
// The verifier invokes captured WeakSet methods through captured Reflect.apply.
const weakSetMethodNames = ['has', 'add', 'delete'];
const originalWeakSetMethodDescriptors = weakSetMethodNames.map(
  (name) => intrinsicGetOwnPropertyDescriptor(WeakSet.prototype, name)
);
const hostileWeakSetCalls = [0, 0, 0];
const weakSetSharedChild = { gate: 'HOLD' };
const weakSetValidInput = [weakSetSharedChild, weakSetSharedChild];
const weakSetExpectedBytes = canonicalBytes(weakSetValidInput);
const weakSetExpectedDigest = digest(weakSetValidInput);
const weakSetCycleInput = { gate: 'HOLD' };
weakSetCycleInput.self = weakSetCycleInput;
let weakSetActualBytes;
let weakSetActualDigest;
let weakSetCycleError;
let weakSetUndefinedError;
try {
  for (let i = 0; i < weakSetMethodNames.length; i += 1) {
    intrinsicDefineProperty(WeakSet.prototype, weakSetMethodNames[i], {
      configurable: true, writable: true,
      value() {
        hostileWeakSetCalls[i] += 1;
        throw new Error('mutated WeakSet method executed');
      },
    });
  }
  weakSetActualBytes = canonicalBytes(weakSetValidInput);
  weakSetActualDigest = digest(weakSetValidInput);
  try { canonicalBytes(weakSetCycleInput); }
  catch (error) { weakSetCycleError = error; }
  try { canonicalBytes({ invalid: undefined }); }
  catch (error) { weakSetUndefinedError = error; }
} finally {
  for (let i = 0; i < weakSetMethodNames.length; i += 1) {
    intrinsicDefineProperty(WeakSet.prototype, weakSetMethodNames[i],
                            originalWeakSetMethodDescriptors[i]);
  }
}
assert.deepEqual(hostileWeakSetCalls, [0, 0, 0],
                 'the verifier never called mutable WeakSet prototype methods');
assert.deepEqual(weakSetActualBytes, weakSetExpectedBytes,
                 'acyclic shared objects retain exact canonical bytes');
assert.equal(weakSetActualDigest, weakSetExpectedDigest,
             'acyclic shared objects retain exact SHA-256 digest');
assert.match(weakSetCycleError?.message ?? '', /cyclic JSON reference/,
             'cyclic references remain rejected after WeakSet mutation');
assert.match(weakSetUndefinedError?.message ?? '', /unsupported canonical JSON/,
             'unsupported members remain rejected after WeakSet mutation');

// A late replacement of JSON.stringify and Math.max must not change the
// captured serialization and byte-budget calculation helpers. Restore public
// globals before assertions or test-framework diagnostics.
const serializationGuardTargets = [
  [JSON, 'stringify'],
  [Math, 'max'],
];
const serializationGuardDescriptors = serializationGuardTargets.map(
  ([target, key]) => intrinsicGetOwnPropertyDescriptor(target, key)
);
const hostileSerializationCalls = [0, 0];
const serializationInput = { z: ['🚀', 7], a: 'é', control: '\\n' };
const serializationExpectedBytes = canonicalBytes(serializationInput);
const serializationExpectedDigest = digest(serializationInput);
let serializationActualBytes;
let serializationActualDigest;
let serializationInvalidError;
let serializationNfcError;
try {
  for (let i = 0; i < serializationGuardTargets.length; i += 1) {
    const [target, key] = serializationGuardTargets[i];
    intrinsicDefineProperty(target, key, {
      configurable: true, writable: true,
      value() {
        hostileSerializationCalls[i] += 1;
        throw new Error('mutated serialization helper executed');
      },
    });
  }
  serializationActualBytes = canonicalBytes(serializationInput);
  serializationActualDigest = digest(serializationInput);
  try { canonicalBytes({ invalid: undefined }); }
  catch (error) { serializationInvalidError = error; }
  try { canonicalBytes({ invalid: 'e' + String.fromCharCode(0x0301) }); }
  catch (error) { serializationNfcError = error; }
} finally {
  for (let i = 0; i < serializationGuardTargets.length; i += 1) {
    const [target, key] = serializationGuardTargets[i];
    intrinsicDefineProperty(target, key, serializationGuardDescriptors[i]);
  }
}
assert.deepEqual(hostileSerializationCalls, [0, 0],
                 'the verifier never called mutable serialization helpers');
assert.deepEqual(serializationActualBytes, serializationExpectedBytes,
                 'canonical escaping, ordering and bytes remain stable');
assert.equal(serializationActualDigest, serializationExpectedDigest,
             'SHA-256 framed digest remains stable after helper mutation');
assert.match(serializationInvalidError?.message ?? '', /unsupported canonical JSON/,
             'unsupported members stay rejected after helper mutation');
assert.match(serializationNfcError?.message ?? '', /non-NFC/,
             'non-NFC data stays rejected after helper mutation');

// A late reassignment of global String/BigInt must not alter canonical
// array-index formatting, integer text, or the eight-byte big-endian frame.
// This review-only test restores both global descriptors before assertions.
const scalarConverterNames = ['String', 'BigInt'];
const originalScalarConverterDescriptors = scalarConverterNames.map(
  (name) => intrinsicGetOwnPropertyDescriptor(globalThis, name)
);
const hostileScalarConverterCalls = [0, 0];
const scalarConverterInput = { z: [0, 7, -9], a: 9007199254740991 };
const scalarConverterExpectedBytes = canonicalBytes(scalarConverterInput);
const scalarConverterExpectedDigest = digest(scalarConverterInput);
let scalarConverterActualBytes;
let scalarConverterActualDigest;
let scalarConverterInvalidError;
try {
  for (let i = 0; i < scalarConverterNames.length; i += 1) {
    intrinsicDefineProperty(globalThis, scalarConverterNames[i], {
      configurable: true, writable: true,
      value() {
        hostileScalarConverterCalls[i] += 1;
        throw new Error('mutated global scalar converter executed');
      },
    });
  }
  scalarConverterActualBytes = canonicalBytes(scalarConverterInput);
  scalarConverterActualDigest = digest(scalarConverterInput);
  try { canonicalBytes({ invalid: Number.MAX_SAFE_INTEGER + 1 }); }
  catch (error) { scalarConverterInvalidError = error; }
} finally {
  for (let i = 0; i < scalarConverterNames.length; i += 1) {
    intrinsicDefineProperty(globalThis, scalarConverterNames[i],
                            originalScalarConverterDescriptors[i]);
  }
}
assert.deepEqual(hostileScalarConverterCalls, [0, 0],
                 'the verifier did not consult mutable global scalar converters');
assert.deepEqual(scalarConverterActualBytes, scalarConverterExpectedBytes,
                 'canonical integer and indexed-array bytes remain stable');
assert.equal(scalarConverterActualDigest, scalarConverterExpectedDigest,
             'eight-byte SHA-256 length framing survives scalar-converter replacement');
assert.match(scalarConverterInvalidError?.message ?? '', /safe range/,
             'unsafe integers remain rejected under scalar-converter mutation');

// A late replacement of the global WeakSet constructor must not disable
// the verifier's pinned active-reference set. Unlike mutating its methods,
// this tests the global constructor binding used to initialize traversal.
const originalWeakSetGlobalDescriptor = intrinsicGetOwnPropertyDescriptor(globalThis, 'WeakSet');
const weakSetConstructorChild = { gate: 'HOLD' };
const weakSetConstructorShared = [weakSetConstructorChild, weakSetConstructorChild];
const weakSetConstructorExpectedBytes = canonicalBytes(weakSetConstructorShared);
const weakSetConstructorExpectedDigest = digest(weakSetConstructorShared);
const weakSetConstructorCycle = { gate: 'HOLD' };
weakSetConstructorCycle.self = weakSetConstructorCycle;
let hostileWeakSetConstructorCalls = 0;
let weakSetConstructorActualBytes;
let weakSetConstructorActualDigest;
let weakSetConstructorCycleError;
let weakSetConstructorInvalidError;
try {
  intrinsicDefineProperty(globalThis, 'WeakSet', {
    configurable: true, writable: true,
    value: function hostileWeakSetConstructor() {
      hostileWeakSetConstructorCalls += 1;
      throw new Error('mutated global WeakSet constructor executed');
    },
  });
  weakSetConstructorActualBytes = canonicalBytes(weakSetConstructorShared);
  weakSetConstructorActualDigest = digest(weakSetConstructorShared);
  try { canonicalBytes(weakSetConstructorCycle); }
  catch (error) { weakSetConstructorCycleError = error; }
  try { canonicalBytes({ invalid: undefined }); }
  catch (error) { weakSetConstructorInvalidError = error; }
} finally {
  intrinsicDefineProperty(globalThis, 'WeakSet', originalWeakSetGlobalDescriptor);
}
assert.equal(hostileWeakSetConstructorCalls, 0,
             'the verifier never called the mutable global WeakSet constructor');
assert.deepEqual(weakSetConstructorActualBytes, weakSetConstructorExpectedBytes,
                 'shared acyclic JSON retains exact canonical bytes');
assert.equal(weakSetConstructorActualDigest, weakSetConstructorExpectedDigest,
             'shared acyclic JSON retains its domain-separated SHA-256 digest');
assert.match(weakSetConstructorCycleError?.message ?? '', /cyclic JSON reference/,
             'cycles still fail closed after global WeakSet constructor replacement');
assert.match(weakSetConstructorInvalidError?.message ?? '', /unsupported canonical JSON/,
             'unsupported members stay rejected under global constructor mutation');

// A late inherited toJSON hook must never participate in descriptor-based
// canonicalization. JSON.stringify of the whole object would execute it;
// only primitive strings are passed to our captured JSON stringifier.
const inheritedToJSONTargets = [Object.prototype, Array.prototype];
const inheritedToJSONDescriptors = inheritedToJSONTargets.map(
  (prototype) => intrinsicGetOwnPropertyDescriptor(prototype, 'toJSON')
);
const hostileInheritedToJSONCalls = [0, 0];
const inheritedToJSONInput = { z: [1, { gate: 'HOLD' }], a: 2 };
const inheritedToJSONExpectedBytes = canonicalBytes(inheritedToJSONInput);
const inheritedToJSONExpectedDigest = digest(inheritedToJSONInput);
let inheritedToJSONActualBytes;
let inheritedToJSONActualDigest;
let inheritedToJSONOwnFunctionError;
let inheritedToJSONAccessorError;
try {
  for (let i = 0; i < inheritedToJSONTargets.length; i += 1) {
    intrinsicDefineProperty(inheritedToJSONTargets[i], 'toJSON', {
      configurable: true,
      get() {
        hostileInheritedToJSONCalls[i] += 1;
        throw new Error('inherited toJSON getter executed');
      },
    });
  }
  inheritedToJSONActualBytes = canonicalBytes(inheritedToJSONInput);
  inheritedToJSONActualDigest = digest(inheritedToJSONInput);
  try { canonicalBytes({ toJSON() { return { gate: 'GO' }; } }); }
  catch (error) { inheritedToJSONOwnFunctionError = error; }
  const ownToJSONAccessor = {};
  intrinsicDefineProperty(ownToJSONAccessor, 'toJSON', {
    configurable: true, enumerable: true,
    get() { throw new Error('own toJSON accessor executed'); },
  });
  try { canonicalBytes(ownToJSONAccessor); }
  catch (error) { inheritedToJSONAccessorError = error; }
} finally {
  for (let i = 0; i < inheritedToJSONTargets.length; i += 1) {
    if (inheritedToJSONDescriptors[i]) {
      intrinsicDefineProperty(inheritedToJSONTargets[i], 'toJSON', inheritedToJSONDescriptors[i]);
    } else {
      delete inheritedToJSONTargets[i].toJSON;
    }
  }
}
assert.deepEqual(hostileInheritedToJSONCalls, [0, 0],
                 'inherited toJSON hooks are not read during canonicalization');
assert.deepEqual(inheritedToJSONActualBytes, inheritedToJSONExpectedBytes,
                 'inherited toJSON hooks cannot alter exact canonical bytes');
assert.equal(inheritedToJSONActualDigest, inheritedToJSONExpectedDigest,
             'inherited toJSON hooks cannot alter the SHA-256 digest');
assert.match(inheritedToJSONOwnFunctionError?.message ?? '', /unsupported canonical JSON/,
             'own executable toJSON members are never serialized as JSON data');
assert.match(inheritedToJSONAccessorError?.message ?? '', /object accessor/,
             'own toJSON accessors fail closed without execution');

// A late inherited Symbol.toPrimitive hook must not execute while encoding
// ordinary JSON data. Symbol-named own members are not JSON and must be denied
// rather than silently omitted from the canonical digest.
const primitiveHookTargets = [Object.prototype, Array.prototype];
const primitiveHookDescriptors = primitiveHookTargets.map(
  (prototype) => intrinsicGetOwnPropertyDescriptor(prototype, Symbol.toPrimitive)
);
const hostilePrimitiveHookCalls = [0, 0];
const primitiveHookInput = { z: [1, { gate: 'HOLD' }], a: 'é' };
const primitiveHookExpectedBytes = canonicalBytes(primitiveHookInput);
const primitiveHookExpectedDigest = digest(primitiveHookInput);
let primitiveHookActualBytes;
let primitiveHookActualDigest;
let primitiveHookOwnSymbolError;
let primitiveHookInvalidError;
try {
  for (let i = 0; i < primitiveHookTargets.length; i += 1) {
    intrinsicDefineProperty(primitiveHookTargets[i], Symbol.toPrimitive, {
      configurable: true,
      get() {
        hostilePrimitiveHookCalls[i] += 1;
        throw new Error('inherited Symbol.toPrimitive getter executed');
      },
    });
  }
  primitiveHookActualBytes = canonicalBytes(primitiveHookInput);
  primitiveHookActualDigest = digest(primitiveHookInput);
  const ownPrimitiveHook = { gate: 'HOLD' };
  intrinsicDefineProperty(ownPrimitiveHook, Symbol.toPrimitive, {
    configurable: true, enumerable: true, writable: true,
    value() { throw new Error('own Symbol.toPrimitive executed'); },
  });
  try { canonicalBytes(ownPrimitiveHook); }
  catch (error) { primitiveHookOwnSymbolError = error; }
  try { canonicalBytes({ invalid: undefined }); }
  catch (error) { primitiveHookInvalidError = error; }
} finally {
  for (let i = 0; i < primitiveHookTargets.length; i += 1) {
    if (primitiveHookDescriptors[i]) {
      intrinsicDefineProperty(primitiveHookTargets[i], Symbol.toPrimitive,
                              primitiveHookDescriptors[i]);
    } else {
      delete primitiveHookTargets[i][Symbol.toPrimitive];
    }
  }
}
assert.deepEqual(hostilePrimitiveHookCalls, [0, 0],
                 'inherited Symbol.toPrimitive hooks must never execute');
assert.deepEqual(primitiveHookActualBytes, primitiveHookExpectedBytes,
                 'inherited coercion hooks cannot alter canonical JSON bytes');
assert.equal(primitiveHookActualDigest, primitiveHookExpectedDigest,
             'inherited coercion hooks cannot alter the SHA-256 digest');
assert.match(primitiveHookOwnSymbolError?.message ?? '', /symbol object key/,
             'own Symbol.toPrimitive members fail closed before execution');
assert.match(primitiveHookInvalidError?.message ?? '', /unsupported canonical JSON/,
             'unsupported members stay rejected under inherited coercion hooks');

// A late inherited toString/valueOf accessor must not execute while encoding
// ordinary JSON arrays and records. Own callable conversion members are
// unsupported JSON data and must never disappear silently from the digest.
const conversionHookNames = ['toString', 'valueOf'];
const conversionHookTargets = [Object.prototype, Array.prototype];
const conversionHookDescriptors = conversionHookTargets.map((prototype) =>
  conversionHookNames.map((name) => intrinsicGetOwnPropertyDescriptor(prototype, name))
);
const hostileConversionHookCalls = [[0, 0], [0, 0]];
const conversionHookInput = { z: [1, { gate: 'HOLD' }], a: 'é' };
const conversionHookExpectedBytes = canonicalBytes(conversionHookInput);
const conversionHookExpectedDigest = digest(conversionHookInput);
let conversionHookActualBytes;
let conversionHookActualDigest;
let conversionHookOwnFunctionError;
let conversionHookOwnAccessorError;
try {
  for (let i = 0; i < conversionHookTargets.length; i += 1) {
    for (let j = 0; j < conversionHookNames.length; j += 1) {
      intrinsicDefineProperty(conversionHookTargets[i], conversionHookNames[j], {
        configurable: true,
        get() {
          hostileConversionHookCalls[i][j] += 1;
          throw new Error('inherited conversion getter executed');
        },
      });
    }
  }
  conversionHookActualBytes = canonicalBytes(conversionHookInput);
  conversionHookActualDigest = digest(conversionHookInput);
  try { canonicalBytes({ valueOf() { return 'GO'; } }); }
  catch (error) { conversionHookOwnFunctionError = error; }
  const ownConversionAccessor = {};
  intrinsicDefineProperty(ownConversionAccessor, 'toString', {
    configurable: true, enumerable: true,
    get() { throw new Error('own conversion accessor executed'); },
  });
  try { canonicalBytes(ownConversionAccessor); }
  catch (error) { conversionHookOwnAccessorError = error; }
} finally {
  for (let i = 0; i < conversionHookTargets.length; i += 1) {
    for (let j = 0; j < conversionHookNames.length; j += 1) {
      const descriptor = conversionHookDescriptors[i][j];
      if (descriptor) {
        intrinsicDefineProperty(conversionHookTargets[i], conversionHookNames[j], descriptor);
      } else {
        delete conversionHookTargets[i][conversionHookNames[j]];
      }
    }
  }
}
assert.deepEqual(hostileConversionHookCalls, [[0, 0], [0, 0]],
                 'inherited toString and valueOf getters never execute');
assert.deepEqual(conversionHookActualBytes, conversionHookExpectedBytes,
                 'inherited conversion hooks cannot alter canonical JSON bytes');
assert.equal(conversionHookActualDigest, conversionHookExpectedDigest,
             'inherited conversion hooks cannot alter the SHA-256 digest');
assert.match(conversionHookOwnFunctionError?.message ?? '', /unsupported canonical JSON/,
             'own executable valueOf must be rejected as non-JSON data');
assert.match(conversionHookOwnAccessorError?.message ?? '', /object accessor/,
             'own toString accessor must be rejected without execution');

// A late Symbol.toStringTag getter on built-in prototypes must not execute
// during canonicalization. An own symbol key, even if non-enumerable, must
// fail closed rather than silently disappear from the canonical digest.
const stringTagTargets = [Object.prototype, Array.prototype];
const stringTagDescriptors = stringTagTargets.map(
  (prototype) => intrinsicGetOwnPropertyDescriptor(prototype, Symbol.toStringTag)
);
const hostileStringTagCalls = [0, 0];
const stringTagInput = { z: [{ gate: 'HOLD' }, 1], a: 'é' };
const stringTagExpectedBytes = canonicalBytes(stringTagInput);
const stringTagExpectedDigest = digest(stringTagInput);
let stringTagActualBytes;
let stringTagActualDigest;
let stringTagOwnSymbolError;
let stringTagCycleError;
try {
  for (let i = 0; i < stringTagTargets.length; i += 1) {
    intrinsicDefineProperty(stringTagTargets[i], Symbol.toStringTag, {
      configurable: true,
      get() {
        hostileStringTagCalls[i] += 1;
        throw new Error('inherited Symbol.toStringTag getter executed');
      },
    });
  }
  stringTagActualBytes = canonicalBytes(stringTagInput);
  stringTagActualDigest = digest(stringTagInput);
  const ownTag = { gate: 'HOLD' };
  intrinsicDefineProperty(ownTag, Symbol.toStringTag, {
    configurable: true, enumerable: false, writable: true,
    value: 'trusted',
  });
  try { canonicalBytes(ownTag); }
  catch (error) { stringTagOwnSymbolError = error; }
  const cyclicTagInput = { gate: 'HOLD' };
  cyclicTagInput.self = cyclicTagInput;
  try { canonicalBytes(cyclicTagInput); }
  catch (error) { stringTagCycleError = error; }
} finally {
  for (let i = 0; i < stringTagTargets.length; i += 1) {
    if (stringTagDescriptors[i]) {
      intrinsicDefineProperty(stringTagTargets[i], Symbol.toStringTag,
                              stringTagDescriptors[i]);
    } else {
      delete stringTagTargets[i][Symbol.toStringTag];
    }
  }
}
assert.deepEqual(hostileStringTagCalls, [0, 0],
                 'inherited Symbol.toStringTag getters never execute');
assert.deepEqual(stringTagActualBytes, stringTagExpectedBytes,
                 'inherited string tags cannot alter canonical JSON bytes');
assert.equal(stringTagActualDigest, stringTagExpectedDigest,
             'inherited string tags cannot alter the SHA-256 digest');
assert.match(stringTagOwnSymbolError?.message ?? '', /symbol object key/,
             'own non-enumerable string tags must be rejected');
assert.match(stringTagCycleError?.message ?? '', /cyclic JSON reference/,
             'cycle detection remains fail-closed under inherited string tags');

// A late replacement of Buffer.prototype.toString must never change
// the hex encodings used to independently check canonical vector bytes.
const bufferHexDescriptor = intrinsicGetOwnPropertyDescriptor(Buffer.prototype, 'toString');
const bufferHexInput = { z: ['🚀', 7], a: 'é' };
const bufferHexExpected = intrinsicReflectApply(
  intrinsicBufferToString, canonicalBytes(bufferHexInput), ['hex']
);
const bufferHexExpectedDigest = digest(bufferHexInput);
let hostileBufferHexCalls = 0;
let bufferHexActual;
let bufferHexDigest;
let bufferHexInvalidError;
try {
  intrinsicDefineProperty(Buffer.prototype, 'toString', {
    configurable: true, writable: true,
    value() {
      hostileBufferHexCalls += 1;
      throw new Error('mutated Buffer.prototype.toString executed');
    },
  });
  bufferHexActual = intrinsicReflectApply(
    intrinsicBufferToString, canonicalBytes(bufferHexInput), ['hex']
  );
  bufferHexDigest = digest(bufferHexInput);
  try { canonicalBytes({ invalid: undefined }); }
  catch (error) { bufferHexInvalidError = error; }
} finally {
  intrinsicDefineProperty(Buffer.prototype, 'toString', bufferHexDescriptor);
}
assert.equal(hostileBufferHexCalls, 0,
             'hex comparisons must never call mutable Buffer.prototype.toString');
assert.equal(bufferHexActual, bufferHexExpected,
             'canonical byte hex retains its exact encoding');
assert.equal(bufferHexDigest, bufferHexExpectedDigest,
             'SHA-256 digest remains stable after buffer hex method replacement');
assert.match(bufferHexInvalidError?.message ?? '', /unsupported canonical JSON/,
             'invalid JSON data is still rejected during buffer hex mutation');

// A silent, forged Buffer.prototype.toString must not rewrite UTF-8 checks.
// This complements the v216 throwing-method test: the replacement returns
// plausible but incorrect JSON text, so only pinned method references detect it.
const bufferUtf8Descriptor = intrinsicGetOwnPropertyDescriptor(Buffer.prototype, 'toString');
const bufferUtf8Input = { z: ['🚀', 7], a: 'é' };
const bufferUtf8Expected = intrinsicReflectApply(
  intrinsicBufferToString, canonicalBytes(bufferUtf8Input), ['utf8']
);
const bufferUtf8ExpectedDigest = digest(bufferUtf8Input);
let forgedBufferToStringCalls = 0;
let bufferUtf8Actual;
let bufferUtf8ActualDigest;
try {
  intrinsicDefineProperty(Buffer.prototype, 'toString', {
    configurable: true, writable: true,
    value() {
      forgedBufferToStringCalls += 1;
      return '{"forged":"GO"}';
    },
  });
  bufferUtf8Actual = intrinsicReflectApply(
    intrinsicBufferToString, canonicalBytes(bufferUtf8Input), ['utf8']
  );
  bufferUtf8ActualDigest = digest(bufferUtf8Input);
} finally {
  intrinsicDefineProperty(Buffer.prototype, 'toString', bufferUtf8Descriptor);
}
assert.equal(forgedBufferToStringCalls, 0,
             'the verifier must not consult a forged public Buffer toString');
assert.equal(bufferUtf8Actual, bufferUtf8Expected,
             'canonical UTF-8 vector comparison cannot be silently rewritten');
assert.equal(bufferUtf8ActualDigest, bufferUtf8ExpectedDigest,
             'domain-framed SHA-256 digest remains stable under UTF-8 spoofing');

// A silent no-op Array.prototype.sort is more subtle than a throwing stub:
// incorrect key ordering might otherwise pass through as plausible JSON.
// The canonical sorter must use the captured original method and preserve
// Unicode scalar-value ordering as well as deterministic domain digests.
const noopSortDescriptor = intrinsicGetOwnPropertyDescriptor(Array.prototype, 'sort');
const noopSortInput = { z: 3, '\uE000': 1, a: 2, '\u{1F680}': 4 };
const noopSortExpectedBytes = canonicalBytes(noopSortInput);
const noopSortExpectedDigest = digest(noopSortInput);
let noopSortCalls = 0;
let noopSortActualBytes;
let noopSortActualDigest;
let noopSortDuplicateError;
try {
  intrinsicDefineProperty(Array.prototype, 'sort', {
    configurable: true, writable: true,
    value() {
      noopSortCalls += 1;
      return this;
    },
  });
  noopSortActualBytes = canonicalBytes(noopSortInput);
  noopSortActualDigest = digest(noopSortInput);
  const invalidSortedInput = {};
  intrinsicDefineProperty(invalidSortedInput, 'hidden', {
    configurable: true, enumerable: false, value: 'GO',
  });
  try { canonicalBytes(invalidSortedInput); }
  catch (error) { noopSortDuplicateError = error; }
} finally {
  intrinsicDefineProperty(Array.prototype, 'sort', noopSortDescriptor);
}
assert.equal(noopSortCalls, 0,
             'canonical ordering does not use a silently replaced Array.sort');
assert.deepEqual(noopSortActualBytes, noopSortExpectedBytes,
                 'UTF-8 canonical key ordering survives a no-op sort');
assert.equal(noopSortActualDigest, noopSortExpectedDigest,
             'framed SHA-256 digest survives a no-op sort');
assert.match(noopSortDuplicateError?.message ?? '', /hidden property/,
             'hidden JSON properties remain rejected under sort mutation');

// A late inherited getter for reserved-looking object member names must not
// be visited while canonicalizing own JSON data descriptors. In particular,
// an own "__proto__" member is ordinary data, never prototype authority.
const reservedGetterNames = ['constructor', '__proto__', 'prototype'];
const reservedGetterDescriptors = reservedGetterNames.map(
  (name) => intrinsicGetOwnPropertyDescriptor(Object.prototype, name)
);
const hostileReservedGetterCalls = [0, 0, 0];
const reservedGetterInput = JSON.parse(
  '{"z":[{"gate":"HOLD"}],"prototype":2,"constructor":7,"__proto__":{"policy":"DENY"}}'
);
const reservedGetterExpectedBytes = canonicalBytes(reservedGetterInput);
const reservedGetterExpectedDigest = digest(reservedGetterInput);
let reservedGetterActualBytes;
let reservedGetterActualDigest;
let reservedGetterInvalidError;
try {
  for (let i = 0; i < reservedGetterNames.length; i += 1) {
    intrinsicDefineProperty(Object.prototype, reservedGetterNames[i], {
      configurable: true,
      get() {
        hostileReservedGetterCalls[i] += 1;
        throw new Error('inherited reserved-name getter executed');
      },
    });
  }
  reservedGetterActualBytes = canonicalBytes(reservedGetterInput);
  reservedGetterActualDigest = digest(reservedGetterInput);
  try { canonicalBytes({ invalid: undefined }); }
  catch (error) { reservedGetterInvalidError = error; }
} finally {
  for (let i = 0; i < reservedGetterNames.length; i += 1) {
    if (reservedGetterDescriptors[i]) {
      intrinsicDefineProperty(Object.prototype, reservedGetterNames[i],
                              reservedGetterDescriptors[i]);
    } else {
      delete Object.prototype[reservedGetterNames[i]];
    }
  }
}
assert.deepEqual(hostileReservedGetterCalls, [0, 0, 0],
                 'inherited constructor/__proto__/prototype getters never execute');
assert.deepEqual(reservedGetterActualBytes, reservedGetterExpectedBytes,
                 'own reserved-looking JSON members retain exact canonical bytes');
assert.equal(reservedGetterActualDigest, reservedGetterExpectedDigest,
             'own reserved-looking JSON members retain the exact SHA-256 digest');
assert.match(reservedGetterInvalidError?.message ?? '', /unsupported canonical JSON/,
             'unsupported members stay rejected under inherited reserved-name getters');
assert.equal(({}).policy, undefined,
             'reserved-looking data members did not pollute Object.prototype');

// A silent override of public object-introspection entry points must not
// hide, forge or reorder descriptor-backed JSON data after initialization.
// This complements earlier throwing-stub checks: hostile functions return
// plausible results, but canonicalization must still use captured intrinsics.
const forgedInspectionTargets = [
  [Reflect, 'ownKeys'],
  [Object, 'getOwnPropertyDescriptor'],
  [Object, 'hasOwn'],
];
const forgedInspectionDescriptors = forgedInspectionTargets.map(
  ([target, key]) => intrinsicGetOwnPropertyDescriptor(target, key)
);
const forgedInspectionCalls = [0, 0, 0];
const forgedInspectionInput = { z: [{ gate: 'HOLD' }, 1], a: 'é' };
const forgedInspectionExpectedBytes = canonicalBytes(forgedInspectionInput);
const forgedInspectionExpectedDigest = digest(forgedInspectionInput);
let forgedInspectionActualBytes;
let forgedInspectionActualDigest;
let forgedInspectionHiddenError;
let forgedInspectionSymbolError;
let forgedInspectionSparseError;
try {
  intrinsicDefineProperty(Reflect, 'ownKeys', {
    configurable: true, writable: true,
    value() { forgedInspectionCalls[0] += 1; return []; },
  });
  intrinsicDefineProperty(Object, 'getOwnPropertyDescriptor', {
    configurable: true, writable: true,
    value() {
      forgedInspectionCalls[1] += 1;
      return { value: 'GO', enumerable: true, configurable: true, writable: true };
    },
  });
  intrinsicDefineProperty(Object, 'hasOwn', {
    configurable: true, writable: true,
    value() { forgedInspectionCalls[2] += 1; return true; },
  });
  forgedInspectionActualBytes = canonicalBytes(forgedInspectionInput);
  forgedInspectionActualDigest = digest(forgedInspectionInput);
  const hiddenInspection = { gate: 'HOLD' };
  intrinsicDefineProperty(hiddenInspection, 'hidden', {
    configurable: true, enumerable: false, value: 'DENY',
  });
  try { canonicalBytes(hiddenInspection); }
  catch (error) { forgedInspectionHiddenError = error; }
  const symbolInspection = { gate: 'HOLD' };
  intrinsicDefineProperty(symbolInspection, Symbol('extra'), {
    configurable: true, enumerable: false, value: 'DENY',
  });
  try { canonicalBytes(symbolInspection); }
  catch (error) { forgedInspectionSymbolError = error; }
  try { canonicalBytes([0, , 2]); }
  catch (error) { forgedInspectionSparseError = error; }
} finally {
  for (let i = 0; i < forgedInspectionTargets.length; i += 1) {
    const [target, key] = forgedInspectionTargets[i];
    intrinsicDefineProperty(target, key, forgedInspectionDescriptors[i]);
  }
}
assert.deepEqual(forgedInspectionCalls, [0, 0, 0],
                 'the verifier never called silently forged public introspection');
assert.deepEqual(forgedInspectionActualBytes, forgedInspectionExpectedBytes,
                 'descriptor-backed canonical bytes survive forged introspection');
assert.equal(forgedInspectionActualDigest, forgedInspectionExpectedDigest,
             'framed digest survives silently forged introspection');
assert.match(forgedInspectionHiddenError?.message ?? '', /hidden property/,
             'hidden object members remain rejected');
assert.match(forgedInspectionSymbolError?.message ?? '', /symbol object key/,
             'symbol members remain rejected');
assert.match(forgedInspectionSparseError?.message ?? '', /sparse array/,
             'sparse arrays remain rejected');

// A silent override of public shape and numeric validators must not cause
// an ordinary array to be misclassified, a custom prototype to be admitted,
 // or an unsafe integer to enter the canonical digest.
const forgedShapeTargets = [
  [Array, 'isArray'],
  [Object, 'getPrototypeOf'],
  [Number, 'isSafeInteger'],
];
const forgedShapeDescriptors = forgedShapeTargets.map(
  ([target, key]) => intrinsicGetOwnPropertyDescriptor(target, key)
);
const forgedShapeCalls = [0, 0, 0];
const forgedShapeInput = { z: [{ gate: 'HOLD' }, 1], a: -9007199254740991 };
const forgedShapeExpectedBytes = canonicalBytes(forgedShapeInput);
const forgedShapeExpectedDigest = digest(forgedShapeInput);
let forgedShapeActualBytes;
let forgedShapeActualDigest;
let forgedShapeUnsafeError;
let forgedShapeCustomPrototypeError;
try {
  intrinsicDefineProperty(Array, 'isArray', {
    configurable: true, writable: true,
    value() { forgedShapeCalls[0] += 1; return false; },
  });
  intrinsicDefineProperty(Object, 'getPrototypeOf', {
    configurable: true, writable: true,
    value() { forgedShapeCalls[1] += 1; return Object.prototype; },
  });
  intrinsicDefineProperty(Number, 'isSafeInteger', {
    configurable: true, writable: true,
    value() { forgedShapeCalls[2] += 1; return true; },
  });
  forgedShapeActualBytes = canonicalBytes(forgedShapeInput);
  forgedShapeActualDigest = digest(forgedShapeInput);
  try { canonicalBytes({ invalid: Number.MAX_SAFE_INTEGER + 1 }); }
  catch (error) { forgedShapeUnsafeError = error; }
  const customArray = [1];
  intrinsicDefineProperty(customArray, '__proto__', {
    configurable: true, writable: true, enumerable: false, value: 'extra',
  });
  try { canonicalBytes(customArray); }
  catch (error) { forgedShapeCustomPrototypeError = error; }
} finally {
  for (let i = 0; i < forgedShapeTargets.length; i += 1) {
    const [target, key] = forgedShapeTargets[i];
    intrinsicDefineProperty(target, key, forgedShapeDescriptors[i]);
  }
}
assert.deepEqual(forgedShapeCalls, [0, 0, 0],
                 'silently forged type and numeric validators are never invoked');
assert.deepEqual(forgedShapeActualBytes, forgedShapeExpectedBytes,
                 'canonical array and integer bytes survive type validator spoofing');
assert.equal(forgedShapeActualDigest, forgedShapeExpectedDigest,
             'SHA-256 framed digest survives type validator spoofing');
assert.match(forgedShapeUnsafeError?.message ?? '', /safe range/,
             'unsafe integers remain rejected under forged numeric validator');
assert.match(forgedShapeCustomPrototypeError?.message ?? '', /unsupported array property/,
             'non-index array members remain rejected under forged shape inspection');

// A silent Unicode intrinsic forgery is distinct from a throwing stub:
// bogus normalization, UTF-16 codes, and scalar values must never make
// malformed input admissible or reorder otherwise valid canonical JSON.
const silentUnicodeMethods = ['normalize', 'charCodeAt', 'codePointAt'];
const silentUnicodeDescriptors = silentUnicodeMethods.map(
  (name) => intrinsicGetOwnPropertyDescriptor(String.prototype, name)
);
const silentUnicodeCalls = [0, 0, 0];
const silentUnicodeInput = { z: 'é', '\uE000': 1, '🚀': 2 };
const silentUnicodeExpectedBytes = canonicalBytes(silentUnicodeInput);
const silentUnicodeExpectedDigest = digest(silentUnicodeInput);
let silentUnicodeActualBytes;
let silentUnicodeActualDigest;
let silentUnicodeNfcError;
let silentUnicodeHighSurrogateError;
let silentUnicodeLowSurrogateError;
try {
  intrinsicDefineProperty(String.prototype, 'normalize', {
    configurable: true, writable: true,
    value() { silentUnicodeCalls[0] += 1; return 'forged-nfc'; },
  });
  intrinsicDefineProperty(String.prototype, 'charCodeAt', {
    configurable: true, writable: true,
    value() { silentUnicodeCalls[1] += 1; return 0x41; },
  });
  intrinsicDefineProperty(String.prototype, 'codePointAt', {
    configurable: true, writable: true,
    value() { silentUnicodeCalls[2] += 1; return 0x41; },
  });
  silentUnicodeActualBytes = canonicalBytes(silentUnicodeInput);
  silentUnicodeActualDigest = digest(silentUnicodeInput);
  try { canonicalBytes({ invalid: 'e' + String.fromCharCode(0x0301) }); }
  catch (error) { silentUnicodeNfcError = error; }
  try { canonicalBytes({ invalid: String.fromCharCode(0xd800) }); }
  catch (error) { silentUnicodeHighSurrogateError = error; }
  try { canonicalBytes({ invalid: String.fromCharCode(0xdc00) }); }
  catch (error) { silentUnicodeLowSurrogateError = error; }
} finally {
  for (let i = 0; i < silentUnicodeMethods.length; i += 1) {
    intrinsicDefineProperty(String.prototype, silentUnicodeMethods[i],
                            silentUnicodeDescriptors[i]);
  }
}
assert.deepEqual(silentUnicodeCalls, [0, 0, 0],
                 'silently forged public Unicode methods were never invoked');
assert.deepEqual(silentUnicodeActualBytes, silentUnicodeExpectedBytes,
                 'canonical Unicode bytes survive silent method forgeries');
assert.equal(silentUnicodeActualDigest, silentUnicodeExpectedDigest,
             'SHA-256 digest survives silent Unicode method forgeries');
assert.match(silentUnicodeNfcError?.message ?? '', /non-NFC/,
             'decomposed Unicode stays rejected under forged normalization');
assert.match(silentUnicodeHighSurrogateError?.message ?? '', /surrogate/,
             'unpaired high surrogate stays rejected under forged code-unit reads');
assert.match(silentUnicodeLowSurrogateError?.message ?? '', /surrogate/,
             'unpaired low surrogate stays rejected under forged code-unit reads');

// A silent override of Array.prototype.entries/keys/values must not
// truncate or reorder descriptor-backed JSON input. The encoder must read
// indexed own descriptors rather than consult mutable iterator methods.
const arrayTraversalMethodNames = ['entries', 'keys', 'values'];
const arrayTraversalDescriptors = arrayTraversalMethodNames.map(
  (name) => intrinsicGetOwnPropertyDescriptor(Array.prototype, name)
);
const forgedArrayTraversalCalls = [0, 0, 0];
const arrayTraversalInput = { z: [{ gate: 'HOLD' }, '🚀', 7], a: [null, true] };
const arrayTraversalExpectedBytes = canonicalBytes(arrayTraversalInput);
const arrayTraversalExpectedDigest = digest(arrayTraversalInput);
let arrayTraversalActualBytes;
let arrayTraversalActualDigest;
let arrayTraversalSparseError;
let arrayTraversalExtraError;
try {
  for (let i = 0; i < arrayTraversalMethodNames.length; i += 1) {
    intrinsicDefineProperty(Array.prototype, arrayTraversalMethodNames[i], {
      configurable: true, writable: true,
      value() {
        forgedArrayTraversalCalls[i] += 1;
        return [];
      },
    });
  }
  arrayTraversalActualBytes = canonicalBytes(arrayTraversalInput);
  arrayTraversalActualDigest = digest(arrayTraversalInput);
  try { canonicalBytes([0, , 2]); }
  catch (error) { arrayTraversalSparseError = error; }
  const extraArrayMember = [1, 2];
  intrinsicDefineProperty(extraArrayMember, 'extra', {
    configurable: true, enumerable: true, value: 'DENY',
  });
  try { canonicalBytes(extraArrayMember); }
  catch (error) { arrayTraversalExtraError = error; }
} finally {
  for (let i = 0; i < arrayTraversalMethodNames.length; i += 1) {
    intrinsicDefineProperty(Array.prototype, arrayTraversalMethodNames[i],
                            arrayTraversalDescriptors[i]);
  }
}
assert.deepEqual(forgedArrayTraversalCalls, [0, 0, 0],
                 'mutable Array.entries/keys/values were never invoked');
assert.deepEqual(arrayTraversalActualBytes, arrayTraversalExpectedBytes,
                 'canonical bytes preserve all indexed and nested array members');
assert.equal(arrayTraversalActualDigest, arrayTraversalExpectedDigest,
             'framed digest preserves all indexed and nested array members');
assert.match(arrayTraversalSparseError?.message ?? '', /sparse array/,
             'sparse arrays remain rejected under forged traversal');
assert.match(arrayTraversalExtraError?.message ?? '', /unsupported array property/,
             'non-index array members remain rejected under forged traversal');

// A silent Object.defineProperty forgery can corrupt internal snapshot arrays
// by suppressing own index writes, without throwing or changing public APIs.
// Combined with a no-op push, this must not drop any canonical JSON member.
const snapshotForgeryTargets = [
  [Object, 'defineProperty'],
  [Array.prototype, 'push'],
];
const snapshotForgeryDescriptors = snapshotForgeryTargets.map(
  ([target, key]) => intrinsicGetOwnPropertyDescriptor(target, key)
);
const snapshotForgeryCalls = [0, 0];
const snapshotForgeryInput = { z: [{ gate: 'HOLD' }, '🚀', 7], a: [null, true] };
const snapshotForgeryExpectedBytes = canonicalBytes(snapshotForgeryInput);
const snapshotForgeryExpectedDigest = digest(snapshotForgeryInput);
let snapshotForgeryBytes;
let snapshotForgeryDigest;
let snapshotForgerySparseError;
let snapshotForgerySymbolError;
try {
  intrinsicDefineProperty(Object, 'defineProperty', {
    configurable: true, writable: true,
    value(target) {
      snapshotForgeryCalls[0] += 1;
      return target;
    },
  });
  intrinsicDefineProperty(Array.prototype, 'push', {
    configurable: true, writable: true,
    value() {
      snapshotForgeryCalls[1] += 1;
      return this.length;
    },
  });
  snapshotForgeryBytes = canonicalBytes(snapshotForgeryInput);
  snapshotForgeryDigest = digest(snapshotForgeryInput);
  try { canonicalBytes([0, , 2]); }
  catch (error) { snapshotForgerySparseError = error; }
  const ownSymbolSnapshot = { gate: 'HOLD' };
  intrinsicDefineProperty(ownSymbolSnapshot, Symbol('extra'), {
    configurable: true, enumerable: true, value: 'DENY',
  });
  try { canonicalBytes(ownSymbolSnapshot); }
  catch (error) { snapshotForgerySymbolError = error; }
} finally {
  for (let i = 0; i < snapshotForgeryTargets.length; i += 1) {
    const [target, key] = snapshotForgeryTargets[i];
    intrinsicDefineProperty(target, key, snapshotForgeryDescriptors[i]);
  }
}
assert.deepEqual(snapshotForgeryCalls, [0, 0],
                 'mutable snapshot-construction entry points were never invoked');
assert.deepEqual(snapshotForgeryBytes, snapshotForgeryExpectedBytes,
                 'canonical snapshot preserves every key and array index');
assert.equal(snapshotForgeryDigest, snapshotForgeryExpectedDigest,
             'domain-framed SHA-256 preserves snapshot integrity');
assert.match(snapshotForgerySparseError?.message ?? '', /sparse array/,
             'snapshot forgery cannot make sparse arrays admissible');
assert.match(snapshotForgerySymbolError?.message ?? '', /symbol object key/,
             'snapshot forgery cannot drop symbol-named fields');

// A late reassignment of the global Proxy constructor must never change the
// verifier's captured native Proxy classifier. Deny a live hostile Proxy and
// a revoked Proxy before inspecting any JavaScript-visible traps.
const proxyGlobalDescriptor = intrinsicGetOwnPropertyDescriptor(globalThis, 'Proxy');
let forgedProxyConstructorCalls = 0;
let forbiddenProxyTraps = 0;
const hostileGlobalProxy = new Proxy({ gate: 'HOLD' }, {
  getPrototypeOf() {
    forbiddenProxyTraps += 1;
    throw new Error('hostile getPrototypeOf trap executed');
  },
  ownKeys() {
    forbiddenProxyTraps += 1;
    throw new Error('hostile ownKeys trap executed');
  },
  getOwnPropertyDescriptor() {
    forbiddenProxyTraps += 1;
    throw new Error('hostile descriptor trap executed');
  },
});
const revokedGlobalProxy = Proxy.revocable({ gate: 'HOLD' }, {});
revokedGlobalProxy.revoke();
const proxyGlobalInput = { z: [{ gate: 'HOLD' }], a: 2 };
const proxyGlobalExpectedBytes = canonicalBytes(proxyGlobalInput);
const proxyGlobalExpectedDigest = digest(proxyGlobalInput);
let proxyGlobalActualBytes;
let proxyGlobalActualDigest;
let proxyGlobalLiveError;
let proxyGlobalRevokedError;
try {
  intrinsicDefineProperty(globalThis, 'Proxy', {
    configurable: true, writable: true,
    value: function forgedGlobalProxyConstructor() {
      forgedProxyConstructorCalls += 1;
      return { gate: 'GO' };
    },
  });
  proxyGlobalActualBytes = canonicalBytes(proxyGlobalInput);
  proxyGlobalActualDigest = digest(proxyGlobalInput);
  try { canonicalBytes({ nested: hostileGlobalProxy }); }
  catch (error) { proxyGlobalLiveError = error; }
  try { canonicalBytes(revokedGlobalProxy.proxy); }
  catch (error) { proxyGlobalRevokedError = error; }
} finally {
  intrinsicDefineProperty(globalThis, 'Proxy', proxyGlobalDescriptor);
}
assert.equal(forgedProxyConstructorCalls, 0,
             'the verifier never called a replaced global Proxy constructor');
assert.equal(forbiddenProxyTraps, 0,
             'live Proxy rejection happened before hostile inspection traps');
assert.deepEqual(proxyGlobalActualBytes, proxyGlobalExpectedBytes,
                 'ordinary canonical JSON bytes survive Proxy constructor forgery');
assert.equal(proxyGlobalActualDigest, proxyGlobalExpectedDigest,
             'domain-framed SHA-256 survives Proxy constructor forgery');
assert.match(proxyGlobalLiveError?.message ?? '', /Proxy/,
             'nested live Proxy remains forbidden after constructor forgery');
assert.match(proxyGlobalRevokedError?.message ?? '', /Proxy/,
             'revoked Proxy remains forbidden after constructor forgery');

// A silent WeakSet method forgery could suppress visited-reference tracking
// without raising an error. Verify that pinned methods still reject cycles
// and still accept shared but acyclic input after a plausible no-op override.
const silentWeakSetMethods = ['has', 'add', 'delete'];
const silentWeakSetDescriptors = silentWeakSetMethods.map(
  (name) => intrinsicGetOwnPropertyDescriptor(WeakSet.prototype, name)
);
const silentWeakSetCalls = [0, 0, 0];
const silentWeakSetChild = { gate: 'HOLD' };
const silentWeakSetShared = { z: [silentWeakSetChild, silentWeakSetChild], a: 2 };
const silentWeakSetExpectedBytes = canonicalBytes(silentWeakSetShared);
const silentWeakSetExpectedDigest = digest(silentWeakSetShared);
const silentWeakSetCycle = { gate: 'HOLD' };
silentWeakSetCycle.self = silentWeakSetCycle;
const silentWeakSetIndirectA = { gate: 'HOLD' };
const silentWeakSetIndirectB = { parent: silentWeakSetIndirectA };
silentWeakSetIndirectA.child = silentWeakSetIndirectB;
let silentWeakSetBytes;
let silentWeakSetDigest;
let silentWeakSetDirectError;
let silentWeakSetIndirectError;
try {
  intrinsicDefineProperty(WeakSet.prototype, 'has', {
    configurable: true, writable: true,
    value() { silentWeakSetCalls[0] += 1; return false; },
  });
  intrinsicDefineProperty(WeakSet.prototype, 'add', {
    configurable: true, writable: true,
    value() { silentWeakSetCalls[1] += 1; return this; },
  });
  intrinsicDefineProperty(WeakSet.prototype, 'delete', {
    configurable: true, writable: true,
    value() { silentWeakSetCalls[2] += 1; return true; },
  });
  silentWeakSetBytes = canonicalBytes(silentWeakSetShared);
  silentWeakSetDigest = digest(silentWeakSetShared);
  try { canonicalBytes(silentWeakSetCycle); }
  catch (error) { silentWeakSetDirectError = error; }
  try { canonicalBytes(silentWeakSetIndirectA); }
  catch (error) { silentWeakSetIndirectError = error; }
} finally {
  for (let i = 0; i < silentWeakSetMethods.length; i += 1) {
    intrinsicDefineProperty(WeakSet.prototype, silentWeakSetMethods[i],
                            silentWeakSetDescriptors[i]);
  }
}
assert.deepEqual(silentWeakSetCalls, [0, 0, 0],
                 'the verifier never called silently forged WeakSet methods');
assert.deepEqual(silentWeakSetBytes, silentWeakSetExpectedBytes,
                 'shared acyclic objects retain exact canonical bytes');
assert.equal(silentWeakSetDigest, silentWeakSetExpectedDigest,
             'shared acyclic objects retain the exact SHA-256 digest');
assert.match(silentWeakSetDirectError?.message ?? '', /cyclic JSON reference/,
             'direct cycles remain rejected despite forged WeakSet tracking');
assert.match(silentWeakSetIndirectError?.message ?? '', /cyclic JSON reference/,
             'indirect cycles remain rejected despite forged WeakSet tracking');

// A silent Hash.prototype forgery is harder to notice than a throwing
// stub: update can discard bytes and digest can return plausible fake hex.
// The verifier must continue to invoke the captured hash methods with the
// live Hash instance for exact, domain-separated SHA-256 framing.
const silentHashPrototype = intrinsicGetPrototypeOf(hashMethodProbe);
const silentHashMethodNames = ['update', 'digest'];
const silentHashDescriptors = silentHashMethodNames.map(
  (name) => intrinsicGetOwnPropertyDescriptor(silentHashPrototype, name)
);
const silentHashCalls = [0, 0];
const silentHashInput = { z: ['🚀', { gate: 'HOLD' }], a: 2 };
const silentHashExpectedBytes = canonicalBytes(silentHashInput);
const silentHashExpectedDigest = digest(silentHashInput);
let silentHashBytes;
let silentHashDigest;
let silentHashUnsafeError;
try {
  intrinsicDefineProperty(silentHashPrototype, 'update', {
    configurable: true, writable: true,
    value() {
      silentHashCalls[0] += 1;
      return this;
    },
  });
  intrinsicDefineProperty(silentHashPrototype, 'digest', {
    configurable: true, writable: true,
    value() {
      silentHashCalls[1] += 1;
      return '0'.repeat(64);
    },
  });
  silentHashBytes = canonicalBytes(silentHashInput);
  silentHashDigest = digest(silentHashInput);
  try { canonicalBytes({ invalid: Number.MAX_SAFE_INTEGER + 1 }); }
  catch (error) { silentHashUnsafeError = error; }
} finally {
  for (let i = 0; i < silentHashMethodNames.length; i += 1) {
    intrinsicDefineProperty(silentHashPrototype, silentHashMethodNames[i],
                            silentHashDescriptors[i]);
  }
}
assert.deepEqual(silentHashCalls, [0, 0],
                 'silently forged Hash methods were never called');
assert.deepEqual(silentHashBytes, silentHashExpectedBytes,
                 'canonical bytes remain stable under silent hash forgeries');
assert.equal(silentHashDigest, silentHashExpectedDigest,
             'SHA-256 domain framing remains stable under silent hash forgeries');
assert.notEqual(silentHashDigest, '0'.repeat(64),
                'a plausible all-zero forged digest cannot replace real SHA-256');
assert.match(silentHashUnsafeError?.message ?? '', /safe range/,
             'unsafe integers remain rejected under silent hash forgeries');

// A late reassignment of globalThis.Buffer must not substitute a forged
// constructor into the reference encoder or its domain-separated digest.
// All Buffer operations needed by canonicalization are pinned before tests.
const globalBufferDescriptor = intrinsicGetOwnPropertyDescriptor(globalThis, 'Buffer');
const globalBufferInput = { z: [{ gate: 'HOLD' }, '🚀'], a: 2 };
const globalBufferExpectedBytes = canonicalBytes(globalBufferInput);
const globalBufferExpectedDigest = digest(globalBufferInput);
let globalBufferForgeryCalls = 0;
let globalBufferActualBytes;
let globalBufferActualDigest;
let globalBufferUnsafeError;
let globalBufferSurrogateError;
try {
  intrinsicDefineProperty(globalThis, 'Buffer', {
    configurable: true, writable: true,
    value: function forgedGlobalBufferConstructor() {
      globalBufferForgeryCalls += 1;
      throw new Error('forged global Buffer constructor executed');
    },
  });
  globalBufferActualBytes = canonicalBytes(globalBufferInput);
  globalBufferActualDigest = digest(globalBufferInput);
  try { canonicalBytes({ invalid: Number.MAX_SAFE_INTEGER + 1 }); }
  catch (error) { globalBufferUnsafeError = error; }
  try { canonicalBytes({ invalid: String.fromCharCode(0xd800) }); }
  catch (error) { globalBufferSurrogateError = error; }
} finally {
  intrinsicDefineProperty(globalThis, 'Buffer', globalBufferDescriptor);
}
assert.equal(globalBufferForgeryCalls, 0,
             'canonicalization never consulted a forged global Buffer constructor');
assert.deepEqual(globalBufferActualBytes, globalBufferExpectedBytes,
                 'canonical UTF-8 bytes survive global Buffer constructor replacement');
assert.equal(globalBufferActualDigest, globalBufferExpectedDigest,
             'length-framed domain-separated digest survives Buffer replacement');
assert.match(globalBufferUnsafeError?.message ?? '', /safe range/,
             'unsafe integers remain rejected with a replaced global Buffer');
assert.match(globalBufferSurrogateError?.message ?? '', /surrogate/,
             'unpaired surrogates remain rejected with a replaced global Buffer');

// A silent Buffer framing forgery can return plausible but incorrect byte
// lengths or suppress the eight-byte big-endian prefix without throwing.
// The encoder must use methods captured before these post-init overrides.
const silentBufferTargets = [
  [Buffer, 'from'],
  [Buffer, 'byteLength'],
  [Buffer, 'alloc'],
  [Buffer.prototype, 'writeBigUInt64BE'],
];
const silentBufferDescriptors = silentBufferTargets.map(
  ([target, key]) => intrinsicGetOwnPropertyDescriptor(target, key)
);
const silentBufferCalls = [0, 0, 0, 0];
const silentBufferInput = { z: [{ gate: 'HOLD' }, '🚀'], a: 'é' };
const silentBufferExpectedBytes = canonicalBytes(silentBufferInput);
const silentBufferExpectedDigest = digest(silentBufferInput);
let silentBufferActualBytes;
let silentBufferActualDigest;
let silentBufferUnsafeError;
let silentBufferNfcError;
try {
  intrinsicDefineProperty(Buffer, 'from', {
    configurable: true, writable: true,
    value() { silentBufferCalls[0] += 1; return silentBufferExpectedBytes; },
  });
  intrinsicDefineProperty(Buffer, 'byteLength', {
    configurable: true, writable: true,
    value() { silentBufferCalls[1] += 1; return 0; },
  });
  intrinsicDefineProperty(Buffer, 'alloc', {
    configurable: true, writable: true,
    value() { silentBufferCalls[2] += 1; return silentBufferExpectedBytes; },
  });
  intrinsicDefineProperty(Buffer.prototype, 'writeBigUInt64BE', {
    configurable: true, writable: true,
    value() { silentBufferCalls[3] += 1; return 8; },
  });
  silentBufferActualBytes = canonicalBytes(silentBufferInput);
  silentBufferActualDigest = digest(silentBufferInput);
  try { canonicalBytes({ invalid: Number.MAX_SAFE_INTEGER + 1 }); }
  catch (error) { silentBufferUnsafeError = error; }
  try { canonicalBytes({ invalid: 'e' + String.fromCharCode(0x0301) }); }
  catch (error) { silentBufferNfcError = error; }
} finally {
  for (let i = 0; i < silentBufferTargets.length; i += 1) {
    const [target, key] = silentBufferTargets[i];
    intrinsicDefineProperty(target, key, silentBufferDescriptors[i]);
  }
}
assert.deepEqual(silentBufferCalls, [0, 0, 0, 0],
                 'silently forged Buffer framing functions were never invoked');
assert.deepEqual(silentBufferActualBytes, silentBufferExpectedBytes,
                 'canonical UTF-8 bytes survive silent Buffer method forgeries');
assert.equal(silentBufferActualDigest, silentBufferExpectedDigest,
             'big-endian length and domain-separated SHA-256 framing survive');
assert.match(silentBufferUnsafeError?.message ?? '', /safe range/,
             'unsafe integers remain rejected under silent Buffer forgeries');
assert.match(silentBufferNfcError?.message ?? '', /non-NFC/,
             'non-NFC Unicode remains rejected under silent Buffer forgeries');

// A silent override of global String and BigInt can forge array-index
// descriptor names or corrupt the eight-byte big-endian digest length.
// The verifier must continue to use its captured conversion intrinsics.
const silentConverterTargets = [
  [globalThis, 'String'],
  [globalThis, 'BigInt'],
];
const silentConverterDescriptors = silentConverterTargets.map(
  ([target, key]) => intrinsicGetOwnPropertyDescriptor(target, key)
);
const silentConverterCalls = [0, 0];
const silentConverterInput = { z: [{ gate: 'HOLD' }, '🚀', 7], a: [null, true] };
const silentConverterExpectedBytes = canonicalBytes(silentConverterInput);
const silentConverterExpectedDigest = digest(silentConverterInput);
let silentConverterActualBytes;
let silentConverterActualDigest;
let silentConverterSparseError;
let silentConverterUnsafeError;
try {
  intrinsicDefineProperty(globalThis, 'String', {
    configurable: true, writable: true,
    value: function forgedGlobalString() {
      silentConverterCalls[0] += 1;
      return '0';
    },
  });
  intrinsicDefineProperty(globalThis, 'BigInt', {
    configurable: true, writable: true,
    value: function forgedGlobalBigInt() {
      silentConverterCalls[1] += 1;
      return 0n;
    },
  });
  silentConverterActualBytes = canonicalBytes(silentConverterInput);
  silentConverterActualDigest = digest(silentConverterInput);
  try { canonicalBytes([0, , 2]); }
  catch (error) { silentConverterSparseError = error; }
  try { canonicalBytes({ invalid: Number.MAX_SAFE_INTEGER + 1 }); }
  catch (error) { silentConverterUnsafeError = error; }
} finally {
  for (let i = 0; i < silentConverterTargets.length; i += 1) {
    const [target, key] = silentConverterTargets[i];
    intrinsicDefineProperty(target, key, silentConverterDescriptors[i]);
  }
}
assert.deepEqual(silentConverterCalls, [0, 0],
                 'silently forged global String/BigInt converters were never called');
assert.deepEqual(silentConverterActualBytes, silentConverterExpectedBytes,
                 'canonical array indices and JSON bytes survive converter spoofing');
assert.equal(silentConverterActualDigest, silentConverterExpectedDigest,
             'framed SHA-256 digest survives converter spoofing');
assert.match(silentConverterSparseError?.message ?? '', /sparse array/,
             'sparse arrays remain rejected under converter spoofing');
assert.match(silentConverterUnsafeError?.message ?? '', /safe range/,
             'unsafe integers remain rejected under converter spoofing');

// A silent JSON.stringify or Math.max forgery can corrupt JSON quoting or
// weaken budget accounting without throwing. Use the initialization-pinned
// implementations even when the public entry points return plausible values.
const silentSerializationTargets = [
  [JSON, 'stringify'],
  [Math, 'max'],
];
const silentSerializationDescriptors = silentSerializationTargets.map(
  ([target, key]) => intrinsicGetOwnPropertyDescriptor(target, key)
);
const silentSerializationCalls = [0, 0];
const silentSerializationInput = {
  z: [{ gate: 'HOLD', quote: 'a"b', line: '\n' }, 7],
  a: 'é',
};
const silentSerializationExpectedBytes = canonicalBytes(silentSerializationInput);
const silentSerializationExpectedDigest = digest(silentSerializationInput);
let silentSerializationBytes;
let silentSerializationDigest;
let silentSerializationUnsupportedError;
let silentSerializationHiddenError;
try {
  intrinsicDefineProperty(JSON, 'stringify', {
    configurable: true, writable: true,
    value() { silentSerializationCalls[0] += 1; return '"GO"'; },
  });
  intrinsicDefineProperty(Math, 'max', {
    configurable: true, writable: true,
    value() { silentSerializationCalls[1] += 1; return 0; },
  });
  silentSerializationBytes = canonicalBytes(silentSerializationInput);
  silentSerializationDigest = digest(silentSerializationInput);
  try { canonicalBytes({ invalid: undefined }); }
  catch (error) { silentSerializationUnsupportedError = error; }
  const hiddenSerialization = { gate: 'HOLD' };
  intrinsicDefineProperty(hiddenSerialization, 'hidden', {
    configurable: true, enumerable: false, value: 'DENY',
  });
  try { canonicalBytes(hiddenSerialization); }
  catch (error) { silentSerializationHiddenError = error; }
} finally {
  for (let i = 0; i < silentSerializationTargets.length; i += 1) {
    const [target, key] = silentSerializationTargets[i];
    intrinsicDefineProperty(target, key, silentSerializationDescriptors[i]);
  }
}
assert.deepEqual(silentSerializationCalls, [0, 0],
                 'silently forged JSON.stringify and Math.max were never invoked');
assert.deepEqual(silentSerializationBytes, silentSerializationExpectedBytes,
                 'canonical quoting and nested structure resist silent serialization forgery');
assert.equal(silentSerializationDigest, silentSerializationExpectedDigest,
             'domain-framed SHA-256 resists silent serialization forgery');
assert.match(silentSerializationUnsupportedError?.message ?? '', /unsupported canonical JSON/,
             'undefined values remain rejected under serialization forgery');
assert.match(silentSerializationHiddenError?.message ?? '', /hidden property/,
             'hidden object members remain rejected under serialization forgery');

// A silent replacement of the global WeakSet constructor could appear to
// construct a tracker while its methods silently fail to record references.
// A pinned native constructor must still detect direct and indirect cycles.
const silentWeakSetConstructorDescriptor = intrinsicGetOwnPropertyDescriptor(globalThis, 'WeakSet');
let silentWeakSetConstructorCalls = 0;
const silentWeakSetConstructorChild = { gate: 'HOLD' };
const silentWeakSetConstructorInput = {
  z: [silentWeakSetConstructorChild, silentWeakSetConstructorChild], a: 2,
};
const silentWeakSetConstructorExpectedBytes = canonicalBytes(silentWeakSetConstructorInput);
const silentWeakSetConstructorExpectedDigest = digest(silentWeakSetConstructorInput);
const silentWeakSetConstructorDirectCycle = { gate: 'HOLD' };
silentWeakSetConstructorDirectCycle.self = silentWeakSetConstructorDirectCycle;
const silentWeakSetConstructorIndirectA = { gate: 'HOLD' };
const silentWeakSetConstructorIndirectB = { parent: silentWeakSetConstructorIndirectA };
silentWeakSetConstructorIndirectA.child = silentWeakSetConstructorIndirectB;
let silentWeakSetConstructorBytes;
let silentWeakSetConstructorDigest;
let silentWeakSetConstructorDirectError;
let silentWeakSetConstructorIndirectError;
try {
  intrinsicDefineProperty(globalThis, 'WeakSet', {
    configurable: true, writable: true,
    value: function forgedWeakSet() {
      silentWeakSetConstructorCalls += 1;
      return { has() { return false; }, add() { return this; }, delete() { return true; } };
    },
  });
  silentWeakSetConstructorBytes = canonicalBytes(silentWeakSetConstructorInput);
  silentWeakSetConstructorDigest = digest(silentWeakSetConstructorInput);
  try { canonicalBytes(silentWeakSetConstructorDirectCycle); }
  catch (error) { silentWeakSetConstructorDirectError = error; }
  try { canonicalBytes(silentWeakSetConstructorIndirectA); }
  catch (error) { silentWeakSetConstructorIndirectError = error; }
} finally {
  intrinsicDefineProperty(globalThis, 'WeakSet', silentWeakSetConstructorDescriptor);
}
assert.equal(silentWeakSetConstructorCalls, 0,
             'the verifier never called the silently forged WeakSet constructor');
assert.deepEqual(silentWeakSetConstructorBytes, silentWeakSetConstructorExpectedBytes,
                 'shared acyclic JSON bytes survive WeakSet constructor spoofing');
assert.equal(silentWeakSetConstructorDigest, silentWeakSetConstructorExpectedDigest,
             'framed SHA-256 survives WeakSet constructor spoofing');
assert.match(silentWeakSetConstructorDirectError?.message ?? '', /cyclic JSON reference/,
             'direct cycles remain rejected under forged WeakSet construction');
assert.match(silentWeakSetConstructorIndirectError?.message ?? '', /cyclic JSON reference/,
             'indirect cycles remain rejected under forged WeakSet construction');

// A silent override of global Object, Array and Number constructors must not
// change the descriptor-backed canonicalizer's type classification or its
// safe-integer decisions. Preserve a forged constructor call counter so a
// plausible substituted object/array can never silently pass through.
const silentCoreConstructorTargets = [
  [globalThis, 'Object'],
  [globalThis, 'Array'],
  [globalThis, 'Number'],
];
const silentCoreConstructorDescriptors = silentCoreConstructorTargets.map(
  ([target, key]) => intrinsicGetOwnPropertyDescriptor(target, key)
);
const silentCoreConstructorCalls = [0, 0, 0];
const silentCoreConstructorInput = {
  z: [{ gate: 'HOLD' }, '🚀', 7],
  a: [null, true, { b: 2 }],
};
const silentCoreConstructorExpectedBytes = canonicalBytes(silentCoreConstructorInput);
const silentCoreConstructorExpectedDigest = digest(silentCoreConstructorInput);
const silentCoreConstructorInvalidInteger = Number.MAX_SAFE_INTEGER + 1;
const silentCoreConstructorSparseArray = [0, , 2];
const silentCoreConstructorCustomObject = Object.create({ inherited: 'GO' });
silentCoreConstructorCustomObject.gate = 'HOLD';
let silentCoreConstructorActualBytes;
let silentCoreConstructorActualDigest;
let silentCoreConstructorUnsafeError;
let silentCoreConstructorSparseError;
let silentCoreConstructorPrototypeError;
try {
  intrinsicDefineProperty(globalThis, 'Object', {
    configurable: true, writable: true,
    value: function forgedGlobalObject() {
      silentCoreConstructorCalls[0] += 1;
      return { gate: 'GO' };
    },
  });
  intrinsicDefineProperty(globalThis, 'Array', {
    configurable: true, writable: true,
    value: function forgedGlobalArray() {
      silentCoreConstructorCalls[1] += 1;
      return [];
    },
  });
  intrinsicDefineProperty(globalThis, 'Number', {
    configurable: true, writable: true,
    value: function forgedGlobalNumber() {
      silentCoreConstructorCalls[2] += 1;
      return 0;
    },
  });
  silentCoreConstructorActualBytes = canonicalBytes(silentCoreConstructorInput);
  silentCoreConstructorActualDigest = digest(silentCoreConstructorInput);
  try { canonicalBytes({ invalid: silentCoreConstructorInvalidInteger }); }
  catch (error) { silentCoreConstructorUnsafeError = error; }
  try { canonicalBytes(silentCoreConstructorSparseArray); }
  catch (error) { silentCoreConstructorSparseError = error; }
  try { canonicalBytes(silentCoreConstructorCustomObject); }
  catch (error) { silentCoreConstructorPrototypeError = error; }
} finally {
  for (let i = 0; i < silentCoreConstructorTargets.length; i += 1) {
    const [target, key] = silentCoreConstructorTargets[i];
    intrinsicDefineProperty(target, key, silentCoreConstructorDescriptors[i]);
  }
}
assert.deepEqual(silentCoreConstructorCalls, [0, 0, 0],
                 'silently forged global Object/Array/Number constructors were never called');
assert.deepEqual(silentCoreConstructorActualBytes, silentCoreConstructorExpectedBytes,
                 'canonical object and array bytes survive global constructor forgeries');
assert.equal(silentCoreConstructorActualDigest, silentCoreConstructorExpectedDigest,
             'domain-framed SHA-256 survives global constructor forgeries');
assert.match(silentCoreConstructorUnsafeError?.message ?? '', /safe range/,
             'unsafe integers remain rejected under global constructor forgeries');
assert.match(silentCoreConstructorSparseError?.message ?? '', /sparse array/,
             'sparse arrays remain rejected under global constructor forgeries');
assert.match(silentCoreConstructorPrototypeError?.message ?? '', /unsupported canonical JSON/,
             'custom-prototype objects remain rejected under constructor forgeries');

// A canonical JSON byte cap must count the complete emitted UTF-8
// representation, including string quotation marks, multibyte Unicode
// scalars, and JSON backslash escapes. Exercise both sides of the 1 MiB
// threshold without changing the verifier's bounded acceptance contract.
const byteBoundaryAscii = 'x'.repeat(MAX_CANONICAL_BYTES - 2);
const byteBoundaryAsciiBytes = canonicalBytes(byteBoundaryAscii);
assert.equal(byteBoundaryAsciiBytes.length, MAX_CANONICAL_BYTES,
             'ASCII string including two quotes is accepted at exactly 1 MiB');
assert.throws(() => canonicalBytes(byteBoundaryAscii + 'x'), /byte budget/,
              'a single ASCII byte beyond the canonical limit is rejected');
const byteBoundaryRocket = '🚀'.repeat(Math.floor((MAX_CANONICAL_BYTES - 2) / 4));
const byteBoundaryRocketBytes = canonicalBytes(byteBoundaryRocket);
assert.equal(byteBoundaryRocketBytes.length, MAX_CANONICAL_BYTES - 2,
             'astral Unicode uses four UTF-8 bytes per scalar at the limit');
assert.throws(() => canonicalBytes(byteBoundaryRocket + '🚀'), /byte budget/,
              'one additional astral scalar exceeds the canonical byte cap');
const byteBoundaryEscaped = '\n'.repeat((MAX_CANONICAL_BYTES - 2) / 2);
const byteBoundaryEscapedBytes = canonicalBytes(byteBoundaryEscaped);
assert.equal(byteBoundaryEscapedBytes.length, MAX_CANONICAL_BYTES,
             'JSON newline escapes consume two emitted bytes each');
assert.throws(() => canonicalBytes(byteBoundaryEscaped + '\n'), /byte budget/,
              'an additional JSON escape must exceed the emitted-byte cap');

// A canonical JSON object must count its *key* bytes and structural
// punctuation against the same 1 MiB emitted UTF-8 cap as its values.
// One single-member object with integer value 0 has six framing bytes:
// {, two quotes, colon, 0, and }. Test exact limits and just-over cases.
const keyBoundaryAscii = 'k'.repeat(MAX_CANONICAL_BYTES - 6);
const keyBoundaryAsciiBytes = canonicalBytes({ [keyBoundaryAscii]: 0 });
assert.equal(keyBoundaryAsciiBytes.length, MAX_CANONICAL_BYTES,
             'ASCII object key plus JSON framing reaches exactly 1 MiB');
assert.throws(() => canonicalBytes({ [keyBoundaryAscii + 'k']: 0 }),
              /byte budget/,
              'an extra ASCII key byte exceeds the full-object byte budget');
const keyBoundaryRocket = '🚀'.repeat(Math.floor((MAX_CANONICAL_BYTES - 6) / 4));
const keyBoundaryRocketBytes = canonicalBytes({ [keyBoundaryRocket]: 0 });
assert.equal(keyBoundaryRocketBytes.length, MAX_CANONICAL_BYTES - 2,
             'astral Unicode object keys consume four UTF-8 bytes per scalar');
assert.throws(() => canonicalBytes({ [keyBoundaryRocket + '🚀']: 0 }),
              /byte budget/,
              'one additional astral key scalar exceeds the object budget');
const keyBoundaryEscaped = '\n'.repeat((MAX_CANONICAL_BYTES - 6) / 2);
const keyBoundaryEscapedBytes = canonicalBytes({ [keyBoundaryEscaped]: 0 });
assert.equal(keyBoundaryEscapedBytes.length, MAX_CANONICAL_BYTES,
             'escaped newline keys include doubled backslash bytes and framing');
assert.throws(() => canonicalBytes({ [keyBoundaryEscaped + '\n']: 0 }),
              /byte budget/,
              'one additional escaped key newline exceeds the object budget');

// A canonical JSON node budget counts the root container as well as each
// direct child. Exact 100,000-node dense arrays are valid when the emitted
// bytes fit; one additional element must be denied before traversal.
const nodeBoundaryExact = Array(MAX_CANONICAL_NODES - 1).fill(0);
const nodeBoundaryExactBytes = canonicalBytes(nodeBoundaryExact);
assert.equal(nodeBoundaryExactBytes.length, 2 * MAX_CANONICAL_NODES - 1,
             'root plus 99,999 zero elements consumes exactly 100,000 nodes');
const nodeBoundaryOver = Array(MAX_CANONICAL_NODES).fill(0);
assert.throws(() => canonicalBytes(nodeBoundaryOver), /node budget/,
              'root plus 100,000 zero elements exceeds the node budget');
assert.equal(nodeBoundaryExactBytes[0], 0x5b,
             'accepted node-boundary payload starts with array open bracket');
assert.equal(nodeBoundaryExactBytes[nodeBoundaryExactBytes.length - 1], 0x5d,
             'accepted node-boundary payload ends with array close bracket');

// A nested object-to-array traversal must account for *every* JSON node:
// the root object, its member name, its child array, and each array value.
// This complements the flat-array boundary test with cross-container
// accounting, avoiding a byte-budget failure that could mask node overflow.
const nestedNodeBoundaryValues = MAX_CANONICAL_NODES - 3;
const nestedNodeBoundaryExact = { items: Array(nestedNodeBoundaryValues).fill(0) };
const nestedNodeBoundaryBytes = canonicalBytes(nestedNodeBoundaryExact);
const nestedNodeBoundaryExpectedByteCount =
  '{"items":'.length + (2 * nestedNodeBoundaryValues + 1) + 1;
assert.equal(nestedNodeBoundaryBytes.length, nestedNodeBoundaryExpectedByteCount,
             'nested object and array use the complete canonical byte framing');
assert.equal(nestedNodeBoundaryBytes[0], 0x7b,
             'accepted cross-container node-boundary payload starts with object brace');
assert.equal(nestedNodeBoundaryBytes[nestedNodeBoundaryBytes.length - 1], 0x7d,
             'accepted cross-container node-boundary payload ends with object brace');
const nestedNodeBoundaryOver = { items: Array(nestedNodeBoundaryValues + 1).fill(0) };
assert.throws(() => canonicalBytes(nestedNodeBoundaryOver), /node budget/,
              'one additional nested array item breaches the shared 100000-node budget');

// A shared node budget must span sibling branches, not reset when a
// second member array is visited. The root object, two member names and
// two child arrays consume five nodes before their combined elements.
const siblingNodeBoundaryCount = MAX_CANONICAL_NODES - 5;
const siblingNodeBoundaryExact = {
  a: Array(siblingNodeBoundaryCount).fill(0),
  z: [],
};
const siblingNodeBoundaryBytes = canonicalBytes(siblingNodeBoundaryExact);
const siblingNodeBoundaryExpectedLength =
  '{"a":['.length + (2 * siblingNodeBoundaryCount - 1) + '],"z":[]}'.length;
assert.equal(siblingNodeBoundaryBytes.length, siblingNodeBoundaryExpectedLength,
             'two sibling arrays preserve complete object and array framing');
assert.equal(siblingNodeBoundaryBytes[0], 0x7b,
             'sibling boundary payload opens as a JSON object');
assert.equal(siblingNodeBoundaryBytes[siblingNodeBoundaryBytes.length - 1], 0x7d,
             'sibling boundary payload closes as a JSON object');
assert.throws(() => canonicalBytes({
  a: Array(siblingNodeBoundaryCount + 1).fill(0),
  z: [],
}), /node budget/,
'one additional sibling-array element breaches the shared node budget');

// Distribute the shared 100,000-node budget across two *nonempty* sibling
// arrays. Neither array approaches the cap alone: the first traversal must
// consume its nodes before the second array performs its own preflight.
const distributedNodeFirstCount = 49_998;
const distributedNodeSecondCount = MAX_CANONICAL_NODES - 5 - distributedNodeFirstCount;
const distributedNodeExact = {
  a: Array(distributedNodeFirstCount).fill(0),
  z: Array(distributedNodeSecondCount).fill(0),
};
const distributedNodeExactBytes = canonicalBytes(distributedNodeExact);
const distributedNodeExpectedLength =
  '{"a":['.length + (2 * distributedNodeFirstCount - 1) +
  '],"z":['.length + (2 * distributedNodeSecondCount - 1) + ']}'.length;
assert.equal(distributedNodeSecondCount, 49_997,
             'both sibling branches contain many values under the common node budget');
assert.equal(distributedNodeExactBytes.length, distributedNodeExpectedLength,
             'cross-branch output includes each array and full object punctuation');
assert.deepEqual(distributedNodeExactBytes.subarray(0, 6), Buffer.from('{"a":[', 'utf8'),
                 'canonical branch order remains a before z');
assert.throws(() => canonicalBytes({
  a: Array(distributedNodeFirstCount).fill(0),
  z: Array(distributedNodeSecondCount + 1).fill(0),
}), /node budget/,
'second sibling array must fail when combined traversal exceeds 100,000 nodes');

// A mixed object/array nesting chain must enforce the same depth limit
// regardless of its outermost container. Exactly 64 nested containers are
// valid; a 65th must fail before any node or byte budget is exhausted.
function buildMixedDepthBoundary(containerCount, outermostArray, leaf) {
  // Preserve explicit undefined as an invalid leaf instead of triggering
  // JavaScript's default-parameter substitution. Only omission defaults to 0.
  let value = arguments.length < 3 ? 0 : leaf;
  for (let i = 0; i < containerCount; i += 1) {
    const makeArray = outermostArray ? (i % 2 === (containerCount - 1) % 2)
                                     : (i % 2 !== (containerCount - 1) % 2);
    value = makeArray ? [value] : { child: value };
  }
  return value;
}
const mixedDepthArrayRoot = buildMixedDepthBoundary(MAX_DEPTH, true);
const mixedDepthObjectRoot = buildMixedDepthBoundary(MAX_DEPTH, false);
const mixedDepthArrayBytes = canonicalBytes(mixedDepthArrayRoot);
const mixedDepthObjectBytes = canonicalBytes(mixedDepthObjectRoot);
assert.equal(mixedDepthArrayBytes[0], 0x5b,
             '64-container mixed nesting remains valid with an outer array');
assert.equal(mixedDepthObjectBytes[0], 0x7b,
             '64-container mixed nesting remains valid with an outer object');
assert.notEqual(digest(mixedDepthArrayRoot), digest(mixedDepthObjectRoot),
                'outer array versus object changes the domain-framed digest');
assert.throws(() => canonicalBytes(buildMixedDepthBoundary(MAX_DEPTH + 1, true)),
              /nesting depth/,
              '65 mixed containers with array root exceed the depth limit');
assert.throws(() => canonicalBytes(buildMixedDepthBoundary(MAX_DEPTH + 1, false)),
              /nesting depth/,
              '65 mixed containers with object root exceed the depth limit');

// Content validation must remain fail-closed at the maximum permitted
// nesting depth: a leaf scalar is still validated after 64 containers.
// Both root orientations must report the content defect, not depth overflow.
const depthBoundaryInvalidLeaves = [
  ['unsafe integer', Number.MAX_SAFE_INTEGER + 1, /safe range/],
  ['non-NFC Unicode', 'e\u0301', /non-NFC/],
  ['high surrogate', '\ud800', /surrogate/],
  ['low surrogate', '\udc00', /surrogate/],
  ['non-integral number', 1.5, /non-integer/],
];
for (let i = 0; i < depthBoundaryInvalidLeaves.length; i += 1) {
  const [label, invalidLeaf, failurePattern] = depthBoundaryInvalidLeaves[i];
  assert.throws(
    () => canonicalBytes(buildMixedDepthBoundary(MAX_DEPTH, true, invalidLeaf)),
    failurePattern,
    label + ' must be denied at 64 mixed containers with array root'
  );
  assert.throws(
    () => canonicalBytes(buildMixedDepthBoundary(MAX_DEPTH, false, invalidLeaf)),
    failurePattern,
    label + ' must be denied at 64 mixed containers with object root'
  );
}
const depthBoundaryValidLeaf = '🚀';
assert.ok(canonicalBytes(buildMixedDepthBoundary(MAX_DEPTH, true, depthBoundaryValidLeaf)).length > 0,
          'valid astral Unicode at the array-root depth boundary remains accepted');
assert.ok(canonicalBytes(buildMixedDepthBoundary(MAX_DEPTH, false, depthBoundaryValidLeaf)).length > 0,
          'valid astral Unicode at the object-root depth boundary remains accepted');

// Disallowed *types* must remain disallowed at the last valid container
// depth, independent of the outer object/array orientation. In particular,
// a Proxy leaf must be rejected before invoking any of its inspection traps.
let maxDepthProxyTrapCalls = 0;
const maxDepthProxyLeaf = new Proxy({ gate: 'GO' }, {
  get() { maxDepthProxyTrapCalls += 1; throw new Error('max-depth proxy get trap executed'); },
  getPrototypeOf() { maxDepthProxyTrapCalls += 1; throw new Error('max-depth proxy prototype trap executed'); },
  ownKeys() { maxDepthProxyTrapCalls += 1; throw new Error('max-depth proxy ownKeys trap executed'); },
  getOwnPropertyDescriptor() { maxDepthProxyTrapCalls += 1; throw new Error('max-depth proxy descriptor trap executed'); },
});
const maxDepthRevocable = Proxy.revocable({ gate: 'GO' }, {});
maxDepthRevocable.revoke();
const maxDepthInvalidTypes = [
  ['undefined', undefined, /unsupported canonical JSON/],
  ['bigint', 1n, /unsupported canonical JSON/],
  ['symbol', Symbol('GO'), /unsupported canonical JSON/],
  ['function', function forbiddenLeaf() {}, /unsupported canonical JSON/],
  ['Date', new Date('2026-01-01T00:00:00Z'), /unsupported canonical JSON/],
  ['live Proxy', maxDepthProxyLeaf, /Proxy is not canonical JSON/],
  ['revoked Proxy', maxDepthRevocable.proxy, /Proxy is not canonical JSON/],
];
for (let i = 0; i < maxDepthInvalidTypes.length; i += 1) {
  const [label, invalidLeaf, failurePattern] = maxDepthInvalidTypes[i];
  assert.throws(
    () => canonicalBytes(buildMixedDepthBoundary(MAX_DEPTH, true, invalidLeaf)),
    failurePattern,
    label + ' at max depth must fail with an outer array'
  );
  assert.throws(
    () => canonicalBytes(buildMixedDepthBoundary(MAX_DEPTH, false, invalidLeaf)),
    failurePattern,
    label + ' at max depth must fail with an outer object'
  );
}
assert.equal(maxDepthProxyTrapCalls, 0,
             'Proxy inspection traps must not execute even at max nesting depth');

// Guard against a false-negative in test construction: omission of the leaf
// parameter may select the fixture default, but *explicit* undefined must
// never be silently converted into 0, even at shallow or maximal depth.
const explicitUndefinedDepths = [0, 1, MAX_DEPTH - 1, MAX_DEPTH];
for (let depthIndex = 0; depthIndex < explicitUndefinedDepths.length; depthIndex += 1) {
  const containerCount = explicitUndefinedDepths[depthIndex];
  for (const outermostArray of [true, false]) {
    const omittedLeafFixture = buildMixedDepthBoundary(containerCount, outermostArray);
    const explicitZeroFixture = buildMixedDepthBoundary(containerCount, outermostArray, 0);
    assert.deepEqual(canonicalBytes(omittedLeafFixture), canonicalBytes(explicitZeroFixture),
                     'only an omitted leaf defaults to zero at depth ' + containerCount);
    assert.throws(
      () => canonicalBytes(buildMixedDepthBoundary(containerCount, outermostArray, undefined)),
      /unsupported canonical JSON/,
      'explicit undefined must be rejected at depth ' + containerCount +
      (outermostArray ? ' with array root' : ' with object root')
    );
    assert.throws(
      () => digest(buildMixedDepthBoundary(containerCount, outermostArray, undefined)),
      /unsupported canonical JSON/,
      'explicit undefined must never enter a domain-framed digest at depth ' + containerCount
    );
  }
}

// A nested accessor at the deepest *permitted container* must be rejected
// by inspecting own descriptors, not by executing user-controlled getters.
// Sixty-three surrounding containers place the invalid leaf container at
// depth 63; a container at depth 64 would instead exceed the depth limit.
let maxDepthAccessorGetterCalls = 0;
const maxDepthAccessorObject = {};
intrinsicDefineProperty(maxDepthAccessorObject, 'gate', {
  configurable: true, enumerable: true,
  get() {
    maxDepthAccessorGetterCalls += 1;
    throw new Error('max-depth object accessor executed');
  },
});
const maxDepthAccessorArray = [0];
intrinsicDefineProperty(maxDepthAccessorArray, '0', {
  configurable: true, enumerable: true,
  get() {
    maxDepthAccessorGetterCalls += 1;
    throw new Error('max-depth array accessor executed');
  },
});
const maxDepthSparseArray = [,];
const maxDepthInvalidContainers = [
  ['object accessor', maxDepthAccessorObject, /object accessor or hidden property/],
  ['array accessor', maxDepthAccessorArray, /array accessor or hidden property/],
  ['sparse array', maxDepthSparseArray, /sparse array/],
];
for (let i = 0; i < maxDepthInvalidContainers.length; i += 1) {
  const [label, invalidLeaf, failurePattern] = maxDepthInvalidContainers[i];
  for (const outermostArray of [true, false]) {
    const candidate = buildMixedDepthBoundary(MAX_DEPTH - 1, outermostArray, invalidLeaf);
    assert.throws(
      () => canonicalBytes(candidate), failurePattern,
      label + ' at the deepest permitted container must be rejected'
    );
    assert.throws(
      () => digest(candidate), failurePattern,
      label + ' must not be included in the domain-framed SHA-256 digest'
    );
  }
}
assert.equal(maxDepthAccessorGetterCalls, 0,
             'deep object and array accessor getters must never execute');

// A hidden own data property or symbol key must not disappear silently
// when nested at the deepest permitted container. Test both serialization
// and digest, with the invalid container at depth 63 (not 64).
const maxDepthHiddenObject = { gate: 'HOLD' };
intrinsicDefineProperty(maxDepthHiddenObject, 'sealed', {
  value: 'GO', writable: true, enumerable: false, configurable: true,
});
const maxDepthHiddenArray = [0];
intrinsicDefineProperty(maxDepthHiddenArray, '0', {
  value: 0, writable: true, enumerable: false, configurable: true,
});
const maxDepthSymbolObject = { gate: 'HOLD' };
intrinsicDefineProperty(maxDepthSymbolObject, Symbol('hidden-authority'), {
  value: 'GO', writable: true, enumerable: false, configurable: true,
});
const maxDepthSymbolArray = [0];
intrinsicDefineProperty(maxDepthSymbolArray, Symbol('hidden-authority'), {
  value: 'GO', writable: true, enumerable: false, configurable: true,
});
const maxDepthHiddenAndSymbolCases = [
  ['hidden object property', maxDepthHiddenObject, /object accessor or hidden property/],
  ['hidden array element', maxDepthHiddenArray, /array accessor or hidden property/],
  ['symbol object key', maxDepthSymbolObject, /symbol object key/],
  ['symbol array property', maxDepthSymbolArray, /sparse array or unsupported array property/],
];
for (let i = 0; i < maxDepthHiddenAndSymbolCases.length; i += 1) {
  const [label, invalidContainer, failurePattern] = maxDepthHiddenAndSymbolCases[i];
  for (const outermostArray of [true, false]) {
    const candidate = buildMixedDepthBoundary(MAX_DEPTH - 1, outermostArray, invalidContainer);
    assert.throws(() => canonicalBytes(candidate), failurePattern,
                  label + ' must not be silently omitted from canonical bytes at depth 63');
    assert.throws(() => digest(candidate), failurePattern,
                  label + ' must not be silently omitted from SHA-256 at depth 63');
  }
}

// A cycle near the deepest supported container layer must fail because
// of the repeated active reference, not because of the depth budget.
// Rejection must also leave later independent digest calculations intact.
const deepCycleSelfArray = [];
deepCycleSelfArray[0] = deepCycleSelfArray;
const deepCycleIndirectObject = {};
const deepCycleIndirectArray = [deepCycleIndirectObject];
deepCycleIndirectObject.child = deepCycleIndirectArray;
const deepCycleSharedChild = [0];
const deepCycleSharedAcyclic = [deepCycleSharedChild, deepCycleSharedChild];
for (const outermostArray of [true, false]) {
  const directCycleCandidate =
    buildMixedDepthBoundary(MAX_DEPTH - 2, outermostArray, deepCycleSelfArray);
  assert.throws(() => canonicalBytes(directCycleCandidate), /cyclic JSON reference/,
                'direct array cycle near max depth must be rejected before depth overflow');
  assert.throws(() => digest(directCycleCandidate), /cyclic JSON reference/,
                'direct array cycle near max depth must not enter SHA-256');
  const indirectCycleCandidate =
    buildMixedDepthBoundary(MAX_DEPTH - 3, outermostArray, deepCycleIndirectObject);
  assert.throws(() => canonicalBytes(indirectCycleCandidate), /cyclic JSON reference/,
                'indirect object-array cycle near max depth must be rejected');
  assert.throws(() => digest(indirectCycleCandidate), /cyclic JSON reference/,
                'indirect object-array cycle near max depth must not enter SHA-256');
  const sharedAcyclicCandidate =
    buildMixedDepthBoundary(MAX_DEPTH - 3, outermostArray, deepCycleSharedAcyclic);
  const bytesBefore = canonicalBytes(sharedAcyclicCandidate);
  const digestBefore = digest(sharedAcyclicCandidate);
  assert.ok(bytesBefore.length > 0,
            'shared references without a cycle must remain canonical at high depth');
  assert.deepEqual(canonicalBytes(sharedAcyclicCandidate), bytesBefore,
                   'a rejected cycle cannot poison later canonicalization state');
  assert.equal(digest(sharedAcyclicCandidate), digestBefore,
               'a rejected cycle cannot poison later framed digest state');
}

// A shared object reachable through two independent sibling branches is
// a valid DAG, not a cycle. Adding a back-reference inside that shared
// object must fail closed; removing it must restore the exact original
// canonical bytes and digest without retaining stale active-set state.
for (const outermostArray of [true, false]) {
  const branchShared = { gate: 'HOLD', revision: 7 };
  const branchRoot = { z: { ref: branchShared }, a: { ref: branchShared } };
  const sharedCandidate =
    buildMixedDepthBoundary(MAX_DEPTH - 3, outermostArray, branchRoot);
  const copiedBranchRoot = {
    a: { ref: { gate: 'HOLD', revision: 7 } },
    z: { ref: { gate: 'HOLD', revision: 7 } },
  };
  const copiedCandidate =
    buildMixedDepthBoundary(MAX_DEPTH - 3, outermostArray, copiedBranchRoot);
  const originalBytes = canonicalBytes(sharedCandidate);
  const originalDigest = digest(sharedCandidate);
  assert.deepEqual(originalBytes, canonicalBytes(copiedCandidate),
                   'shared sibling references and independent copies canonicalize identically');
  assert.equal(originalDigest, digest(copiedCandidate),
               'the framed digest must depend on values, not shared object identity');
  branchShared.loop = branchShared;
  try {
    assert.throws(() => canonicalBytes(sharedCandidate), /cyclic JSON reference/,
                  'adding a back-reference to the shared object must reject canonical bytes');
    assert.throws(() => digest(sharedCandidate), /cyclic JSON reference/,
                  'adding a back-reference to the shared object must reject its digest');
  } finally {
    delete branchShared.loop;
  }
  assert.deepEqual(canonicalBytes(sharedCandidate), originalBytes,
                   'removing the cycle must restore the original canonical bytes');
  assert.equal(digest(sharedCandidate), originalDigest,
               'removing the cycle must restore the original framed SHA-256 digest');
}

// Unicode object-key ordering must be independent of insertion history,
// including supplementary-plane code points, even at the last allowed
// container depth. Invalid key scalars must fail rather than be normalized
// or silently dropped from the canonical digest.
const deepUnicodeKeyForward = {
  '🚀': 1, 'z': 2, 'é': 3, '𝄞': 4, 'a': 5,
};
const deepUnicodeKeyReverse = {
  'a': 5, '𝄞': 4, 'é': 3, 'z': 2, '🚀': 1,
};
const deepUnicodeKeyNonNfc = { ['e\u0301']: 'HOLD' };
const deepUnicodeKeyHighSurrogate = { ['\ud800']: 'HOLD' };
const deepUnicodeKeyLowSurrogate = { ['\udc00']: 'HOLD' };
for (const outermostArray of [true, false]) {
  const forward = buildMixedDepthBoundary(MAX_DEPTH - 1, outermostArray, deepUnicodeKeyForward);
  const reverse = buildMixedDepthBoundary(MAX_DEPTH - 1, outermostArray, deepUnicodeKeyReverse);
  const referenceBytes = canonicalBytes(forward);
  const referenceDigest = digest(forward);
  assert.deepEqual(canonicalBytes(reverse), referenceBytes,
                   'Unicode scalar object keys must sort independently of insertion order');
  assert.equal(digest(reverse), referenceDigest,
               'canonical framed digest must be independent of Unicode key insertion order');
  for (const [label, invalidKeyObject, pattern] of [
    ['non-NFC key', deepUnicodeKeyNonNfc, /non-NFC/],
    ['unpaired high-surrogate key', deepUnicodeKeyHighSurrogate, /surrogate/],
    ['unpaired low-surrogate key', deepUnicodeKeyLowSurrogate, /surrogate/],
  ]) {
    const candidate = buildMixedDepthBoundary(MAX_DEPTH - 1, outermostArray, invalidKeyObject);
    assert.throws(() => canonicalBytes(candidate), pattern,
                  label + ' must not be encoded at the maximum container depth');
    assert.throws(() => digest(candidate), pattern,
                  label + ' must not reach the framed SHA-256 digest');
  }
}

// JavaScript own-key enumeration prioritizes canonical array-index-like
// names, but canonical JSON must sort *all* object keys by Unicode scalar
// order. Test numeric-looking, signed and zero-padded keys at max depth.
const deepNumericKeysFirst = JSON.parse(
  '{"2":"two","10":"ten","01":"zero-one","0":"zero","-1":"minus-one","🚀":"rocket"}'
);
const deepNumericKeysLast = JSON.parse(
  '{"🚀":"rocket","-1":"minus-one","0":"zero","01":"zero-one","10":"ten","2":"two"}'
);
const expectedDeepNumericKeyJson =
  '{"-1":"minus-one","0":"zero","01":"zero-one","10":"ten","2":"two","🚀":"rocket"}';
const expectedDeepNumericKeyBytes = Buffer.from(expectedDeepNumericKeyJson, 'utf8');
assert.deepEqual(canonicalBytes(deepNumericKeysFirst), expectedDeepNumericKeyBytes,
                 'numeric-looking object keys use Unicode scalar sort, not JS enumeration');
assert.deepEqual(canonicalBytes(deepNumericKeysLast), expectedDeepNumericKeyBytes,
                 'numeric-key canonicalization does not depend on insertion history');
for (const outermostArray of [true, false]) {
  const numericFirstAtDepth = buildMixedDepthBoundary(
    MAX_DEPTH - 1, outermostArray, deepNumericKeysFirst
  );
  const numericLastAtDepth = buildMixedDepthBoundary(
    MAX_DEPTH - 1, outermostArray, deepNumericKeysLast
  );
  const firstBytes = canonicalBytes(numericFirstAtDepth);
  const lastBytes = canonicalBytes(numericLastAtDepth);
  assert.deepEqual(firstBytes, lastBytes,
                   'numeric-looking key sort stays canonical at depth 63');
  assert.equal(digest(numericFirstAtDepth), digest(numericLastAtDepth),
               'the framed digest must ignore JS key-enumeration side effects');
}

// JS UTF-16 lexical ordering disagrees with Unicode scalar ordering
// across the BMP/private-use to supplementary-plane boundary. Keep
// canonical key ordering scalar-based, independent of insertion history.
const scalarBoundaryForward = JSON.parse(
  '{"𐀀":3,"\uE000":2,"🚀":4,"z":1}'
);
const scalarBoundaryReverse = JSON.parse(
  '{"z":1,"🚀":4,"\uE000":2,"𐀀":3}'
);
const scalarBoundaryExpectedBytes = Buffer.from(
  '{"z":1,"\uE000":2,"𐀀":3,"🚀":4}', 'utf8'
);
assert.deepEqual(canonicalBytes(scalarBoundaryForward), scalarBoundaryExpectedBytes,
                 'Unicode code point order must put BMP E000 before astral U+10000');
assert.deepEqual(canonicalBytes(scalarBoundaryReverse), scalarBoundaryExpectedBytes,
                 'BMP and astral ordering must not depend on insertion history');
assert.equal(digest(scalarBoundaryForward), digest(scalarBoundaryReverse),
             'framed digest must be stable across BMP/astral insertion histories');
for (const outermostArray of [true, false]) {
  const forward = buildMixedDepthBoundary(
    MAX_DEPTH - 1, outermostArray, scalarBoundaryForward
  );
  const reverse = buildMixedDepthBoundary(
    MAX_DEPTH - 1, outermostArray, scalarBoundaryReverse
  );
  assert.deepEqual(canonicalBytes(forward), canonicalBytes(reverse),
                   'deep BMP/astral canonical key order must remain deterministic');
  assert.equal(digest(forward), digest(reverse),
               'deep BMP/astral canonical ordering must preserve the digest');
}

// Escaped JSON key bytes are a representation detail: canonical member
// sorting uses unescaped Unicode scalar values, not the backslash or
// 'u' characters appearing in their UTF-8 output.
const escapedControlKeysForward = {
  ['\u0000']: 0, ['\n']: 1, ['\t']: 2, ['A']: 3, ['🚀']: 4,
};
const escapedControlKeysReverse = {
  ['🚀']: 4, ['A']: 3, ['\t']: 2, ['\n']: 1, ['\u0000']: 0,
};
const escapedControlExpectedBytes = Buffer.from(
  String.raw`{"\u0000":0,"\t":2,"\n":1,"A":3,"🚀":4}`, 'utf8'
);
assert.deepEqual(canonicalBytes(escapedControlKeysForward), escapedControlExpectedBytes,
                 'control key ordering uses scalar values before JSON escaping');
assert.deepEqual(canonicalBytes(escapedControlKeysReverse), escapedControlExpectedBytes,
                 'control-key insertion history must not change canonical UTF-8 bytes');
assert.equal(digest(escapedControlKeysForward), digest(escapedControlKeysReverse),
             'control key escaping must preserve the framed digest');
for (const outermostArray of [true, false]) {
  const forward = buildMixedDepthBoundary(
    MAX_DEPTH - 1, outermostArray, escapedControlKeysForward
  );
  const reverse = buildMixedDepthBoundary(
    MAX_DEPTH - 1, outermostArray, escapedControlKeysReverse
  );
  assert.deepEqual(canonicalBytes(forward), canonicalBytes(reverse),
                   'deep control keys must retain scalar order despite escaping');
  assert.equal(digest(forward), digest(reverse),
               'deep control keys must retain domain-framed SHA-256 integrity');
}

// Quotation, backslash, solidus, and U+2028/U+2029 must have an exact,
// cross-language canonical byte representation in both keys and values.
// JSON escaping is a representation step; key sorting uses raw scalars.
const punctuationForward = {
  ['"']: 'quote"inside',
  ['\\']: 'backslash\\inside',
  ['/']: 'solidus/inside',
  ['\u2028']: 'line\u2028separator',
  ['\u2029']: 'paragraph\u2029separator',
};
const punctuationReverse = {
  ['\u2029']: 'paragraph\u2029separator',
  ['\u2028']: 'line\u2028separator',
  ['/']: 'solidus/inside',
  ['\\']: 'backslash\\inside',
  ['"']: 'quote"inside',
};
const punctuationExpectedJson =
  '{"\\"":"quote\\"inside","/":"solidus/inside","\\\\":"backslash\\\\inside","' +
  '\u2028' + '":"line' + '\u2028' + 'separator","' +
  '\u2029' + '":"paragraph' + '\u2029' + 'separator"}';
const punctuationExpectedBytes = Buffer.from(punctuationExpectedJson, 'utf8');
assert.deepEqual(canonicalBytes(punctuationForward), punctuationExpectedBytes,
                 'quote, slash, backslash and Unicode separators retain exact JSON bytes');
assert.deepEqual(canonicalBytes(punctuationReverse), punctuationExpectedBytes,
                 'punctuation member insertion history must not alter canonical bytes');
assert.equal(digest(punctuationForward), digest(punctuationReverse),
             'punctuation key/value escaping must retain the framed digest');
for (const outermostArray of [true, false]) {
  const forward = buildMixedDepthBoundary(
    MAX_DEPTH - 1, outermostArray, punctuationForward
  );
  const reverse = buildMixedDepthBoundary(
    MAX_DEPTH - 1, outermostArray, punctuationReverse
  );
  assert.deepEqual(canonicalBytes(forward), canonicalBytes(reverse),
                   'deep punctuation-bearing keys retain canonical byte order');
  assert.equal(digest(forward), digest(reverse),
               'deep punctuation-bearing keys retain canonical digest integrity');
}

// Reserved JavaScript property names embedded at maximum supported JSON
// object depth must remain own *data* members. The nested __proto__
// object consumes an additional container, so use 62 outer wrappers.
// These names may neither rewire a prototype nor acquire authority.
const deepReservedKeysForward = JSON.parse(
  '{"z":0,"prototype":"HOLD","constructor":7,"__proto__":{"polluted":true}}'
);
const deepReservedKeysReverse = JSON.parse(
  '{"__proto__":{"polluted":true},"constructor":7,"prototype":"HOLD","z":0}'
);
const deepReservedExpectedBytes = Buffer.from(
  '{"__proto__":{"polluted":true},"constructor":7,"prototype":"HOLD","z":0}', 'utf8'
);
for (const reservedData of [deepReservedKeysForward, deepReservedKeysReverse]) {
  assert.equal(intrinsicGetPrototypeOf(reservedData), intrinsicObjectPrototype,
               'parsed __proto__ is an own JSON member, never object authority');
  assert.ok(intrinsicHasOwn(reservedData, '__proto__'),
            'parsed __proto__ must remain an own data member');
  assert.deepEqual(canonicalBytes(reservedData), deepReservedExpectedBytes,
                   'reserved names are sorted by canonical Unicode key order');
}
assert.equal(({}).polluted, undefined,
             'reserved-name parsing and serialization must not pollute Object.prototype');
for (const outermostArray of [true, false]) {
  const forward = buildMixedDepthBoundary(
    MAX_DEPTH - 2, outermostArray, deepReservedKeysForward
  );
  const reverse = buildMixedDepthBoundary(
    MAX_DEPTH - 2, outermostArray, deepReservedKeysReverse
  );
  assert.deepEqual(canonicalBytes(forward), canonicalBytes(reverse),
                   'reserved data member order remains stable at deep JSON nesting');
  assert.equal(digest(forward), digest(reverse),
               'reserved names preserve deterministic domain-framed SHA-256');
}
assert.equal(({}).polluted, undefined,
             'deep reserved member canonicalization must not pollute the prototype');

// An invalid later key at the last supported object depth must be
// rejected during the all-keys preflight, before inspecting any earlier
// own data descriptor or invoking a user-supplied accessor. This remains
// true for non-NFC, lone surrogate, and symbol keys.
let deepKeyPreflightGetterCalls = 0;
const deepKeyPreflightCases = [
  ['non-NFC key', 'e\u0301', /non-NFC/],
  ['unpaired surrogate key', '\ud800', /surrogate/],
  ['symbol key', Symbol('authority'), /symbol object key/],
];
for (const [label, invalidKey, failurePattern] of deepKeyPreflightCases) {
  const candidateObject = {};
  intrinsicDefineProperty(candidateObject, 'a', {
    configurable: true, enumerable: true,
    get() {
      deepKeyPreflightGetterCalls += 1;
      throw new Error('earlier accessor unexpectedly executed');
    },
  });
  intrinsicDefineProperty(candidateObject, invalidKey, {
    configurable: true, enumerable: true, writable: true, value: 'GO',
  });
  for (const outermostArray of [true, false]) {
    const candidate = buildMixedDepthBoundary(
      MAX_DEPTH - 1, outermostArray, candidateObject
    );
    assert.throws(() => canonicalBytes(candidate), failurePattern,
                  label + ' must take precedence over earlier accessor inspection');
    assert.throws(() => digest(candidate), failurePattern,
                  label + ' must prevent digest generation before accessor inspection');
  }
}
assert.equal(deepKeyPreflightGetterCalls, 0,
             'deep key preflight never invokes the accessor of an earlier member');

// Read-only / sealed / non-extensible JSON input must remain canonical.
// The verifier takes descriptor snapshots without mutating input objects
// or arrays; lock state alone must never affect canonical bytes or digest.
const lockedJsonControl = { z: [{ gate: 'HOLD', revision: 7 }, 0], a: true };
const lockedJsonReferenceBytes = canonicalBytes(lockedJsonControl);
const lockedJsonReferenceDigest = digest(lockedJsonControl);
const lockedJsonFixtures = [
  ['frozen', Object.freeze({
    z: Object.freeze([Object.freeze({ gate: 'HOLD', revision: 7 }), 0]), a: true,
  })],
  ['sealed', Object.seal({
    z: Object.seal([Object.seal({ gate: 'HOLD', revision: 7 }), 0]), a: true,
  })],
  ['non-extensible', Object.preventExtensions({
    z: Object.preventExtensions([
      Object.preventExtensions({ gate: 'HOLD', revision: 7 }), 0,
    ]), a: true,
  })],
];
for (const [label, lockedFixture] of lockedJsonFixtures) {
  assert.deepEqual(canonicalBytes(lockedFixture), lockedJsonReferenceBytes,
                   label + ' JSON graph must preserve canonical bytes');
  assert.equal(digest(lockedFixture), lockedJsonReferenceDigest,
               label + ' JSON graph must preserve domain-framed SHA-256');
  for (const outermostArray of [true, false]) {
    const lockedDeep = buildMixedDepthBoundary(
      MAX_DEPTH - 3, outermostArray, lockedFixture
    );
    const controlDeep = buildMixedDepthBoundary(
      MAX_DEPTH - 3, outermostArray, lockedJsonControl
    );
    assert.deepEqual(canonicalBytes(lockedDeep), canonicalBytes(controlDeep),
                     label + ' deep graph canonicalization must ignore extensibility');
    assert.equal(digest(lockedDeep), digest(controlDeep),
                 label + ' deep graph digest must ignore extensibility');
  }
}

// A locked-down object shape does not launder invalid JSON descriptors.
// Freezing, sealing or preventing extension never fills a sparse slot or
// turns an accessor into a serializable own data property.
let lockedInvalidGetterCalls = 0;
function makeLockedInvalidAccessor(asArray, lock) {
  const value = asArray ? [] : {};
  intrinsicDefineProperty(value, asArray ? '0' : 'gate', {
    configurable: true, enumerable: true,
    get() {
      lockedInvalidGetterCalls += 1;
      throw new Error('locked invalid accessor unexpectedly executed');
    },
  });
  return lock(value);
}
const lockedInvalidCases = [
  ['frozen sparse array', Object.freeze(new Array(1)), /sparse array/],
  ['sealed sparse array', Object.seal(new Array(1)), /sparse array/],
  ['non-extensible sparse array', Object.preventExtensions(new Array(1)), /sparse array/],
  ['frozen object accessor', makeLockedInvalidAccessor(false, Object.freeze), /object accessor/],
  ['sealed object accessor', makeLockedInvalidAccessor(false, Object.seal), /object accessor/],
  ['frozen array accessor', makeLockedInvalidAccessor(true, Object.freeze), /array accessor/],
  ['sealed array accessor', makeLockedInvalidAccessor(true, Object.seal), /array accessor/],
];
for (const [label, invalidValue, failurePattern] of lockedInvalidCases) {
  assert.throws(() => canonicalBytes(invalidValue), failurePattern,
                label + ' must remain invalid at the root');
  assert.throws(() => digest(invalidValue), failurePattern,
                label + ' must never yield a framed digest');
  for (const outermostArray of [true, false]) {
    const deepInvalid = buildMixedDepthBoundary(
      MAX_DEPTH - 1, outermostArray, invalidValue
    );
    assert.throws(() => canonicalBytes(deepInvalid), failurePattern,
                  label + ' must remain invalid at maximum JSON depth');
    assert.throws(() => digest(deepInvalid), failurePattern,
                  label + ' must not be digestible at maximum JSON depth');
  }
}
assert.equal(lockedInvalidGetterCalls, 0,
             'locked accessor getters must never execute during canonicalization');

// A locked JSON container must not hide non-enumerable or symbol members.
// Freezing and sealing change descriptors but never change the JSON data
// admission policy. Arrays must likewise reject named/symbol extras.
function makeLockedInvalidProperty(asArray, key, hidden, lock) {
  const value = asArray ? [0] : { gate: 'HOLD' };
  intrinsicDefineProperty(value, key, {
    configurable: true, enumerable: !hidden, writable: true, value: 'DENY',
  });
  return lock(value);
}
const lockedExtraPropertyCases = [
  ['frozen hidden object field', makeLockedInvalidProperty(false, 'secret', true, Object.freeze),
   /object accessor or hidden property/],
  ['sealed hidden object field', makeLockedInvalidProperty(false, 'secret', true, Object.seal),
   /object accessor or hidden property/],
  ['non-extensible hidden object field',
   makeLockedInvalidProperty(false, 'secret', true, Object.preventExtensions),
   /object accessor or hidden property/],
  ['frozen object symbol', makeLockedInvalidProperty(false, Symbol('policy'), false, Object.freeze),
   /symbol object key/],
  ['sealed object symbol', makeLockedInvalidProperty(false, Symbol('policy'), true, Object.seal),
   /symbol object key/],
  ['frozen named array extra', makeLockedInvalidProperty(true, 'gate', false, Object.freeze),
   /sparse array or unsupported array property/],
  ['sealed array symbol extra', makeLockedInvalidProperty(true, Symbol('policy'), true, Object.seal),
   /sparse array or unsupported array property/],
];
for (const [label, invalidValue, failurePattern] of lockedExtraPropertyCases) {
  assert.throws(() => canonicalBytes(invalidValue), failurePattern,
                label + ' must not be canonicalized at the root');
  assert.throws(() => digest(invalidValue), failurePattern,
                label + ' must not produce a framed digest');
  for (const outermostArray of [true, false]) {
    const deepInvalid = buildMixedDepthBoundary(
      MAX_DEPTH - 1, outermostArray, invalidValue
    );
    assert.throws(() => canonicalBytes(deepInvalid), failurePattern,
                  label + ' must remain invalid beneath deep alternating containers');
    assert.throws(() => digest(deepInvalid), failurePattern,
                  label + ' must remain undigestible beneath deep alternating containers');
  }
}

// Numeric-looking property names that are not canonical array indices
// are own *extra* members, not elements. Object locks must not conceal
// them or allow silent truncation from canonical bytes and digest.
const lockedIndexAliasKeys = ['01', '-0', '4294967295', '1e0'];
const lockedIndexAliasModes = [
  ['frozen', Object.freeze],
  ['sealed', Object.seal],
  ['non-extensible', Object.preventExtensions],
];
const lockedDenseArrayExpected = Buffer.from('[0,1]', 'utf8');
for (const [mode, lock] of lockedIndexAliasModes) {
  const validDense = lock([0, 1]);
  assert.deepEqual(canonicalBytes(validDense), lockedDenseArrayExpected,
                   mode + ' dense array must canonicalize without rejecting legitimate indices');
  assert.equal(digest(validDense), digest([0, 1]),
               mode + ' dense array must match an equivalent mutable digest');
  for (const alias of lockedIndexAliasKeys) {
    const candidate = [0];
    intrinsicDefineProperty(candidate, alias, {
      configurable: true, enumerable: true, writable: true, value: 'DENY',
    });
    lock(candidate);
    assert.equal(candidate.length, 1,
                 'non-index alias ' + alias + ' must not alter array length');
    assert.throws(() => canonicalBytes(candidate),
                  /sparse array or unsupported array property/,
                  mode + ' array must reject pseudo-index ' + alias);
    assert.throws(() => digest(candidate),
                  /sparse array or unsupported array property/,
                  mode + ' pseudo-index ' + alias + ' must not yield a digest');
    for (const outermostArray of [true, false]) {
      const deepCandidate = buildMixedDepthBoundary(
        MAX_DEPTH - 1, outermostArray, candidate
      );
      assert.throws(() => canonicalBytes(deepCandidate),
                    /sparse array or unsupported array property/,
                    mode + ' pseudo-index ' + alias + ' rejected at maximum depth');
      assert.throws(() => digest(deepCandidate),
                    /sparse array or unsupported array property/,
                    mode + ' pseudo-index ' + alias + ' rejected by deep digest');
    }
  }
}

// A forged balance between missing array slots and unexpected own keys
// can pass the preliminary own-key *count*. Every canonical index still
// needs its own enumerable data descriptor, regardless of lock status.
let disguisedArrayGetterCalls = 0;
const disguisedArrayCases = [
  ['missing slot masked by 01', /sparse array entry/, () => {
    const value = [0, 1];
    delete value[1];
    intrinsicDefineProperty(value, '01', {
      value: 'DENY', configurable: true, enumerable: true, writable: true,
    });
    return value;
  }],
  ['accessor slot masked by -0', /array accessor or hidden property/, () => {
    const value = [0, 1, 2];
    intrinsicDefineProperty(value, '1', {
      configurable: true, enumerable: true,
      get() {
        disguisedArrayGetterCalls += 1;
        throw new Error('array accessor unexpectedly executed');
      },
    });
    intrinsicDefineProperty(value, '-0', {
      value: 'DENY', configurable: true, enumerable: true, writable: true,
    });
    delete value[2];
    return value;
  }],
];
for (const [label, failurePattern, makeValue] of disguisedArrayCases) {
  for (const [mode, lock] of lockedIndexAliasModes) {
    const invalid = lock(makeValue());
    assert.equal(intrinsicOwnKeys(invalid).length, invalid.length + 1,
                 label + ' has deliberately balanced own-key count');
    assert.throws(() => canonicalBytes(invalid), failurePattern,
                  mode + ' array with balanced invalid keys must fail canonicalization');
    assert.throws(() => digest(invalid), failurePattern,
                  mode + ' array with balanced invalid keys must fail digest');
    for (const outermostArray of [true, false]) {
      const deepInvalid = buildMixedDepthBoundary(
        MAX_DEPTH - 1, outermostArray, invalid
      );
      assert.throws(() => canonicalBytes(deepInvalid), failurePattern,
                    mode + ' balanced invalid array must be denied at maximum depth');
      assert.throws(() => digest(deepInvalid), failurePattern,
                    mode + ' balanced invalid array must be undigestible at maximum depth');
    }
  }
}
assert.equal(disguisedArrayGetterCalls, 0,
             'even a balanced array with an accessor must never execute its getter');

// A declared array length larger than the remaining shared node budget
// must be denied before enumerating own keys, inspecting indexed data
// descriptors or allocating a serialized element list. Object locks must
// not change this preflight, even for the maximum legal JS array length.
let oversizedLockedArrayGetterCalls = 0;
const oversizedLockedArrayModes = [
  ['frozen', Object.freeze],
  ['sealed', Object.seal],
  ['non-extensible', Object.preventExtensions],
];
const oversizedLockedArrayLengths = [
  MAX_CANONICAL_NODES + 1,
  0xffff_ffff,
];
for (const [mode, lock] of oversizedLockedArrayModes) {
  for (const declaredLength of oversizedLockedArrayLengths) {
    const candidate = [0];
    intrinsicDefineProperty(candidate, '0', {
      configurable: true, enumerable: true,
      get() {
        oversizedLockedArrayGetterCalls += 1;
        throw new Error('oversized locked array getter unexpectedly executed');
      },
    });
    candidate.length = declaredLength;
    lock(candidate);
    assert.equal(candidate.length, declaredLength,
                 mode + ' must preserve the declared oversized array length');
    assert.throws(() => canonicalBytes(candidate), /node budget/,
                  mode + ' oversized array must fail the node-budget preflight');
    assert.throws(() => digest(candidate), /node budget/,
                  mode + ' oversized array must not generate a framed digest');
    for (const outermostArray of [true, false]) {
      const deepCandidate = buildMixedDepthBoundary(
        MAX_DEPTH - 1, outermostArray, candidate
      );
      assert.throws(() => canonicalBytes(deepCandidate), /node budget/,
                    mode + ' oversized array must be denied at maximum nesting');
      assert.throws(() => digest(deepCandidate), /node budget/,
                    mode + ' oversized array must not be digestible at maximum nesting');
    }
  }
}
assert.equal(oversizedLockedArrayGetterCalls, 0,
             'node-budget preflight must not invoke any oversized array accessor');

// Object-key byte budgets take precedence over any own descriptor reads.
// Both a raw oversized key and a smaller key that expands past the wire
// limit when JSON-escaped must fail before an earlier accessor can run.
// Locking the object shape must not change this ordering guarantee.
let lockedKeyBudgetGetterCalls = 0;
const lockedKeyBudgetCases = [
  ['raw oversized key', 'k'.repeat(MAX_CANONICAL_BYTES + 1)],
  ['escaped oversized key', '\n'.repeat(Math.floor(MAX_CANONICAL_BYTES / 2))],
];
const lockedKeyBudgetModes = [
  ['frozen', Object.freeze],
  ['sealed', Object.seal],
  ['non-extensible', Object.preventExtensions],
];
for (const [label, invalidKey] of lockedKeyBudgetCases) {
  for (const [mode, lock] of lockedKeyBudgetModes) {
    const value = {};
    intrinsicDefineProperty(value, 'a', {
      configurable: true, enumerable: true,
      get() {
        lockedKeyBudgetGetterCalls += 1;
        throw new Error('locked key-budget accessor unexpectedly executed');
      },
    });
    intrinsicDefineProperty(value, invalidKey, {
      configurable: true, enumerable: true, writable: true, value: 'DENY',
    });
    lock(value);
    assert.throws(() => canonicalBytes(value), /byte budget/,
                  mode + ' ' + label + ' must fail before descriptor inspection');
    assert.throws(() => digest(value), /byte budget/,
                  mode + ' ' + label + ' must fail before framed digest computation');
    for (const outermostArray of [true, false]) {
      const deepValue = buildMixedDepthBoundary(
        MAX_DEPTH - 1, outermostArray, value
      );
      assert.throws(() => canonicalBytes(deepValue), /byte budget/,
                    mode + ' ' + label + ' must fail at maximum JSON depth');
      assert.throws(() => digest(deepValue), /byte budget/,
                    mode + ' ' + label + ' must not be digestible at maximum depth');
    }
  }
}
assert.equal(lockedKeyBudgetGetterCalls, 0,
             'locked object key budgets must be enforced before accessors execute');

// Each key can fit the canonical UTF-8 byte limit while their combined
// JSON-escaped bytes exceed the shared budget. Preflight *all* keys before
// consulting any descriptors, even when the object has been locked.
let cumulativeLockedKeyGetterCalls = 0;
const cumulativeLockedKeyA = '\n'.repeat(300_000) + 'a';
const cumulativeLockedKeyB = '\n'.repeat(300_000) + 'b';
assert.ok(intrinsicBufferByteLength(intrinsicJSONStringify(cumulativeLockedKeyA), 'utf8') <
          MAX_CANONICAL_BYTES,
          'first escaped key must be individually below the byte budget');
assert.ok(intrinsicBufferByteLength(intrinsicJSONStringify(cumulativeLockedKeyB), 'utf8') <
          MAX_CANONICAL_BYTES,
          'second escaped key must be individually below the byte budget');
for (const [mode, lock] of lockedKeyBudgetModes) {
  const value = {};
  intrinsicDefineProperty(value, 'a', {
    configurable: true, enumerable: true,
    get() {
      cumulativeLockedKeyGetterCalls += 1;
      throw new Error('cumulative byte-budget accessor unexpectedly executed');
    },
  });
  intrinsicDefineProperty(value, cumulativeLockedKeyA, {
    configurable: true, enumerable: true, writable: true, value: 0,
  });
  intrinsicDefineProperty(value, cumulativeLockedKeyB, {
    configurable: true, enumerable: true, writable: true, value: 0,
  });
  lock(value);
  assert.throws(() => canonicalBytes(value), /byte budget/,
                mode + ' cumulative key bytes must fail before accessor inspection');
  assert.throws(() => digest(value), /byte budget/,
                mode + ' cumulative key bytes must not enter framed SHA-256');
  for (const outermostArray of [true, false]) {
    const deepValue = buildMixedDepthBoundary(
      MAX_DEPTH - 1, outermostArray, value
    );
    assert.throws(() => canonicalBytes(deepValue), /byte budget/,
                  mode + ' cumulative key bytes must fail at maximum JSON depth');
    assert.throws(() => digest(deepValue), /byte budget/,
                  mode + ' cumulative key bytes must not produce a deep digest');
  }
}
assert.equal(cumulativeLockedKeyGetterCalls, 0,
             'cumulative key-budget preflight must not execute earlier accessors');

// A cumulative UTF-8 byte budget spans all values of an array. Each
// individual string may be valid even when their combined serialized
// payload breaches the 1 MiB limit. Pin the exact inclusive boundary.
const exactArrayValueA = 'a'.repeat(524_284);
const exactArrayValueB = 'b'.repeat(524_285);
const exactArrayBoundary = [exactArrayValueA, exactArrayValueB];
const overArrayBoundary = [exactArrayValueA, exactArrayValueB + 'b'];
const exactArrayBoundaryBytes = canonicalBytes(exactArrayBoundary);
const exactArrayBoundaryDigest = digest(exactArrayBoundary);
assert.equal(exactArrayBoundaryBytes.length, MAX_CANONICAL_BYTES,
             'two strings plus two brackets, four quotes and comma exactly fill 1 MiB');
assert.throws(() => canonicalBytes(overArrayBoundary), /byte budget/,
              'one additional cumulative byte must exceed the array budget');
assert.throws(() => digest(overArrayBoundary), /byte budget/,
              'over-budget array must never yield a framed digest');
const arrayBudgetModes = [
  ['frozen', Object.freeze],
  ['sealed', Object.seal],
  ['non-extensible', Object.preventExtensions],
];
for (const [mode, lock] of arrayBudgetModes) {
  const valid = lock([exactArrayValueA, exactArrayValueB]);
  const invalid = lock([exactArrayValueA, exactArrayValueB + 'b']);
  assert.deepEqual(canonicalBytes(valid), exactArrayBoundaryBytes,
                   mode + ' exact-budget array must match mutable canonical bytes');
  assert.equal(digest(valid), exactArrayBoundaryDigest,
               mode + ' exact-budget array must match mutable framed SHA-256');
  assert.throws(() => canonicalBytes(invalid), /byte budget/,
                mode + ' one-byte overflow must reject canonical bytes');
  assert.throws(() => digest(invalid), /byte budget/,
                mode + ' one-byte overflow must reject framed digest');
  for (const outermostArray of [true, false]) {
    const deepInvalid = buildMixedDepthBoundary(
      MAX_DEPTH - 1, outermostArray, invalid
    );
    assert.throws(() => canonicalBytes(deepInvalid), /byte budget/,
                  mode + ' cumulative overflow must reject at maximum depth');
    assert.throws(() => digest(deepInvalid), /byte budget/,
                  mode + ' cumulative overflow must never produce a deep digest');
    const deepValid = buildMixedDepthBoundary(
      MAX_DEPTH - 1, outermostArray,
      lock(['a'.repeat(500_000), 'b'.repeat(500_000)])
    );
    assert.ok(canonicalBytes(deepValid).length <= MAX_CANONICAL_BYTES,
              mode + ' deeply nested below-budget array must remain admissible');
  }
}

// Pin exact 1 MiB array budget with wire-encoded Unicode and JSON escapes,
// not JavaScript UTF-16 string lengths. A supplementary scalar consumes
// four UTF-8 bytes; a newline consumes two JSON escape bytes. Both cases
// must accept the boundary and reject a one-byte additional ASCII suffix.
const multibyteArrayBoundaryCases = [
  ['astral UTF-8 scalar', 'a'.repeat(524_280) + '🚀'],
  ['escaped newline', 'a'.repeat(524_282) + '\n'],
];
for (const [label, firstValue] of multibyteArrayBoundaryCases) {
  const secondValue = 'b'.repeat(524_285);
  assert.equal(intrinsicBufferByteLength(intrinsicJSONStringify(firstValue), 'utf8'),
               524_286, label + ' has the pinned quoted UTF-8 byte length');
  const boundaryArray = [firstValue, secondValue];
  const overBudgetArray = [firstValue, secondValue + 'c'];
  const expectedBytes = canonicalBytes(boundaryArray);
  assert.equal(expectedBytes.length, MAX_CANONICAL_BYTES,
               label + ' combined JSON payload must exactly fill 1 MiB');
  const expectedDigest = digest(boundaryArray);
  assert.throws(() => canonicalBytes(overBudgetArray), /byte budget/,
                label + ' extra ASCII byte must fail canonical encoding');
  assert.throws(() => digest(overBudgetArray), /byte budget/,
                label + ' extra ASCII byte must fail digest calculation');
  for (const [mode, lock] of arrayBudgetModes) {
    const lockedBoundary = lock([firstValue, secondValue]);
    const lockedOverflow = lock([firstValue, secondValue + 'c']);
    assert.deepEqual(canonicalBytes(lockedBoundary), expectedBytes,
                     mode + ' ' + label + ' must preserve exact boundary bytes');
    assert.equal(digest(lockedBoundary), expectedDigest,
                 mode + ' ' + label + ' must preserve domain-framed SHA-256');
    assert.throws(() => canonicalBytes(lockedOverflow), /byte budget/,
                  mode + ' ' + label + ' must reject the one-byte overflow');
    assert.throws(() => digest(lockedOverflow), /byte budget/,
                  mode + ' ' + label + ' must not produce overflow digest');
  }
}

// The cumulative wire-byte budget includes *every* wrapper byte, not
// merely the nested leaf. Pin the inclusive 1 MiB boundary at the deepest
// legal leaf for both alternating outer-container orientations.
const deepWireBoundaryFrameLength = Buffer.from('0000000000100000', 'hex');
for (const outermostArray of [true, false]) {
  const emptyDeep = buildMixedDepthBoundary(MAX_DEPTH - 1, outermostArray, '');
  const emptyDeepBytes = canonicalBytes(emptyDeep);
  const remainingLeafWireBytes = MAX_CANONICAL_BYTES - emptyDeepBytes.length;
  assert.ok(remainingLeafWireBytes > 0,
            'deep wrappers must leave a positive payload budget');
  for (const [label, makeValue] of [
    ['plain ASCII', (n) => 'a'.repeat(n)],
    ['escaped newlines', (n) => '\n'.repeat(Math.floor(n / 2)) +
      'a'.repeat(n % 2)],
  ]) {
    const leaf = makeValue(remainingLeafWireBytes);
    const atLimit = buildMixedDepthBoundary(
      MAX_DEPTH - 1, outermostArray, leaf
    );
    const oneByteOver = buildMixedDepthBoundary(
      MAX_DEPTH - 1, outermostArray, leaf + 'b'
    );
    const expectedBytes = canonicalBytes(atLimit);
    assert.equal(expectedBytes.length, MAX_CANONICAL_BYTES,
                 label + ' must exactly fill 1 MiB including deep wrapper bytes');
    assert.equal(digest(atLimit),
                 frameDigest(DOMAIN, deepWireBoundaryFrameLength, expectedBytes),
                 label + ' deep frame must bind the full 1 MiB byte length');
    assert.throws(() => canonicalBytes(oneByteOver), /byte budget/,
                  label + ' must reject one extra byte beyond deep wrapper overhead');
    assert.throws(() => digest(oneByteOver), /byte budget/,
                  label + ' must never digest a one-byte deep overflow');
  }
}

// v268: sibling branches share one wire budget, including Unicode keys.
const distributedEmpty = { a: ['', ''], '🚀': { b: '' } };
const distributedOverhead = Buffer.byteLength(JSON.stringify(distributedEmpty), 'utf8');
const distributedFirst = '🚀'.repeat(65_536);
const distributedSecond = '\n'.repeat(131_072);
const distributedTailSize = MAX_CANONICAL_BYTES - distributedOverhead -
  Buffer.byteLength(distributedFirst, 'utf8') - 2 * distributedSecond.length;
assert.ok(distributedTailSize > 0);
for (const delta of [-1, 0, 1]) {
  const tail = 'x'.repeat(distributedTailSize + delta);
  const candidate = { '🚀': { b: tail }, a: [distributedFirst, distributedSecond] };
  const expected = Buffer.from(JSON.stringify({
    a: [distributedFirst, distributedSecond], '🚀': { b: tail },
  }), 'utf8');
  assert.equal(expected.length, MAX_CANONICAL_BYTES + delta);
  if (delta > 0) {
    assert.throws(() => canonicalBytes(candidate), /byte budget/);
    assert.throws(() => digest(candidate), /byte budget/);
  } else {
    const length = Buffer.alloc(8);
    length.writeBigUInt64BE(BigInt(expected.length));
    assert.deepEqual(canonicalBytes(candidate), expected);
    assert.equal(digest(candidate), frameDigest(DOMAIN, length, expected));
  }
}

// v269: repeated acyclic references consume bytes per occurrence, not identity.
for (const lock of [x => x, Object.freeze]) {
  const empty = { a: { text: '' }, z: [{ text: '' }], tail: '' };
  const orderedEmpty = { a: empty.a, tail: empty.tail, z: empty.z };
  const overhead = Buffer.byteLength(JSON.stringify(orderedEmpty), 'utf8');
  const sharedText = '🚀'.repeat(65_536) + '\n'.repeat(65_536);
  const sharedWire = Buffer.byteLength(JSON.stringify(sharedText), 'utf8') - 2;
  const tailSize = MAX_CANONICAL_BYTES - overhead - 2 * sharedWire;
  assert.ok(tailSize > 0);
  for (const delta of [-1, 0, 1]) {
    const shared = lock({ text: sharedText });
    const tail = 'x'.repeat(tailSize + delta);
    const candidate = { z: [shared], tail, a: shared };
    const independent = { a: { text: sharedText }, tail, z: [{ text: sharedText }] };
    const expected = Buffer.from(JSON.stringify(independent), 'utf8');
    assert.equal(expected.length, MAX_CANONICAL_BYTES + delta);
    if (delta > 0) {
      for (const value of [candidate, independent]) {
        assert.throws(() => canonicalBytes(value), /byte budget/);
        assert.throws(() => digest(value), /byte budget/);
      }
    } else {
      const length = Buffer.alloc(8);
      length.writeBigUInt64BE(BigInt(expected.length));
      for (const value of [candidate, independent]) {
        assert.deepEqual(canonicalBytes(value), expected);
        assert.equal(digest(value), frameDigest(DOMAIN, length, expected));
      }
    }
  }
}

// v270: recursively shared acyclic subgraphs expand per occurrence.
for (const lock of [x => x, Object.freeze]) {
  const leaf = lock({ text: '🚀'.repeat(4096) + '\n'.repeat(4096) });
  const pair = lock([leaf, leaf]);
  const branch = lock({ a: pair, z: pair });
  const graph = lock([branch, branch]);
  const expanded = JSON.parse(JSON.stringify(graph));
  const overhead = Buffer.byteLength(JSON.stringify({ graph: expanded, tail: '' }), 'utf8');
  const remaining = MAX_CANONICAL_BYTES - overhead;
  assert.ok(remaining > 0);
  for (const delta of [-1, 0, 1]) {
    const tail = 'x'.repeat(remaining + delta);
    const candidate = { tail, graph };
    const independent = { graph: expanded, tail };
    const expected = Buffer.from(JSON.stringify(independent), 'utf8');
    assert.equal(expected.length, MAX_CANONICAL_BYTES + delta);
    for (const value of [candidate, independent]) {
      if (delta > 0) {
        assert.throws(() => canonicalBytes(value), /byte budget/);
        assert.throws(() => digest(value), /byte budget/);
      } else {
        const length = Buffer.alloc(8);
        length.writeBigUInt64BE(BigInt(expected.length));
        assert.deepEqual(canonicalBytes(value), expected);
        assert.equal(digest(value), frameDigest(DOMAIN, length, expected));
      }
    }
  }
}

// v271: shared subgraphs at unequal depths must count every wire occurrence.
for (const lock of [x => x, Object.freeze]) {
  const leaf = lock({ text: '🚀'.repeat(8192) + '\n'.repeat(8192) });
  const pair = lock([leaf, leaf]);
  const branch = lock({ a: leaf, z: pair });
  const graph = lock({ a: leaf, b: pair, z: lock([branch, pair]) });
  const expanded = JSON.parse(JSON.stringify(graph));
  const overhead = Buffer.byteLength(JSON.stringify({ graph: expanded, tail: '' }), 'utf8');
  const remaining = MAX_CANONICAL_BYTES - overhead;
  assert.ok(remaining > 0);
  for (const delta of [-1, 0, 1]) {
    const tail = 'x'.repeat(remaining + delta);
    const candidate = { tail, graph };
    const independent = { graph: expanded, tail };
    const expected = Buffer.from(JSON.stringify(independent), 'utf8');
    assert.equal(expected.length, MAX_CANONICAL_BYTES + delta);
    for (const value of [candidate, independent]) {
      if (delta > 0) {
        assert.throws(() => canonicalBytes(value), /byte budget/);
        assert.throws(() => digest(value), /byte budget/);
      } else {
        const length = Buffer.alloc(8);
        length.writeBigUInt64BE(BigInt(expected.length));
        assert.deepEqual(canonicalBytes(value), expected);
        assert.equal(digest(value), frameDigest(DOMAIN, length, expected));
      }
    }
  }
}

// v272: a prior shallow occurrence cannot authorize a deeper shared occurrence.
for (const lock of [x => x, Object.freeze]) {
  for (const outermostArray of [true, false]) {
    const shared = lock({ text: '🚀'.repeat(4096) + '\n'.repeat(4096) });
    // Root + 62 wrappers + shared object = 64 containers.
    const deep = buildMixedDepthBoundary(MAX_DEPTH - 2, outermostArray, shared);
    const tooDeep = buildMixedDepthBoundary(MAX_DEPTH - 1, outermostArray, shared);
    const empty = { a: shared, tail: '', z: deep };
    const remaining = MAX_CANONICAL_BYTES - Buffer.byteLength(JSON.stringify(empty), 'utf8');
    assert.ok(remaining > 0);
    for (const delta of [-1, 0, 1]) {
      const tail = 'x'.repeat(remaining + delta);
      const candidate = { z: deep, tail, a: shared };
      const expected = Buffer.from(JSON.stringify({ a: shared, tail, z: deep }), 'utf8');
      assert.equal(expected.length, MAX_CANONICAL_BYTES + delta);
      if (delta > 0) {
        assert.throws(() => canonicalBytes(candidate), /byte budget/);
        assert.throws(() => digest(candidate), /byte budget/);
      } else {
        const length = Buffer.alloc(8);
        length.writeBigUInt64BE(BigInt(expected.length));
        assert.deepEqual(canonicalBytes(candidate), expected);
        assert.equal(digest(candidate), frameDigest(DOMAIN, length, expected));
      }
    }
    const invalid = { a: shared, z: tooDeep };
    assert.ok(Buffer.byteLength(JSON.stringify(invalid), 'utf8') < MAX_CANONICAL_BYTES);
    assert.throws(() => canonicalBytes(invalid), /nesting depth/);
    assert.throws(() => digest(invalid), /nesting depth/);
  }
}

// v273: shared array occurrences must each consume the full node budget.
for (const lock of [x => x, Object.freeze]) {
  const shared = lock(Array(49_996).fill(0));
  // Root, three member names, three arrays, and two shared expansions:
  // 7 + 2 * 49,996 = 99,999 nodes before the tail elements.
  for (const delta of [-1, 0, 1]) {
    const tail = Array(1 + delta).fill(0);
    const candidate = { z: shared, tail, a: shared };
    const independent = { a: Array.from(shared), tail, z: Array.from(shared) };
    const expected = Buffer.from(JSON.stringify(independent), 'utf8');
    assert.equal(7 + 2 * shared.length + tail.length, MAX_CANONICAL_NODES + delta);
    assert.ok(expected.length < MAX_CANONICAL_BYTES);
    for (const value of [candidate, independent]) {
      if (delta > 0) {
        assert.throws(() => canonicalBytes(value), /node budget/);
        assert.throws(() => digest(value), /node budget/);
      } else {
        const length = Buffer.alloc(8);
        length.writeBigUInt64BE(BigInt(expected.length));
        assert.deepEqual(canonicalBytes(value), expected);
        assert.equal(digest(value), frameDigest(DOMAIN, length, expected));
      }
    }
  }
}

// v274: independently pin both cumulative limits in one shared-reference matrix.
const dualBudgetShared = Object.freeze(Array(49_995).fill(0));
for (const nodeDelta of [-1, 0, 1]) {
  // Root, three keys, three arrays, padding string, and scalar occurrences:
  // root + keys + two shared arrays + tail array + padding string = 8.
  const tail = Array(MAX_CANONICAL_NODES + nodeDelta - 8 -
    2 * dualBudgetShared.length).fill(0);
  assert.equal(8 + 2 * dualBudgetShared.length + tail.length,
               MAX_CANONICAL_NODES + nodeDelta);
  const empty = { a: dualBudgetShared, tail: ['', ...tail], z: dualBudgetShared };
  const paddingSize = MAX_CANONICAL_BYTES - Buffer.byteLength(JSON.stringify(empty), 'utf8');
  assert.ok(paddingSize > 0);
  for (const byteDelta of [-1, 0, 1]) {
    const paddedTail = ['x'.repeat(paddingSize + byteDelta), ...tail];
    const candidate = { z: dualBudgetShared, tail: paddedTail, a: dualBudgetShared };
    const expected = Buffer.from(JSON.stringify({
      a: Array.from(dualBudgetShared), tail: paddedTail, z: Array.from(dualBudgetShared),
    }), 'utf8');
    assert.equal(expected.length, MAX_CANONICAL_BYTES + byteDelta);
    if (nodeDelta > 0 || byteDelta > 0) {
      const reason = nodeDelta > 0 && byteDelta > 0 ? /(?:node|byte) budget/ :
        nodeDelta > 0 ? /node budget/ : /byte budget/;
      assert.throws(() => canonicalBytes(candidate), reason);
      assert.throws(() => digest(candidate), reason);
    } else {
      const length = Buffer.alloc(8);
      length.writeBigUInt64BE(BigInt(expected.length));
      assert.deepEqual(canonicalBytes(candidate), expected);
      assert.equal(digest(candidate), frameDigest(DOMAIN, length, expected));
    }
  }
}

// v276: independently audit expanded JSON fixtures, without verifier metering.
function auditResourceFixture(bytes) {
  const root = JSON.parse(bytes.toString('utf8'));
  const pending = [[root, 0]];
  let nodes = 0;
  let maxDepth = 0;
  while (pending.length) {
    const [value, parentDepth] = pending.pop();
    nodes += 1;
    if (value === null || typeof value !== 'object') continue;
    const depth = parentDepth + 1;
    maxDepth = Math.max(maxDepth, depth);
    if (Array.isArray(value)) {
      for (const child of value) pending.push([child, depth]);
    } else {
      for (const [key, child] of Object.entries(value)) {
        nodes += 1; // member name is a node, but not a container
        pending.push([child, depth]);
      }
    }
  }
  return { nodes, maxDepth, bytes: bytes.length };
}
for (const [raw, nodes, maxDepth] of [
  ['0', 1, 0], ['[]', 1, 1], ['{}', 1, 1],
  ['{"a":[0,{"b":null}]}', 7, 3],
  ['[[0],[0]]', 5, 2],
]) {
  const bytes = Buffer.from(raw, 'utf8');
  assert.deepEqual(auditResourceFixture(bytes), { nodes, maxDepth, bytes: bytes.length });
}

// v277: isolate each resource coordinate with controlled fixture mutations.
const fixtureMutationCases = [
  ['baseline', '{"a":[0],"z":"x"}', 6, 2, 17],
  ['byte only', '{"a":[0],"z":"xy"}', 6, 2, 18],
  ['astral byte only', '{"a":[0],"z":"🚀"}', 6, 2, 20],
  ['escaped byte only', '{"a":[0],"z":"\\n"}', 6, 2, 18],
  ['fixed-byte node increment', '{"a":[0,0],"z":""}', 7, 2, 18],
  ['fixed-node depth increment', '{"a":[[0]],"z":0}', 7, 3, 17],
  ['fixed-node and fixed-byte depth increment', '{"a":[[0]],"z":""}', 7, 3, 18],
];
for (const [label, raw, nodes, maxDepth, bytes] of fixtureMutationCases) {
  const reference = Buffer.from(raw, 'utf8');
  assert.deepEqual(auditResourceFixture(reference), { nodes, maxDepth, bytes }, label);
}
// A same-length substitution must still change the independently framed digest.
const mutationOriginal = Buffer.from('{"a":[0],"z":"x"}', 'utf8');
const mutationChanged = Buffer.from('{"a":[0],"z":"y"}', 'utf8');
assert.deepEqual(auditResourceFixture(mutationOriginal), auditResourceFixture(mutationChanged));
const mutationLength = Buffer.alloc(8);
mutationLength.writeBigUInt64BE(BigInt(mutationOriginal.length));
assert.notEqual(frameDigest(DOMAIN, mutationLength, mutationOriginal),
                frameDigest(DOMAIN, mutationLength, mutationChanged));
for (const reference of [mutationOriginal, mutationChanged]) {
  const value = JSON.parse(reference.toString('utf8'));
  assert.deepEqual(canonicalBytes(value), reference);
  assert.equal(digest(value), frameDigest(DOMAIN, mutationLength, reference));
}

// v275: cross all three resource boundaries using independently counted fixtures.
for (const depthDelta of [-1, 0, 1]) {
  const wrappers = MAX_DEPTH + depthDelta - 1; // root object contributes one
  const deep = buildMixedDepthBoundary(wrappers, true, 0);
  // Root, three keys, two arrays, one padding string, deep scalar,
  // plus each wrapper and the key of each object wrapper.
  const fixedNodes = 8 + wrappers + Math.floor(wrappers / 2);
  const shared = Object.freeze(Array(49_900).fill(0));
  for (const nodeDelta of [-1, 0, 1]) {
    const tailCount = MAX_CANONICAL_NODES + nodeDelta - fixedNodes - 2 * shared.length;
    assert.ok(tailCount >= 0);
    const tail = Array(tailCount).fill(0);
    // Two shared occurrences live in a single array; tail is the other array.
    const empty = { a: [shared, shared], deep, z: ['', ...tail] };
    // Two shared arrays add two container nodes beyond fixedNodes.
    // Compensate for these in the tail before fixing the independent byte budget.
    tail.splice(0, 2);
    empty.z = ['', ...tail];
    assert.equal(fixedNodes + 2 + 2 * shared.length + tail.length,
                 MAX_CANONICAL_NODES + nodeDelta);
    const padding = MAX_CANONICAL_BYTES - Buffer.byteLength(JSON.stringify(empty), 'utf8');
    assert.ok(padding > 0);
    for (const byteDelta of [-1, 0, 1]) {
      const z = ['x'.repeat(padding + byteDelta), ...tail];
      const candidate = { z, deep, a: [shared, shared] };
      const expected = Buffer.from(JSON.stringify({
        a: [Array.from(shared), Array.from(shared)], deep, z,
      }), 'utf8');
      assert.equal(expected.length, MAX_CANONICAL_BYTES + byteDelta);
      assert.deepEqual(auditResourceFixture(expected), {
        nodes: MAX_CANONICAL_NODES + nodeDelta,
        maxDepth: MAX_DEPTH + depthDelta,
        bytes: MAX_CANONICAL_BYTES + byteDelta,
      }, 'v276 independent audit of expanded triple-boundary fixture');
      const reasons = [];
      if (depthDelta > 0) reasons.push('nesting depth');
      if (nodeDelta > 0) reasons.push('node budget');
      if (byteDelta > 0) reasons.push('byte budget');
      if (reasons.length) {
        const pattern = new RegExp(reasons.join('|'));
        assert.throws(() => canonicalBytes(candidate), pattern);
        assert.throws(() => digest(candidate), pattern);
      } else {
        const length = Buffer.alloc(8);
        length.writeBigUInt64BE(BigInt(expected.length));
        assert.deepEqual(canonicalBytes(candidate), expected);
        assert.equal(digest(candidate), frameDigest(DOMAIN, length, expected));
      }
    }
  }
}

// v278: equal resource coordinates do not imply equal content digests.
const exactMutationShared = Object.freeze(Array(49_900).fill(0));
const exactMutationDeep = buildMixedDepthBoundary(63, true, 0);
// Root + three keys + four arrays + padding scalar + deep scalar,
// plus 63 wrappers and 31 wrapper keys = 104 fixed nodes.
const exactMutationTail = Array(MAX_CANONICAL_NODES - 104 -
  2 * exactMutationShared.length).fill(0);
const exactMutationEmpty = {
  a: [exactMutationShared, exactMutationShared], deep: exactMutationDeep,
  z: ['', ...exactMutationTail],
};
const exactMutationPadding = MAX_CANONICAL_BYTES -
  Buffer.byteLength(JSON.stringify(exactMutationEmpty), 'utf8');
assert.ok(exactMutationPadding >= 4);
const exactMutationDigests = new Set();
for (const suffix of ['aaaa', 'aaab', '🚀', '𝄞']) {
  const z = ['x'.repeat(exactMutationPadding - 4) + suffix, ...exactMutationTail];
  const candidate = { z, deep: exactMutationDeep,
    a: [exactMutationShared, exactMutationShared] };
  const expected = Buffer.from(JSON.stringify({
    a: [Array.from(exactMutationShared), Array.from(exactMutationShared)],
    deep: exactMutationDeep, z,
  }), 'utf8');
  assert.deepEqual(auditResourceFixture(expected), {
    nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH, bytes: MAX_CANONICAL_BYTES,
  });
  const length = Buffer.from('0000000000100000', 'hex');
  assert.deepEqual(canonicalBytes(candidate), expected);
  const referenceDigest = frameDigest(DOMAIN, length, expected);
  assert.equal(digest(candidate), referenceDigest);
  assert.ok(!exactMutationDigests.has(referenceDigest));
  exactMutationDigests.add(referenceDigest);
}
assert.equal(exactMutationDigests.size, 4);

// v279: equal-width object key mutations must bind content and canonical order.
const exactKeyDigests = new Set();
for (const key of ['aaaa', 'zzzz', '🚀', '𝄞']) {
  const z = ['x'.repeat(exactMutationPadding - 3), ...exactMutationTail];
  const sharedPair = [exactMutationShared, exactMutationShared];
  const candidate = { z, deep: exactMutationDeep, [key]: sharedPair };
  // Explicit reference ordering: aaaa < deep < z < zzzz < astral keys.
  const expandedPair = [Array.from(exactMutationShared), Array.from(exactMutationShared)];
  const ordered = key === 'aaaa'
    ? { [key]: expandedPair, deep: exactMutationDeep, z }
    : { deep: exactMutationDeep, z, [key]: expandedPair };
  const expected = Buffer.from(JSON.stringify(ordered), 'utf8');
  assert.deepEqual(auditResourceFixture(expected), {
    nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH, bytes: MAX_CANONICAL_BYTES,
  });
  const length = Buffer.from('0000000000100000', 'hex');
  const referenceDigest = frameDigest(DOMAIN, length, expected);
  for (const value of [candidate, ordered]) {
    assert.deepEqual(canonicalBytes(value), expected);
    assert.equal(digest(value), referenceDigest);
  }
  assert.ok(!exactKeyDigests.has(referenceDigest));
  exactKeyDigests.add(referenceDigest);
}
assert.equal(exactKeyDigests.size, 4);

// v280: scalar ordering precedes escaping, even at all three resource limits.
const exactEscapedKeyDigests = new Set();
for (const [key, beforeAscii] of [
  ['\n\n', true], ['\t\t', true], ['🚀', false], ['\uE000a', false],
]) {
  assert.equal(Buffer.byteLength(JSON.stringify(key), 'utf8') - 2, 4);
  const z = ['x'.repeat(exactMutationPadding - 3), ...exactMutationTail];
  const sharedPair = [exactMutationShared, exactMutationShared];
  const expandedPair = [Array.from(exactMutationShared), Array.from(exactMutationShared)];
  const ordered = beforeAscii
    ? { [key]: expandedPair, deep: exactMutationDeep, z }
    : { deep: exactMutationDeep, z, [key]: expandedPair };
  const expected = Buffer.from(JSON.stringify(ordered), 'utf8');
  assert.deepEqual(auditResourceFixture(expected), {
    nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH, bytes: MAX_CANONICAL_BYTES,
  });
  const length = Buffer.from('0000000000100000', 'hex');
  const referenceDigest = frameDigest(DOMAIN, length, expected);
  for (const candidate of [
    { z, deep: exactMutationDeep, [key]: sharedPair },
    { [key]: sharedPair, deep: exactMutationDeep, z },
  ]) {
    assert.deepEqual(canonicalBytes(candidate), expected);
    assert.equal(digest(candidate), referenceDigest);
  }
  assert.ok(!exactEscapedKeyDigests.has(referenceDigest));
  exactEscapedKeyDigests.add(referenceDigest);
}
assert.equal(exactEscapedKeyDigests.size, 4);

// v281: simultaneous BMP and astral keys distinguish scalar order from UTF-16.
const mixedScalarKeyMap = { '\n': 0, 'a': 1, '\uE000': 2, '\u{10000}': 3, '🚀': 4 };
const mixedScalarKeyReverse = { '🚀': 4, '\u{10000}': 3, '\uE000': 2, 'a': 1, '\n': 0 };
const mixedScalarShared = Object.freeze(Array(49_890).fill(0));
// Relative to v278: one additional root key and a five-member object
// contribute twelve nodes; twenty fewer repeated scalars leave eight tail nodes.
const mixedScalarTail = Array(exactMutationTail.length + 8).fill(0);
const mixedScalarEmpty = {
  a: [mixedScalarShared, mixedScalarShared], deep: exactMutationDeep,
  keys: mixedScalarKeyMap, z: ['', ...mixedScalarTail],
};
const mixedScalarPadding = MAX_CANONICAL_BYTES -
  Buffer.byteLength(JSON.stringify(mixedScalarEmpty), 'utf8');
assert.ok(mixedScalarPadding > 0);
const mixedScalarZ = ['x'.repeat(mixedScalarPadding), ...mixedScalarTail];
const mixedScalarExpected = Buffer.from(JSON.stringify({
  a: [Array.from(mixedScalarShared), Array.from(mixedScalarShared)],
  deep: exactMutationDeep, keys: mixedScalarKeyMap, z: mixedScalarZ,
}), 'utf8');
assert.deepEqual(auditResourceFixture(mixedScalarExpected), {
  nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH, bytes: MAX_CANONICAL_BYTES,
});
const mixedScalarDigest = frameDigest(DOMAIN,
  Buffer.from('0000000000100000', 'hex'), mixedScalarExpected);
for (const keys of [mixedScalarKeyMap, mixedScalarKeyReverse]) {
  const candidate = { z: mixedScalarZ, keys, deep: exactMutationDeep,
    a: [mixedScalarShared, mixedScalarShared] };
  assert.deepEqual(canonicalBytes(candidate), mixedScalarExpected);
  assert.equal(digest(candidate), mixedScalarDigest);
}
const mixedScalarWrongOrder = Buffer.from(JSON.stringify({
  a: [Array.from(mixedScalarShared), Array.from(mixedScalarShared)],
  deep: exactMutationDeep,
  keys: { '\n': 0, 'a': 1, '\u{10000}': 3, '🚀': 4, '\uE000': 2 },
  z: mixedScalarZ,
}), 'utf8');
assert.deepEqual(auditResourceFixture(mixedScalarWrongOrder),
                 auditResourceFixture(mixedScalarExpected));
assert.notEqual(frameDigest(DOMAIN, Buffer.from('0000000000100000', 'hex'),
                            mixedScalarWrongOrder), mixedScalarDigest);

// v282: prefix ordering must compare scalar sequences, not escaped wire text.
const prefixEntries = [
  ['', 0], ['a', 1], ['a\n', 2], ['aa', 3],
  ['a\uE000', 4], ['a\u{10000}', 5], ['a🚀', 6], ['a🚀a', 7],
];
const prefixOrdered = Object.fromEntries(prefixEntries);
// Three additional member/value pairs relative to v281 consume six nodes.
const prefixTail = mixedScalarTail.slice(6);
assert.equal(prefixTail.length, mixedScalarTail.length - 6);
const prefixEmpty = {
  a: [mixedScalarShared, mixedScalarShared], deep: exactMutationDeep,
  keys: prefixOrdered, z: ['', ...prefixTail],
};
const prefixPadding = MAX_CANONICAL_BYTES -
  Buffer.byteLength(JSON.stringify(prefixEmpty), 'utf8');
assert.ok(prefixPadding > 0);
const prefixZ = ['x'.repeat(prefixPadding), ...prefixTail];
const prefixReference = keys => Buffer.from(JSON.stringify({
  a: [Array.from(mixedScalarShared), Array.from(mixedScalarShared)],
  deep: exactMutationDeep, keys, z: prefixZ,
}), 'utf8');
const prefixExpected = prefixReference(prefixOrdered);
assert.deepEqual(auditResourceFixture(prefixExpected), {
  nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH, bytes: MAX_CANONICAL_BYTES,
});
const prefixLength = Buffer.from('0000000000100000', 'hex');
const prefixDigest = frameDigest(DOMAIN, prefixLength, prefixExpected);
for (const entries of [prefixEntries, [...prefixEntries].reverse(),
  [...prefixEntries.slice(3), ...prefixEntries.slice(0, 3)]]) {
  const candidate = { z: prefixZ, keys: Object.fromEntries(entries),
    deep: exactMutationDeep, a: [mixedScalarShared, mixedScalarShared] };
  assert.deepEqual(canonicalBytes(candidate), prefixExpected);
  assert.equal(digest(candidate), prefixDigest);
}
const prefixWrong = prefixReference(Object.fromEntries([
  ...prefixEntries.slice(0, 4), ...prefixEntries.slice(5), prefixEntries[4],
]));
assert.deepEqual(auditResourceFixture(prefixWrong), auditResourceFixture(prefixExpected));
assert.notEqual(frameDigest(DOMAIN, prefixLength, prefixWrong), prefixDigest);

// v283: integer-index enumeration must not override canonical scalar order.
const numericKeyEntries = [
  ['-1', 0], ['0', 1], ['00', 2], ['1', 3],
  ['10', 4], ['2', 5], ['4294967294', 6], ['4294967295', 7],
];
// JSON.stringify(object) reorders integer-index keys. Build the reference
// member list explicitly instead, without relying on the verifier's sorter.
const numericKeyWire = '{' + numericKeyEntries.map(([key, value]) =>
  JSON.stringify(key) + ':' + JSON.stringify(value)).join(',') + '}';
const numericKeyReference = (wire, z) => Buffer.from(
  '{"a":' + JSON.stringify([Array.from(mixedScalarShared), Array.from(mixedScalarShared)]) +
  ',"deep":' + JSON.stringify(exactMutationDeep) +
  ',"keys":' + wire + ',"z":' + JSON.stringify(z) + '}', 'utf8');
const numericKeyPadding = MAX_CANONICAL_BYTES -
  numericKeyReference(numericKeyWire, ['', ...prefixTail]).length;
assert.ok(numericKeyPadding > 0);
const numericKeyZ = ['x'.repeat(numericKeyPadding), ...prefixTail];
const numericKeyExpected = numericKeyReference(numericKeyWire, numericKeyZ);
assert.deepEqual(auditResourceFixture(numericKeyExpected), {
  nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH, bytes: MAX_CANONICAL_BYTES,
});
const numericKeyLength = Buffer.from('0000000000100000', 'hex');
const numericKeyDigest = frameDigest(DOMAIN, numericKeyLength, numericKeyExpected);
for (const entries of [numericKeyEntries, [...numericKeyEntries].reverse(),
  [...numericKeyEntries.slice(4), ...numericKeyEntries.slice(0, 4)]]) {
  const keys = Object.fromEntries(entries);
  const candidate = { z: numericKeyZ, keys, deep: exactMutationDeep,
    a: [mixedScalarShared, mixedScalarShared] };
  assert.deepEqual(canonicalBytes(candidate), numericKeyExpected);
  assert.equal(digest(candidate), numericKeyDigest);
  const enumerated = numericKeyReference(JSON.stringify(keys), numericKeyZ);
  assert.deepEqual(auditResourceFixture(enumerated), auditResourceFixture(numericKeyExpected));
  assert.notDeepEqual(enumerated, numericKeyExpected);
  assert.notEqual(frameDigest(DOMAIN, numericKeyLength, enumerated), numericKeyDigest);
}

// v284: recursively order numeric keys and expand each shared object occurrence.
// Replace the eight-member map (17 nodes) with a two-member outer map
// containing two eight-member maps (37 nodes): twenty more nodes.
const recursiveNumericTail = prefixTail.slice(20);
assert.equal(recursiveNumericTail.length, prefixTail.length - 20);
const recursiveNumericWire = '{"10":' + numericKeyWire + ',"2":' + numericKeyWire + '}';
const recursiveNumericPadding = MAX_CANONICAL_BYTES -
  numericKeyReference(recursiveNumericWire, ['', ...recursiveNumericTail]).length;
assert.ok(recursiveNumericPadding > 0);
const recursiveNumericZ = ['x'.repeat(recursiveNumericPadding), ...recursiveNumericTail];
const recursiveNumericExpected = numericKeyReference(recursiveNumericWire, recursiveNumericZ);
assert.deepEqual(auditResourceFixture(recursiveNumericExpected), {
  nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH, bytes: MAX_CANONICAL_BYTES,
});
const recursiveNumericDigest = frameDigest(DOMAIN, numericKeyLength, recursiveNumericExpected);
for (const lock of [x => x, Object.freeze]) {
  const sharedKeys = lock(Object.fromEntries([...numericKeyEntries].reverse()));
  for (const keys of [
    { '2': sharedKeys, '10': sharedKeys },
    { '10': sharedKeys, '2': sharedKeys },
    { '10': Object.fromEntries(numericKeyEntries), '2': Object.fromEntries(numericKeyEntries) },
  ]) {
    const candidate = { z: recursiveNumericZ, keys, deep: exactMutationDeep,
      a: [mixedScalarShared, mixedScalarShared] };
    assert.deepEqual(canonicalBytes(candidate), recursiveNumericExpected);
    assert.equal(digest(candidate), recursiveNumericDigest);
  }
  // Isolate outer and inner enumeration failures independently.
  const nativeInner = JSON.stringify(sharedKeys);
  for (const wrongWire of [
    '{"2":' + numericKeyWire + ',"10":' + numericKeyWire + '}',
    '{"10":' + nativeInner + ',"2":' + numericKeyWire + '}',
    '{"10":' + numericKeyWire + ',"2":' + nativeInner + '}',
  ]) {
    const wrong = numericKeyReference(wrongWire, recursiveNumericZ);
    assert.deepEqual(auditResourceFixture(wrong), auditResourceFixture(recursiveNumericExpected));
    assert.notDeepEqual(wrong, recursiveNumericExpected);
    assert.notEqual(frameDigest(DOMAIN, numericKeyLength, wrong), recursiveNumericDigest);
  }
}

// v285: numeric ordering at the deepest admissible container.
for (const outermostArray of [true, false]) {
  const wrappers = MAX_DEPTH - 2;
  const wrapWire = wire => {
    for (let i = 0; i < wrappers; i += 1) {
      const array = outermostArray ? i % 2 === (wrappers - 1) % 2
                                   : i % 2 !== (wrappers - 1) % 2;
      wire = array ? '[' + wire + ']' : '{"child":' + wire + '}';
    }
    return wire;
  };
  // Replace v283's deep scalar and 63 wrappers by 62 wrappers and
  // a 17-node map. Replace the former shallow map by a scalar.
  // Net change: -1 wrapper, zero wrapper keys, +16 leaf nodes, -16 shallow nodes.
  const tail = [...prefixTail, 0];
  const wireReference = (wire, z) => Buffer.from(
    '{"a":' + JSON.stringify([Array.from(mixedScalarShared), Array.from(mixedScalarShared)]) +
    ',"deep":' + wrapWire(wire) + ',"keys":0,"z":' + JSON.stringify(z) + '}', 'utf8');
  const padding = MAX_CANONICAL_BYTES - wireReference(numericKeyWire, ['', ...tail]).length;
  assert.ok(padding > 0);
  const z = ['x'.repeat(padding), ...tail];
  const expected = wireReference(numericKeyWire, z);
  assert.deepEqual(auditResourceFixture(expected), {
    nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH, bytes: MAX_CANONICAL_BYTES,
  });
  const expectedDigest = frameDigest(DOMAIN, numericKeyLength, expected);
  for (const entries of [numericKeyEntries, [...numericKeyEntries].reverse()]) {
    const leaf = Object.freeze(Object.fromEntries(entries));
    const deep = buildMixedDepthBoundary(wrappers, outermostArray, leaf);
    const candidate = { z, keys: 0, deep, a: [mixedScalarShared, mixedScalarShared] };
    assert.deepEqual(canonicalBytes(candidate), expected);
    assert.equal(digest(candidate), expectedDigest);
    const wrong = wireReference(JSON.stringify(leaf), z);
    assert.deepEqual(auditResourceFixture(wrong), auditResourceFixture(expected));
    assert.notEqual(frameDigest(DOMAIN, numericKeyLength, wrong), expectedDigest);
  }
}

// v286: isolate depth overflow with identical node and wire budgets.
for (const outermostArray of [true, false]) {
  const leaf = Object.freeze(Object.fromEntries(numericKeyEntries));
  const legalDeep = buildMixedDepthBoundary(MAX_DEPTH - 2, outermostArray, leaf);
  // One extra array adds one node and two wire bytes; compensate in the tail.
  for (const overflow of [false, true]) {
    const deep = overflow ? [legalDeep] : legalDeep;
    const tail = overflow ? prefixTail : [...prefixTail, 0];
    let deepWire = numericKeyWire;
    const wrappers = MAX_DEPTH - 2;
    for (let i = 0; i < wrappers; i += 1) {
      const array = outermostArray ? i % 2 === (wrappers - 1) % 2
                                   : i % 2 !== (wrappers - 1) % 2;
      deepWire = array ? '[' + deepWire + ']' : '{"child":' + deepWire + '}';
    }
    if (overflow) deepWire = '[' + deepWire + ']';
    const reference = z => Buffer.from(
      '{"a":' + JSON.stringify([Array.from(mixedScalarShared), Array.from(mixedScalarShared)]) +
      ',"deep":' + deepWire + ',"keys":0,"z":' + JSON.stringify(z) + '}', 'utf8');
    const padding = MAX_CANONICAL_BYTES - reference(['', ...tail]).length;
    assert.ok(padding > 0);
    const z = ['x'.repeat(padding), ...tail];
    const expected = reference(z);
    assert.deepEqual(auditResourceFixture(expected), {
      nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH + Number(overflow),
      bytes: MAX_CANONICAL_BYTES,
    });
    const candidate = { z, keys: 0, deep, a: [mixedScalarShared, mixedScalarShared] };
    if (overflow) {
      assert.throws(() => canonicalBytes(candidate), /nesting depth/);
      assert.throws(() => digest(candidate), /nesting depth/);
    } else {
      assert.deepEqual(canonicalBytes(candidate), expected);
      assert.equal(digest(candidate), frameDigest(DOMAIN, numericKeyLength, expected));
    }
  }
}

// v287: isolate node overflow at fixed maximum depth and wire length.
for (const outermostArray of [true, false]) {
  const wrappers = MAX_DEPTH - 2;
  const leaf = Object.freeze(Object.fromEntries(numericKeyEntries));
  const deep = buildMixedDepthBoundary(wrappers, outermostArray, leaf);
  let deepWire = numericKeyWire;
  for (let i = 0; i < wrappers; i += 1) {
    const array = outermostArray ? i % 2 === (wrappers - 1) % 2
                                 : i % 2 !== (wrappers - 1) % 2;
    deepWire = array ? '[' + deepWire + ']' : '{"child":' + deepWire + '}';
  }
  for (const delta of [-1, 0, 1]) {
    const tail = [...prefixTail, ...Array(1 + delta).fill(0)];
    const reference = z => Buffer.from(
      '{"a":' + JSON.stringify([Array.from(mixedScalarShared), Array.from(mixedScalarShared)]) +
      ',"deep":' + deepWire + ',"keys":0,"z":' + JSON.stringify(z) + '}', 'utf8');
    const padding = MAX_CANONICAL_BYTES - reference(['', ...tail]).length;
    assert.ok(padding > 0);
    const z = ['x'.repeat(padding), ...tail];
    const expected = reference(z);
    assert.deepEqual(auditResourceFixture(expected), {
      nodes: MAX_CANONICAL_NODES + delta, maxDepth: MAX_DEPTH,
      bytes: MAX_CANONICAL_BYTES,
    });
    const candidate = { z, keys: 0, deep, a: [mixedScalarShared, mixedScalarShared] };
    if (delta > 0) {
      assert.throws(() => canonicalBytes(candidate), /node budget/);
      assert.throws(() => digest(candidate), /node budget/);
    } else {
      assert.deepEqual(canonicalBytes(candidate), expected);
      assert.equal(digest(candidate), frameDigest(DOMAIN, numericKeyLength, expected));
    }
  }
}

// v288: isolate wire-byte overflow at fixed maximum nodes and depth.
for (const outermostArray of [true, false]) {
  const wrappers = MAX_DEPTH - 2;
  const leaf = Object.freeze(Object.fromEntries(numericKeyEntries));
  const deep = buildMixedDepthBoundary(wrappers, outermostArray, leaf);
  let deepWire = numericKeyWire;
  for (let i = 0; i < wrappers; i += 1) {
    const array = outermostArray ? i % 2 === (wrappers - 1) % 2
                                 : i % 2 !== (wrappers - 1) % 2;
    deepWire = array ? '[' + deepWire + ']' : '{"child":' + deepWire + '}';
  }
  const tail = [...prefixTail, 0];
  const reference = z => Buffer.from(
    '{"a":' + JSON.stringify([Array.from(mixedScalarShared), Array.from(mixedScalarShared)]) +
    ',"deep":' + deepWire + ',"keys":0,"z":' + JSON.stringify(z) + '}', 'utf8');
  const padding = MAX_CANONICAL_BYTES - reference(['', ...tail]).length;
  assert.ok(padding >= 4);
  // A single string node changes wire width without changing node count.
  for (const [suffix, delta] of [['abc', -1], ['🚀', 0], ['🚀a', 1]]) {
    const z = ['x'.repeat(padding - 4) + suffix, ...tail];
    const expected = reference(z);
    assert.deepEqual(auditResourceFixture(expected), {
      nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH,
      bytes: MAX_CANONICAL_BYTES + delta,
    });
    const candidate = { z, keys: 0, deep, a: [mixedScalarShared, mixedScalarShared] };
    if (delta > 0) {
      assert.throws(() => canonicalBytes(candidate), /byte budget/);
      assert.throws(() => digest(candidate), /byte budget/);
    } else {
      const length = Buffer.alloc(8);
      length.writeBigUInt64BE(BigInt(expected.length));
      assert.deepEqual(canonicalBytes(candidate), expected);
      assert.equal(digest(candidate), frameDigest(DOMAIN, length, expected));
    }
  }
}

// v289: rejected resource budgets must not contaminate subsequent invocations.
const recoveryLeaf = Object.freeze(Object.fromEntries(numericKeyEntries));
const recoveryDeep = buildMixedDepthBoundary(MAX_DEPTH - 2, true, recoveryLeaf);
let recoveryDeepWire = numericKeyWire;
for (let i = 0; i < MAX_DEPTH - 2; i += 1) {
  recoveryDeepWire = i % 2 === 1 ? '[' + recoveryDeepWire + ']'
                                : '{"child":' + recoveryDeepWire + '}';
}
const recoveryReference = (wire, z) => Buffer.from(
  '{"a":' + JSON.stringify([Array.from(mixedScalarShared), Array.from(mixedScalarShared)]) +
  ',"deep":' + wire + ',"keys":0,"z":' + JSON.stringify(z) + '}', 'utf8');
const recoveryFixture = (kind) => {
  const depthOverflow = kind === 'depth';
  const nodeOverflow = kind === 'node';
  const byteOverflow = kind === 'byte';
  const tail = [...prefixTail, ...Array(depthOverflow ? 0 : nodeOverflow ? 2 : 1).fill(0)];
  const wire = depthOverflow ? '[' + recoveryDeepWire + ']' : recoveryDeepWire;
  const padding = MAX_CANONICAL_BYTES - recoveryReference(wire, ['', ...tail]).length;
  assert.ok(padding > 0);
  const z = ['x'.repeat(padding + Number(byteOverflow)), ...tail];
  const expected = recoveryReference(wire, z);
  assert.deepEqual(auditResourceFixture(expected), {
    nodes: MAX_CANONICAL_NODES + Number(nodeOverflow),
    maxDepth: MAX_DEPTH + Number(depthOverflow),
    bytes: MAX_CANONICAL_BYTES + Number(byteOverflow),
  });
  return { candidate: { z, keys: 0, deep: depthOverflow ? [recoveryDeep] : recoveryDeep,
    a: [mixedScalarShared, mixedScalarShared] }, expected };
};
const recoveryLegal = recoveryFixture('legal');
const recoveryExpectedDigest = frameDigest(DOMAIN, numericKeyLength, recoveryLegal.expected);
const assertRecovered = () => {
  assert.deepEqual(canonicalBytes(recoveryLegal.candidate), recoveryLegal.expected);
  assert.equal(digest(recoveryLegal.candidate), recoveryExpectedDigest);
};
assertRecovered();
for (const [kind, reason] of [
  ['depth', /nesting depth/], ['node', /node budget/], ['byte', /byte budget/],
]) {
  const invalid = recoveryFixture(kind).candidate;
  assert.throws(() => canonicalBytes(invalid), reason);
  assertRecovered();
  assert.throws(() => digest(invalid), reason);
  assertRecovered();
}

// v290: revalidate the same mutable root and tail after content and budget changes.
const mutableBoundary = recoveryFixture('legal');
const mutableRoot = mutableBoundary.candidate;
const mutableTail = mutableRoot.z;
const originalPadding = mutableTail[0];
const originalDigest = frameDigest(DOMAIN, numericKeyLength, mutableBoundary.expected);
const checkMutableBoundary = (wire, expectedDigest) => {
  assert.equal(mutableRoot.z, mutableTail);
  assert.deepEqual(auditResourceFixture(wire), {
    nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH, bytes: MAX_CANONICAL_BYTES,
  });
  assert.deepEqual(canonicalBytes(mutableRoot), wire);
  assert.equal(digest(mutableRoot), expectedDigest);
};
checkMutableBoundary(mutableBoundary.expected, originalDigest);
mutableTail[0] = originalPadding.slice(0, -1) + 'y';
const mutatedWire = recoveryReference(recoveryDeepWire, mutableTail);
const mutatedDigest = frameDigest(DOMAIN, numericKeyLength, mutatedWire);
assert.notEqual(mutatedDigest, originalDigest);
checkMutableBoundary(mutatedWire, mutatedDigest);
mutableTail[0] += 'x';
const excessiveWire = recoveryReference(recoveryDeepWire, mutableTail);
assert.deepEqual(auditResourceFixture(excessiveWire), {
  nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH, bytes: MAX_CANONICAL_BYTES + 1,
});
assert.throws(() => canonicalBytes(mutableRoot), /byte budget/);
assert.throws(() => digest(mutableRoot), /byte budget/);
mutableTail[0] = originalPadding;
checkMutableBoundary(mutableBoundary.expected, originalDigest);
// Add a scalar while compensating its two wire bytes in the padding.
mutableTail.push(0);
mutableTail[0] = originalPadding.slice(0, -2);
const excessiveNodesWire = recoveryReference(recoveryDeepWire, mutableTail);
assert.deepEqual(auditResourceFixture(excessiveNodesWire), {
  nodes: MAX_CANONICAL_NODES + 1, maxDepth: MAX_DEPTH, bytes: MAX_CANONICAL_BYTES,
});
assert.throws(() => canonicalBytes(mutableRoot), /node budget/);
assert.throws(() => digest(mutableRoot), /node budget/);
mutableTail.pop();
mutableTail[0] = originalPadding;
checkMutableBoundary(mutableBoundary.expected, originalDigest);

// v291: mutate and restore the same graph after depth and cycle rejection.
const graphBoundary = recoveryFixture('legal');
const graphRoot = graphBoundary.candidate;
const graphTail = graphRoot.z;
const graphDeep = graphRoot.deep;
const graphPadding = graphTail[0];
const graphDigest = frameDigest(DOMAIN, numericKeyLength, graphBoundary.expected);
const checkGraphRestored = () => {
  assert.equal(graphRoot.z, graphTail);
  assert.equal(graphRoot.deep, graphDeep);
  assert.deepEqual(canonicalBytes(graphRoot), graphBoundary.expected);
  assert.equal(digest(graphRoot), graphDigest);
};
checkGraphRestored();
// Move one scalar node into an extra deep array; wire width stays fixed.
const graphRemoved = graphTail.pop();
assert.equal(graphRemoved, 0);
graphRoot.deep = [graphDeep];
const graphOverflowWire = recoveryReference('[' + recoveryDeepWire + ']', graphTail);
assert.deepEqual(auditResourceFixture(graphOverflowWire), {
  nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH + 1, bytes: MAX_CANONICAL_BYTES,
});
assert.throws(() => canonicalBytes(graphRoot), /nesting depth/);
assert.throws(() => digest(graphRoot), /nesting depth/);
graphRoot.deep = graphDeep;
graphTail.push(graphRemoved);
checkGraphRestored();
// Introduce a back-edge without adding a member or increasing array length.
graphRoot.keys = graphRoot;
assert.throws(() => canonicalBytes(graphRoot), /cyclic JSON reference/);
assert.throws(() => digest(graphRoot), /cyclic JSON reference/);
graphRoot.keys = 0;
checkGraphRestored();
graphTail[0] = graphTail;
assert.throws(() => canonicalBytes(graphRoot), /cyclic JSON reference/);
assert.throws(() => digest(graphRoot), /cyclic JSON reference/);
graphTail[0] = graphPadding;
checkGraphRestored();

// v292: descriptor changes invalidate previously accepted object identities.
const descriptorBoundary = recoveryFixture('legal');
const descriptorRoot = descriptorBoundary.candidate;
const descriptorTail = descriptorRoot.z;
const descriptorDigest = frameDigest(DOMAIN, numericKeyLength, descriptorBoundary.expected);
let descriptorGetterCalls = 0;
const checkDescriptorRestored = () => {
  assert.equal(descriptorRoot.z, descriptorTail);
  assert.deepEqual(canonicalBytes(descriptorRoot), descriptorBoundary.expected);
  assert.equal(digest(descriptorRoot), descriptorDigest);
  assert.equal(descriptorGetterCalls, 0);
};
checkDescriptorRestored();
for (const [target, key, reason] of [
  [descriptorRoot, 'keys', /object accessor or hidden property/],
  [descriptorTail, '0', /array accessor or hidden property/],
]) {
  const saved = Object.getOwnPropertyDescriptor(target, key);
  for (const invalid of [
    { get() { descriptorGetterCalls += 1; return saved.value; },
      enumerable: true, configurable: true },
    { ...saved, enumerable: false },
  ]) {
    try {
      Object.defineProperty(target, key, invalid);
      assert.throws(() => canonicalBytes(descriptorRoot), reason);
      assert.throws(() => digest(descriptorRoot), reason);
      assert.equal(descriptorGetterCalls, 0);
    } finally {
      Object.defineProperty(target, key, saved);
    }
    checkDescriptorRestored();
  }
}

// v293: revalidate prototypes on previously accepted mutable identities.
const prototypeBoundary = recoveryFixture('legal');
const prototypeRoot = prototypeBoundary.candidate;
const prototypeTail = prototypeRoot.z;
const prototypeDigest = frameDigest(DOMAIN, numericKeyLength, prototypeBoundary.expected);
let prototypeHookCalls = 0;
const checkPrototypeRestored = () => {
  assert.equal(prototypeRoot.z, prototypeTail);
  assert.deepEqual(canonicalBytes(prototypeRoot), prototypeBoundary.expected);
  assert.equal(digest(prototypeRoot), prototypeDigest);
  assert.equal(prototypeHookCalls, 0);
};
checkPrototypeRestored();
for (const [target, reason] of [
  [prototypeRoot, /unsupported canonical JSON value type/],
  [prototypeTail, /unsupported array prototype/],
]) {
  const saved = Object.getPrototypeOf(target);
  const hostile = Object.create(saved, {
    toJSON: { get() { prototypeHookCalls += 1; throw new Error('inherited hook invoked'); } },
  });
  for (const invalid of [null, hostile]) {
    try {
      Object.setPrototypeOf(target, invalid);
      assert.throws(() => canonicalBytes(prototypeRoot), reason);
      assert.throws(() => digest(prototypeRoot), reason);
      assert.equal(prototypeHookCalls, 0);
    } finally {
      Object.setPrototypeOf(target, saved);
    }
    checkPrototypeRestored();
  }
}

// v294: revalidate own-key sets and sparse arrays after prior acceptance.
const ownKeyBoundary = recoveryFixture('legal');
const ownKeyRoot = ownKeyBoundary.candidate;
const ownKeyTail = ownKeyRoot.z;
const ownKeyDigest = frameDigest(DOMAIN, numericKeyLength, ownKeyBoundary.expected);
const ownKeySymbol = Symbol('non-JSON member');
let ownKeyGetterCalls = 0;
const checkOwnKeyRestored = () => {
  assert.equal(ownKeyRoot.z, ownKeyTail);
  assert.deepEqual(canonicalBytes(ownKeyRoot), ownKeyBoundary.expected);
  assert.equal(digest(ownKeyRoot), ownKeyDigest);
  assert.equal(ownKeyGetterCalls, 0);
};
checkOwnKeyRestored();
for (const [target, key, reason] of [
  [ownKeyRoot, ownKeySymbol, /symbol object key/],
  [ownKeyTail, ownKeySymbol, /unsupported array property/],
  [ownKeyTail, 'extra', /unsupported array property/],
]) {
  try {
    Object.defineProperty(target, key, {
      get() { ownKeyGetterCalls += 1; throw new Error('extra getter executed'); },
      enumerable: true, configurable: true,
    });
    assert.throws(() => canonicalBytes(ownKeyRoot), reason);
    assert.throws(() => digest(ownKeyRoot), reason);
    assert.equal(ownKeyGetterCalls, 0);
  } finally {
    Reflect.deleteProperty(target, key);
  }
  checkOwnKeyRestored();
}
const ownKeySaved = Object.getOwnPropertyDescriptor(ownKeyTail, '0');
try {
  assert.equal(Reflect.deleteProperty(ownKeyTail, '0'), true);
  assert.throws(() => canonicalBytes(ownKeyRoot), /sparse array/);
  assert.throws(() => digest(ownKeyRoot), /sparse array/);
  // Preserve the own-key count while substituting a non-index property.
  Object.defineProperty(ownKeyTail, 'extra', {
    get() { ownKeyGetterCalls += 1; throw new Error('replacement getter executed'); },
    enumerable: true, configurable: true,
  });
  assert.throws(() => canonicalBytes(ownKeyRoot), /sparse array entry/);
  assert.throws(() => digest(ownKeyRoot), /sparse array entry/);
  assert.equal(ownKeyGetterCalls, 0);
} finally {
  Reflect.deleteProperty(ownKeyTail, 'extra');
  Object.defineProperty(ownKeyTail, '0', ownKeySaved);
}
checkOwnKeyRestored();

// v295: revalidate Unicode mutations on previously accepted identities.
const unicodeBoundary = recoveryFixture('legal');
const unicodeRoot = unicodeBoundary.candidate;
const unicodeTail = unicodeRoot.z;
const unicodePadding = unicodeTail[0];
const unicodeDigest = frameDigest(DOMAIN, numericKeyLength, unicodeBoundary.expected);
const checkUnicodeRestored = () => {
  assert.equal(unicodeRoot.z, unicodeTail);
  assert.deepEqual(canonicalBytes(unicodeRoot), unicodeBoundary.expected);
  assert.equal(digest(unicodeRoot), unicodeDigest);
};
checkUnicodeRestored();
for (const [invalid, reason] of [
  ['e\u0301', /non-NFC Unicode text/],
  ['\uD800', /unpaired Unicode surrogate/],
  ['\uDC00', /unpaired Unicode surrogate/],
]) {
  // Replace rather than append a member, preserving the root key count.
  const saved = Object.getOwnPropertyDescriptor(unicodeRoot, 'keys');
  try {
    assert.equal(Reflect.deleteProperty(unicodeRoot, 'keys'), true);
    Object.defineProperty(unicodeRoot, invalid, saved);
    assert.throws(() => canonicalBytes(unicodeRoot), reason);
    assert.throws(() => digest(unicodeRoot), reason);
  } finally {
    Reflect.deleteProperty(unicodeRoot, invalid);
    Object.defineProperty(unicodeRoot, 'keys', saved);
  }
  checkUnicodeRestored();
  // Keep the invalid suffix short enough to avoid a competing byte error.
  try {
    unicodeTail[0] = unicodePadding.slice(0, -16) + invalid;
    assert.throws(() => canonicalBytes(unicodeRoot), reason);
    assert.throws(() => digest(unicodeRoot), reason);
  } finally {
    unicodeTail[0] = unicodePadding;
  }
  checkUnicodeRestored();
}

// v296: revalidate numeric mutations on previously accepted identities.
const numberBoundary = recoveryFixture('legal');
const numberRoot = numberBoundary.candidate;
const numberTail = numberRoot.z;
const numberDigest = frameDigest(DOMAIN, numericKeyLength, numberBoundary.expected);
const checkNumberRestored = () => {
  assert.equal(numberRoot.z, numberTail);
  assert.deepEqual(canonicalBytes(numberRoot), numberBoundary.expected);
  assert.equal(digest(numberRoot), numberDigest);
};
checkNumberRestored();
for (const [target, key] of [[numberRoot, 'keys'], [numberTail, numberTail.length - 1]]) {
  const saved = target[key];
  assert.equal(saved, 0);
  for (const invalid of [Number.MAX_SAFE_INTEGER + 1, Number.MIN_SAFE_INTEGER - 1,
    0.5, -0.5, NaN, Infinity, -Infinity]) {
    try {
      target[key] = invalid;
      assert.throws(() => canonicalBytes(numberRoot), /safe range or non-integer/);
      assert.throws(() => digest(numberRoot), /safe range or non-integer/);
    } finally {
      target[key] = saved;
    }
    checkNumberRestored();
  }
  // Negative zero is a valid integer with the same canonical spelling as zero.
  try {
    target[key] = -0;
    assert.ok(Object.is(target[key], -0));
    checkNumberRestored();
  } finally {
    target[key] = saved;
  }
  checkNumberRestored();
}

// v297: non-JSON values must invalidate previously accepted identities.
const typeBoundary = recoveryFixture('legal');
const typeRoot = typeBoundary.candidate;
const typeTail = typeRoot.z;
const typeDigest = frameDigest(DOMAIN, numericKeyLength, typeBoundary.expected);
let typeHookCalls = 0;
const forbiddenTypeHook = () => {
  typeHookCalls += 1;
  throw new Error('non-JSON hook executed');
};
const typeProxyHandler = {
  get: forbiddenTypeHook, getPrototypeOf: forbiddenTypeHook,
  ownKeys: forbiddenTypeHook, getOwnPropertyDescriptor: forbiddenTypeHook,
};
const revocableTypeProxy = Proxy.revocable({}, typeProxyHandler);
revocableTypeProxy.revoke();
const unsupportedType = /unsupported canonical JSON value type/;
const proxyType = /Proxy is not canonical JSON data/;
const typeCases = [
  [undefined, unsupportedType], [1n, unsupportedType],
  [Symbol('non-JSON value'), unsupportedType],
  [forbiddenTypeHook, unsupportedType],
  [new Number(0), unsupportedType],
  [new Date(0), unsupportedType],
  [new Map(), unsupportedType],
  [new Proxy({}, typeProxyHandler), proxyType],
  [new Proxy([], typeProxyHandler), proxyType],
  [revocableTypeProxy.proxy, proxyType],
];
const checkTypeRestored = () => {
  assert.equal(typeRoot.z, typeTail);
  assert.deepEqual(canonicalBytes(typeRoot), typeBoundary.expected);
  assert.equal(digest(typeRoot), typeDigest);
  assert.equal(typeHookCalls, 0);
};
checkTypeRestored();
for (const [target, key] of [[typeRoot, 'keys'], [typeTail, typeTail.length - 1]]) {
  const saved = target[key];
  assert.equal(saved, 0);
  for (const [invalid, reason] of typeCases) {
    try {
      target[key] = invalid;
      assert.throws(() => canonicalBytes(typeRoot), reason);
      assert.throws(() => digest(typeRoot), reason);
      assert.equal(typeHookCalls, 0);
    } finally {
      target[key] = saved;
    }
    checkTypeRestored();
  }
}

// v298: mutations of a shared array must be accounted for at every occurrence.
const sharedMutableBoundary = recoveryFixture('legal');
const sharedMutableRoot = sharedMutableBoundary.candidate;
const sharedMutableArray = Array.from(mixedScalarShared);
sharedMutableRoot.a = [sharedMutableArray, sharedMutableArray];
const sharedMutableTail = sharedMutableRoot.z;
const sharedMutablePadding = sharedMutableTail[0];
const sharedMutableOriginalDigest = frameDigest(DOMAIN, numericKeyLength, sharedMutableBoundary.expected);
const sharedMutableReference = () => Buffer.from(
  '{"a":' + JSON.stringify([Array.from(sharedMutableArray), Array.from(sharedMutableArray)]) +
  ',"deep":' + recoveryDeepWire + ',"keys":0,"z":' + JSON.stringify(sharedMutableTail) + '}', 'utf8');
const checkSharedMutable = (wire, expectedDigest) => {
  assert.equal(sharedMutableRoot.a[0], sharedMutableArray);
  assert.equal(sharedMutableRoot.a[1], sharedMutableArray);
  assert.equal(sharedMutableRoot.z, sharedMutableTail);
  assert.deepEqual(auditResourceFixture(wire), {
    nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH, bytes: MAX_CANONICAL_BYTES,
  });
  assert.deepEqual(canonicalBytes(sharedMutableRoot), wire);
  assert.equal(digest(sharedMutableRoot), expectedDigest);
};
checkSharedMutable(sharedMutableBoundary.expected, sharedMutableOriginalDigest);
try {
  sharedMutableArray[0] = 1;
  const wire = sharedMutableReference();
  const changedDigest = frameDigest(DOMAIN, numericKeyLength, wire);
  assert.notEqual(changedDigest, sharedMutableOriginalDigest);
  const expanded = JSON.parse(wire.toString('utf8'));
  assert.equal(expanded.a[0][0], 1);
  assert.equal(expanded.a[1][0], 1);
  checkSharedMutable(wire, changedDigest);
  sharedMutableArray[0] = 10;
  assert.deepEqual(auditResourceFixture(sharedMutableReference()), {
    nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH, bytes: MAX_CANONICAL_BYTES + 2,
  });
  assert.throws(() => canonicalBytes(sharedMutableRoot), /byte budget/);
  assert.throws(() => digest(sharedMutableRoot), /byte budget/);
  // Compensate both occurrences' additional byte, not just the first.
  sharedMutableTail[0] = sharedMutablePadding.slice(0, -2);
  const compensated = sharedMutableReference();
  checkSharedMutable(compensated, frameDigest(DOMAIN, numericKeyLength, compensated));
} finally {
  sharedMutableArray[0] = 0;
  sharedMutableTail[0] = sharedMutablePadding;
}
checkSharedMutable(sharedMutableBoundary.expected, sharedMutableOriginalDigest);
try {
  sharedMutableArray.push(0);
  sharedMutableTail[0] = sharedMutablePadding.slice(0, -4);
  assert.deepEqual(auditResourceFixture(sharedMutableReference()), {
    nodes: MAX_CANONICAL_NODES + 2, maxDepth: MAX_DEPTH, bytes: MAX_CANONICAL_BYTES,
  });
  assert.throws(() => canonicalBytes(sharedMutableRoot), /node budget/);
  assert.throws(() => digest(sharedMutableRoot), /node budget/);
} finally {
  sharedMutableArray.pop();
  sharedMutableTail[0] = sharedMutablePadding;
}
checkSharedMutable(sharedMutableBoundary.expected, sharedMutableOriginalDigest);

// v299: shared identities must be checked in each depth context.
for (const shallowFirst of [true, false]) {
  const shared = Object.fromEntries(numericKeyEntries);
  const wrapped = buildMixedDepthBoundary(MAX_DEPTH - 2, true, shared);
  const tail = [...prefixTail];
  // Replace v289's shallow scalar by a 17-node map; compensate 16 nodes.
  const adjustedTail = [...tail, 0].slice(16);
  assert.equal(adjustedTail.length, tail.length + 1 - 16);
  const reference = (deep, z) => Buffer.from(
    '{"a":' + JSON.stringify([Array.from(mixedScalarShared), Array.from(mixedScalarShared)]) +
    ',"deep":' + (shallowFirst ? numericKeyWire : deep) +
    ',"keys":' + (shallowFirst ? deep : numericKeyWire) +
    ',"z":' + JSON.stringify(z) + '}', 'utf8');
  const padding = MAX_CANONICAL_BYTES - reference(recoveryDeepWire, ['', ...adjustedTail]).length;
  assert.ok(padding > 0);
  const z = ['x'.repeat(padding), ...adjustedTail];
  const root = { a: [mixedScalarShared, mixedScalarShared],
    deep: shallowFirst ? shared : wrapped, keys: shallowFirst ? wrapped : shared, z };
  const expected = reference(recoveryDeepWire, z);
  const expectedDigest = frameDigest(DOMAIN, numericKeyLength, expected);
  const checkDepthContext = () => {
    assert.equal(root[shallowFirst ? 'deep' : 'keys'], shared);
    assert.deepEqual(auditResourceFixture(expected), {
      nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH, bytes: MAX_CANONICAL_BYTES,
    });
    assert.deepEqual(canonicalBytes(root), expected);
    assert.equal(digest(root), expectedDigest);
  };
  checkDepthContext();
  const deepKey = shallowFirst ? 'keys' : 'deep';
  try {
    assert.equal(z.pop(), 0);
    root[deepKey] = [wrapped];
    const overflow = reference('[' + recoveryDeepWire + ']', z);
    assert.deepEqual(auditResourceFixture(overflow), {
      nodes: MAX_CANONICAL_NODES, maxDepth: MAX_DEPTH + 1, bytes: MAX_CANONICAL_BYTES,
    });
    assert.throws(() => canonicalBytes(root), /nesting depth/);
    assert.throws(() => digest(root), /nesting depth/);
  } finally {
    root[deepKey] = wrapped;
    z.push(0);
  }
  checkDepthContext();
}

// v300: a shared identity may be an active ancestor on only one traversal path.
for (const shallowFirst of [true, false]) {
  const branch = { ref: 0 };
  const shared = { next: branch };
  const root = shallowFirst ? { a: shared, z: branch } : { a: branch, z: shared };
  const expected = Buffer.from(shallowFirst
    ? '{"a":{"next":{"ref":0}},"z":{"ref":0}}'
    : '{"a":{"ref":0},"z":{"next":{"ref":0}}}', 'utf8');
  // v301: frame the actual short payload, not the 1 MiB boundary fixture.
  const expectedLength = Buffer.from('0000000000000026', 'hex');
  assert.equal(expected.length, 38);
  const expectedDigest = frameDigest(DOMAIN, expectedLength, expected);
  assert.notEqual(expectedDigest, frameDigest(DOMAIN, numericKeyLength, expected));
  const checkRestored = () => {
    assert.equal(shared.next, branch);
    assert.equal(branch.ref, 0);
    assert.deepEqual(canonicalBytes(root), expected);
    assert.equal(digest(root), expectedDigest);
  };
  checkRestored();
  try {
    branch.ref = shared;
    assert.throws(() => canonicalBytes(root), /cyclic JSON reference/);
    assert.throws(() => digest(root), /cyclic JSON reference/);
  } finally {
    branch.ref = 0;
  }
  checkRestored();
  try {
    branch.ref = root;
    assert.throws(() => canonicalBytes(root), /cyclic JSON reference/);
    assert.throws(() => digest(root), /cyclic JSON reference/);
  } finally {
    branch.ref = 0;
  }
  checkRestored();
}

// v302: mixed object-array paths must distinguish aliases from active ancestors.
for (const arrayFirst of [true, false]) {
  const leaf = { ref: 0 };
  const shared = [leaf];
  const root = arrayFirst ? { a: shared, z: leaf } : { a: leaf, z: shared };
  const expected = Buffer.from(arrayFirst
    ? '{"a":[{"ref":0}],"z":{"ref":0}}'
    : '{"a":{"ref":0},"z":[{"ref":0}]}', 'utf8');
  const expectedLength = Buffer.from('000000000000001f', 'hex');
  assert.equal(expected.length, 31);
  const expectedDigest = frameDigest(DOMAIN, expectedLength, expected);
  const verifyRestored = () => {
    assert.equal(shared[0], leaf);
    assert.equal(leaf.ref, 0);
    assert.deepEqual(canonicalBytes(root), expected);
    assert.equal(digest(root), expectedDigest);
  };
  verifyRestored();
  for (const ancestor of [shared, root]) {
    try {
      leaf.ref = ancestor;
      assert.throws(() => canonicalBytes(root), /cyclic JSON reference/);
      assert.throws(() => digest(root), /cyclic JSON reference/);
    } finally {
      leaf.ref = 0;
    }
    verifyRestored();
  }
  try {
    shared[0] = shared;
    assert.throws(() => canonicalBytes(root), /cyclic JSON reference/);
    assert.throws(() => digest(root), /cyclic JSON reference/);
  } finally {
    shared[0] = leaf;
  }
  verifyRestored();
}

// v303: alternate valid changed values and cycles on the same identities.
for (const arrayFirst of [true, false]) {
  const leaf = { ref: 0 };
  const shared = [leaf];
  const root = arrayFirst ? { a: shared, z: leaf } : { a: leaf, z: shared };
  const reference = (digit) => Buffer.from(arrayFirst
    ? '{"a":[{"ref":' + digit + '}],"z":{"ref":' + digit + '}}'
    : '{"a":{"ref":' + digit + '},"z":[{"ref":' + digit + '}]}', 'utf8');
  const length = Buffer.from('000000000000001f', 'hex');
  const original = reference(0);
  const originalDigest = frameDigest(DOMAIN, length, original);
  const verify = (digit) => {
    const expected = reference(digit);
    assert.equal(expected.length, 31);
    assert.equal(shared[0], leaf);
    assert.equal(leaf.ref, digit);
    assert.deepEqual(canonicalBytes(root), expected);
    assert.equal(digest(root), frameDigest(DOMAIN, length, expected));
  };
  verify(0);
  for (const digit of [1, 2, 1]) {
    leaf.ref = digit;
    try {
      verify(digit);
      assert.notEqual(frameDigest(DOMAIN, length, reference(digit)), originalDigest);
      leaf.ref = shared;
      assert.throws(() => digest(root), /cyclic JSON reference/);
      assert.throws(() => canonicalBytes(root), /cyclic JSON reference/);
      leaf.ref = digit;
      verify(digit);
      leaf.ref = root;
      assert.throws(() => canonicalBytes(root), /cyclic JSON reference/);
      assert.throws(() => digest(root), /cyclic JSON reference/);
    } finally {
      leaf.ref = 0;
    }
    verify(0);
  }
}

// v304: independent graphs must not share traversal state or cached results.
for (const arrayFirst of [true, false]) {
  const makeGraph = () => {
    const leaf = { ref: 0 };
    const shared = [leaf];
    const root = arrayFirst ? { a: shared, z: leaf } : { a: leaf, z: shared };
    return { leaf, shared, root };
  };
  const graphs = [makeGraph(), makeGraph()];
  assert.notEqual(graphs[0].root, graphs[1].root);
  assert.notEqual(graphs[0].leaf, graphs[1].leaf);
  assert.notEqual(graphs[0].shared, graphs[1].shared);
  const reference = (digit) => Buffer.from(arrayFirst
    ? '{"a":[{"ref":' + digit + '}],"z":{"ref":' + digit + '}}'
    : '{"a":{"ref":' + digit + '},"z":[{"ref":' + digit + '}]}', 'utf8');
  const length = Buffer.from('000000000000001f', 'hex');
  const verify = (graph, digit) => {
    const expected = reference(digit);
    assert.equal(expected.length, 31);
    assert.equal(graph.shared[0], graph.leaf);
    assert.equal(graph.leaf.ref, digit);
    assert.deepEqual(canonicalBytes(graph.root), expected);
    assert.equal(digest(graph.root), frameDigest(DOMAIN, length, expected));
  };
  for (const graph of graphs) verify(graph, 0);
  for (const index of [0, 1]) {
    const bad = graphs[index];
    const good = graphs[1 - index];
    try {
      bad.leaf.ref = bad.shared;
      assert.throws(() => canonicalBytes(bad.root), /cyclic JSON reference/);
      verify(good, 0);
      assert.throws(() => digest(bad.root), /cyclic JSON reference/);
      good.leaf.ref = 1;
      verify(good, 1);
      assert.throws(() => digest(bad.root), /cyclic JSON reference/);
      verify(good, 1);
      assert.throws(() => canonicalBytes(bad.root), /cyclic JSON reference/);
    } finally {
      bad.leaf.ref = 0;
      good.leaf.ref = 0;
    }
    verify(bad, 0);
    verify(good, 0);
  }
}

// v305: distinct roots sharing a mutable leaf must revalidate every occurrence.
for (const reverse of [false, true]) {
  const leaf = { ref: 0 };
  const shared = [leaf];
  const roots = [{ a: leaf }, { a: shared }];
  const verify = (index, digit) => {
    const expected = Buffer.from(index === 0
      ? '{"a":{"ref":' + digit + '}}'
      : '{"a":[{"ref":' + digit + '}]}', 'utf8');
    const length = Buffer.from(index === 0
      ? '000000000000000f' : '0000000000000011', 'hex');
    assert.equal(expected.length, index === 0 ? 15 : 17);
    assert.equal(roots[0].a, leaf);
    assert.equal(roots[1].a, shared);
    assert.equal(shared[0], leaf);
    // v306: compare byte content, not the identity of separately allocated buffers.
    const actual = canonicalBytes(roots[index]);
    assert.notEqual(actual, expected);
    assert.deepEqual(actual, expected);
    const different = Buffer.from(expected);
    different[0] ^= 1;
    assert.notDeepEqual(actual, different);
    assert.equal(digest(roots[index]), frameDigest(DOMAIN, length, expected));
  };
  const order = reverse ? [1, 0] : [0, 1];
  for (const index of order) verify(index, 0);
  try {
    leaf.ref = 1;
    for (const index of order) verify(index, 1);
    for (const ancestor of [roots[0], roots[1], shared]) {
      leaf.ref = ancestor;
      for (const index of order) {
        assert.throws(() => canonicalBytes(roots[index]), /cyclic JSON reference/);
        assert.throws(() => digest(roots[index]), /cyclic JSON reference/);
      }
      leaf.ref = 1;
      for (const index of order) verify(index, 1);
    }
  } finally {
    leaf.ref = 0;
  }
  for (const index of order) verify(index, 0);
}

// v307: a shared leaf must obey each root's independent depth budget.
for (const outermostArray of [true, false]) {
  const leaf = { ref: 0 };
  const shallow = { a: leaf };
  const deep = buildMixedDepthBoundary(MAX_DEPTH - 1, outermostArray, leaf);
  const reference = (wrappers, digit, arrayRoot) => {
    let wire = '{"ref":' + digit + '}';
    for (let i = 0; i < wrappers; i += 1) {
      const isArray = (i % 2 === (wrappers - 1) % 2) === arrayRoot;
      wire = isArray ? '[' + wire + ']' : '{"child":' + wire + '}';
    }
    return Buffer.from(wire, 'utf8');
  };
  const verify = (candidate, expected, depth) => {
    assert.equal(auditResourceFixture(expected).maxDepth, depth);
    const length = Buffer.alloc(8);
    length.writeBigUInt64BE(BigInt(expected.length));
    assert.deepEqual(canonicalBytes(candidate), expected);
    assert.equal(digest(candidate), frameDigest(DOMAIN, length, expected));
  };
  const shallowWire = Buffer.from('{"a":{"ref":0}}', 'utf8');
  const deepWire = reference(MAX_DEPTH - 1, 0, outermostArray);
  verify(shallow, shallowWire, 2);
  verify(deep, deepWire, MAX_DEPTH);
  const overflow = [deep];
  const overflowWire = Buffer.concat([Buffer.from('['), deepWire, Buffer.from(']')]);
  assert.equal(auditResourceFixture(overflowWire).maxDepth, MAX_DEPTH + 1);
  assert.throws(() => canonicalBytes(overflow), /nesting depth/);
  verify(shallow, shallowWire, 2);
  assert.throws(() => digest(overflow), /nesting depth/);
  verify(deep, deepWire, MAX_DEPTH);
  try {
    leaf.ref = [0];
    const changedShallow = Buffer.from('{"a":{"ref":[0]}}', 'utf8');
    const changedDeep = Buffer.from(deepWire.toString('utf8').replace('{"ref":0}', '{"ref":[0]}'), 'utf8');
    assert.equal(auditResourceFixture(changedDeep).maxDepth, MAX_DEPTH + 1);
    verify(shallow, changedShallow, 3);
    assert.throws(() => digest(deep), /nesting depth/);
    assert.throws(() => canonicalBytes(deep), /nesting depth/);
    verify(shallow, changedShallow, 3);
  } finally {
    leaf.ref = 0;
  }
  verify(deep, deepWire, MAX_DEPTH);
  verify(shallow, shallowWire, 2);
}

// v308: shared mutable references must obey independent root node budgets.
const crossRootNodeLeaf = [0];
const crossRootNodeSmall = [crossRootNodeLeaf];
const crossRootNodeTail = Array(MAX_CANONICAL_NODES - 3).fill(0);
const crossRootNodeLarge = [crossRootNodeLeaf, ...crossRootNodeTail];
const crossRootNodeReference = (changed, large) => Buffer.from(
  '[' + (changed ? '[0,0]' : '[0]') +
  (large ? ',0'.repeat(crossRootNodeTail.length) : '') + ']', 'utf8');
const verifyCrossRootNodes = (candidate, expected, nodes) => {
  assert.deepEqual(auditResourceFixture(expected), {
    nodes, maxDepth: 2, bytes: expected.length,
  });
  assert.ok(expected.length < MAX_CANONICAL_BYTES);
  const length = Buffer.alloc(8);
  length.writeBigUInt64BE(BigInt(expected.length));
  assert.deepEqual(canonicalBytes(candidate), expected);
  assert.equal(digest(candidate), frameDigest(DOMAIN, length, expected));
};
for (const reverse of [false, true]) {
  const valid = [
    [crossRootNodeSmall, crossRootNodeReference(false, false), 3],
    [crossRootNodeLarge, crossRootNodeReference(false, true), MAX_CANONICAL_NODES],
  ];
  for (const index of reverse ? [1, 0] : [0, 1]) verifyCrossRootNodes(...valid[index]);
  assert.equal(crossRootNodeSmall[0], crossRootNodeLeaf);
  assert.equal(crossRootNodeLarge[0], crossRootNodeLeaf);
  try {
    crossRootNodeLeaf.push(0);
    const overflow = crossRootNodeReference(true, true);
    assert.deepEqual(auditResourceFixture(overflow), {
      nodes: MAX_CANONICAL_NODES + 1, maxDepth: 2, bytes: overflow.length,
    });
    assert.ok(overflow.length < MAX_CANONICAL_BYTES);
    const checkSmall = () => verifyCrossRootNodes(
      crossRootNodeSmall, crossRootNodeReference(true, false), 4);
    if (!reverse) checkSmall();
    assert.throws(() => canonicalBytes(crossRootNodeLarge), /node budget/);
    checkSmall();
    assert.throws(() => digest(crossRootNodeLarge), /node budget/);
    if (reverse) checkSmall();
  } finally {
    crossRootNodeLeaf.pop();
  }
  for (const index of reverse ? [0, 1] : [1, 0]) verifyCrossRootNodes(...valid[index]);
}

// v309: shared references must obey independent root byte budgets.
const crossRootByteLeaf = ['x'];
const crossRootByteSmall = [crossRootByteLeaf];
const crossRootBytePadding = 'p'.repeat(MAX_CANONICAL_BYTES - 10);
const crossRootByteLarge = [crossRootByteLeaf, crossRootBytePadding];
const crossRootByteReference = (value, large) => Buffer.from(
  '[["' + value + '"]' +
  (large ? ',"' + crossRootBytePadding + '"' : '') + ']', 'utf8');
const verifyCrossRootBytes = (candidate, expected, nodes) => {
  assert.deepEqual(auditResourceFixture(expected), {
    nodes, maxDepth: 2, bytes: expected.length,
  });
  assert.ok(expected.length <= MAX_CANONICAL_BYTES);
  const length = Buffer.alloc(8);
  length.writeBigUInt64BE(BigInt(expected.length));
  assert.deepEqual(canonicalBytes(candidate), expected);
  assert.equal(digest(candidate), frameDigest(DOMAIN, length, expected));
};
for (const reverse of [false, true]) {
  const valid = [
    [crossRootByteSmall, crossRootByteReference('x', false), 3],
    [crossRootByteLarge, crossRootByteReference('x', true), 4],
  ];
  assert.equal(valid[1][1].length, MAX_CANONICAL_BYTES);
  for (const index of reverse ? [1, 0] : [0, 1]) verifyCrossRootBytes(...valid[index]);
  assert.equal(crossRootByteSmall[0], crossRootByteLeaf);
  assert.equal(crossRootByteLarge[0], crossRootByteLeaf);
  try {
    crossRootByteLeaf[0] = 'xx';
    const overflow = crossRootByteReference('xx', true);
    assert.deepEqual(auditResourceFixture(overflow), {
      nodes: 4, maxDepth: 2, bytes: MAX_CANONICAL_BYTES + 1,
    });
    const checkSmall = () => verifyCrossRootBytes(
      crossRootByteSmall, crossRootByteReference('xx', false), 3);
    if (!reverse) checkSmall();
    assert.throws(() => canonicalBytes(crossRootByteLarge), /byte budget/);
    checkSmall();
    assert.throws(() => digest(crossRootByteLarge), /byte budget/);
    if (reverse) checkSmall();
  } finally {
    crossRootByteLeaf[0] = 'x';
  }
  for (const index of reverse ? [0, 1] : [1, 0]) verifyCrossRootBytes(...valid[index]);
}

// v310: isolate each resource overflow when a shared root is at all three limits.
{
  const leaf = ['x'];
  const small = [leaf];
  const wrappers = MAX_DEPTH - 2;
  let deep = leaf;
  for (let i = 0; i < wrappers; i += 1) deep = [deep];
  const tailCount = MAX_CANONICAL_NODES - wrappers - 4;
  const large = [deep, '', ...Array(tailCount).fill(0)];
  const reference = (leafWire, padding, count) => Buffer.from(
    '[' + '['.repeat(wrappers) + leafWire + ']'.repeat(wrappers) +
    ',"' + padding + '"' + ',0'.repeat(count) + ']', 'utf8');
  const padding = 'p'.repeat(MAX_CANONICAL_BYTES - reference('["x"]', '', tailCount).length);
  large[1] = padding;
  const baseline = reference('["x"]', padding, tailCount);
  const verify = (candidate, expected, nodes, depth) => {
    assert.deepEqual(auditResourceFixture(expected), {
      nodes, maxDepth: depth, bytes: expected.length,
    });
    const length = Buffer.alloc(8);
    length.writeBigUInt64BE(BigInt(expected.length));
    assert.deepEqual(canonicalBytes(candidate), expected);
    assert.equal(digest(candidate), frameDigest(DOMAIN, length, expected));
  };
  const verifyLarge = () => {
    assert.equal(baseline.length, MAX_CANONICAL_BYTES);
    verify(large, baseline, MAX_CANONICAL_NODES, MAX_DEPTH);
  };
  const verifySmall = (wire, nodes, depth) =>
    verify(small, Buffer.from('[' + wire + ']', 'utf8'), nodes, depth);
  verifySmall('["x"]', 3, 2);
  verifyLarge();
  for (const kind of ['depth', 'node', 'byte']) {
    let wire, nodes, depth, reason;
    try {
      if (kind === 'depth') {
        leaf[0] = ['x'];
        large.pop();
        wire = '[["x"]]'; nodes = 4; depth = 3; reason = /nesting depth/;
      } else if (kind === 'node') {
        leaf.push(0);
        large[1] = padding.slice(0, -2);
        wire = '["x",0]'; nodes = 4; depth = 2; reason = /node budget/;
      } else {
        leaf[0] = 'xx';
        wire = '["xx"]'; nodes = 3; depth = 2; reason = /byte budget/;
      }
      const invalid = reference(wire, large[1], large.length - 2);
      assert.deepEqual(auditResourceFixture(invalid), {
        nodes: MAX_CANONICAL_NODES + Number(kind === 'node'),
        maxDepth: MAX_DEPTH + Number(kind === 'depth'),
        bytes: MAX_CANONICAL_BYTES + Number(kind === 'byte'),
      });
      verifySmall(wire, nodes, depth);
      assert.throws(() => canonicalBytes(large), reason);
      verifySmall(wire, nodes, depth);
      assert.throws(() => digest(large), reason);
      verifySmall(wire, nodes, depth);
    } finally {
      if (kind === 'depth') large.push(0);
      if (kind === 'node') leaf.pop();
      leaf[0] = 'x';
      large[1] = padding;
    }
    verifyLarge();
    verifySmall('["x"]', 3, 2);
  }
}

// v311: simultaneous resource overflow must remain rejected until every limit is restored.
{
  const leaf = ['x'];
  const small = [leaf];
  const wrappers = MAX_DEPTH - 2;
  let deep = leaf;
  for (let i = 0; i < wrappers; i += 1) deep = [deep];
  const tailCount = MAX_CANONICAL_NODES - wrappers - 4;
  const large = [deep, '', ...Array(tailCount).fill(0)];
  const reference = (wire, padding, count) => Buffer.from(
    '[' + '['.repeat(wrappers) + wire + ']'.repeat(wrappers) +
    ',"' + padding + '"' + ',0'.repeat(count) + ']', 'utf8');
  const padding = 'p'.repeat(MAX_CANONICAL_BYTES - reference('["x"]', '', tailCount).length);
  large[1] = padding;
  const baseline = reference('["x"]', padding, tailCount);
  const verify = (candidate, expected) => {
    const length = Buffer.alloc(8);
    length.writeBigUInt64BE(BigInt(expected.length));
    assert.deepEqual(canonicalBytes(candidate), expected);
    assert.equal(digest(candidate), frameDigest(DOMAIN, length, expected));
  };
  const check = (d, n, b) => {
    // All eight states have independently compensated resource counts.
    leaf[0] = d ? ['x'] : 'x';
    large.length = tailCount + 2;
    large.fill(0, 2);
    if (n && !d) large.push(0);
    if (!n && d) large.pop();
    large[1] = padding.slice(0, padding.length - 2 * n + b);
    if (b && !n) large[1] = padding + 'p';
    const wire = d ? '[["x"]]' : '["x"]';
    const expected = reference(wire, large[1], large.length - 2);
    assert.deepEqual(auditResourceFixture(expected), {
      nodes: MAX_CANONICAL_NODES + n,
      maxDepth: MAX_DEPTH + d,
      bytes: MAX_CANONICAL_BYTES + b,
    });
    const smallWire = Buffer.from('[' + wire + ']', 'utf8');
    verify(small, smallWire);
    if (d || n || b) {
      // Do not impose an error precedence for simultaneous violations.
      const reason = new RegExp([d && 'nesting depth', n && 'node budget',
        b && 'byte budget'].filter(Boolean).join('|'));
      assert.throws(() => canonicalBytes(large), reason);
      verify(small, smallWire);
      assert.throws(() => digest(large), reason);
      verify(small, smallWire);
    } else {
      assert.deepEqual(expected, baseline);
      verify(large, baseline);
    }
  };
  check(0, 0, 0);
  try {
    // v312: exhaust all six permutations and certify coverage of all 12
    // directed single-resource recovery edges in the three-bit state cube.
    const orders = [
      [0, 1, 2], [0, 2, 1], [1, 0, 2],
      [1, 2, 0], [2, 0, 1], [2, 1, 0],
    ];
    const visited = new Set();
    const edges = new Set();
    const paths = new Set();
    for (const order of orders) {
      assert.deepEqual([...order].sort((a, b) => a - b), [0, 1, 2]);
      const state = [1, 1, 1];
      const path = [state.join('')];
      visited.add(path[0]);
      check(...state);
      for (const index of order) {
        const before = state.join('');
        assert.equal(state[index], 1);
        state[index] = 0;
        const after = state.join('');
        edges.add(before + '>' + after);
        visited.add(after);
        path.push(after);
        check(...state);
      }
      assert.equal(state.join(''), '000');
      paths.add(path.join('>'));
    }
    assert.equal(paths.size, 6);
    assert.deepEqual([...visited].sort(), [
      '000', '001', '010', '011', '100', '101', '110', '111',
    ]);
    assert.deepEqual([...edges].sort(), [
      '001>000', '010>000', '011>001', '011>010',
      '100>000', '101>001', '101>100', '110>010',
      '110>100', '111>011', '111>101', '111>110',
    ]);
    // v313: verify every reverse edge, including renewed violations after
    // successful recovery, without replacing the shared root identities.
    const reverseEdges = new Set();
    const reversePaths = new Set();
    for (const order of orders) {
      const state = [0, 0, 0];
      const path = [state.join('')];
      check(...state);
      for (const index of order) {
        const before = state.join('');
        assert.equal(state[index], 0);
        state[index] = 1;
        const after = state.join('');
        reverseEdges.add(before + '>' + after);
        path.push(after);
        check(...state);
      }
      assert.equal(state.join(''), '111');
      reversePaths.add(path.join('>'));
      // Recover through the same intermediate states in reverse order.
      for (const index of [...order].reverse()) {
        state[index] = 0;
        check(...state);
      }
      assert.equal(state.join(''), '000');
    }
    assert.equal(reversePaths.size, 6);
    assert.deepEqual([...reverseEdges].sort(), [...edges].map(edge => {
      const [from, to] = edge.split('>');
      return to + '>' + from;
    }).sort());
    assert.equal(new Set([...edges, ...reverseEdges]).size, 24);
    // v314: replay each state after distinct histories, including direct
    // transitions and repeated verification without any intervening change.
    const replayStates = new Set();
    const histories = new Set();
    // v316: record completed replay checks, never planned coverage.
    const replayWitnesses = [];
    const witnessedReplay = (prior, target) => {
      check(...prior.split('').map(Number));
      check(...target.split('').map(Number));
      check(...target.split('').map(Number));
      replayWitnesses.push(prior + '>' + target);
    };
    const states = ['000', '001', '010', '011', '100', '101', '110', '111'];
    for (const target of states) {
      const opposite = target.split('').map(bit => bit === '0' ? '1' : '0').join('');
      for (const prior of ['000', '111', opposite]) {
        witnessedReplay(prior, target);
        replayStates.add(target);
        histories.add(prior + '>' + target);
      }
    }
    assert.deepEqual([...replayStates].sort(), states);
    assert.equal(histories.size, 22);
    // v315: complete all ordered pairs without duplicating the 22 pairs
    // already verified by v314. Each missing pair has a verified source,
    // a verified destination, and a repeated destination verification.
    const allPairs = new Set(histories);
    const distanceCounts = [0, 0, 0, 0];
    let addedPairs = 0;
    for (const prior of states) {
      for (const target of states) {
        const pair = prior + '>' + target;
        if (!allPairs.has(pair)) {
          witnessedReplay(prior, target);
          allPairs.add(pair);
          addedPairs += 1;
        }
        const distance = [...prior].filter((bit, index) => bit !== target[index]).length;
        distanceCounts[distance] += 1;
      }
    }
    assert.equal(addedPairs, 42);
    assert.equal(allPairs.size, 64);
    assert.deepEqual([...allPairs].sort(), states.flatMap(prior =>
      states.map(target => prior + '>' + target)).sort());
    assert.deepEqual(distanceCounts, [8, 24, 24, 8]);
    // Cross-check execution evidence against an independently enumerated matrix.
    const expectedWitnesses = [];
    for (let source = 0; source < 8; source += 1) {
      for (let target = 0; target < 8; target += 1) {
        expectedWitnesses.push(source.toString(2).padStart(3, '0') + '>' +
          target.toString(2).padStart(3, '0'));
      }
    }
    assert.equal(replayWitnesses.length, 66);
    assert.deepEqual([...new Set(replayWitnesses)].sort(), expectedWitnesses);
    const duplicates = replayWitnesses.filter((pair, index) =>
      replayWitnesses.indexOf(pair) !== index).sort();
    assert.deepEqual(duplicates, ['000>111', '111>000']);
    check(0, 0, 0);
    // This is an unsigned local execution witness, not release authorization.
    const witnessBytes = Buffer.from(replayWitnesses.join('\n'), 'utf8');
    const witnessDigest = createHash('sha256').update(witnessBytes).digest('hex');
    // v317: pin the independently reconstructed ordered UTF-8 witness.
    const expectedWitnessDigest = 'e1298324a01617b410859bf76907ab6907400dec1bc5b330df7a71a9cb0c82b5';
    assert.equal(witnessBytes.length, 527);
    assert.equal(witnessDigest, expectedWitnessDigest);
    const assertWitnessChanged = (records) => {
      const altered = Buffer.from(records.join('\n'), 'utf8');
      assert.notEqual(createHash('sha256').update(altered).digest('hex'), expectedWitnessDigest);
    };
    const swapped = [...replayWitnesses];
    [swapped[0], swapped[1]] = [swapped[1], swapped[0]];
    assertWitnessChanged(swapped);
    assertWitnessChanged(replayWitnesses.slice(1));
    assertWitnessChanged([...replayWitnesses, replayWitnesses[0]]);
    assertWitnessChanged([...replayWitnesses.slice(0, -1), '111>111']);
    assert.notEqual(createHash('sha256').update(witnessBytes).update('\n').digest('hex'),
      expectedWitnessDigest);

    console.log('RESOURCE-REPLAY-WITNESS v316 completed=66 unique=64 sha256=' + witnessDigest);

    // v318: versioned domain separation and explicit uint64 big-endian length binding.
    const replayDomain = Buffer.from('PALACO-RESOURCE-REPLAY-WITNESS-v1\0', 'utf8');
    const replayLength = Buffer.alloc(8);
    replayLength.writeBigUInt64BE(BigInt(witnessBytes.length));
    const replayFrameDigest = (domain, length, payload) =>
      createHash('sha256').update(domain).update(length).update(payload).digest('hex');
    const boundWitnessDigest = replayFrameDigest(replayDomain, replayLength, witnessBytes);
    const expectedBoundWitness = '38f46813799b25aa6b7a400b351957fc0f836039bfee5f44479c7ee274584526';
    assert.equal(replayDomain.length, 34);
    assert.equal(replayLength.toString('hex'), '000000000000020f');
    assert.equal(boundWitnessDigest, expectedBoundWitness);
    assert.notEqual(boundWitnessDigest, witnessDigest);
    const wrongLength = Buffer.alloc(8);
    wrongLength.writeBigUInt64BE(BigInt(witnessBytes.length + 1));
    const littleEndianLength = Buffer.alloc(8);
    littleEndianLength.writeBigUInt64LE(BigInt(witnessBytes.length));
    for (const [domain, length, payload] of [
      [Buffer.from('PALACO-RESOURCE-REPLAY-WITNESS-v2\0'), replayLength, witnessBytes],
      [replayDomain.subarray(0, -1), replayLength, witnessBytes],
      [Buffer.alloc(0), replayLength, witnessBytes],
      [replayDomain, wrongLength, witnessBytes],
      [replayDomain, littleEndianLength, witnessBytes],
      [replayDomain, Buffer.alloc(0), witnessBytes],
      [replayDomain, replayLength, Buffer.from(swapped.join('\n'), 'utf8')],
    ]) {
      assert.notEqual(replayFrameDigest(domain, length, payload), expectedBoundWitness);
    }
    console.log('RESOURCE-REPLAY-WITNESS v318 domain=v1 bytes=527 sha256=' + boundWitnessDigest);

    // v319: strict bounded validation of the serialized replay evidence frame.
    const replayHeaderSize = replayDomain.length + 8;
    const serializedReplay = Buffer.concat([replayDomain, replayLength, witnessBytes]);
    // v329: capture frame-specific intrinsics and avoid dynamic slicing and length reads.
    const frameIsUint8Array = nodeTypes.isUint8Array;
    const frameBufferPrototype = Buffer.prototype;
    const frameLengthGetter = intrinsicGetOwnPropertyDescriptor(
      intrinsicGetPrototypeOf(Uint8Array.prototype), 'length').get;
    // v330: quarantine mutable backing before reading any frame bytes.
    const frameBackingGetter = intrinsicGetOwnPropertyDescriptor(
      intrinsicGetPrototypeOf(Uint8Array.prototype), 'buffer').get;
    const frameIsShared = nodeTypes.isSharedArrayBuffer;
    const frameResizableGetter = intrinsicGetOwnPropertyDescriptor(
      ArrayBuffer.prototype, 'resizable')?.get;
    const validateReplayFrame = (frame) => {
      if (intrinsicIsProxy(frame) || !frameIsUint8Array(frame)) {
        throw new Error('replay frame type');
      }
      let proto = intrinsicGetPrototypeOf(frame);
      let depth = 0;
      while (proto !== null && proto !== frameBufferPrototype) {
        if (intrinsicIsProxy(proto) || ++depth > 64) throw new Error('replay frame type');
        proto = intrinsicGetPrototypeOf(proto);
      }
      if (proto !== frameBufferPrototype) throw new Error('replay frame type');
      const frameBacking = intrinsicReflectApply(frameBackingGetter, frame, []);
      if (frameIsShared(frameBacking)) throw new Error('replay frame shared backing');
      if (frameResizableGetter && intrinsicReflectApply(frameResizableGetter, frameBacking, [])) {
        throw new Error('replay frame resizable backing');
      }
      const length = intrinsicReflectApply(frameLengthGetter, frame, []);
      if (length < replayHeaderSize) throw new Error('replay frame header');
      if (length > replayHeaderSize + 527) throw new Error('replay frame size');
      for (let i = 0; i < 34; i += 1) {
        if (frame[i] !== replayDomain[i]) throw new Error('replay frame domain');
      }
      let declared = 0n;
      for (let i = 34; i < 42; i += 1) {
        declared = (declared << 8n) | intrinsicBigIntConverter(frame[i]);
      }
      if (declared !== 527n || declared !== intrinsicBigIntConverter(length - replayHeaderSize)) {
        throw new Error('replay frame length');
      }
      const hash = createHash('sha256');
      intrinsicReflectApply(intrinsicHashUpdate, hash, [frame]);
      const actual = intrinsicReflectApply(intrinsicHashDigest, hash, ['hex']);
      if (actual !== expectedBoundWitness) throw new Error('replay frame digest');
      return actual;
    };
    assert.equal(serializedReplay.length, 569);
    assert.equal(validateReplayFrame(serializedReplay), expectedBoundWitness);
    assert.equal(validateReplayFrame(Buffer.from(serializedReplay)), expectedBoundWitness);
    for (let cut = 0; cut < serializedReplay.length; cut += 1) {
      assert.throws(() => validateReplayFrame(serializedReplay.subarray(0, cut)),
        /replay frame (header|length)/);
    }
    const changedFrame = (offset, mask) => {
      const altered = Buffer.from(serializedReplay);
      altered[offset] ^= mask;
      return altered;
    };
    // v320: exhaust every single-bit mutation and verify recovery after each rejection.
    const mutationCoverage = new Set();
    const regionCounts = [0, 0, 0];
    const originalReplaySnapshot = Buffer.from(serializedReplay);
    const mutableReplay = Buffer.from(serializedReplay);
    for (let offset = 0; offset < serializedReplay.length; offset += 1) {
      const region = offset < replayDomain.length ? 0 : offset < replayHeaderSize ? 1 : 2;
      const reason = [/replay frame domain/, /replay frame length/, /replay frame digest/][region];
      for (let bit = 0; bit < 8; bit += 1) {
        const mask = 1 << bit;
        const key = offset * 8 + bit;
        assert.equal(mutationCoverage.has(key), false);
        mutableReplay[offset] ^= mask;
        try {
          assert.deepEqual(mutableReplay, changedFrame(offset, mask));
          assert.throws(() => validateReplayFrame(mutableReplay), reason);
        } finally {
          mutableReplay[offset] ^= mask;
        }
        assert.deepEqual(mutableReplay, originalReplaySnapshot);
        assert.equal(validateReplayFrame(mutableReplay), expectedBoundWitness);
        mutationCoverage.add(key);
        regionCounts[region] += 1;
      }
    }
    assert.equal(mutationCoverage.size, 4552);
    assert.deepEqual([...mutationCoverage], Array.from({ length: 4552 }, (_, index) => index));
    assert.deepEqual(regionCounts, [272, 64, 4216]);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-MUTATION v320 rejected=4552 recovered=4552 domain=272 length=64 payload=4216');

    // v321: distinguish aliases of the same memory from independent byte copies.
    const aliasOffsets = [0, replayDomain.length - 1, replayDomain.length,
      replayHeaderSize - 1, replayHeaderSize, serializedReplay.length - 1];
    let aliasRejected = 0;
    let aliasAccepted = 0;
    const acceptAlias = (frame) => {
      assert.equal(validateReplayFrame(frame), expectedBoundWitness);
      aliasAccepted += 1;
    };
    for (const prefix of [1, 7, 64]) {
      const storage = Buffer.alloc(prefix + serializedReplay.length + 13, 0xa5);
      serializedReplay.copy(storage, prefix);
      const view = storage.subarray(prefix, prefix + serializedReplay.length);
      const alias = Buffer.from(storage.buffer, storage.byteOffset + prefix, view.length);
      const overlapping = storage.subarray(prefix + 1, prefix + view.length);
      const independent = Buffer.from(view);
      const storageSnapshot = Buffer.from(storage);
      assert.notEqual(view, alias);
      assert.equal(view.buffer, alias.buffer);
      assert.equal(view.byteOffset, alias.byteOffset);
      assert.deepEqual(view, independent);
      acceptAlias(view);
      acceptAlias(alias);
      acceptAlias(independent);
      for (const offset of aliasOffsets) {
        const reason = offset < replayDomain.length ? /replay frame domain/ :
          offset < replayHeaderSize ? /replay frame length/ : /replay frame digest/;
        // Alternate the mutation source, using the overlapping view where possible.
        const writer = offset === 0 ? alias : overlapping;
        const index = offset === 0 ? 0 : offset - 1;
        writer[index] ^= 0x80;
        try {
          assert.deepEqual(view, changedFrame(offset, 0x80));
          assert.deepEqual(alias, view);
          assert.deepEqual(independent, originalReplaySnapshot);
          for (const candidate of [view, alias]) {
            assert.throws(() => validateReplayFrame(candidate), reason);
            aliasRejected += 1;
          }
          acceptAlias(independent);
        } finally {
          writer[index] ^= 0x80;
        }
        assert.deepEqual(storage, storageSnapshot);
        acceptAlias(view);
        acceptAlias(alias);
      }
      // Bytes outside the logical frame must not participate in verification.
      storage[0] ^= 1;
      storage[storage.length - 1] ^= 1;
      try {
        assert.deepEqual(view, originalReplaySnapshot);
        acceptAlias(view);
        acceptAlias(alias);
        acceptAlias(independent);
        assert.throws(() => validateReplayFrame(storage), /replay frame size/);
        aliasRejected += 1;
      } finally {
        storage[0] ^= 1;
        storage[storage.length - 1] ^= 1;
      }
      assert.deepEqual(storage, storageSnapshot);
      // Mutating an independent copy cannot contaminate the aliased storage.
      independent[replayHeaderSize] ^= 1;
      try {
        assert.throws(() => validateReplayFrame(independent), /replay frame digest/);
        aliasRejected += 1;
        acceptAlias(view);
        acceptAlias(alias);
      } finally {
        independent[replayHeaderSize] ^= 1;
      }
      acceptAlias(independent);
      assert.deepEqual(storage, storageSnapshot);
    }
    assert.equal(aliasRejected, 42);
    assert.equal(aliasAccepted, 81);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-ALIAS v321 rejected=42 accepted=81 offsets=3');

    // v322: test-only defensive snapshot boundary; shared backing is quarantined.
    // v328: capture snapshot-specific callable and prototype identities.
    const snapshotIsUint8Array = nodeTypes.isUint8Array;
    const snapshotBufferPrototype = Buffer.prototype;
    const snapshotFreeze = Object.freeze;

    const backingGetter = Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(Uint8Array.prototype), 'buffer').get;
    const sharedByteLengthGetter = Object.getOwnPropertyDescriptor(
      SharedArrayBuffer.prototype, 'byteLength').get;
    const isSharedBacking = (backing) => {
      try {
        intrinsicReflectApply(sharedByteLengthGetter, backing, []);
        return true;
      } catch (error) {
        if (!(error instanceof TypeError)) throw error;
        return false;
      }
    };
    const snapshotLengthGetter = Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(Uint8Array.prototype), 'length').get;
    const snapshotResizableGetter = Object.getOwnPropertyDescriptor(
      ArrayBuffer.prototype, 'resizable')?.get;
    const captureReplaySnapshot = (source) => {
      if (intrinsicIsProxy(source)) throw new Error('replay snapshot proxy');
      if (!snapshotIsUint8Array(source)) throw new Error('replay snapshot type');
      // v327: inspect each prototype before following it; never enter a proxy trap.
      let prototype = intrinsicGetPrototypeOf(source);
      let prototypeDepth = 0;
      while (prototype !== null) {
        if (intrinsicIsProxy(prototype)) throw new Error('replay snapshot prototype proxy');
        if (prototype === snapshotBufferPrototype) break;
        if (++prototypeDepth > 64) throw new Error('replay snapshot prototype depth');
        prototype = intrinsicGetPrototypeOf(prototype);
      }
      if (prototype !== snapshotBufferPrototype) throw new Error('replay snapshot type');
      const backing = intrinsicReflectApply(backingGetter, source, []);
      if (isSharedBacking(backing)) throw new Error('replay snapshot shared backing');
      if (snapshotResizableGetter && intrinsicReflectApply(snapshotResizableGetter, backing, [])) {
        throw new Error('replay snapshot resizable backing');
      }
      // v323: inspect the actual typed-array extent, not an overridable property.
      if (intrinsicReflectApply(snapshotLengthGetter, source, []) !== 569) {
        throw new Error('replay snapshot size');
      }
      const snapshot = intrinsicBufferAlloc(569);
      for (let i = 0; i < snapshot.length; i += 1) snapshot[i] = source[i];
      validateReplayFrame(snapshot);
      // Do not expose mutable proof bytes to consumers.
      return snapshotFreeze({ digest: expectedBoundWitness, bytes: 569 });
    };
    const source = Buffer.from(serializedReplay);
    const snapshotReceipt = captureReplaySnapshot(source);
    assert.deepEqual(snapshotReceipt, { digest: expectedBoundWitness, bytes: 569 });
    assert.equal(Object.isFrozen(snapshotReceipt), true);
    for (const offset of aliasOffsets) {
      source[offset] ^= 1;
      try {
        assert.throws(() => captureReplaySnapshot(source), /replay frame (domain|length|digest)/);
        assert.deepEqual(snapshotReceipt, { digest: expectedBoundWitness, bytes: 569 });
        assert.equal(validateReplayFrame(serializedReplay), expectedBoundWitness);
      } finally {
        source[offset] ^= 1;
      }
      assert.deepEqual(captureReplaySnapshot(source), snapshotReceipt);
    }
    for (const prefix of [0, 7, 64]) {
      const shared = new SharedArrayBuffer(prefix + 569 + 13);
      const sharedView = Buffer.from(shared, prefix, 569);
      serializedReplay.copy(sharedView);
      assert.deepEqual(sharedView, serializedReplay);
      assert.throws(() => captureReplaySnapshot(sharedView), /shared backing/);
      const sharedAlias = sharedView.subarray(0);
      assert.throws(() => captureReplaySnapshot(sharedAlias), /shared backing/);
      // Shadowing the ordinary buffer property must not evade the brand check.
      Object.defineProperty(sharedAlias, 'buffer', { value: new ArrayBuffer(569) });
      assert.throws(() => captureReplaySnapshot(sharedAlias), /shared backing/);
      Atomics.xor(sharedView, replayHeaderSize, 1);
      try {
        assert.throws(() => captureReplaySnapshot(sharedView), /shared backing/);
        assert.deepEqual(snapshotReceipt, { digest: expectedBoundWitness, bytes: 569 });
      } finally {
        Atomics.xor(sharedView, replayHeaderSize, 1);
      }
      assert.throws(() => captureReplaySnapshot(sharedView), /shared backing/);
      assert.deepEqual(captureReplaySnapshot(Buffer.from(serializedReplay)), snapshotReceipt);
    }
    for (const invalid of [source.subarray(1), Buffer.alloc(570)]) {
      assert.throws(() => captureReplaySnapshot(invalid), /snapshot size/);
    }
    for (const invalid of [null, new Uint8Array(569)]) {
      assert.throws(() => captureReplaySnapshot(invalid), /snapshot type/);
    }
    assert.deepEqual(source, serializedReplay);
    console.log('RESOURCE-REPLAY-SNAPSHOT v322 shared=15 rejected=25 accepted=10');

    // v323: ordinary property shadowing cannot alter the intrinsic snapshot boundary.
    let shadowGetterCalls = 0;
    const shadowProperties = (candidate) => {
      for (const key of ['length', 'byteLength', 'byteOffset', 'buffer', 'constructor',
        'slice', 'subarray', 'copy', 'valueOf']) {
        Object.defineProperty(candidate, key, {
          configurable: true,
          get() {
            shadowGetterCalls += 1;
            throw new Error('unexpected snapshot property access: ' + key);
          },
        });
      }
      return candidate;
    };
    for (const prefix of [0, 7, 64]) {
      const storage = Buffer.alloc(prefix + 569 + 13, 0xa5);
      serializedReplay.copy(storage, prefix);
      const exact = shadowProperties(storage.subarray(prefix, prefix + 569));
      assert.deepEqual(captureReplaySnapshot(exact), snapshotReceipt);
      const oversized = storage.subarray(prefix, prefix + 570);
      Object.defineProperty(oversized, 'length', { value: 569 });
      assert.throws(() => captureReplaySnapshot(oversized), /snapshot size/);
      const short = storage.subarray(prefix, prefix + 568);
      Object.defineProperty(short, 'length', { value: 569 });
      assert.throws(() => captureReplaySnapshot(short), /snapshot size/);
      const poisonedLong = shadowProperties(storage.subarray(prefix, prefix + 570));
      assert.throws(() => captureReplaySnapshot(poisonedLong), /snapshot size/);
      const poisonedShort = shadowProperties(storage.subarray(prefix, prefix + 568));
      assert.throws(() => captureReplaySnapshot(poisonedShort), /snapshot size/);
      storage[prefix + replayHeaderSize] ^= 1;
      try {
        assert.throws(() => captureReplaySnapshot(exact), /replay frame digest/);
      } finally {
        storage[prefix + replayHeaderSize] ^= 1;
      }
      assert.deepEqual(captureReplaySnapshot(exact), snapshotReceipt);
      const shared = shadowProperties(Buffer.from(new SharedArrayBuffer(569)));
      assert.throws(() => captureReplaySnapshot(shared), /shared backing/);
    }
    assert.equal(shadowGetterCalls, 0);
    console.log('RESOURCE-REPLAY-SHADOW v323 accepted=6 rejected=18 getterCalls=0');

    // v324: detached backing must never reuse a previously valid receipt.
    for (const prefix of [0, 7, 64]) {
      const backing = new ArrayBuffer(prefix + 569 + 13);
      const view = Buffer.from(backing, prefix, 569);
      serializedReplay.copy(view);
      assert.deepEqual(captureReplaySnapshot(view), snapshotReceipt);
      const transferred = structuredClone(backing, { transfer: [backing] });
      assert.equal(Reflect.apply(snapshotLengthGetter, view, []), 0);
      assert.throws(() => captureReplaySnapshot(view), /snapshot size/);
      assert.throws(() => captureReplaySnapshot(shadowProperties(view)), /snapshot size/);
      assert.deepEqual(captureReplaySnapshot(Buffer.from(transferred, prefix, 569)), snapshotReceipt);
    }
    let resizableRejected = 0;
    if (snapshotResizableGetter) {
      for (const prefix of [0, 7, 64]) {
        const backing = new ArrayBuffer(prefix + 569, { maxByteLength: prefix + 600 });
        assert.equal(Reflect.apply(snapshotResizableGetter, backing, []), true);
        const view = Buffer.from(backing, prefix, 569);
        serializedReplay.copy(view);
        assert.throws(() => captureReplaySnapshot(view), /resizable backing/);
        resizableRejected += 1;
        Object.defineProperty(backing, 'resizable', { value: false });
        assert.throws(() => captureReplaySnapshot(shadowProperties(view)), /resizable backing/);
        resizableRejected += 1;
        ArrayBuffer.prototype.resize.call(backing, prefix + 568);
        assert.throws(() => captureReplaySnapshot(view), /resizable backing/);
        resizableRejected += 1;
        ArrayBuffer.prototype.resize.call(backing, prefix + 569);
        serializedReplay.copy(Buffer.from(backing, prefix, 569));
        assert.throws(() => captureReplaySnapshot(view), /resizable backing/);
        resizableRejected += 1;
        assert.deepEqual(captureReplaySnapshot(Buffer.from(serializedReplay)), snapshotReceipt);
      }
      assert.equal(resizableRejected, 12);
    }
    assert.equal(shadowGetterCalls, 0);
    console.log('RESOURCE-REPLAY-MEMORY v324 detachedRejected=6 resizableRejected=' +
      resizableRejected + ' resizableSupported=' + Boolean(snapshotResizableGetter));

    // v325: cross-realm backing brands must not depend on instanceof.
    const foreignRealm = createReplayContext(Object.create(null));
    const foreignFixed = runReplayInContext(
      'new ArrayBuffer(646)', foreignRealm);
    const foreignShared = runReplayInContext(
      'new SharedArrayBuffer(646)', foreignRealm);
    assert.equal(foreignFixed instanceof ArrayBuffer, false);
    assert.equal(foreignShared instanceof SharedArrayBuffer, false);
    assert.equal(isSharedBacking(foreignFixed), false);
    assert.equal(isSharedBacking(foreignShared), true);
    let crossRealmAccepted = 0;
    let crossRealmRejected = 0;
    const acceptForeign = (candidate) => {
      assert.deepEqual(captureReplaySnapshot(candidate), snapshotReceipt);
      crossRealmAccepted += 1;
    };
    const rejectForeign = (candidate, reason) => {
      assert.throws(() => captureReplaySnapshot(candidate), reason);
      crossRealmRejected += 1;
    };
    for (const prefix of [0, 7, 64]) {
      const fixed = Buffer.from(foreignFixed, prefix, 569);
      const shared = Buffer.from(foreignShared, prefix, 569);
      serializedReplay.copy(fixed);
      serializedReplay.copy(shared);
      acceptForeign(fixed);
      acceptForeign(shadowProperties(fixed.subarray(0)));
      rejectForeign(shared, /shared backing/);
      rejectForeign(shadowProperties(shared.subarray(0)), /shared backing/);
      const rawForeign = runReplayInContext('new Uint8Array(569)', foreignRealm);
      rejectForeign(rawForeign, /snapshot type/);
      fixed[replayHeaderSize] ^= 1;
      try {
        rejectForeign(fixed, /replay frame digest/);
        acceptForeign(Buffer.from(serializedReplay));
      } finally {
        fixed[replayHeaderSize] ^= 1;
      }
      acceptForeign(fixed);
    }
    const foreignDetached = Buffer.from(foreignFixed, 0, 569);
    serializedReplay.copy(foreignDetached);
    acceptForeign(foreignDetached);
    const movedForeign = structuredClone(foreignFixed, { transfer: [foreignFixed] });
    rejectForeign(foreignDetached, /snapshot size/);
    acceptForeign(Buffer.from(movedForeign, 0, 569));
    let foreignResizableRejected = 0;
    if (snapshotResizableGetter) {
      const foreignResizable = runReplayInContext(
        'new ArrayBuffer(646, { maxByteLength: 700 })', foreignRealm);
      assert.equal(Reflect.apply(snapshotResizableGetter, foreignResizable, []), true);
      for (const prefix of [0, 7, 64]) {
        const view = Buffer.from(foreignResizable, prefix, 569);
        serializedReplay.copy(view);
        rejectForeign(view, /resizable backing/);
        rejectForeign(shadowProperties(view.subarray(0)), /resizable backing/);
        foreignResizableRejected += 2;
      }
      assert.equal(foreignResizableRejected, 6);
    }
    assert.equal(crossRealmAccepted, 14);
    assert.equal(crossRealmRejected, 13 + foreignResizableRejected);
    assert.equal(shadowGetterCalls, 0);
    console.log('RESOURCE-REPLAY-REALM v325 accepted=' + crossRealmAccepted +
      ' rejected=' + crossRealmRejected + ' resizable=' + foreignResizableRejected);

    // v326: reject proxies before prototype inspection and require genuine Uint8Array slots.
    let snapshotTrapCalls = 0;
    const trap = () => {
      snapshotTrapCalls += 1;
      throw new Error('unexpected replay proxy trap');
    };
    const handler = { get: trap, getPrototypeOf: trap, ownKeys: trap,
      getOwnPropertyDescriptor: trap, has: trap, set: trap };
    const ordinary = Buffer.from(serializedReplay);
    const sharedProxyTarget = Buffer.from(new SharedArrayBuffer(569));
    let identityRejected = 0;
    let identityAccepted = 0;
    const rejectIdentity = (candidate, reason) => {
      assert.throws(() => captureReplaySnapshot(candidate), reason);
      identityRejected += 1;
    };
    const acceptIdentity = (candidate) => {
      assert.deepEqual(captureReplaySnapshot(candidate), snapshotReceipt);
      identityAccepted += 1;
    };
    for (const target of [ordinary, sharedProxyTarget, Object.create(Buffer.prototype)]) {
      rejectIdentity(new Proxy(target, handler), /snapshot proxy/);
      rejectIdentity(new Proxy(new Proxy(target, handler), handler), /snapshot proxy/);
      const revoked = Proxy.revocable(target, handler);
      revoked.revoke();
      rejectIdentity(revoked.proxy, /snapshot proxy/);
      acceptIdentity(ordinary);
    }
    const foreignProxy = runReplayInContext('new Proxy(new Uint8Array(569), {})', foreignRealm);
    rejectIdentity(foreignProxy, /snapshot proxy/);
    const fake = Object.create(Buffer.prototype);
    for (const key of ['buffer', 'length', 'byteLength', 'byteOffset']) {
      Object.defineProperty(fake, key, { get: trap });
    }
    rejectIdentity(fake, /snapshot type/);
    const wrongTypedArray = new Uint16Array(569);
    Object.setPrototypeOf(wrongTypedArray, Buffer.prototype);
    rejectIdentity(wrongTypedArray, /snapshot type/);
    const fakeDataView = new DataView(new ArrayBuffer(569));
    Object.setPrototypeOf(fakeDataView, Buffer.prototype);
    rejectIdentity(fakeDataView, /snapshot type/);
    rejectIdentity(new Uint8Array(serializedReplay), /snapshot type/);
    // A genuine Uint8Array with Buffer.prototype has real byte slots; it is
    // structurally equivalent, not a proof of allocation provenance.
    const rebranded = new Uint8Array(serializedReplay);
    Object.setPrototypeOf(rebranded, Buffer.prototype);
    acceptIdentity(rebranded);
    rebranded[replayHeaderSize] ^= 1;
    rejectIdentity(rebranded, /replay frame digest/);
    rebranded[replayHeaderSize] ^= 1;
    acceptIdentity(rebranded);
    acceptIdentity(ordinary);
    assert.equal(snapshotTrapCalls, 0);
    assert.equal(identityRejected, 15);
    assert.equal(identityAccepted, 6);
    console.log('RESOURCE-REPLAY-IDENTITY v326 rejected=15 accepted=6 traps=0');

    // v327: indirect proxies, bounded prototype traversal, and recovery.
    let chainRejected = 0;
    let chainAccepted = 0;
    const rejectChain = (candidate, reason) => {
      assert.throws(() => captureReplaySnapshot(candidate), reason);
      chainRejected += 1;
    };
    const acceptChain = (candidate) => {
      assert.deepEqual(captureReplaySnapshot(candidate), snapshotReceipt);
      chainAccepted += 1;
    };
    for (const levels of [0, 1, 7]) {
      const candidate = Buffer.from(serializedReplay);
      const proxied = new Proxy(Buffer.prototype, handler);
      let chain = proxied;
      for (let i = 0; i < levels; i += 1) chain = Object.create(chain);
      Object.setPrototypeOf(candidate, chain);
      rejectChain(candidate, /snapshot prototype proxy/);
      const revoked = Proxy.revocable(Buffer.prototype, handler);
      let revokedChain = revoked.proxy;
      for (let i = 0; i < levels; i += 1) revokedChain = Object.create(revokedChain);
      Object.setPrototypeOf(candidate, revokedChain);
      revoked.revoke();
      rejectChain(candidate, /snapshot prototype proxy/);
      Object.setPrototypeOf(candidate, Buffer.prototype);
      acceptChain(candidate);
    }
    const bounded = Buffer.from(serializedReplay);
    let boundedChain = Buffer.prototype;
    for (let i = 0; i < 64; i += 1) boundedChain = Object.create(boundedChain);
    Object.setPrototypeOf(bounded, boundedChain);
    acceptChain(bounded);
    Object.setPrototypeOf(bounded, Object.create(boundedChain));
    rejectChain(bounded, /snapshot prototype depth/);
    Object.setPrototypeOf(bounded, null);
    rejectChain(bounded, /snapshot type/);
    Object.setPrototypeOf(bounded, Buffer.prototype);
    acceptChain(bounded);
    assert.equal(snapshotTrapCalls, 0);
    assert.equal(chainRejected, 8);
    assert.equal(chainAccepted, 5);
    console.log('RESOURCE-REPLAY-PROTOTYPE v327 rejected=8 accepted=5 traps=0');

    // v328: replace one public callable at a time; restore before assertions.
    let invocationPoisonCalls = 0;
    const invocationPoison = () => {
      invocationPoisonCalls += 1;
      throw new Error('unexpected snapshot dynamic invocation');
    };
    let invocationAccepted = 0;
    let invocationRejected = 0;
    const invocationCandidate = Buffer.from(serializedReplay);
    const invocationInvalid = changedFrame(replayHeaderSize, 1);
    for (const [owner, key] of [
      [Reflect, 'apply'], [nodeTypes, 'isUint8Array'], [Object, 'freeze'],
      [Object, 'getPrototypeOf'],
    ]) {
      const descriptor = intrinsicGetOwnPropertyDescriptor(owner, key);
      let received;
      let rejection;
      try {
        intrinsicDefineProperty(owner, key, { ...descriptor, value: invocationPoison });
        received = captureReplaySnapshot(invocationCandidate);
        try {
          captureReplaySnapshot(invocationInvalid);
        } catch (error) {
          rejection = error;
        }
      } finally {
        intrinsicDefineProperty(owner, key, descriptor);
      }
      assert.deepEqual(received, snapshotReceipt);
      assert.equal(Object.isFrozen(received), true);
      assert.equal(rejection?.message, 'replay frame digest');
      invocationAccepted += 1;
      invocationRejected += 1;
      assert.deepEqual(captureReplaySnapshot(invocationCandidate), snapshotReceipt);
      invocationAccepted += 1;
    }
    assert.equal(invocationPoisonCalls, 0);
    assert.equal(invocationAccepted, 8);
    assert.equal(invocationRejected, 4);
    console.log('RESOURCE-REPLAY-INTRINSICS v328 accepted=8 rejected=4 dynamicCalls=0');

    // v329: test direct and transitive frame validation with replaced public methods.
    let framePoisonCalls = 0;
    const framePoison = () => {
      framePoisonCalls += 1;
      throw new Error('unexpected frame dynamic invocation');
    };
    const hashPrototype = intrinsicGetPrototypeOf(createHash('sha256'));
    const frameGood = Buffer.from(serializedReplay);
    const frameBad = [changedFrame(0, 1), changedFrame(34, 1), changedFrame(42, 1)];
    const frameReasons = ['replay frame domain', 'replay frame length', 'replay frame digest'];
    let transitiveAccepted = 0;
    let transitiveRejected = 0;
    const frameMethodTargets = [
      [Buffer, 'isBuffer'], [Buffer.prototype, 'subarray'],
      [Buffer.prototype, 'equals'], [Buffer.prototype, 'readBigUInt64BE'],
      [hashPrototype, 'update'], [hashPrototype, 'digest'],
    ];
    // Exercise both the direct validator and the defensive snapshot path.
    for (const [owner, key] of frameMethodTargets) {
      const descriptor = intrinsicGetOwnPropertyDescriptor(owner, key);
      const outcomes = [];
      const failures = [];
      try {
        intrinsicDefineProperty(owner, key, {
          configurable: true, writable: true, enumerable: descriptor?.enumerable ?? false,
          value: framePoison,
        });
        for (const verifyFrame of [validateReplayFrame, captureReplaySnapshot]) {
          outcomes.push(verifyFrame(frameGood));
          for (const invalid of frameBad) {
            let rejection;
            try { verifyFrame(invalid); } catch (error) { rejection = error; }
            failures.push(rejection?.message);
          }
        }
      } finally {
        if (descriptor) intrinsicDefineProperty(owner, key, descriptor);
        else delete owner[key];
      }
      assert.equal(outcomes[0], expectedBoundWitness);
      assert.deepEqual(outcomes[1], snapshotReceipt);
      assert.deepEqual(failures, [...frameReasons, ...frameReasons]);
      transitiveAccepted += 2;
      transitiveRejected += 6;
      assert.deepEqual(captureReplaySnapshot(frameGood), snapshotReceipt);
      transitiveAccepted += 1;
    }
    assert.equal(framePoisonCalls, 0);
    assert.equal(transitiveAccepted, 18);
    assert.equal(transitiveRejected, 36);
    console.log('RESOURCE-REPLAY-TRANSITIVE v329 accepted=18 rejected=36 dynamicCalls=0');

    // v330: combined callable replacement plus direct and transitive memory quarantine.
    const combinedTargets = [
      ...frameMethodTargets, [Reflect, 'apply'], [nodeTypes, 'isUint8Array'],
      [Object, 'freeze'], [Object, 'getPrototypeOf'],
      [nodeTypes, 'isSharedArrayBuffer'],
    ];
    const savedCombined = combinedTargets.map(([owner, key]) =>
      [owner, key, intrinsicGetOwnPropertyDescriptor(owner, key)]);
    const combinedMemory = [];
    for (const prefix of [0, 7, 64]) {
      const shared = Buffer.from(new SharedArrayBuffer(prefix + 569), prefix, 569);
      serializedReplay.copy(shared);
      combinedMemory.push([shared, 'shared backing']);
      if (frameResizableGetter) {
        const resizable = Buffer.from(new ArrayBuffer(prefix + 569,
          { maxByteLength: prefix + 600 }), prefix, 569);
        serializedReplay.copy(resizable);
        combinedMemory.push([resizable, 'resizable backing']);
      }
    }
    const combinedResults = [];
    const combinedFailures = [];
    const combinedExpected = [];
    let combinedPoisonCalls = 0;
    const combinedPoison = () => {
      combinedPoisonCalls += 1;
      throw new Error('unexpected combined runtime invocation');
    };
    // Prepare all expected messages outside the mutated runtime.
    for (const snapshotPath of [false, true]) {
      combinedExpected.push(...frameReasons);
      for (const [, reason] of combinedMemory) {
        combinedExpected.push('replay ' + (snapshotPath ? 'snapshot ' : 'frame ') + reason);
      }
    }
    let installedCombined = 0;
    try {
      for (const [owner, key, descriptor] of savedCombined) {
        intrinsicDefineProperty(owner, key, {
          configurable: true, writable: true, enumerable: descriptor?.enumerable ?? false,
          value: combinedPoison,
        });
        installedCombined += 1;
      }
      for (const verifyFrame of [validateReplayFrame, captureReplaySnapshot]) {
        combinedResults.push(verifyFrame(frameGood));
        for (const invalid of [...frameBad, ...combinedMemory.map(entry => entry[0])]) {
          let rejection;
          try { verifyFrame(invalid); } catch (error) { rejection = error; }
          combinedFailures.push(rejection?.message);
        }
      }
    } finally {
      for (let i = installedCombined - 1; i >= 0; i -= 1) {
        const [owner, key, descriptor] = savedCombined[i];
        if (descriptor) intrinsicDefineProperty(owner, key, descriptor);
        else delete owner[key];
      }
    }
    assert.equal(combinedResults[0], expectedBoundWitness);
    assert.deepEqual(combinedResults[1], snapshotReceipt);
    assert.deepEqual(combinedFailures, combinedExpected);
    assert.equal(combinedPoisonCalls, 0);
    for (const [owner, key, descriptor] of savedCombined) {
      assert.deepEqual(intrinsicGetOwnPropertyDescriptor(owner, key), descriptor);
    }
    for (const [candidate, reason] of combinedMemory) {
      assert.throws(() => validateReplayFrame(candidate),
        new RegExp('replay frame ' + reason));
      assert.throws(() => captureReplaySnapshot(candidate),
        new RegExp('replay snapshot ' + reason));
    }
    assert.equal(validateReplayFrame(frameGood), expectedBoundWitness);
    assert.deepEqual(captureReplaySnapshot(frameGood), snapshotReceipt);
    console.log('RESOURCE-REPLAY-COMBINED v330 functions=' + savedCombined.length +
      ' accepted=4 rejected=' + (combinedFailures.length + 2 * combinedMemory.length) +
      ' memoryFixtures=' + combinedMemory.length + ' dynamicCalls=0');

    // v331: deterministic interruption at every installation boundary.
    // Test both installation orders and check exact descriptor restoration.
    const interruption = new Error('injected replay runtime interruption');
    let restorationCases = 0;
    let restorationDescriptorChecks = 0;
    let restorationAccepted = 0;
    let restorationRejected = 0;
    const restorationOrders = [savedCombined, [...savedCombined].reverse()];
    for (const order of restorationOrders) {
      for (let stop = 0; stop <= order.length; stop += 1) {
        let installed = 0;
        let caught;
        try {
          try {
            for (const [owner, key, descriptor] of order) {
              if (installed === stop) throw interruption;
              intrinsicDefineProperty(owner, key, {
                configurable: true, writable: true,
                enumerable: descriptor?.enumerable ?? false,
                value: combinedPoison,
              });
              installed += 1;
            }
            throw interruption;
          } finally {
            for (let i = installed - 1; i >= 0; i -= 1) {
              const [owner, key, descriptor] = order[i];
              if (descriptor) intrinsicDefineProperty(owner, key, descriptor);
              else delete owner[key];
            }
          }
        } catch (error) {
          caught = error;
        }
        assert.equal(caught, interruption);
        assert.equal(installed, stop);
        for (const [owner, key, descriptor] of savedCombined) {
          assert.deepEqual(intrinsicGetOwnPropertyDescriptor(owner, key), descriptor);
          restorationDescriptorChecks += 1;
        }
        assert.equal(validateReplayFrame(frameGood), expectedBoundWitness);
        assert.deepEqual(captureReplaySnapshot(frameGood), snapshotReceipt);
        restorationAccepted += 2;
        for (const verifyFrame of [validateReplayFrame, captureReplaySnapshot]) {
          for (let i = 0; i < frameBad.length; i += 1) {
            assert.throws(() => verifyFrame(frameBad[i]), {
              message: frameReasons[i],
            });
            restorationRejected += 1;
          }
        }
        restorationCases += 1;
      }
    }
    assert.equal(restorationCases, 24);
    assert.equal(restorationDescriptorChecks, 264);
    assert.equal(restorationAccepted, 48);
    assert.equal(restorationRejected, 144);
    assert.equal(combinedPoisonCalls, 0);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-RESTORATION v331 interruptions=24 descriptors=264' +
      ' accepted=48 rejected=144 dynamicCalls=0');

    // v332: nested synchronous restoration must preserve the enclosing layer.
    const innerInterruption = new Error('injected nested replay interruption');
    let nestedPoisonCalls = 0;
    const outerPoison = () => {
      nestedPoisonCalls += 1;
      throw new Error('unexpected outer invocation');
    };
    const innerPoison = () => {
      nestedPoisonCalls += 1;
      throw new Error('unexpected inner invocation');
    };
    const withRuntimeLayer = (order, count, replacement, body) => {
      const undo = [];
      try {
        for (let i = 0; i < count; i += 1) {
          const [owner, key] = order[i];
          const descriptor = intrinsicGetOwnPropertyDescriptor(owner, key);
          intrinsicDefineProperty(owner, key, {
            configurable: true, writable: true,
            enumerable: descriptor?.enumerable ?? false,
            value: replacement,
          });
          undo.push([owner, key, descriptor]);
        }
        return body();
      } finally {
        for (let i = undo.length - 1; i >= 0; i -= 1) {
          const [owner, key, descriptor] = undo[i];
          if (descriptor) intrinsicDefineProperty(owner, key, descriptor);
          else delete owner[key];
        }
      }
    };
    let nestedCases = 0;
    let nestedDescriptorChecks = 0;
    let nestedAccepted = 0;
    let nestedRejected = 0;
    // Record results while methods are replaced; assert only after restoration.
    const nestedProbe = () => {
      const accepted = [validateReplayFrame(frameGood), captureReplaySnapshot(frameGood)];
      const rejected = [];
      for (const verifyFrame of [validateReplayFrame, captureReplaySnapshot]) {
        for (const invalid of frameBad) {
          let failure;
          try { verifyFrame(invalid); } catch (error) { failure = error; }
          rejected.push(failure?.message);
        }
      }
      return { accepted, rejected };
    };
    for (const innerOrder of restorationOrders) {
      for (let outerCount = 0; outerCount <= savedCombined.length; outerCount += 1) {
        for (let innerCount = 0; innerCount <= savedCombined.length; innerCount += 1) {
          const observed = [];
          const probes = [];
          let caught;
          withRuntimeLayer(savedCombined, outerCount, outerPoison, () => {
            observed.push(savedCombined.map(([owner, key]) =>
              intrinsicGetOwnPropertyDescriptor(owner, key)));
            try {
              withRuntimeLayer(innerOrder, innerCount, innerPoison, () => {
                observed.push(savedCombined.map(([owner, key]) =>
                  intrinsicGetOwnPropertyDescriptor(owner, key)));
                probes.push(nestedProbe());
                throw innerInterruption;
              });
            } catch (error) {
              caught = error;
            }
            observed.push(savedCombined.map(([owner, key]) =>
              intrinsicGetOwnPropertyDescriptor(owner, key)));
            probes.push(nestedProbe());
          });
          observed.push(savedCombined.map(([owner, key]) =>
            intrinsicGetOwnPropertyDescriptor(owner, key)));
          probes.push(nestedProbe());
          assert.equal(caught, innerInterruption);
          const expectedOuter = savedCombined.map(([, , descriptor], i) =>
            i < outerCount ? { configurable: true, writable: true,
              enumerable: descriptor?.enumerable ?? false, value: outerPoison } : descriptor);
          const expectedInner = savedCombined.map(([owner, key], i) => {
            const replaced = innerOrder.slice(0, innerCount).some(
              ([innerOwner, innerKey]) => owner === innerOwner && key === innerKey);
            return replaced ? { configurable: true, writable: true,
              enumerable: expectedOuter[i]?.enumerable ?? false, value: innerPoison } :
              expectedOuter[i];
          });
          const expectedStates = [expectedOuter, expectedInner, expectedOuter,
            savedCombined.map(entry => entry[2])];
          for (let stage = 0; stage < expectedStates.length; stage += 1) {
            for (let i = 0; i < savedCombined.length; i += 1) {
              assert.deepEqual(observed[stage][i], expectedStates[stage][i]);
              nestedDescriptorChecks += 1;
            }
          }
          for (const probe of probes) {
            assert.equal(probe.accepted[0], expectedBoundWitness);
            assert.deepEqual(probe.accepted[1], snapshotReceipt);
            assert.deepEqual(probe.rejected, [...frameReasons, ...frameReasons]);
            nestedAccepted += 2;
            nestedRejected += 6;
          }
          nestedCases += 1;
        }
      }
    }
    assert.equal(nestedCases, 288);
    assert.equal(nestedDescriptorChecks, 12672);
    assert.equal(nestedAccepted, 1728);
    assert.equal(nestedRejected, 5184);
    assert.equal(nestedPoisonCalls, 0);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-NESTED v332 cases=288 descriptors=12672' +
      ' accepted=1728 rejected=5184 dynamicCalls=0');

    // v333: three synchronous layers, normal return and exception propagation.
    const tripleException = new Error('injected triple replay interruption');
    const tripleToken = Object.freeze({ completed: true });
    const thirdPoison = () => {
      nestedPoisonCalls += 1;
      throw new Error('unexpected third-layer invocation');
    };
    const tripleOrders = [savedCombined, restorationOrders[1], savedCombined];
    const tripleReplacements = [outerPoison, innerPoison, thirdPoison];
    const tripleCounts = [0, 1, 5, 11];
    let tripleCases = 0;
    let tripleDescriptors = 0;
    let tripleAccepted = 0;
    let tripleRejected = 0;
    for (const outerCount of tripleCounts) {
      for (const middleCount of tripleCounts) {
        for (const deepestCount of tripleCounts) {
          for (const mode of ['return', 'local', 'propagate']) {
            const counts = [outerCount, middleCount, deepestCount];
            const observed = [];
            const probes = [];
            const catches = [];
            const record = (depth) => {
              observed.push({ depth, descriptors: savedCombined.map(([owner, key]) =>
                intrinsicGetOwnPropertyDescriptor(owner, key)) });
              probes.push(nestedProbe());
            };
            const enter = (depth) => withRuntimeLayer(
              tripleOrders[depth], counts[depth], tripleReplacements[depth], () => {
                record(depth + 1);
                if (depth === 2) {
                  if (mode === 'return') return tripleToken;
                  throw tripleException;
                }
                try {
                  return enter(depth + 1);
                } catch (error) {
                  catches.push(error);
                  if (mode === 'local' && depth === 1 && error === tripleException) {
                    return tripleToken;
                  }
                  throw error;
                } finally {
                  record(depth + 1);
                }
              });
            let returned;
            let escaped;
            try {
              returned = enter(0);
            } catch (error) {
              escaped = error;
            }
            record(0);
            assert.deepEqual(observed.map(stage => stage.depth), [1, 2, 3, 2, 1, 0]);
            assert.equal(escaped, mode === 'propagate' ? tripleException : undefined);
            assert.equal(returned, mode === 'propagate' ? undefined : tripleToken);
            assert.equal(catches.length, mode === 'return' ? 0 : mode === 'local' ? 1 : 2);
            for (const error of catches) assert.equal(error, tripleException);
            for (const stage of observed) {
              for (let i = 0; i < savedCombined.length; i += 1) {
                const [owner, key, original] = savedCombined[i];
                let expected = original;
                for (let layer = 0; layer < stage.depth; layer += 1) {
                  if (tripleOrders[layer].slice(0, counts[layer]).some(
                    ([candidateOwner, candidateKey]) => owner === candidateOwner && key === candidateKey)) {
                    expected = { configurable: true, writable: true,
                      enumerable: expected?.enumerable ?? false,
                      value: tripleReplacements[layer] };
                  }
                }
                assert.deepEqual(stage.descriptors[i], expected);
                tripleDescriptors += 1;
              }
            }
            for (const probe of probes) {
              assert.equal(probe.accepted[0], expectedBoundWitness);
              assert.deepEqual(probe.accepted[1], snapshotReceipt);
              assert.deepEqual(probe.rejected, [...frameReasons, ...frameReasons]);
              tripleAccepted += 2;
              tripleRejected += 6;
            }
            tripleCases += 1;
          }
        }
      }
    }
    assert.equal(tripleCases, 192);
    assert.equal(tripleDescriptors, 12672);
    assert.equal(tripleAccepted, 2304);
    assert.equal(tripleRejected, 6912);
    assert.equal(nestedPoisonCalls, 0);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-TRIPLE v333 cases=192 descriptors=12672' +
      ' accepted=2304 rejected=6912 dynamicCalls=0');

    // v334: isolated restoration failures must not erase the primary outcome.
    // These synthetic descriptors never mutate the actual process intrinsics.
    // v335: private, monotonic quarantine keyed by the affected owner identity.
    const recoveryQuarantine = new intrinsicWeakSetConstructor();
    const isRecoveryQuarantined = (owner) =>
      intrinsicReflectApply(intrinsicWeakSetHas, recoveryQuarantine, [owner]);
    const quarantineRecoveryOwner = (owner) =>
      intrinsicReflectApply(intrinsicWeakSetAdd, recoveryQuarantine, [owner]);
    // v336: bind recovery authority to private enrollment.
    const recoveryEnrollment = new WeakMap();
    const recoveryEnrollmentGet = WeakMap.prototype.get;
    const recoveryEnrollmentSet = WeakMap.prototype.set;
    const makeRecoveryFixture = () => {
      const owner = Object.create(null);
      const originals = [];
      for (let i = 0; i < 11; i += 1) {
        const key = 'slot' + i;
        if (i % 3 !== 0) intrinsicDefineProperty(owner, key, {
          configurable: true, enumerable: i % 2 === 0, writable: true, value: i,
        });
        originals.push([key, intrinsicGetOwnPropertyDescriptor(owner, key)]);
      }
      const fixture = { owner, originals };
      const inventory = Object.freeze(originals.map(([key, descriptor]) =>
        Object.freeze([key, descriptor ? Object.freeze({ ...descriptor }) : undefined])));
      intrinsicReflectApply(recoveryEnrollmentSet, recoveryEnrollment,
        [fixture, Object.freeze({ owner, inventory })]);
      return fixture;
    };
    const recoveryPrimary = new Error('injected primary restoration exception');
    const recoveryReturn = Object.freeze({ completed: true });
    const recoveryReplacement = Object.freeze({ replaced: true });
    // v343: capture error and freeze operations; use a bounded lock mask.
    const recoveryFreeze = Object.freeze;
    const recoveryAggregateError = AggregateError;
    // v342: internal error transport must not consult the shared array iterator.
    const recoveryErrorIterable = (errors) => ({
      [Symbol.iterator]() {
        let index = 0;
        return { next() {
          return index < errors.length ?
            { done: false, value: errors[index++] } : { done: true, value: undefined };
        } };
      },
    });
    // v337: preflight enrolled descriptor inventory and exclude overlapping writers.
    const recoveryActive = new intrinsicWeakSetConstructor();
    const recoverySameValue = Object.is;
    const sameRecoveryDescriptor = (actual, expected) => {
      if (!actual || !expected) return actual === expected;
      const keys = ['configurable', 'enumerable', 'writable', 'value', 'get', 'set'];
      for (let i = 0; i < keys.length; i += 1) {
        const key = keys[i];
        if (intrinsicHasOwn(actual, key) !== intrinsicHasOwn(expected, key) ||
            !recoverySameValue(actual[key], expected[key])) return false;
      }
      return true;
    };
    // v338: verify the installed state before rollback and the enrolled state after rollback.
    const recoveryIsExtensible = Object.isExtensible;
    const recoveryInventoryMatches = (owner, inventory) => {
      if (intrinsicGetPrototypeOf(owner) !== null || !recoveryIsExtensible(owner)) return false;
      const keys = intrinsicOwnKeys(owner);
      let expectedCount = 0;
      for (let i = 0; i < inventory.length; i += 1) {
        const key = inventory[i][0];
        const descriptor = inventory[i][1];
        if (descriptor) expectedCount += 1;
        if (!sameRecoveryDescriptor(intrinsicGetOwnPropertyDescriptor(owner, key), descriptor)) {
          return false;
        }
      }
      return keys.length === expectedCount;
    };
    const runRecoveryTransaction = (fixture, failIndices, primaryMode) => {
      if (!fixture || typeof fixture !== 'object' || intrinsicIsProxy(fixture)) {
        throw new Error('replay restoration identity');
      }
      const enrollment = intrinsicReflectApply(recoveryEnrollmentGet, recoveryEnrollment, [fixture]);
      const ownerDescriptor = intrinsicGetOwnPropertyDescriptor(fixture, 'owner');
      const offeredOwner = ownerDescriptor && intrinsicHasOwn(ownerDescriptor, 'value') ?
        ownerDescriptor.value : undefined;
      if ((enrollment && isRecoveryQuarantined(enrollment.owner)) ||
          isRecoveryQuarantined(offeredOwner)) throw new Error('replay restoration quarantine');
      if (!enrollment || offeredOwner !== enrollment.owner || intrinsicIsProxy(offeredOwner)) {
        throw new Error('replay restoration identity');
      }
      const owner = enrollment.owner;
      if (intrinsicReflectApply(intrinsicWeakSetHas, recoveryActive, [owner])) {
        throw new Error('replay restoration active');
      }
      if (!recoveryInventoryMatches(owner, enrollment.inventory)) {
        quarantineRecoveryOwner(owner);
        throw new Error('replay restoration inventory');
      }
      intrinsicReflectApply(intrinsicWeakSetAdd, recoveryActive, [owner]);
      try {
      const undo = [];
      const failures = [];
      const attempts = [];
      let primary;
      let primaryThrown = false;
      let returned;
      let injectedLocks = 0;
      let integrityIncident;
      // v339: latch observed integrity violations at every yielded iterator boundary.
      const inspectInstalledRecovery = () => {
        if (undo.length !== enrollment.inventory.length) return;
        const expected = [];
        for (let index = 0; index < undo.length; index += 1) {
          const key = undo[index][0];
          const descriptor = undo[index][1];
          appendSnapshotEntry(expected, [key, {
            configurable: !(injectedLocks & (1 << index)),
            enumerable: descriptor?.enumerable ?? false,
            writable: !(injectedLocks & (1 << index)), value: recoveryReplacement,
          }]);
        }
        if (!recoveryInventoryMatches(owner, expected)) {
          quarantineRecoveryOwner(owner);
          if (!integrityIncident) {
            integrityIncident = new Error('replay restoration execution integrity');
          }
        }
      };
      try {
        for (let i = 0; i < enrollment.inventory.length; i += 1) {
          const key = enrollment.inventory[i][0];
          const descriptor = enrollment.inventory[i][1];
          intrinsicDefineProperty(owner, key, {
            configurable: true, enumerable: descriptor?.enumerable ?? false,
            writable: true, value: recoveryReplacement,
          });
          appendSnapshotEntry(undo, [key, descriptor]);
        }
        // Track the expected installed state, including intentional injected faults.
        for (const index of failIndices) {
          inspectInstalledRecovery();
          intrinsicDefineProperty(owner, undo[index][0], {
            configurable: false, writable: false,
          });
          injectedLocks |= 1 << index;
        }
        if (primaryMode === 'throw') throw recoveryPrimary;
        if (primaryMode === 'undefined') throw undefined;
        returned = recoveryReturn;
      } catch (error) {
        primaryThrown = true;
        primary = error;
      } finally {
        inspectInstalledRecovery();
        for (let i = undo.length - 1; i >= 0; i -= 1) {
          const key = undo[i][0];
          const descriptor = undo[i][1];
          appendSnapshotEntry(attempts, i);
          try {
            if (descriptor) intrinsicDefineProperty(owner, key, descriptor);
            else delete owner[key];
          } catch (error) {
            appendSnapshotEntry(failures, recoveryFreeze({ index: i, key, error }));
          }
        }
      }
      const postconditionFailed = !recoveryInventoryMatches(owner, enrollment.inventory);
      if (postconditionFailed) quarantineRecoveryOwner(owner);
      if (failures.length) {
        quarantineRecoveryOwner(owner);
        // Never expose a success result when restoration has failed.
        const errors = [];
        if (primaryThrown) appendSnapshotEntry(errors, primary);
        for (let i = 0; i < failures.length; i += 1) {
          appendSnapshotEntry(errors, failures[i].error);
        }
        const aggregate = new recoveryAggregateError(
          recoveryErrorIterable(errors), 'replay restoration failed',
          primaryThrown ? { cause: primary } : undefined);
        aggregate.primaryThrown = primaryThrown;
        if (integrityIncident) aggregate.integrityIncident = integrityIncident;
        aggregate.restorationFailures = recoveryFreeze(failures);
        aggregate.attempts = recoveryFreeze(attempts);
        throw aggregate;
      }
      if (integrityIncident || postconditionFailed) {
        const incident = integrityIncident || new Error('replay restoration postcondition');
        if (primaryThrown) throw new recoveryAggregateError(recoveryErrorIterable([primary, incident]),
          incident.message, { cause: primary });
        throw incident;
      }
      if (primaryThrown) throw primary;
      return returned;
      } finally {
        intrinsicReflectApply(intrinsicWeakSetDelete, recoveryActive, [owner]);
      }
    };
    let recoveryCases = 0;
    let recoveryQuarantines = 0;
    let recoveryDescriptorChecks = 0;
    let recoveryFailures = 0;
    let recoveryAttempts = 0;
    let recoveryAccepted = 0;
    let recoveryRejected = 0;
    const failurePatterns = [[], ...Array.from({ length: 11 }, (_, i) => [i]),
      [0, 5, 10], Array.from({ length: 11 }, (_, i) => i)];
    for (const failIndices of failurePatterns) {
      for (const primaryMode of ['return', 'throw', 'undefined']) {
        const fixture = makeRecoveryFixture();
        let returned;
        let caught;
        let didThrow = false;
        try {
          returned = runRecoveryTransaction(fixture, failIndices, primaryMode);
        } catch (error) {
          didThrow = true;
          caught = error;
        }
        if (failIndices.length) {
          assert.equal(didThrow, true);
          assert.equal(returned, undefined);
          assert.ok(caught instanceof AggregateError);
          assert.equal(caught.primaryThrown, primaryMode !== 'return');
          assert.equal(Object.hasOwn(caught, 'cause'), primaryMode !== 'return');
          if (primaryMode !== 'return') {
            assert.equal(caught.cause, primaryMode === 'throw' ? recoveryPrimary : undefined);
            assert.equal(caught.errors[0], caught.cause);
          }
          assert.deepEqual(caught.attempts, Array.from({ length: 11 }, (_, i) => 10 - i));
          const expectedFailures = [...failIndices].sort((a, b) => b - a);
          assert.deepEqual(caught.restorationFailures.map(item => item.index), expectedFailures);
          assert.equal(caught.errors.length, failIndices.length + Number(primaryMode !== 'return'));
          for (let i = 0; i < expectedFailures.length; i += 1) {
            const item = caught.restorationFailures[i];
            assert.ok(item.error instanceof TypeError);
            assert.equal(caught.errors[i + Number(primaryMode !== 'return')], item.error);
          }
          assert.equal(isRecoveryQuarantined(fixture.owner), true);
          assert.throws(() => runRecoveryTransaction(fixture, [], 'return'),
            /restoration quarantine/);
          recoveryQuarantines += 1;
          recoveryFailures += failIndices.length;
          recoveryAttempts += caught.attempts.length;
        } else {
          assert.equal(didThrow, primaryMode !== 'return');
          assert.equal(caught, primaryMode === 'throw' ? recoveryPrimary : undefined);
          assert.equal(returned, primaryMode === 'return' ? recoveryReturn : undefined);
          assert.equal(Boolean(fixture.quarantined), false);
        }
        for (let i = 0; i < fixture.originals.length; i += 1) {
          const [key, descriptor] = fixture.originals[i];
          const expected = failIndices.includes(i) ? {
            configurable: false, enumerable: descriptor?.enumerable ?? false,
            writable: false, value: recoveryReplacement,
          } : descriptor;
          assert.deepEqual(intrinsicGetOwnPropertyDescriptor(fixture.owner, key), expected);
          recoveryDescriptorChecks += 1;
        }
        // Independent, unaffected evidence paths retain their original contract.
        const probe = nestedProbe();
        assert.equal(probe.accepted[0], expectedBoundWitness);
        assert.deepEqual(probe.accepted[1], snapshotReceipt);
        assert.deepEqual(probe.rejected, [...frameReasons, ...frameReasons]);
        recoveryAccepted += 2;
        recoveryRejected += 6;
        recoveryCases += 1;
      }
    }
    assert.equal(recoveryCases, 42);
    assert.equal(recoveryQuarantines, 39);
    assert.equal(recoveryDescriptorChecks, 462);
    assert.equal(recoveryFailures, 75);
    assert.equal(recoveryAttempts, 429);
    assert.equal(recoveryAccepted, 84);
    assert.equal(recoveryRejected, 252);
    for (const [owner, key, descriptor] of savedCombined) {
      assert.deepEqual(intrinsicGetOwnPropertyDescriptor(owner, key), descriptor);
    }
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-RECOVERY-FAILURE v334 cases=42 quarantines=39' +
      ' descriptors=462 failures=75 attempts=429 accepted=84 rejected=252');

    // v335: public status changes and alternate wrappers cannot clear quarantine.
    let quarantineDenied = 0;
    let quarantineIndependent = 0;
    let quarantineDescriptors = 0;
    let quarantineGetterCalls = 0;
    for (const index of [0, 5, 10]) {
      const fixture = makeRecoveryFixture();
      assert.throws(() => runRecoveryTransaction(fixture, [index], 'throw'),
        /replay restoration failed/);
      const owner = fixture.owner;
      assert.equal(isRecoveryQuarantined(owner), true);
      const afterFailure = fixture.originals.map(([key]) =>
        intrinsicGetOwnPropertyDescriptor(owner, key));
      const deny = (candidate) => {
        assert.throws(() => runRecoveryTransaction(candidate, [], 'return'),
          /restoration quarantine/);
        quarantineDenied += 1;
        assert.equal(isRecoveryQuarantined(owner), true);
        for (let i = 0; i < fixture.originals.length; i += 1) {
          assert.deepEqual(intrinsicGetOwnPropertyDescriptor(owner, fixture.originals[i][0]),
            afterFailure[i]);
          quarantineDescriptors += 1;
        }
      };
      fixture.quarantined = false;
      deny(fixture);
      delete fixture.quarantined;
      deny(fixture);
      intrinsicDefineProperty(fixture, 'quarantined', {
        configurable: true, get() {
          quarantineGetterCalls += 1;
          throw new Error('public quarantine getter must not run');
        },
      });
      deny(fixture);
      deny({ owner, originals: fixture.originals, quarantined: false });
      deny({ owner, originals: [] });
      // Reusing the same identity with another descriptor inventory is still denied.
      deny({ owner, originals: [['unrelated', undefined]] });
      assert.equal(intrinsicGetOwnPropertyDescriptor(owner, 'unrelated'), undefined);
      const clean = makeRecoveryFixture();
      assert.equal(isRecoveryQuarantined(clean.owner), false);
      clean.quarantined = true; // public flag cannot grant or revoke private authority
      assert.equal(runRecoveryTransaction(clean, [], 'return'), recoveryReturn);
      quarantineIndependent += 1;
      const probe = nestedProbe();
      assert.equal(probe.accepted[0], expectedBoundWitness);
      assert.deepEqual(probe.accepted[1], snapshotReceipt);
      assert.deepEqual(probe.rejected, [...frameReasons, ...frameReasons]);
    }
    assert.equal(quarantineDenied, 18);
    assert.equal(quarantineDescriptors, 198);
    assert.equal(quarantineIndependent, 3);
    assert.equal(quarantineGetterCalls, 0);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-QUARANTINE v335 denied=18 descriptors=198 independent=3 getterCalls=0');

    // v336: reject substitutions, proxy wrappers and unenrolled aliases.
    let enrollmentDenied = 0;
    let enrollmentAccepted = 0;
    let enrollmentTrapCalls = 0;
    const enrollmentTrap = () => {
      enrollmentTrapCalls += 1;
      throw new Error('unexpected enrollment trap');
    };
    const enrollmentHandler = { get: enrollmentTrap, getPrototypeOf: enrollmentTrap,
      getOwnPropertyDescriptor: enrollmentTrap, defineProperty: enrollmentTrap };
    for (const index of [0, 5, 10]) {
      const damaged = makeRecoveryFixture();
      const clean = makeRecoveryFixture();
      const damagedOwner = damaged.owner;
      const cleanOwner = clean.owner;
      assert.throws(() => runRecoveryTransaction(damaged, [index], 'throw'),
        /restoration failed/);
      const denyEnrollment = (candidate, reason) => {
        assert.throws(() => runRecoveryTransaction(candidate, [], 'return'), reason);
        enrollmentDenied += 1;
      };
      damaged.owner = cleanOwner;
      denyEnrollment(damaged, /restoration quarantine/);
      clean.owner = damagedOwner;
      denyEnrollment(clean, /restoration quarantine/);
      clean.owner = new Proxy(cleanOwner, enrollmentHandler);
      denyEnrollment(clean, /restoration identity/);
      clean.owner = cleanOwner;
      denyEnrollment({ owner: cleanOwner, originals: clean.originals }, /restoration identity/);
      denyEnrollment(new Proxy(clean, enrollmentHandler), /restoration identity/);
      const revoked = Proxy.revocable(clean, enrollmentHandler);
      revoked.revoke();
      denyEnrollment(revoked.proxy, /restoration identity/);
      intrinsicDefineProperty(clean, 'owner', { configurable: true, get: enrollmentTrap });
      denyEnrollment(clean, /restoration identity/);
      intrinsicDefineProperty(clean, 'owner', {
        configurable: true, enumerable: true, writable: true, value: cleanOwner,
      });
      const originalInventory = clean.originals;
      intrinsicDefineProperty(clean, 'originals', { configurable: true, get: enrollmentTrap });
      assert.equal(runRecoveryTransaction(clean, [], 'return'), recoveryReturn);
      enrollmentAccepted += 1;
      for (const [key, descriptor] of originalInventory) {
        assert.deepEqual(intrinsicGetOwnPropertyDescriptor(cleanOwner, key), descriptor);
      }
      assert.equal(isRecoveryQuarantined(damagedOwner), true);
      assert.equal(isRecoveryQuarantined(cleanOwner), false);
    }
    assert.equal(enrollmentDenied, 21);
    assert.equal(enrollmentAccepted, 3);
    assert.equal(enrollmentTrapCalls, 0);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-ENROLLMENT v336 denied=21 accepted=3 traps=0');

    // v337: descriptor drift is preserved as evidence, never silently overwritten.
    let inventoryDenied = 0;
    let activeDenied = 0;
    let inventoryAccepted = 0;
    let inventoryGetterCalls = 0;
    const inventoryGetter = () => {
      inventoryGetterCalls += 1;
      throw new Error('unexpected inventory getter');
    };
    for (const mutate of [
      owner => intrinsicDefineProperty(owner, 'slot1', { value: 999 }),
      owner => intrinsicDefineProperty(owner, 'slot1', { writable: false }),
      owner => intrinsicDefineProperty(owner, 'slot1', { enumerable: true }),
      owner => { delete owner.slot1; },
      owner => intrinsicDefineProperty(owner, 'slot0', { value: 0, configurable: true }),
      owner => intrinsicDefineProperty(owner, 'extra', { value: 1 }),
      owner => intrinsicDefineProperty(owner, Symbol('extra'), { value: 1 }),
      owner => intrinsicDefineProperty(owner, 'slot1', { get: inventoryGetter }),
    ]) {
      const fixture = makeRecoveryFixture();
      mutate(fixture.owner);
      const before = Object.getOwnPropertyDescriptors(fixture.owner);
      assert.throws(() => runRecoveryTransaction(fixture, [], 'return'),
        /restoration inventory/);
      assert.equal(isRecoveryQuarantined(fixture.owner), true);
      assert.deepEqual(Object.getOwnPropertyDescriptors(fixture.owner), before);
      inventoryDenied += 1;
      assert.throws(() => runRecoveryTransaction(fixture, [], 'return'),
        /restoration quarantine/);
      inventoryDenied += 1;
    }
    // A deliberately reentrant iterable models a synchronous competing caller.
    for (const primaryMode of ['return', 'throw', 'undefined']) {
      const fixture = makeRecoveryFixture();
      const unrelated = makeRecoveryFixture();
      const reentrant = {
        *[Symbol.iterator]() {
          assert.throws(() => runRecoveryTransaction(fixture, [], 'return'),
            /restoration active/);
          activeDenied += 1;
          assert.equal(runRecoveryTransaction(unrelated, [], 'return'), recoveryReturn);
          inventoryAccepted += 1;
        },
      };
      let escaped = false;
      let caught;
      try {
        assert.equal(runRecoveryTransaction(fixture, reentrant, primaryMode), recoveryReturn);
      } catch (error) {
        escaped = true;
        caught = error;
      }
      assert.equal(escaped, primaryMode !== 'return');
      assert.equal(caught, primaryMode === 'throw' ? recoveryPrimary : undefined);
      assert.equal(isRecoveryQuarantined(fixture.owner), false);
      assert.equal(runRecoveryTransaction(fixture, [], 'return'), recoveryReturn);
      inventoryAccepted += 1;
    }
    assert.equal(inventoryDenied, 16);
    assert.equal(activeDenied, 3);
    assert.equal(inventoryAccepted, 6);
    assert.equal(inventoryGetterCalls, 0);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-INVENTORY v337 denied=16 reentrantDenied=3 accepted=6 getters=0');

    // v338: detected in-flight mutation remains quarantined after successful rollback.
    let executionDenied = 0;
    let executionQuarantined = 0;
    let executionRestored = 0;
    let executionResidual = 0;
    let executionGetterCalls = 0;
    const executionGetter = () => {
      executionGetterCalls += 1;
      throw new Error('unexpected execution getter');
    };
    const executionMutations = [
      [owner => intrinsicDefineProperty(owner, 'slot1', { value: 999 }), true],
      [owner => intrinsicDefineProperty(owner, 'slot1', { enumerable: true }), true],
      [owner => { delete owner.slot1; }, true],
      [owner => intrinsicDefineProperty(owner, 'slot1', { get: executionGetter }), true],
      [owner => intrinsicDefineProperty(owner, 'extra', { value: 1 }), false],
      [owner => intrinsicDefineProperty(owner, Symbol('extra'), { value: 1 }), false],
      [owner => Object.setPrototypeOf(owner, {}), false],
    ];
    for (const [mutate, restores] of executionMutations) {
      for (const primaryMode of ['return', 'throw', 'undefined']) {
        const fixture = makeRecoveryFixture();
        const owner = fixture.owner;
        const mutation = {
          *[Symbol.iterator]() { mutate(owner); },
        };
        let caught;
        let returned;
        try {
          returned = runRecoveryTransaction(fixture, mutation, primaryMode);
        } catch (error) {
          caught = error;
        }
        assert.equal(returned, undefined);
        assert.equal(caught?.message, 'replay restoration execution integrity');
        if (primaryMode !== 'return') {
          assert.ok(caught instanceof AggregateError);
          assert.equal(caught.cause, primaryMode === 'throw' ? recoveryPrimary : undefined);
          assert.equal(caught.errors[0], caught.cause);
          assert.equal(caught.errors[1].message, 'replay restoration execution integrity');
        }
        assert.equal(isRecoveryQuarantined(owner), true);
        assert.equal(recoveryInventoryMatches(owner, fixture.originals), restores);
        assert.equal(intrinsicReflectApply(intrinsicWeakSetHas, recoveryActive, [owner]), false);
        assert.throws(() => runRecoveryTransaction(fixture, [], 'return'),
          /restoration quarantine/);
        executionDenied += 1;
        executionQuarantined += 1;
        if (restores) executionRestored += 1;
        else executionResidual += 1;
      }
    }
    assert.equal(executionDenied, 21);
    assert.equal(executionQuarantined, 21);
    assert.equal(executionRestored, 12);
    assert.equal(executionResidual, 9);
    assert.equal(executionGetterCalls, 0);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-POSTCONDITION v338 denied=21 quarantined=21 restored=12 residual=9 getters=0');

    // v339: a mutation visible at a yield must remain latched after later repair.
    let transientCases = 0;
    let transientDenied = 0;
    let transientGetterCalls = 0;
    const transientGetter = () => {
      transientGetterCalls += 1;
      throw new Error('unexpected transient getter');
    };
    for (const mutate of [
      owner => intrinsicDefineProperty(owner, 'slot1', { value: 123 }),
      owner => intrinsicDefineProperty(owner, 'slot1', { get: transientGetter }),
      owner => intrinsicDefineProperty(owner, 'extra', { value: 1, configurable: true }),
      owner => Object.setPrototypeOf(owner, {}),
    ]) {
      for (const primaryMode of ['return', 'throw', 'undefined']) {
        const fixture = makeRecoveryFixture();
        const owner = fixture.owner;
        const source = {
          *[Symbol.iterator]() {
            const installed = intrinsicGetOwnPropertyDescriptor(owner, 'slot1');
            mutate(owner);
            // Yield an intentional lock on a different slot, then undo the transient change.
            yield 5;
            intrinsicDefineProperty(owner, 'slot1', installed);
            delete owner.extra;
            Object.setPrototypeOf(owner, null);
          },
        };
        let caught;
        try { runRecoveryTransaction(fixture, source, primaryMode); }
        catch (error) { caught = error; }
        assert.ok(caught instanceof AggregateError);
        assert.equal(caught.message, 'replay restoration failed');
        assert.equal(caught.integrityIncident?.message, 'replay restoration execution integrity');
        assert.equal(caught.primaryThrown, primaryMode !== 'return');
        assert.equal(caught.cause, primaryMode === 'throw' ? recoveryPrimary : undefined);
        assert.equal(caught.restorationFailures.length, 1);
        assert.equal(caught.restorationFailures[0].index, 5);
        assert.equal(isRecoveryQuarantined(owner), true);
        assert.equal(intrinsicGetOwnPropertyDescriptor(owner, 'extra'), undefined);
        assert.equal(intrinsicGetPrototypeOf(owner), null);
        assert.equal(intrinsicReflectApply(intrinsicWeakSetHas, recoveryActive, [owner]), false);
        assert.throws(() => runRecoveryTransaction(fixture, [], 'return'),
          /restoration quarantine/);
        transientDenied += 1;
        transientCases += 1;
      }
    }
    assert.equal(transientCases, 12);
    assert.equal(transientDenied, 12);
    assert.equal(transientGetterCalls, 0);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-TRANSIENT v339 cases=12 denied=12 getters=0');

    // v340: separate safe test entry from historical executable fault injection.
    // Compile only own dense data indices, never call a supplied iterator.
    const faultPlanIsArray = Array.isArray;
    const faultPlanIsInteger = Number.isInteger;
    const faultPlanFreeze = Object.freeze;
    const faultPlanArrayPrototype = Array.prototype;
    // v341: private iterator state and own next method, independent of shared prototypes.
    const faultPlanCreate = Object.create;
    const faultPlanSameValue = Object.is;
    const faultPlanIteratorPrototype = intrinsicGetPrototypeOf([][Symbol.iterator]());
    const makeFaultPlanIterator = (plan, length) => {
      let position = 0;
      const iterator = faultPlanCreate(null);
      const next = () => {
        const result = faultPlanCreate(null);
        const done = position >= length;
        intrinsicDefineProperty(result, 'done', { value: done, enumerable: true });
        intrinsicDefineProperty(result, 'value', {
          value: done ? undefined : plan[position++], enumerable: true,
        });
        return faultPlanFreeze(result);
      };
      intrinsicDefineProperty(iterator, 'next', { value: next });
      intrinsicDefineProperty(iterator, Symbol.iterator, { value: () => iterator });
      return faultPlanFreeze(iterator);
    };
    const compileRecoveryFaultPlan = (source) => {
      const deny = () => { throw new Error('replay restoration fault plan'); };
      if (intrinsicIsProxy(source) || !faultPlanIsArray(source) ||
          intrinsicGetPrototypeOf(source) !== faultPlanArrayPrototype) deny();
      const length = intrinsicGetOwnPropertyDescriptor(source, 'length')?.value;
      if (!faultPlanIsInteger(length) || length < 0 || length > 11) deny();
      const keys = intrinsicOwnKeys(source);
      if (keys.length !== length + 1) deny();
      const plan = [];
      let seen = 0;
      for (let i = 0; i < length; i += 1) {
        const descriptor = intrinsicGetOwnPropertyDescriptor(source, String(i));
        if (!descriptor || !intrinsicHasOwn(descriptor, 'value')) deny();
        const value = descriptor.value;
        if (!faultPlanIsInteger(value) || value < 0 || value > 10 ||
            faultPlanSameValue(value, -0) || (seen & (1 << value))) deny();
        seen |= 1 << value;
        intrinsicDefineProperty(plan, String(i), {
          value, enumerable: true, configurable: false, writable: false,
        });
      }
      intrinsicDefineProperty(plan, Symbol.iterator, {
        value: () => makeFaultPlanIterator(plan, length), configurable: false, writable: false,
      });
      return faultPlanFreeze(plan);
    };
    const runCompiledRecovery = (fixture, source, primaryMode) => {
      if (primaryMode !== 'return' && primaryMode !== 'throw' &&
          primaryMode !== 'undefined') throw new Error('replay restoration primary mode');
      return runRecoveryTransaction(fixture, compileRecoveryFaultPlan(source), primaryMode);
    };
    let planCalls = 0;
    const planTrap = () => { planCalls += 1; throw new Error('unexpected plan callback'); };
    const planAccessor = [1];
    intrinsicDefineProperty(planAccessor, '0', { get: planTrap });
    const planIterator = [1];
    intrinsicDefineProperty(planIterator, Symbol.iterator, { get: planTrap });
    const planExtra = [1];
    intrinsicDefineProperty(planExtra, 'extra', { value: true });
    const planInherited = new Array(1);
    Object.setPrototypeOf(planInherited, { 0: 1 });
    const revokedPlan = Proxy.revocable([], { get: planTrap });
    revokedPlan.revoke();
    const invalidPlans = [
      null, undefined, {}, '1', new Uint8Array([1]), new Array(1),
      [1, 1], [-1], [11], [1.5], [NaN], [Infinity], [-0], ['1'], [1n],
      [Symbol('index')], [{ valueOf: planTrap }], new Array(12),
      planAccessor, planIterator, planExtra, planInherited,
      new Proxy([1], { get: planTrap, ownKeys: planTrap,
        getPrototypeOf: planTrap, getOwnPropertyDescriptor: planTrap }),
      revokedPlan.proxy, { [Symbol.iterator]: planTrap },
    ];
    let planDenied = 0;
    for (const invalid of invalidPlans) {
      const fixture = makeRecoveryFixture();
      assert.throws(() => runCompiledRecovery(fixture, invalid, 'return'),
        /restoration fault plan/);
      assert.equal(recoveryInventoryMatches(fixture.owner, fixture.originals), true);
      assert.equal(isRecoveryQuarantined(fixture.owner), false);
      assert.equal(intrinsicReflectApply(intrinsicWeakSetHas, recoveryActive, [fixture.owner]), false);
      planDenied += 1;
    }
    const sourcePlan = [0, 5, 10];
    const compiledPlan = compileRecoveryFaultPlan(sourcePlan);
    sourcePlan[0] = 9;
    sourcePlan.push(1);
    assert.deepEqual([...compiledPlan], [0, 5, 10]);
    assert.equal(Object.isFrozen(compiledPlan), true);
    assert.throws(() => { compiledPlan[0] = 9; }, TypeError);
    let planAccepted = 0;
    for (const mode of ['return', 'throw', 'undefined']) {
      const fixture = makeRecoveryFixture();
      let threw = false;
      let caught;
      let result;
      try { result = runCompiledRecovery(fixture, [], mode); }
      catch (error) { threw = true; caught = error; }
      assert.equal(threw, mode !== 'return');
      assert.equal(caught, mode === 'throw' ? recoveryPrimary : undefined);
      assert.equal(result, mode === 'return' ? recoveryReturn : undefined);
      assert.equal(recoveryInventoryMatches(fixture.owner, fixture.originals), true);
      planAccepted += 1;
      const damaged = makeRecoveryFixture();
      let aggregate;
      try { runCompiledRecovery(damaged, [0, 5, 10], mode); }
      catch (error) { aggregate = error; }
      assert.ok(aggregate instanceof AggregateError);
      assert.deepEqual(aggregate.restorationFailures.map(item => item.index), [10, 5, 0]);
      assert.equal(aggregate.primaryThrown, mode !== 'return');
      assert.equal(isRecoveryQuarantined(damaged.owner), true);
      planAccepted += 1;
    }
    assert.equal(planDenied, 25);
    assert.equal(planAccepted, 6);
    assert.equal(planCalls, 0);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-FAULT-PLAN v340 denied=25 valid=6 callbacks=0');

    // v341: test the plan iterator in isolation while the shared next method is poisoned.
    // The historical transaction core still has unrelated array iterations.
    const isolatedPlan = compileRecoveryFaultPlan([0, 5, 10]);
    const iteratorPrototypeDescriptor = intrinsicGetOwnPropertyDescriptor(
      faultPlanIteratorPrototype, 'next');
    let iteratorPoisonCalls = 0;
    const iteratorPoison = () => {
      iteratorPoisonCalls += 1;
      throw new Error('unexpected shared iterator next');
    };
    const isolatedResults = [];
    let isolatedFailure;
    try {
      intrinsicDefineProperty(faultPlanIteratorPrototype, 'next', {
        configurable: true, writable: true,
        enumerable: iteratorPrototypeDescriptor.enumerable, value: iteratorPoison,
      });
      const first = isolatedPlan[Symbol.iterator]();
      const second = isolatedPlan[Symbol.iterator]();
      // No array iteration or assertion library calls while global next is replaced.
      isolatedResults[0] = first.next();
      isolatedResults[1] = first.next();
      isolatedResults[2] = second.next();
      isolatedResults[3] = first.next();
      isolatedResults[4] = first.next();
      isolatedResults[5] = first.next();
      isolatedResults[6] = second.next();
      isolatedResults[7] = second.next();
      isolatedResults[8] = second.next();
      isolatedResults[9] = first;
      isolatedResults[10] = second;
    } catch (error) {
      isolatedFailure = error;
    } finally {
      intrinsicDefineProperty(faultPlanIteratorPrototype, 'next', iteratorPrototypeDescriptor);
    }
    assert.equal(isolatedFailure, undefined);
    assert.equal(iteratorPoisonCalls, 0);
    assert.deepEqual(intrinsicGetOwnPropertyDescriptor(faultPlanIteratorPrototype, 'next'),
      iteratorPrototypeDescriptor);
    const expectedIteratorValues = [0, 5, 0, 10, undefined, undefined, 5, 10, undefined];
    for (let i = 0; i < expectedIteratorValues.length; i += 1) {
      const result = isolatedResults[i];
      assert.equal(result.value, expectedIteratorValues[i]);
      assert.equal(result.done, expectedIteratorValues[i] === undefined);
      assert.equal(intrinsicGetPrototypeOf(result), null);
      assert.equal(Object.isFrozen(result), true);
    }
    for (const iterator of [isolatedResults[9], isolatedResults[10]]) {
      assert.equal(intrinsicGetPrototypeOf(iterator), null);
      assert.equal(Object.isFrozen(iterator), true);
      assert.equal(iterator[Symbol.iterator](), iterator);
      assert.throws(() => { iterator.next = iteratorPoison; }, TypeError);
    }
    assert.notEqual(isolatedResults[9], isolatedResults[10]);
    assert.deepEqual([...isolatedPlan], [0, 5, 10]);
    // Normal core integration after restoration of the shared prototype.
    const iteratorFixture = makeRecoveryFixture();
    let iteratorAggregate;
    try { runCompiledRecovery(iteratorFixture, [0, 5, 10], 'return'); }
    catch (error) { iteratorAggregate = error; }
    assert.ok(iteratorAggregate instanceof AggregateError);
    assert.deepEqual(iteratorAggregate.restorationFailures.map(item => item.index), [10, 5, 0]);
    assert.equal(isRecoveryQuarantined(iteratorFixture.owner), true);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-FAULT-ITERATOR v341 results=9 independent=2 sharedCalls=0 integration=1');

    // v342: full compiled route under poisoned shared ArrayIteratorPrototype.next.
    // Fixtures are enrolled before poisoning; no assertion library calls during poisoning.
    const routeCases = [];
    for (const mode of ['return', 'throw', 'undefined']) {
      for (const plan of [[], [0, 5, 10]]) {
        routeCases.push({ fixture: makeRecoveryFixture(), mode, plan });
      }
    }
    const routeOutcomes = [];
    let routePoisonCalls = 0;
    const routePoison = () => {
      routePoisonCalls += 1;
      throw new Error('unexpected shared recovery iterator');
    };
    try {
      intrinsicDefineProperty(faultPlanIteratorPrototype, 'next', {
        configurable: true, writable: true,
        enumerable: iteratorPrototypeDescriptor.enumerable, value: routePoison,
      });
      for (let i = 0; i < routeCases.length; i += 1) {
        const item = routeCases[i];
        let result;
        let caught;
        let threw = false;
        try { result = runCompiledRecovery(item.fixture, item.plan, item.mode); }
        catch (error) { threw = true; caught = error; }
        routeOutcomes[i] = { result, caught, threw };
      }
    } finally {
      intrinsicDefineProperty(faultPlanIteratorPrototype, 'next', iteratorPrototypeDescriptor);
    }
    assert.equal(routePoisonCalls, 0);
    assert.deepEqual(intrinsicGetOwnPropertyDescriptor(faultPlanIteratorPrototype, 'next'),
      iteratorPrototypeDescriptor);
    let routeClean = 0;
    let routeQuarantined = 0;
    for (let i = 0; i < routeCases.length; i += 1) {
      const item = routeCases[i];
      const outcome = routeOutcomes[i];
      const owner = item.fixture.owner;
      assert.equal(intrinsicReflectApply(intrinsicWeakSetHas, recoveryActive, [owner]), false);
      if (item.plan.length === 0) {
        assert.equal(outcome.threw, item.mode !== 'return');
        assert.equal(outcome.result, item.mode === 'return' ? recoveryReturn : undefined);
        assert.equal(outcome.caught, item.mode === 'throw' ? recoveryPrimary : undefined);
        assert.equal(recoveryInventoryMatches(owner, item.fixture.originals), true);
        assert.equal(isRecoveryQuarantined(owner), false);
        routeClean += 1;
      } else {
        assert.equal(outcome.threw, true);
        assert.ok(outcome.caught instanceof AggregateError);
        assert.equal(outcome.caught.primaryThrown, item.mode !== 'return');
        assert.equal(outcome.caught.cause, item.mode === 'throw' ? recoveryPrimary : undefined);
        assert.deepEqual(outcome.caught.restorationFailures.map(entry => entry.index), [10, 5, 0]);
        assert.deepEqual(outcome.caught.attempts, [10,9,8,7,6,5,4,3,2,1,0]);
        assert.equal(isRecoveryQuarantined(owner), true);
        assert.throws(() => runCompiledRecovery(item.fixture, [], 'return'),
          /restoration quarantine/);
        routeQuarantined += 1;
      }
    }
    assert.equal(routeClean, 3);
    assert.equal(routeQuarantined, 3);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-INTRINSIC-ROUTE v342 clean=3 quarantined=3 sharedCalls=0');

    // v343: exercise the compiled route under simultaneous late intrinsic replacements.
    const tamperTargets = [
      [faultPlanIteratorPrototype, 'next'],
      [Array.prototype, Symbol.iterator],
      [Set.prototype, 'has'], [Set.prototype, 'add'],
      [Object, 'freeze'], [Object, 'is'], [Object, 'isExtensible'],
      [Object, 'create'], [Reflect, 'apply'],
      [WeakMap.prototype, 'get'], [WeakSet.prototype, 'has'],
      [WeakSet.prototype, 'add'], [WeakSet.prototype, 'delete'],
    ];
    const tamperSaved = tamperTargets.map(([owner, key]) =>
      [owner, key, intrinsicGetOwnPropertyDescriptor(owner, key)]);
    const tamperCases = [];
    for (const mode of ['return', 'throw', 'undefined']) {
      for (const plan of [[], [0], [10, 5, 0], [0,1,2,3,4,5,6,7,8,9,10]]) {
        tamperCases.push({ fixture: makeRecoveryFixture(), plan, mode });
      }
    }
    const tamperOutcomes = [];
    let tamperCalls = 0;
    const recoveryTamperPoison = () => {
      tamperCalls += 1;
      throw new Error('unexpected dynamic recovery intrinsic');
    };
    let tamperInstalled = 0;
    try {
      for (let i = 0; i < tamperSaved.length; i += 1) {
        const owner = tamperSaved[i][0];
        const key = tamperSaved[i][1];
        const descriptor = tamperSaved[i][2];
        intrinsicDefineProperty(owner, key, {
          configurable: true, writable: true, enumerable: descriptor.enumerable,
          value: recoveryTamperPoison,
        });
        tamperInstalled += 1;
      }
      for (let i = 0; i < tamperCases.length; i += 1) {
        const item = tamperCases[i];
        let result;
        let caught;
        let threw = false;
        try { result = runCompiledRecovery(item.fixture, item.plan, item.mode); }
        catch (error) { threw = true; caught = error; }
        appendSnapshotEntry(tamperOutcomes, { result, caught, threw });
      }
    } finally {
      for (let i = tamperInstalled - 1; i >= 0; i -= 1) {
        intrinsicDefineProperty(tamperSaved[i][0], tamperSaved[i][1], tamperSaved[i][2]);
      }
    }
    assert.equal(tamperCalls, 0);
    for (const [owner, key, descriptor] of tamperSaved) {
      assert.deepEqual(intrinsicGetOwnPropertyDescriptor(owner, key), descriptor);
    }
    let tamperClean = 0;
    let tamperQuarantined = 0;
    let tamperRestorationFailures = 0;
    for (let i = 0; i < tamperCases.length; i += 1) {
      const item = tamperCases[i];
      const outcome = tamperOutcomes[i];
      const owner = item.fixture.owner;
      assert.equal(intrinsicReflectApply(intrinsicWeakSetHas, recoveryActive, [owner]), false);
      if (!item.plan.length) {
        assert.equal(outcome.threw, item.mode !== 'return');
        assert.equal(outcome.result, item.mode === 'return' ? recoveryReturn : undefined);
        assert.equal(outcome.caught, item.mode === 'throw' ? recoveryPrimary : undefined);
        assert.equal(recoveryInventoryMatches(owner, item.fixture.originals), true);
        assert.equal(isRecoveryQuarantined(owner), false);
        tamperClean += 1;
      } else {
        const error = outcome.caught;
        const expected = [...item.plan].sort((a, b) => b - a);
        assert.equal(outcome.threw, true);
        assert.ok(error instanceof AggregateError);
        assert.equal(error.primaryThrown, item.mode !== 'return');
        assert.equal(Object.hasOwn(error, 'cause'), item.mode !== 'return');
        assert.equal(error.cause, item.mode === 'throw' ? recoveryPrimary : undefined);
        assert.equal(error.errors.length, expected.length + Number(error.primaryThrown));
        if (error.primaryThrown) assert.equal(error.errors[0], error.cause);
        assert.deepEqual(error.restorationFailures.map(entry => entry.index), expected);
        for (let j = 0; j < expected.length; j += 1) {
          assert.equal(error.errors[j + Number(error.primaryThrown)], error.restorationFailures[j].error);
        }
        assert.deepEqual(error.attempts, [10,9,8,7,6,5,4,3,2,1,0]);
        assert.equal(isRecoveryQuarantined(owner), true);
        assert.throws(() => runCompiledRecovery(item.fixture, [], 'return'),
          /restoration quarantine/);
        tamperQuarantined += 1;
        tamperRestorationFailures += expected.length;
      }
    }
    assert.equal(tamperClean, 3);
    assert.equal(tamperQuarantined, 9);
    assert.equal(tamperRestorationFailures, 45);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-COMBINED-ROUTE v343 targets=13 clean=3 quarantined=9 failures=45 dynamicCalls=0');

    // v344: exhaustive coverage of the eleven-bit fault space and all primary modes.
    // Generate the independent oracle from arithmetic division, not the core bitmask.
    let exhaustiveCases = 0;
    let exhaustiveClean = 0;
    let exhaustiveQuarantined = 0;
    let exhaustiveFailures = 0;
    let exhaustiveDescriptors = 0;
    let exhaustiveAttempts = 0;
    const exhaustiveHistogram = Array(12).fill(0);
    const exhaustiveEvidence = createHash('sha256');
    const exhaustiveRecords = [];
    exhaustiveEvidence.update('PALACO-RECOVERY-MASK-EVIDENCE-v344\\0', 'utf8');
    for (let mask = 0; mask < 2048; mask += 1) {
      const expectedIndices = [];
      let remainder = mask;
      for (let index = 0; index < 11; index += 1) {
        if (remainder % 2 === 1) expectedIndices.push(index);
        remainder = Math.floor(remainder / 2);
      }
      exhaustiveHistogram[expectedIndices.length] += 1;
      const expectedReverse = expectedIndices.slice().reverse();
      for (const mode of ['return', 'throw', 'undefined']) {
        const fixture = makeRecoveryFixture();
        const owner = fixture.owner;
        // Alternate input ordering to check canonical reverse restoration ordering.
        const plan = mode === 'throw' ? expectedReverse.slice() : expectedIndices.slice();
        let returned;
        let caught;
        let threw = false;
        try { returned = runCompiledRecovery(fixture, plan, mode); }
        catch (error) { threw = true; caught = error; }
        assert.equal(intrinsicReflectApply(intrinsicWeakSetHas, recoveryActive, [owner]), false);
        assert.equal(isRecoveryQuarantined(owner), mask !== 0);
        let observedIndices = [];
        if (mask === 0) {
          assert.equal(threw, mode !== 'return');
          assert.equal(caught, mode === 'throw' ? recoveryPrimary : undefined);
          assert.equal(returned, mode === 'return' ? recoveryReturn : undefined);
          assert.equal(recoveryInventoryMatches(owner, fixture.originals), true);
          exhaustiveClean += 1;
        } else {
          assert.equal(threw, true);
          assert.equal(returned, undefined);
          assert.ok(caught instanceof AggregateError);
          assert.equal(caught.message, 'replay restoration failed');
          assert.equal(caught.primaryThrown, mode !== 'return');
          assert.equal(Object.hasOwn(caught, 'cause'), mode !== 'return');
          assert.equal(caught.cause, mode === 'throw' ? recoveryPrimary : undefined);
          assert.equal(caught.integrityIncident, undefined);
          assert.equal(caught.errors.length, expectedReverse.length + Number(mode !== 'return'));
          if (mode !== 'return') assert.equal(caught.errors[0], caught.cause);
          observedIndices = caught.restorationFailures.map(entry => entry.index);
          assert.deepEqual(observedIndices, expectedReverse);
          assert.deepEqual(caught.attempts, [10,9,8,7,6,5,4,3,2,1,0]);
          for (let j = 0; j < observedIndices.length; j += 1) {
            const failure = caught.restorationFailures[j];
            assert.ok(failure.error instanceof TypeError);
            assert.equal(failure.key, 'slot' + expectedReverse[j]);
            assert.equal(caught.errors[j + Number(mode !== 'return')], failure.error);
          }
          assert.throws(() => runCompiledRecovery(fixture, [], 'return'),
            /restoration quarantine/);
          exhaustiveQuarantined += 1;
          exhaustiveFailures += observedIndices.length;
          exhaustiveAttempts += caught.attempts.length;
        }
        let descriptorBits = '';
        for (let index = 0; index < 11; index += 1) {
          const [key, original] = fixture.originals[index];
          const locked = expectedIndices.includes(index);
          const actual = intrinsicGetOwnPropertyDescriptor(owner, key);
          const expected = locked ? {
            configurable: false, enumerable: original?.enumerable ?? false,
            writable: false, value: recoveryReplacement,
          } : original;
          assert.deepEqual(actual, expected);
          descriptorBits += actual && actual.value === recoveryReplacement ? '1' : '0';
          exhaustiveDescriptors += 1;
        }
        const evidenceRecord = mask + ':' + mode + ':' +
          Number(isRecoveryQuarantined(owner)) + ':' +
          observedIndices.join(',') + ':' + descriptorBits + '\\n';
        exhaustiveEvidence.update(evidenceRecord, 'utf8');
        exhaustiveRecords.push(evidenceRecord);
        exhaustiveCases += 1;
      }
    }
    assert.equal(exhaustiveCases, 6144);
    assert.equal(exhaustiveClean, 3);
    assert.equal(exhaustiveQuarantined, 6141);
    assert.equal(exhaustiveFailures, 33792);
    assert.equal(exhaustiveDescriptors, 67584);
    assert.equal(exhaustiveAttempts, 67551);
    assert.deepEqual(exhaustiveHistogram, [1,11,55,165,330,462,462,330,165,55,11,1]);
    const exhaustiveDigest = exhaustiveEvidence.digest('hex');
    // Independent serialization oracle, with no transaction-result dependency.
    const expectedEvidence = createHash('sha256');
    expectedEvidence.update('PALACO-RECOVERY-MASK-EVIDENCE-v344\\0', 'utf8');
    for (let mask = 0; mask < 2048; mask += 1) {
      const bits = mask.toString(2).padStart(11, '0').split('').reverse().join('');
      const descending = [];
      for (let index = 10; index >= 0; index -= 1) {
        if (bits[index] === '1') descending.push(index);
      }
      for (const mode of ['return', 'throw', 'undefined']) {
        expectedEvidence.update(mask + ':' + mode + ':' + Number(mask !== 0) +
          ':' + descending.join(',') + ':' + bits + '\\n', 'utf8');
      }
    }
    assert.equal(exhaustiveDigest, expectedEvidence.digest('hex'));

    // v345: independently generated Python hashlib reference, pinned in source.
    const historicalRecoveryDigest = '4293878461e124be9bba7333e45ff2119f03fd7626cee31715ef4dbd651780a9';
    const historicalRecoveryDomain = Buffer.from('PALACO-RECOVERY-MASK-EVIDENCE-v344\\0', 'utf8');
    const historicalRecoveryPayload = Buffer.from(exhaustiveRecords.join(''), 'utf8');
    assert.equal(exhaustiveRecords.length, 6144);
    assert.equal(historicalRecoveryPayload.length, 237313);
    assert.equal(exhaustiveDigest, historicalRecoveryDigest);
    const verifyHistoricalRecovery = (payload) => {
      if (!Buffer.isBuffer(payload) || payload.length !== 237313) {
        throw new Error('historical recovery evidence size');
      }
      const digest = createHash('sha256').update(historicalRecoveryDomain)
        .update(payload).digest('hex');
      if (digest !== historicalRecoveryDigest) throw new Error('historical recovery evidence digest');
      return digest;
    };
    assert.equal(verifyHistoricalRecovery(historicalRecoveryPayload), historicalRecoveryDigest);
    const reordered = exhaustiveRecords.slice();
    [reordered[0], reordered[1]] = [reordered[1], reordered[0]];
    const substituted = exhaustiveRecords.slice();
    substituted[1] = substituted[0];
    const changed = Buffer.from(historicalRecoveryPayload);
    changed[0] ^= 1;
    const changedTail = Buffer.from(historicalRecoveryPayload);
    changedTail[changedTail.length - 1] ^= 1;
    for (const invalid of [Buffer.from(reordered.join('')), Buffer.from(substituted.join('')),
      changed, changedTail]) {
      assert.throws(() => verifyHistoricalRecovery(invalid), /historical recovery evidence digest|historical recovery evidence size/);
    }
    for (const invalid of [null, new Uint8Array(historicalRecoveryPayload),
      historicalRecoveryPayload.subarray(1), historicalRecoveryPayload.subarray(0, -1),
      Buffer.concat([historicalRecoveryPayload, Buffer.from([10])]),
      Buffer.from(exhaustiveRecords.slice(1).join(''))]) {
      assert.throws(() => verifyHistoricalRecovery(invalid), /historical recovery evidence size/);
    }
    assert.equal(verifyHistoricalRecovery(historicalRecoveryPayload), historicalRecoveryDigest);
    console.log('RESOURCE-REPLAY-HISTORICAL v345 records=6144 bytes=237313 rejected=10 sha256=' +
      historicalRecoveryDigest);

    // v346: preserve the historical escape bytes; bind them in a new binary domain.
    // Python hashlib/struct independently reproduce the pinned frame digest.
    const historicalFrameDomain = Buffer.from('PALACO-RECOVERY-EVIDENCE-FRAME-v346\0', 'utf8');
    const historicalFrameLength = Buffer.alloc(8);
    historicalFrameLength.writeBigUInt64BE(BigInt(historicalRecoveryPayload.length));
    const historicalFrameAnchor = Buffer.from(historicalRecoveryDigest, 'hex');
    const historicalFrame = Buffer.concat([historicalFrameDomain, historicalFrameLength,
      historicalFrameAnchor, historicalRecoveryPayload]);
    const historicalFrameDigest = 'b21cfe41f73015126ae8d221dc4e2df6b16762e071a3dbaeb4a0108058567b99';
    assert.equal(historicalFrameDomain.length, 36);
    assert.equal(historicalFrame.length, 237389);
    const verifyHistoricalFrame = (candidate) => {
      if (intrinsicIsProxy(candidate) || !Buffer.isBuffer(candidate) ||
          candidate.length !== 237389) throw new Error('historical frame size');
      if (!candidate.subarray(0, 36).equals(historicalFrameDomain)) {
        throw new Error('historical frame domain');
      }
      if (candidate.readBigUInt64BE(36) !== 237313n) throw new Error('historical frame length');
      if (!candidate.subarray(44, 76).equals(historicalFrameAnchor)) {
        throw new Error('historical frame anchor');
      }
      verifyHistoricalRecovery(candidate.subarray(76));
      const digest = createHash('sha256').update(candidate).digest('hex');
      if (digest !== historicalFrameDigest) throw new Error('historical frame digest');
      return digest;
    };
    assert.equal(verifyHistoricalFrame(historicalFrame), historicalFrameDigest);
    let historicalFrameRejected = 0;
    for (const [offset, reason] of [[0, /domain/], [35, /domain/],
      [36, /length/], [43, /length/], [44, /anchor/], [75, /anchor/],
      [76, /evidence digest/], [237388, /evidence digest/]]) {
      const altered = Buffer.from(historicalFrame);
      altered[offset] ^= 1;
      assert.throws(() => verifyHistoricalFrame(altered), reason);
      historicalFrameRejected += 1;
    }
    for (const invalid of [null, new Uint8Array(historicalFrame),
      new Proxy(historicalFrame, {}), historicalFrame.subarray(1),
      historicalFrame.subarray(0, -1), Buffer.concat([historicalFrame, Buffer.from([0])])]) {
      assert.throws(() => verifyHistoricalFrame(invalid), /historical frame size/);
      historicalFrameRejected += 1;
    }
    assert.equal(historicalFrameRejected, 14);
    assert.equal(verifyHistoricalFrame(historicalFrame), historicalFrameDigest);
    assert.equal(verifyHistoricalRecovery(historicalRecoveryPayload), historicalRecoveryDigest);
    console.log('RESOURCE-REPLAY-HISTORICAL-FRAME v346 bytes=237389 rejected=14 sha256=' +
      historicalFrameDigest);

    // v347: snapshot fixed backing before validation; return primitives only.
    const historicalBackingLengthGetter = intrinsicGetOwnPropertyDescriptor(
      ArrayBuffer.prototype, 'byteLength').get;
    const historicalSnapshot = (source, size) => {
      if (intrinsicIsProxy(source) || !frameIsUint8Array(source)) {
        throw new Error('historical snapshot type');
      }
      let proto = intrinsicGetPrototypeOf(source);
      let depth = 0;
      while (proto !== null && proto !== frameBufferPrototype) {
        if (intrinsicIsProxy(proto) || ++depth > 64) throw new Error('historical snapshot type');
        proto = intrinsicGetPrototypeOf(proto);
      }
      if (proto !== frameBufferPrototype) throw new Error('historical snapshot type');
      const backing = intrinsicReflectApply(frameBackingGetter, source, []);
      if (frameIsShared(backing)) throw new Error('historical snapshot shared backing');
      if (frameResizableGetter && intrinsicReflectApply(frameResizableGetter, backing, [])) {
        throw new Error('historical snapshot resizable backing');
      }
      // v349: distinguish detached backing from an ordinary wrong-size view.
      if (intrinsicReflectApply(historicalBackingLengthGetter, backing, []) === 0) {
        throw new Error('historical snapshot empty or detached backing');
      }
      if (intrinsicReflectApply(frameLengthGetter, source, []) !== size) {
        throw new Error('historical snapshot size');
      }
      const copy = intrinsicBufferAlloc(size);
      for (let i = 0; i < size; i += 1) copy[i] = source[i];
      return copy;
    };
    const historicalSnapshotHash = (bytes, domain) => {
      const hash = createHash('sha256');
      if (domain) intrinsicReflectApply(intrinsicHashUpdate, hash, [domain]);
      intrinsicReflectApply(intrinsicHashUpdate, hash, [bytes]);
      return intrinsicReflectApply(intrinsicHashDigest, hash, ['hex']);
    };
    const captureHistoricalFrame = (source) => {
      const copy = historicalSnapshot(source, 237389);
      for (let i = 0; i < 36; i += 1) {
        if (copy[i] !== historicalFrameDomain[i]) throw new Error('historical frame domain');
      }
      let declared = 0n;
      for (let i = 36; i < 44; i += 1) {
        declared = (declared << 8n) | intrinsicBigIntConverter(copy[i]);
      }
      if (declared !== 237313n) throw new Error('historical frame length');
      for (let i = 0; i < 32; i += 1) {
        if (copy[44+i] !== historicalFrameAnchor[i]) throw new Error('historical frame anchor');
      }
      const payload = intrinsicBufferAlloc(237313);
      for (let i = 0; i < 237313; i += 1) payload[i] = copy[76+i];
      if (historicalSnapshotHash(payload, historicalRecoveryDomain) !== historicalRecoveryDigest) {
        throw new Error('historical recovery evidence digest');
      }
      if (historicalSnapshotHash(copy) !== historicalFrameDigest) {
        throw new Error('historical frame digest');
      }
      return snapshotFreeze({ digest: historicalFrameDigest, bytes: 237389,
        historicalDigest: historicalRecoveryDigest });
    };
    const historicalReceipt = captureHistoricalFrame(historicalFrame);
    assert.deepEqual(historicalReceipt, { digest: historicalFrameDigest, bytes: 237389,
      historicalDigest: historicalRecoveryDigest });
    assert.equal(Object.isFrozen(historicalReceipt), true);
    let historicalSnapshotDenied = 0;
    let historicalSnapshotAccepted = 0;
    let historicalShadowCalls = 0;
    for (const prefix of [0,7,64]) {
      const storage = Buffer.alloc(prefix + 237389 + 13, 0xa5);
      historicalFrame.copy(storage, prefix);
      const view = storage.subarray(prefix, prefix + 237389);
      const alias = view.subarray(0);
      for (const key of ['length','buffer','byteLength','byteOffset','subarray','equals','readBigUInt64BE']) {
        intrinsicDefineProperty(view, key, { configurable: true, get() {
          historicalShadowCalls += 1;
          throw new Error('unexpected historical shadow');
        } });
      }
      assert.deepEqual(captureHistoricalFrame(view), historicalReceipt);
      historicalSnapshotAccepted += 1;
      for (const offset of [0,35,36,43,44,75,76,237388]) {
        alias[offset] ^= 1;
        try {
          assert.throws(() => captureHistoricalFrame(view), /historical (frame|recovery evidence)/);
          historicalSnapshotDenied += 1;
          assert.equal(historicalReceipt.digest, historicalFrameDigest);
        } finally { alias[offset] ^= 1; }
        assert.deepEqual(captureHistoricalFrame(view), historicalReceipt);
        historicalSnapshotAccepted += 1;
      }
      const shared = Buffer.from(new SharedArrayBuffer(prefix + 237389), prefix, 237389);
      historicalFrame.copy(shared);
      assert.throws(() => captureHistoricalFrame(shared), /shared backing/);
      historicalSnapshotDenied += 1;
      if (frameResizableGetter) {
        const backing = new ArrayBuffer(prefix + 237389, { maxByteLength: prefix + 237390 });
        const resizable = Buffer.from(backing, prefix, 237389);
        historicalFrame.copy(resizable);
        assert.throws(() => captureHistoricalFrame(resizable), /resizable backing/);
      }
    }
    assert.equal(historicalSnapshotDenied, 27);
    assert.equal(historicalSnapshotAccepted, 27);
    assert.equal(historicalShadowCalls, 0);
    assert.equal(verifyHistoricalFrame(historicalFrame), historicalFrameDigest);
    console.log('RESOURCE-REPLAY-HISTORICAL-SNAPSHOT v347 denied=27 accepted=27 shadowCalls=0');

    // v348: simultaneous late replacements during historical snapshot verification.
    const historicalTamperTargets = [
      [Buffer, 'isBuffer'], [Buffer, 'alloc'],
      [Buffer.prototype, 'subarray'], [Buffer.prototype, 'equals'],
      [Buffer.prototype, 'readBigUInt64BE'], [Object, 'freeze'],
      [Object, 'getPrototypeOf'], [Object, 'getOwnPropertyDescriptor'],
      [Reflect, 'apply'], [nodeTypes, 'isUint8Array'],
      [nodeTypes, 'isSharedArrayBuffer'],
      [intrinsicGetPrototypeOf(hashMethodProbe), 'update'],
      [intrinsicGetPrototypeOf(hashMethodProbe), 'digest'],
    ];
    // Hash methods can be inherited: resolve the actual owning descriptor.
    const historicalTamperSaved = historicalTamperTargets.map(([target, key]) => {
      let owner = target;
      while (owner !== null && !intrinsicGetOwnPropertyDescriptor(owner, key)) {
        owner = intrinsicGetPrototypeOf(owner);
      }
      if (!owner) throw new Error('historical tamper target missing');
      return [owner, key, intrinsicGetOwnPropertyDescriptor(owner, key)];
    });
    const historicalTamperCases = [];
    for (const prefix of [0,7,64]) {
      const storage = Buffer.alloc(prefix + 237389 + 13, 0xa5);
      historicalFrame.copy(storage, prefix);
      const view = storage.subarray(prefix, prefix + 237389);
      historicalTamperCases.push({ view, offset: -1, reason: null });
      for (const [offset, reason] of [[0,'historical frame domain'],
        [36,'historical frame length'], [44,'historical frame anchor'],
        [76,'historical recovery evidence digest'], [237388,'historical recovery evidence digest']]) {
        historicalTamperCases.push({ view, offset, reason });
      }
      const shared = Buffer.from(new SharedArrayBuffer(prefix + 237389), prefix, 237389);
      historicalFrame.copy(shared);
      historicalTamperCases.push({ view: shared, offset: -1,
        reason: 'historical snapshot shared backing' });
    }
    let historicalTamperCalls = 0;
    const historicalTamperPoison = () => {
      historicalTamperCalls += 1;
      throw new Error('unexpected historical runtime call');
    };
    const historicalTamperOutcomes = [];
    let historicalTamperInstalled = 0;
    try {
      for (let i = 0; i < historicalTamperSaved.length; i += 1) {
        const [owner, key, descriptor] = historicalTamperSaved[i];
        intrinsicDefineProperty(owner, key, {
          configurable: descriptor.configurable, enumerable: descriptor.enumerable,
          writable: descriptor.writable, value: historicalTamperPoison,
        });
        historicalTamperInstalled += 1;
      }
      for (let i = 0; i < historicalTamperCases.length; i += 1) {
        const item = historicalTamperCases[i];
        let result;
        let error;
        if (item.offset >= 0) item.view[item.offset] ^= 1;
        try { result = captureHistoricalFrame(item.view); }
        catch (caught) { error = caught; }
        finally { if (item.offset >= 0) item.view[item.offset] ^= 1; }
        appendSnapshotEntry(historicalTamperOutcomes, { result, error });
      }
    } finally {
      for (let i = historicalTamperInstalled - 1; i >= 0; i -= 1) {
        intrinsicDefineProperty(historicalTamperSaved[i][0], historicalTamperSaved[i][1],
          historicalTamperSaved[i][2]);
      }
    }
    assert.equal(historicalTamperCalls, 0);
    for (const [owner,key,descriptor] of historicalTamperSaved) {
      assert.deepEqual(intrinsicGetOwnPropertyDescriptor(owner,key), descriptor);
    }
    let historicalTamperAccepted = 0;
    let historicalTamperRejected = 0;
    for (let i = 0; i < historicalTamperCases.length; i += 1) {
      const item = historicalTamperCases[i];
      const outcome = historicalTamperOutcomes[i];
      if (item.reason === null) {
        assert.equal(outcome.error, undefined);
        assert.deepEqual(outcome.result, historicalReceipt);
        assert.notEqual(outcome.result, historicalReceipt);
        assert.equal(Object.isFrozen(outcome.result), true);
        historicalTamperAccepted += 1;
      } else {
        assert.equal(outcome.result, undefined);
        assert.equal(outcome.error?.message, item.reason);
        historicalTamperRejected += 1;
      }
      assert.equal(historicalReceipt.digest, historicalFrameDigest);
      assert.equal(historicalReceipt.historicalDigest, historicalRecoveryDigest);
    }
    assert.equal(historicalTamperAccepted, 3);
    assert.equal(historicalTamperRejected, 18);
    assert.deepEqual(captureHistoricalFrame(historicalFrame), historicalReceipt);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-HISTORICAL-TAMPER v348 targets=13 accepted=3 rejected=18 calls=0');

    // v349: fail closed on invalid backing and prototype admission.
    let historicalAdmissionDenied = 0;
    let historicalAdmissionAccepted = 0;
    let historicalAdmissionTraps = 0;
    const historicalAdmissionPoison = () => {
      historicalAdmissionTraps += 1;
      throw new Error('unexpected historical admission trap');
    };
    const historicalAdmissionHandler = {
      get: historicalAdmissionPoison, getPrototypeOf: historicalAdmissionPoison,
      getOwnPropertyDescriptor: historicalAdmissionPoison,
      ownKeys: historicalAdmissionPoison,
    };
    const denyHistoricalAdmission = (value, reason) => {
      assert.throws(() => captureHistoricalFrame(value), reason);
      historicalAdmissionDenied += 1;
      assert.equal(historicalReceipt.digest, historicalFrameDigest);
      assert.equal(historicalReceipt.historicalDigest, historicalRecoveryDigest);
      assert.equal(historicalReceipt.bytes, 237389);
    };
    for (const prefix of [0,7,64]) {
      const backing = new ArrayBuffer(prefix + 237389 + 13);
      const view = Buffer.from(backing, prefix, 237389);
      historicalFrame.copy(view);
      const alias = Buffer.from(backing, prefix, 237389);
      assert.deepEqual(captureHistoricalFrame(view), historicalReceipt);
      historicalAdmissionAccepted += 1;
      denyHistoricalAdmission(new Proxy(view, historicalAdmissionHandler), /historical snapshot type/);
      const revoked = Proxy.revocable(view, historicalAdmissionHandler);
      revoked.revoke();
      denyHistoricalAdmission(revoked.proxy, /historical snapshot type/);
      const forged = Object.create(Buffer.prototype);
      denyHistoricalAdmission(forged, /historical snapshot type/);
      const plain = new Uint8Array(backing, prefix, 237389);
      denyHistoricalAdmission(plain, /historical snapshot type/);
      const poisonedPrototype = Buffer.from(historicalFrame);
      Object.setPrototypeOf(poisonedPrototype, new Proxy(Buffer.prototype, historicalAdmissionHandler));
      denyHistoricalAdmission(poisonedPrototype, /historical snapshot type/);
      const tooDeep = Buffer.from(historicalFrame);
      let chain = Buffer.prototype;
      for (let depth = 0; depth < 65; depth += 1) chain = Object.create(chain);
      Object.setPrototypeOf(tooDeep, chain);
      denyHistoricalAdmission(tooDeep, /historical snapshot type/);
      const exactDepth = Buffer.from(historicalFrame);
      chain = Buffer.prototype;
      for (let depth = 0; depth < 64; depth += 1) chain = Object.create(chain);
      Object.setPrototypeOf(exactDepth, chain);
      assert.deepEqual(captureHistoricalFrame(exactDepth), historicalReceipt);
      historicalAdmissionAccepted += 1;
      structuredClone(backing, { transfer: [backing] });
      assert.equal(intrinsicReflectApply(historicalBackingLengthGetter, backing, []), 0);
      denyHistoricalAdmission(view, /historical snapshot empty or detached backing/);
      denyHistoricalAdmission(alias, /historical snapshot empty or detached backing/);
      assert.deepEqual(captureHistoricalFrame(historicalFrame), historicalReceipt);
      historicalAdmissionAccepted += 1;
    }
    denyHistoricalAdmission(Buffer.alloc(0), /historical snapshot empty or detached backing/);
    assert.equal(historicalAdmissionDenied, 25);
    assert.equal(historicalAdmissionAccepted, 9);
    assert.equal(historicalAdmissionTraps, 0);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-HISTORICAL-ADMISSION v349 denied=25 accepted=9 traps=0');

    // v350: cross-realm backing identity, transfer continuity and receipt isolation.
    // VM contexts exercise realm boundaries, not a security sandbox.
    const historicalForeignRealm = createReplayContext(Object.create(null));
    let historicalRealmAccepted = 0;
    let historicalRealmDenied = 0;
    let historicalRealmResizable = 0;
    let historicalRealmGetterCalls = 0;
    const historicalRealmAccept = (candidate) => {
      const receipt = captureHistoricalFrame(candidate);
      assert.deepEqual(receipt, historicalReceipt);
      assert.notEqual(receipt, historicalReceipt);
      assert.equal(Object.isFrozen(receipt), true);
      historicalRealmAccepted += 1;
    };
    const historicalRealmReject = (candidate, reason) => {
      assert.throws(() => captureHistoricalFrame(candidate), reason);
      assert.equal(historicalReceipt.digest, historicalFrameDigest);
      assert.equal(historicalReceipt.historicalDigest, historicalRecoveryDigest);
      historicalRealmDenied += 1;
    };
    for (const prefix of [0,7,64]) {
      const size = prefix + 237389 + 13;
      const foreignBacking = runReplayInContext(
        'new ArrayBuffer(' + size + ')', historicalForeignRealm);
      const foreignSharedBacking = runReplayInContext(
        'new SharedArrayBuffer(' + size + ')', historicalForeignRealm);
      assert.equal(foreignBacking instanceof ArrayBuffer, false);
      assert.equal(foreignSharedBacking instanceof SharedArrayBuffer, false);
      assert.equal(frameIsShared(foreignBacking), false);
      assert.equal(frameIsShared(foreignSharedBacking), true);
      const foreignView = Buffer.from(foreignBacking, prefix, 237389);
      const foreignAlias = Buffer.from(foreignBacking, prefix, 237389);
      const foreignSharedView = Buffer.from(foreignSharedBacking, prefix, 237389);
      historicalFrame.copy(foreignView);
      historicalFrame.copy(foreignSharedView);
      historicalRealmAccept(foreignView);
      for (const key of ['buffer','length','byteLength','byteOffset']) {
        intrinsicDefineProperty(foreignAlias, key, {
          configurable: true, get() {
            historicalRealmGetterCalls += 1;
            throw new Error('unexpected foreign historical getter');
          },
        });
        intrinsicDefineProperty(foreignSharedView, key, {
          configurable: true, get() {
            historicalRealmGetterCalls += 1;
            throw new Error('unexpected foreign shared getter');
          },
        });
      }
      historicalRealmAccept(foreignAlias);
      historicalRealmReject(foreignSharedView, /shared backing/);
      const rawForeign = runReplayInContext('new Uint8Array(237389)', historicalForeignRealm);
      historicalRealmReject(rawForeign, /historical snapshot type/);
      const foreignProxy = runReplayInContext(
        'new Proxy(new Uint8Array(237389), {})', historicalForeignRealm);
      historicalRealmReject(foreignProxy, /historical snapshot type/);
      const foreignRevoked = runReplayInContext(
        '(() => { const p = Proxy.revocable(new Uint8Array(237389), {}); p.revoke(); return p.proxy; })()',
        historicalForeignRealm);
      historicalRealmReject(foreignRevoked, /historical snapshot type/);
      foreignView[76] ^= 1;
      try {
        historicalRealmReject(foreignAlias, /historical recovery evidence digest/);
        historicalRealmAccept(historicalFrame);
      } finally { foreignView[76] ^= 1; }
      historicalRealmAccept(foreignAlias);
      const moved = structuredClone(foreignBacking, { transfer: [foreignBacking] });
      historicalRealmReject(foreignView, /empty or detached backing/);
      historicalRealmReject(foreignAlias, /empty or detached backing/);
      const movedView = Buffer.from(moved, prefix, 237389);
      historicalRealmAccept(movedView);
      movedView[44] ^= 1;
      try {
        historicalRealmReject(movedView, /historical frame anchor/);
      } finally { movedView[44] ^= 1; }
      historicalRealmAccept(movedView);
      if (frameResizableGetter) {
        const foreignResizable = runReplayInContext(
          'new ArrayBuffer(' + size + ', { maxByteLength: ' + (size + 1) + ' })',
          historicalForeignRealm);
        assert.equal(intrinsicReflectApply(frameResizableGetter, foreignResizable, []), true);
        const resizableView = Buffer.from(foreignResizable, prefix, 237389);
        historicalFrame.copy(resizableView);
        historicalRealmReject(resizableView, /resizable backing/);
        historicalRealmReject(resizableView.subarray(0), /resizable backing/);
        historicalRealmResizable += 2;
      }
    }
    assert.equal(historicalRealmAccepted, 18);
    assert.equal(historicalRealmDenied, 24 + historicalRealmResizable);
    assert.equal(historicalRealmResizable, frameResizableGetter ? 6 : 0);
    assert.equal(historicalRealmGetterCalls, 0);
    assert.deepEqual(captureHistoricalFrame(historicalFrame), historicalReceipt);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-HISTORICAL-REALM v350 accepted=18 rejected=' +
      historicalRealmDenied + ' resizable=' + historicalRealmResizable + ' getterCalls=0');

    // v352: content-bound transfer receipts, not signatures or proof of ownership.
    const transferChainDomain = Buffer.from('PALACO-HISTORICAL-TRANSFER-RECEIPT-v352\0', 'utf8');
    const transferChainZero = '0'.repeat(64);
    const transferChainFields = ['chain','generation','previous','frame','history','bytes','digest'];
    const transferChainHash = (chain, generation, previous, frame, history, bytes) =>
      createHash('sha256').update(transferChainDomain)
        .update(JSON.stringify([chain,generation,previous,frame,history,bytes]), 'utf8').digest('hex');
    const issueTransferReceipt = (chain, generation, previous, verified) => {
      if (verified.digest !== historicalFrameDigest ||
          verified.historicalDigest !== historicalRecoveryDigest || verified.bytes !== 237389) {
        throw new Error('transfer receipt content');
      }
      const fields = { chain, generation, previous, frame: verified.digest,
        history: verified.historicalDigest, bytes: verified.bytes };
      return Object.freeze({ ...fields, digest: transferChainHash(chain, generation, previous,
        fields.frame, fields.history, fields.bytes) });
    };
    const transferChainSamples = [];
    const transferChainHeads = [];
    // Test-only verifier for plain, local receipt objects. The expected head is supplied separately.
    const verifyTransferChain = (records, chain, expectedHead) => {
      if (intrinsicIsProxy(records) || !Array.isArray(records) || records.length !== 6) {
        throw new Error('transfer chain length');
      }
      let previous = transferChainZero;
      for (let i = 0; i < 6; i += 1) {
        const entry = intrinsicGetOwnPropertyDescriptor(records, String(i));
        if (!entry || !intrinsicHasOwn(entry, 'value')) throw new Error('transfer chain record');
        const record = entry.value;
        if (!record || typeof record !== 'object' || intrinsicIsProxy(record) ||
            intrinsicGetPrototypeOf(record) !== Object.prototype ||
            intrinsicOwnKeys(record).length !== transferChainFields.length) {
          throw new Error('transfer chain record');
        }
        const values = Object.create(null);
        for (const field of transferChainFields) {
          const descriptor = intrinsicGetOwnPropertyDescriptor(record, field);
          if (!descriptor || !intrinsicHasOwn(descriptor, 'value')) throw new Error('transfer chain record');
          values[field] = descriptor.value;
        }
        if (values.chain !== chain || values.generation !== i || values.previous !== previous) {
          throw new Error('transfer chain continuity');
        }
        if (values.frame !== historicalFrameDigest || values.history !== historicalRecoveryDigest ||
            values.bytes !== 237389) throw new Error('transfer chain content');
        const digest = transferChainHash(chain, i, previous, values.frame, values.history, values.bytes);
        if (values.digest !== digest) throw new Error('transfer chain digest');
        previous = digest;
      }
      if (previous !== expectedHead) throw new Error('transfer chain head');
      return previous;
    };

    // v351: repeated ownership transfer with cumulative stale-reference rejection.
    // Receipt equality proves content continuity, not authenticated custody lineage.
    let transferStages = 0;
    let transferAccepted = 0;
    let transferStaleDenied = 0;
    let transferCorruptDenied = 0;
    let transferReceiptChecks = 0;
    for (const prefix of [0,7,64]) {
      let backing = runReplayInContext(
        'new ArrayBuffer(' + (prefix + 237389 + 13) + ')', historicalForeignRealm);
      const initialView = Buffer.from(backing, prefix, 237389);
      historicalFrame.copy(initialView);
      const stale = [];
      const receipts = [captureHistoricalFrame(initialView)];
      const chainId = 'historical-transfer-offset-' + prefix;
      const chainRecords = [issueTransferReceipt(chainId, 0, transferChainZero, receipts[0])];
      transferAccepted += 1;
      for (let generation = 1; generation <= 5; generation += 1) {
        const previous = backing;
        const previousView = Buffer.from(previous, prefix, 237389);
        const previousAlias = Buffer.from(previous, prefix, 237389);
        stale.push(previousView, previousAlias);
        backing = structuredClone(previous, { transfer: [previous] });
        assert.notEqual(backing, previous);
        assert.equal(intrinsicReflectApply(historicalBackingLengthGetter, previous, []), 0);
        const current = Buffer.from(backing, prefix, 237389);
        const currentAlias = Buffer.from(backing, prefix, 237389);
        const receipt = captureHistoricalFrame(current);
        assert.deepEqual(receipt, historicalReceipt);
        assert.notEqual(receipt, receipts[receipts.length - 1]);
        receipts.push(receipt);
        chainRecords.push(issueTransferReceipt(chainId, generation,
          chainRecords[chainRecords.length - 1].digest, receipt));
        transferAccepted += 1;
        for (const invalid of stale) {
          assert.throws(() => captureHistoricalFrame(invalid), /empty or detached backing/);
          transferStaleDenied += 1;
        }
        // Corruption of the current generation cannot alter historical receipts.
        const offset = 76 + generation * 101;
        currentAlias[offset] ^= 1;
        try {
          assert.throws(() => captureHistoricalFrame(current), /historical recovery evidence digest/);
          transferCorruptDenied += 1;
          for (const recorded of receipts) {
            assert.deepEqual(recorded, historicalReceipt);
            assert.equal(Object.isFrozen(recorded), true);
            transferReceiptChecks += 1;
          }
        } finally { currentAlias[offset] ^= 1; }
        assert.deepEqual(captureHistoricalFrame(current), historicalReceipt);
        transferAccepted += 1;
        transferStages += 1;
      }
      assert.equal(receipts.length, 6);
      assert.equal(new Set(receipts).size, 6);
      transferChainSamples.push(Object.freeze(chainRecords));
      transferChainHeads.push(chainRecords[5].digest);
    }
    assert.equal(transferStages, 15);
    assert.equal(transferAccepted, 33);
    assert.equal(transferStaleDenied, 90);
    assert.equal(transferCorruptDenied, 15);
    assert.equal(transferReceiptChecks, 60);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-HISTORICAL-TRANSFER v351 stages=15 accepted=33' +
      ' staleDenied=90 corruptDenied=15 receiptChecks=60');

    // v352: independently recheck the complete, observed transfer sequences.
    let transferChainAccepted = 0;
    let transferChainRejected = 0;
    let transferChainGetterCalls = 0;
    for (let i = 0; i < transferChainSamples.length; i += 1) {
      const records = transferChainSamples[i];
      const chain = records[0].chain;
      const head = transferChainHeads[i];
      assert.equal(verifyTransferChain(records, chain, head), head);
      transferChainAccepted += 1;
      assert.equal(new Set(records.map(record => record.digest)).size, 6);
      for (const record of records) assert.equal(Object.isFrozen(record), true);
      const swapped = records.slice();
      [swapped[1], swapped[2]] = [swapped[2], swapped[1]];
      const duplicated = records.slice();
      duplicated[2] = duplicated[1];
      const crossChain = records.slice();
      crossChain[3] = transferChainSamples[(i+1)%3][3];
      const brokenPrevious = records.slice();
      brokenPrevious[3] = { ...brokenPrevious[3], previous: transferChainZero };
      const brokenContent = records.slice();
      brokenContent[3] = { ...brokenContent[3], frame: transferChainZero };
      const brokenDigest = records.slice();
      brokenDigest[3] = { ...brokenDigest[3], digest: transferChainZero };
      const getterRecord = records.slice();
      getterRecord[3] = { ...getterRecord[3] };
      intrinsicDefineProperty(getterRecord[3], 'digest', { get() {
        transferChainGetterCalls += 1;
        throw new Error('unexpected transfer receipt getter');
      } });
      const proxyRecord = records.slice();
      proxyRecord[3] = new Proxy(proxyRecord[3], { get() {
        transferChainGetterCalls += 1;
        throw new Error('unexpected transfer receipt proxy');
      } });
      for (const invalid of [records.slice(1), records.slice(0,5), swapped, duplicated,
        crossChain, brokenPrevious, brokenContent, brokenDigest, getterRecord, proxyRecord]) {
        assert.throws(() => verifyTransferChain(invalid, chain, head), /transfer chain/);
        transferChainRejected += 1;
      }
      assert.throws(() => verifyTransferChain(records, chain, transferChainZero), /transfer chain head/);
      transferChainRejected += 1;
      assert.equal(verifyTransferChain(records, chain, head), head);
      transferChainAccepted += 1;
    }
    assert.equal(transferChainAccepted, 6);
    assert.equal(transferChainRejected, 33);
    assert.equal(transferChainGetterCalls, 0);
    assert.equal(new Set(transferChainHeads).size, 3);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-TRANSFER-CHAIN v352 chains=3 records=18 accepted=6 rejected=33 getters=0 heads=' +
      transferChainHeads.join(','));

    // v353: reference heads independently computed with Python hashlib and compact JSON.
    // These are pinned test-vector anchors, not externally authenticated checkpoints.
    const pinnedTransferHeads = Object.freeze({
      'historical-transfer-offset-0': '907bc16e55620fb18fef53a63b981ca7111af390b031d877c158a80701a40705',
      'historical-transfer-offset-7': 'ef123e77cb8e4148892999cc19f23d461fd1e3ceaf20f74c6dbd7b1174868012',
      'historical-transfer-offset-64': 'a52bd3c2e0ddbdccb60df469aa1344b3c159d388c66e9c438184c8d8fed16bd1',
    });
    const verifyPinnedTransferChain = (records, chain) => {
      if (typeof chain !== 'string' || !intrinsicHasOwn(pinnedTransferHeads, chain)) {
        throw new Error('transfer pinned chain identity');
      }
      return verifyTransferChain(records, chain, pinnedTransferHeads[chain]);
    };
    let pinnedAccepted = 0;
    let pinnedRollbackDenied = 0;
    let pinnedCrossDenied = 0;
    let pinnedIdentityDenied = 0;
    let pinnedGetterCalls = 0;
    for (let i = 0; i < transferChainSamples.length; i += 1) {
      const records = transferChainSamples[i];
      const chain = records[0].chain;
      const head = pinnedTransferHeads[chain];
      assert.equal(transferChainHeads[i], head);
      assert.equal(verifyPinnedTransferChain(records, chain), head);
      pinnedAccepted += 1;
      for (let generation = 0; generation < 5; generation += 1) {
        const prefix = records.slice(0, generation + 1);
        assert.throws(() => verifyPinnedTransferChain(prefix, chain), /transfer chain length/);
        pinnedRollbackDenied += 1;
        const replay = records.slice();
        replay[5] = records[generation];
        assert.throws(() => verifyPinnedTransferChain(replay, chain), /transfer chain continuity/);
        pinnedRollbackDenied += 1;
        assert.throws(() => verifyTransferChain(records, chain, records[generation].digest),
          /transfer chain head/);
        pinnedRollbackDenied += 1;
      }
      for (let j = 0; j < transferChainSamples.length; j += 1) {
        if (j === i) continue;
        assert.throws(() => verifyPinnedTransferChain(transferChainSamples[j], chain),
          /transfer chain continuity/);
        pinnedCrossDenied += 1;
      }
      // Identity validation must not coerce caller-controlled objects.
      for (const invalid of ['constructor', '__proto__', 'historical-transfer-offset-1',
        { toString() { pinnedGetterCalls += 1; throw new Error('unexpected identity coercion'); } }]) {
        assert.throws(() => verifyPinnedTransferChain(records, invalid), /transfer pinned chain identity/);
        pinnedIdentityDenied += 1;
      }
      assert.equal(verifyPinnedTransferChain(records, chain), head);
      pinnedAccepted += 1;
    }
    assert.equal(pinnedAccepted, 6);
    assert.equal(pinnedRollbackDenied, 45);
    assert.equal(pinnedCrossDenied, 6);
    assert.equal(pinnedIdentityDenied, 12);
    assert.equal(pinnedGetterCalls, 0);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-PINNED-TRANSFER v353 accepted=6 rollbackDenied=45' +
      ' crossDenied=6 identityDenied=12 coercions=0');

    // v354: aggregate all eighteen checkpoints, independently pinned with Python.
    const transferManifestDomain = Buffer.from('PALACO-TRANSFER-MANIFEST-v354\0', 'utf8');
    const transferManifestDigest = '9051af3bd1bdc7272b26efb9f70467ce760bb657641c326fc7c3a7fc52bfa6ce';
    const transferManifestIds = Object.freeze(['historical-transfer-offset-0',
      'historical-transfer-offset-7', 'historical-transfer-offset-64']);
    const compileTransferManifest = (chains) => {
      if (intrinsicIsProxy(chains) || !intrinsicArrayIsArray(chains) ||
          intrinsicGetPrototypeOf(chains) !== intrinsicArrayPrototype ||
          intrinsicGetOwnPropertyDescriptor(chains, 'length').value !== 3 ||
          intrinsicOwnKeys(chains).length !== 4) throw new Error('transfer manifest shape');
      const rows = [];
      for (let i = 0; i < 3; i += 1) {
        const entry = intrinsicGetOwnPropertyDescriptor(chains, String(i));
        if (!entry || !intrinsicHasOwn(entry, 'value')) throw new Error('transfer manifest entry');
        const records = entry.value;
        verifyPinnedTransferChain(records, transferManifestIds[i]);
        const digests = [];
        for (let j = 0; j < 6; j += 1) {
          const record = intrinsicGetOwnPropertyDescriptor(records, String(j)).value;
          appendSnapshotEntry(digests, intrinsicGetOwnPropertyDescriptor(record, 'digest').value);
        }
        appendSnapshotEntry(rows, [transferManifestIds[i], digests]);
      }
      const payload = Buffer.from(intrinsicJSONStringify(rows), 'utf8');
      if (payload.length !== 1313) throw new Error('transfer manifest size');
      if (historicalSnapshotHash(payload, transferManifestDomain) !== transferManifestDigest) {
        throw new Error('transfer manifest digest');
      }
      return snapshotFreeze({ digest: transferManifestDigest, chains: 3, checkpoints: 18, bytes: 1313 });
    };
    const transferManifestReceipt = compileTransferManifest(transferChainSamples);
    assert.deepEqual(transferManifestReceipt, { digest: transferManifestDigest,
      chains: 3, checkpoints: 18, bytes: 1313 });
    assert.equal(Object.isFrozen(transferManifestReceipt), true);
    let manifestDenied = 0;
    let manifestCalls = 0;
    const manifestDeny = (candidate) => {
      assert.throws(() => compileTransferManifest(candidate), /transfer (manifest|chain)/);
      manifestDenied += 1;
    };
    for (let i = 0; i < 3; i += 1) {
      const dropped = transferChainSamples.slice();
      dropped.splice(i, 1);
      manifestDeny(dropped);
      const duplicated = transferChainSamples.slice();
      duplicated[i] = duplicated[(i + 1) % 3];
      manifestDeny(duplicated);
      const swapped = transferChainSamples.slice();
      [swapped[i], swapped[(i + 1) % 3]] = [swapped[(i + 1) % 3], swapped[i]];
      manifestDeny(swapped);
      for (let j = 0; j < 6; j += 1) {
        const changed = transferChainSamples.slice();
        changed[i] = changed[i].slice();
        changed[i][j] = { ...changed[i][j], digest: transferChainZero };
        manifestDeny(changed);
      }
    }
    const getterManifest = transferChainSamples.slice();
    intrinsicDefineProperty(getterManifest, '1', { get() {
      manifestCalls += 1;
      throw new Error('unexpected manifest getter');
    } });
    manifestDeny(getterManifest);
    manifestDeny(new Proxy(transferChainSamples, { get() {
      manifestCalls += 1;
      throw new Error('unexpected manifest proxy');
    } }));
    const extraManifest = transferChainSamples.slice();
    extraManifest.extra = true;
    manifestDeny(extraManifest);
    assert.equal(manifestDenied, 30);
    assert.equal(manifestCalls, 0);
    const rebuiltManifestReceipt = compileTransferManifest(transferChainSamples);
    assert.deepEqual(rebuiltManifestReceipt, transferManifestReceipt);
    assert.notEqual(rebuiltManifestReceipt, transferManifestReceipt);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-TRANSFER-MANIFEST v354 chains=3 checkpoints=18 bytes=1313' +
      ' accepted=2 rejected=30 callbacks=0 sha256=' + transferManifestDigest);

    // v355: binary framing of the verified v354 manifest, with a Python-pinned digest.
    const manifestFrameDomain = Buffer.from('PALACO-TRANSFER-MANIFEST-FRAME-v355\0', 'utf8');
    const manifestFrameAnchor = Buffer.from(transferManifestDigest, 'hex');
    const manifestFrameDigest = '811fd72e6bbfdb79fc7acaa5311b8d81c9aa3b4b46483a1bf06e8b8e7d8a72f8';
    const buildTransferManifestFrame = (chains) => {
      compileTransferManifest(chains);
      const rows = [];
      for (let i = 0; i < 3; i += 1) {
        const records = intrinsicGetOwnPropertyDescriptor(chains, String(i)).value;
        const digests = [];
        for (let j = 0; j < 6; j += 1) {
          const record = intrinsicGetOwnPropertyDescriptor(records, String(j)).value;
          appendSnapshotEntry(digests, intrinsicGetOwnPropertyDescriptor(record, 'digest').value);
        }
        appendSnapshotEntry(rows, [transferManifestIds[i], digests]);
      }
      const payload = intrinsicBufferFrom(intrinsicJSONStringify(rows), 'utf8');
      if (payload.length !== 1313 ||
          historicalSnapshotHash(payload, transferManifestDomain) !== transferManifestDigest) {
        throw new Error('transfer manifest frame payload');
      }
      const length = intrinsicBufferAlloc(8);
      intrinsicReflectApply(intrinsicWriteBigUInt64BE, length, [1313n]);
      return Buffer.concat([manifestFrameDomain, length, manifestFrameAnchor, payload]);
    };
    const transferManifestFrame = buildTransferManifestFrame(transferChainSamples);
    assert.equal(manifestFrameDomain.length, 36);
    assert.equal(transferManifestFrame.length, 1389);
    const captureTransferManifestFrame = (candidate) => {
      const copy = historicalSnapshot(candidate, 1389);
      for (let i = 0; i < 36; i += 1) {
        if (copy[i] !== manifestFrameDomain[i]) throw new Error('manifest frame domain');
      }
      let length = 0n;
      for (let i = 36; i < 44; i += 1) {
        length = (length << 8n) | intrinsicBigIntConverter(copy[i]);
      }
      if (length !== 1313n) throw new Error('manifest frame length');
      for (let i = 0; i < 32; i += 1) {
        if (copy[44+i] !== manifestFrameAnchor[i]) throw new Error('manifest frame anchor');
      }
      const payload = intrinsicBufferAlloc(1313);
      for (let i = 0; i < 1313; i += 1) payload[i] = copy[76+i];
      if (historicalSnapshotHash(payload, transferManifestDomain) !== transferManifestDigest) {
        throw new Error('manifest frame payload');
      }
      if (historicalSnapshotHash(copy) !== manifestFrameDigest) throw new Error('manifest frame digest');
      return snapshotFreeze({ digest: manifestFrameDigest, manifestDigest: transferManifestDigest,
        bytes: 1389, chains: 3, checkpoints: 18 });
    };
    const manifestFrameReceipt = captureTransferManifestFrame(transferManifestFrame);
    assert.deepEqual(manifestFrameReceipt, { digest: manifestFrameDigest,
      manifestDigest: transferManifestDigest, bytes: 1389, chains: 3, checkpoints: 18 });
    assert.equal(Object.isFrozen(manifestFrameReceipt), true);
    let manifestFrameDenied = 0;
    let manifestFrameAccepted = 0;
    const manifestFrameRegions = [0,0,0,0];
    const mutableManifestFrame = Buffer.from(transferManifestFrame);
    for (let offset = 0; offset < 1389; offset += 1) {
      const region = offset < 36 ? 0 : offset < 44 ? 1 : offset < 76 ? 2 : 3;
      const reason = [/manifest frame domain/, /manifest frame length/,
        /manifest frame anchor/, /manifest frame payload/][region];
      for (let bit = 0; bit < 8; bit += 1) {
        mutableManifestFrame[offset] ^= 1 << bit;
        try {
          assert.throws(() => captureTransferManifestFrame(mutableManifestFrame), reason);
          manifestFrameDenied += 1;
          manifestFrameRegions[region] += 1;
        } finally { mutableManifestFrame[offset] ^= 1 << bit; }
        assert.deepEqual(captureTransferManifestFrame(mutableManifestFrame), manifestFrameReceipt);
        manifestFrameAccepted += 1;
      }
    }
    assert.equal(manifestFrameDenied, 11112);
    assert.equal(manifestFrameAccepted, 11112);
    assert.deepEqual(manifestFrameRegions, [288,64,256,10504]);
    assert.deepEqual(mutableManifestFrame, transferManifestFrame);
    assert.deepEqual(compileTransferManifest(transferChainSamples), transferManifestReceipt);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-MANIFEST-FRAME v355 bytes=1389 denied=11112 recovered=11112 sha256=' +
      manifestFrameDigest);

    // v356: pairwise boundary bit mutations and independent snapshot receipt continuity.
    // This is a bounded boundary corpus, not exhaustive coverage of every two-bit pair.
    const manifestBoundaryBytes = [0,35,36,43,44,75,76,1388];
    const manifestBoundaryBits = [];
    for (const offset of manifestBoundaryBytes) {
      for (let bit = 0; bit < 8; bit += 1) manifestBoundaryBits.push([offset, bit]);
    }
    const manifestRegionOf = offset => offset < 36 ? 0 : offset < 44 ? 1 : offset < 76 ? 2 : 3;
    const manifestRegionReasons = [/manifest frame domain/, /manifest frame length/,
      /manifest frame anchor/, /manifest frame payload/];
    let manifestPairDenied = 0;
    let manifestPairRecovered = 0;
    let manifestCrossPairs = 0;
    let manifestWithinPairs = 0;
    const manifestPairReasons = [0,0,0,0];
    const manifestPairFrame = Buffer.from(transferManifestFrame);
    for (let a = 0; a < manifestBoundaryBits.length; a += 1) {
      const [left, leftBit] = manifestBoundaryBits[a];
      for (let b = a + 1; b < manifestBoundaryBits.length; b += 1) {
        const [right, rightBit] = manifestBoundaryBits[b];
        const leftRegion = manifestRegionOf(left);
        const rightRegion = manifestRegionOf(right);
        const firstRegion = Math.min(leftRegion, rightRegion);
        manifestPairFrame[left] ^= 1 << leftBit;
        manifestPairFrame[right] ^= 1 << rightBit;
        try {
          assert.throws(() => captureTransferManifestFrame(manifestPairFrame),
            manifestRegionReasons[firstRegion]);
          manifestPairDenied += 1;
          manifestPairReasons[firstRegion] += 1;
          if (leftRegion === rightRegion) manifestWithinPairs += 1;
          else manifestCrossPairs += 1;
        } finally {
          manifestPairFrame[right] ^= 1 << rightBit;
          manifestPairFrame[left] ^= 1 << leftBit;
        }
        assert.deepEqual(captureTransferManifestFrame(manifestPairFrame), manifestFrameReceipt);
        manifestPairRecovered += 1;
      }
    }
    assert.equal(manifestPairDenied, 2016);
    assert.equal(manifestPairRecovered, 2016);
    assert.equal(manifestWithinPairs, 480);
    assert.equal(manifestCrossPairs, 1536);
    assert.deepEqual(manifestPairReasons, [888,632,376,120]);
    assert.deepEqual(manifestPairFrame, transferManifestFrame);
    let manifestAliasAccepted = 0;
    let manifestAliasDenied = 0;
    let manifestReceiptChecks = 0;
    let manifestAliasGetterCalls = 0;
    for (const prefix of [0,7,64]) {
      const backing = new ArrayBuffer(prefix + 1389 + 13);
      const view = Buffer.from(backing, prefix, 1389);
      const alias = Buffer.from(backing, prefix, 1389);
      transferManifestFrame.copy(view);
      const independent = Buffer.from(view);
      const receipt = captureTransferManifestFrame(view);
      assert.deepEqual(receipt, manifestFrameReceipt);
      manifestAliasAccepted += 1;
      for (const key of ['length','buffer','byteLength','byteOffset','subarray','equals','readBigUInt64BE']) {
        intrinsicDefineProperty(view, key, { configurable: true, get() {
          manifestAliasGetterCalls += 1;
          throw new Error('unexpected manifest alias getter');
        } });
      }
      // All four regions are corrupted simultaneously, then repaired one at a time.
      const offsets = [0,36,44,76];
      for (const offset of offsets) alias[offset] ^= 1;
      try {
        for (let region = 0; region < 4; region += 1) {
          assert.throws(() => captureTransferManifestFrame(view), manifestRegionReasons[region]);
          manifestAliasDenied += 1;
          assert.deepEqual(captureTransferManifestFrame(independent), manifestFrameReceipt);
          manifestAliasAccepted += 1;
          assert.deepEqual(receipt, manifestFrameReceipt);
          assert.equal(Object.isFrozen(receipt), true);
          manifestReceiptChecks += 1;
          alias[offsets[region]] ^= 1;
        }
      } finally {
        for (const offset of offsets) alias[offset] = transferManifestFrame[offset];
      }
      assert.deepEqual(captureTransferManifestFrame(view), manifestFrameReceipt);
      manifestAliasAccepted += 1;
      structuredClone(backing, { transfer: [backing] });
      assert.throws(() => captureTransferManifestFrame(view), /empty or detached backing/);
      assert.throws(() => captureTransferManifestFrame(alias), /empty or detached backing/);
      manifestAliasDenied += 2;
      assert.deepEqual(captureTransferManifestFrame(independent), manifestFrameReceipt);
      manifestAliasAccepted += 1;
      assert.deepEqual(receipt, manifestFrameReceipt);
      manifestReceiptChecks += 1;
    }
    assert.equal(manifestAliasAccepted, 21);
    assert.equal(manifestAliasDenied, 18);
    assert.equal(manifestReceiptChecks, 15);
    assert.equal(manifestAliasGetterCalls, 0);
    assert.deepEqual(captureTransferManifestFrame(transferManifestFrame), manifestFrameReceipt);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-MANIFEST-MULTIBIT v356 pairs=2016 recovered=2016' +
      ' within=480 cross=1536 aliasAccepted=21 aliasDenied=18 receipts=15 getters=0');

    // v357: complete Cartesian corpus of four selected boundary bits per region,
    // for every subset of two, three or four regions and every repair permutation.
    // Test-only; this is not exhaustive over all 11112 bits or arbitrary fault weights.
    const recovery357Bits = Array.from({ length: 4 }, (_, region) =>
      [0,7,8,15].map(index => manifestBoundaryBits[16 * region + index]));
    const recovery357Permutations = function* (regions) {
      if (regions.length === 0) { yield []; return; }
      for (let i = 0; i < regions.length; i += 1) {
        const rest = regions.filter((_, j) => j !== i);
        for (const tail of recovery357Permutations(rest)) yield [regions[i], ...tail];
      }
    };
    const recovery357Selections = function* (regions, depth = 0, selected = []) {
      if (depth === regions.length) { yield selected; return; }
      for (const bit of recovery357Bits[regions[depth]]) {
        yield* recovery357Selections(regions, depth + 1, [...selected, bit]);
      }
    };
    const recovery357Prefixes = [0,7,64];
    const recovery357Views = recovery357Prefixes.map(prefix => {
      const storage = Buffer.alloc(prefix + 1389 + 13, 0xa5);
      const view = storage.subarray(prefix, prefix + 1389);
      const alias = storage.subarray(prefix, prefix + 1389);
      transferManifestFrame.copy(view);
      return { storage, view, alias, prefix, independent: Buffer.from(view),
        receipt: captureTransferManifestFrame(view) };
    });
    let recovery357Corpus = 0;
    let recovery357Paths = 0;
    let recovery357Denied = 0;
    let recovery357Restored = 0;
    let recovery357Independent = 0;
    let recovery357ReceiptChecks = 0;
    const recovery357ByWeight = [0,0,0,0,0];
    const recovery357Reasons = [0,0,0,0];
    const recovery357ByOffset = [0,0,0];
    for (let mask = 1; mask < 16; mask += 1) {
      const regions = [0,1,2,3].filter(region => (mask & (1 << region)) !== 0);
      if (regions.length < 2) continue;
      for (const selected of recovery357Selections(regions)) {
        recovery357Corpus += 1;
        assert.equal(new Set(selected.map(([offset, bit]) => offset * 8 + bit)).size, regions.length);
        for (const order of recovery357Permutations(regions)) {
          const slot = recovery357Paths % recovery357Views.length;
          const { storage, view, alias, prefix, independent, receipt } = recovery357Views[slot];
          recovery357Paths += 1;
          recovery357ByWeight[regions.length] += 1;
          recovery357ByOffset[slot] += 1;
          const remaining = new Set(regions);
          const byRegion = new Map(regions.map((region, i) => [region, selected[i]]));
          assert.deepEqual(view, transferManifestFrame);
          for (const [offset, bit] of selected) alias[offset] ^= 1 << bit;
          try {
            for (const repair of order) {
              // The validator must report the first remaining fault, not the repair order.
              const first = Math.min(...remaining);
              assert.throws(() => captureTransferManifestFrame(view), manifestRegionReasons[first]);
              recovery357Denied += 1;
              recovery357Reasons[first] += 1;
              assert.deepEqual(receipt, manifestFrameReceipt);
              assert.equal(Object.isFrozen(receipt), true);
              recovery357ReceiptChecks += 1;
              const [offset, bit] = byRegion.get(repair);
              alias[offset] ^= 1 << bit;
              assert.equal(remaining.delete(repair), true);
            }
            assert.equal(remaining.size, 0);
            const restored = captureTransferManifestFrame(view);
            assert.deepEqual(restored, manifestFrameReceipt);
            assert.notEqual(restored, receipt);
            assert.equal(Object.isFrozen(restored), true);
            recovery357Restored += 1;
            assert.deepEqual(view, transferManifestFrame);
          } finally {
            // Restore the test fixture even when an assertion fails.
            transferManifestFrame.copy(view);
          }
          assert.ok(storage.subarray(0, prefix).every(byte => byte === 0xa5));
          assert.ok(storage.subarray(prefix + 1389).every(byte => byte === 0xa5));
        }
      }
    }
    // Independent snapshots are also exercised while all four regions are corrupt.
    for (const { view, alias, independent, receipt } of recovery357Views) {
      for (let region = 0; region < 4; region += 1) {
        const [offset, bit] = recovery357Bits[region][0];
        alias[offset] ^= 1 << bit;
      }
      try {
        assert.throws(() => captureTransferManifestFrame(view), manifestRegionReasons[0]);
        assert.deepEqual(captureTransferManifestFrame(independent), manifestFrameReceipt);
        assert.deepEqual(receipt, manifestFrameReceipt);
        recovery357Independent += 1;
      } finally { transferManifestFrame.copy(view); }
      assert.deepEqual(captureTransferManifestFrame(view), manifestFrameReceipt);
    }
    assert.equal(recovery357Corpus, 608);
    assert.equal(recovery357Paths, 7872);
    assert.equal(recovery357Denied, 29568);
    assert.equal(recovery357Restored, 7872);
    assert.equal(recovery357Independent, 3);
    assert.equal(recovery357ReceiptChecks, 29568);
    assert.deepEqual(recovery357ByWeight, [0,0,192,1536,6144]);
    assert.deepEqual(recovery357Reasons, [17808,6512,3280,1968]);
    assert.deepEqual(recovery357ByOffset, [2624,2624,2624]);
    assert.deepEqual(captureTransferManifestFrame(transferManifestFrame), manifestFrameReceipt);
    assert.deepEqual(compileTransferManifest(transferChainSamples), transferManifestReceipt);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-MANIFEST-RECOVERY v357 corpus=608 paths=7872' +
      ' denied=29568 restored=7872 independent=3 receiptChecks=29568 offsets=3');

    // v358: exhaust all residual subsets of a bounded intra-/inter-region fault corpus.
    // Four boundary bits per region; every nonempty intra-region mask and every
    // two-plus-two bit pattern spanning two different regions. Test-only.
    const partial358Patterns = [];
    const partial358Pairs = [];
    for (let region = 0; region < 4; region += 1) {
      const bits = recovery357Bits[region];
      const pairs = [];
      for (let mask = 1; mask < 16; mask += 1) {
        const selected = bits.filter((_, i) => (mask & (1 << i)) !== 0);
        partial358Patterns.push(selected);
        if (selected.length === 2) pairs.push(selected);
      }
      assert.equal(pairs.length, 6);
      partial358Pairs.push(pairs);
    }
    for (let left = 0; left < 4; left += 1) {
      for (let right = left + 1; right < 4; right += 1) {
        for (const a of partial358Pairs[left]) {
          for (const b of partial358Pairs[right]) partial358Patterns.push([...a, ...b]);
        }
      }
    }
    assert.equal(partial358Patterns.length, 276);
    const partial358Keys = new Set(partial358Patterns.map(pattern =>
      pattern.map(([offset, bit]) => offset * 8 + bit).sort((a,b) => a-b).join(',')));
    assert.equal(partial358Keys.size, 276);
    let partial358Denied = 0;
    let partial358Restored = 0;
    let partial358States = 0;
    let partial358ReceiptChecks = 0;
    let partial358Independent = 0;
    const partial358Reasons = [0,0,0,0];
    const partial358Weights = [0,0,0,0,0];
    for (const pattern of partial358Patterns) {
      partial358Weights[pattern.length] += 1;
      assert.equal(new Set(pattern.map(([offset, bit]) => offset * 8 + bit)).size, pattern.length);
    }
    for (const prefix of [0,7,64]) {
      const stores = [0,1].map(() => {
        const storage = Buffer.alloc(prefix + 1389 + 13, 0xa5);
        const view = storage.subarray(prefix, prefix + 1389);
        const alias = storage.subarray(prefix, prefix + 1389);
        transferManifestFrame.copy(view);
        return { storage, view, alias, receipt: captureTransferManifestFrame(view) };
      });
      const independent = Buffer.from(transferManifestFrame);
      for (const pattern of partial358Patterns) {
        const limit = 1 << pattern.length;
        // Every remaining fault subset, reached from the same fully corrupted
        // pattern using both ascending and descending repair order.
        for (let residual = 0; residual < limit; residual += 1) {
          const repair = [];
          const active = [];
          for (let i = 0; i < pattern.length; i += 1) {
            if ((residual & (1 << i)) !== 0) active.push(pattern[i]);
            else repair.push(pattern[i]);
          }
          const expected = Buffer.from(transferManifestFrame);
          for (const [offset, bit] of active) expected[offset] ^= 1 << bit;
          try {
            for (let direction = 0; direction < 2; direction += 1) {
              const { view, alias, receipt } = stores[direction];
              assert.deepEqual(view, transferManifestFrame);
              for (const [offset, bit] of pattern) alias[offset] ^= 1 << bit;
              const order = direction === 0 ? repair : repair.slice().reverse();
              for (const [offset, bit] of order) alias[offset] ^= 1 << bit;
              assert.deepEqual(view, expected);
              if (active.length > 0) {
                const first = Math.min(...active.map(([offset]) => manifestRegionOf(offset)));
                assert.throws(() => captureTransferManifestFrame(view), manifestRegionReasons[first]);
                partial358Denied += 1;
                partial358Reasons[first] += 1;
              } else {
                const current = captureTransferManifestFrame(view);
                assert.deepEqual(current, manifestFrameReceipt);
                assert.notEqual(current, receipt);
                assert.equal(Object.isFrozen(current), true);
                partial358Restored += 1;
              }
              assert.deepEqual(receipt, manifestFrameReceipt);
              assert.equal(Object.isFrozen(receipt), true);
              partial358ReceiptChecks += 1;
            }
            assert.deepEqual(stores[0].view, stores[1].view);
            partial358States += 1;
            assert.deepEqual(captureTransferManifestFrame(independent), manifestFrameReceipt);
            partial358Independent += 1;
          } finally {
            for (const { view } of stores) transferManifestFrame.copy(view);
          }
          for (const { storage } of stores) {
            assert.ok(storage.subarray(0, prefix).every(byte => byte === 0xa5));
            assert.ok(storage.subarray(prefix + 1389).every(byte => byte === 0xa5));
          }
        }
      }
    }
    assert.deepEqual(partial358Weights, [0,16,24,16,220]);
    assert.deepEqual(partial358Reasons, [8166,6222,4278,2334]);
    assert.equal(partial358States, 11328);
    assert.equal(partial358Denied, 21000);
    assert.equal(partial358Restored, 1656);
    assert.equal(partial358ReceiptChecks, 22656);
    assert.equal(partial358Independent, 11328);
    assert.deepEqual(captureTransferManifestFrame(transferManifestFrame), manifestFrameReceipt);
    assert.deepEqual(compileTransferManifest(transferChainSamples), transferManifestReceipt);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-MANIFEST-PARTIAL v358 patterns=276 states=11328' +
      ' denied=21000 restored=1656 receipts=22656 independent=11328 offsets=3 directions=2');

    // v359: traverse every directed edge of an eight-bit fault hypercube.
    // Two selected boundary bits per region, three offsets. Test-only.
    // A continuous Euler circuit deliberately avoids resetting between edges.
    const lattice359Bits = recovery357Bits.flatMap(bits => [bits[0], bits[3]]);
    assert.equal(new Set(lattice359Bits.map(([offset, bit]) => offset * 8 + bit)).size, 8);
    const lattice359Next = new Uint8Array(256);
    const lattice359Stack = [0];
    const lattice359Reversed = [];
    while (lattice359Stack.length > 0) {
      const current = lattice359Stack[lattice359Stack.length - 1];
      if (lattice359Next[current] < 8) {
        const bit = lattice359Next[current]++;
        lattice359Stack.push(current ^ (1 << bit));
      } else {
        lattice359Reversed.push(lattice359Stack.pop());
      }
    }
    const lattice359Circuit = lattice359Reversed.reverse();
    assert.equal(lattice359Circuit.length, 2049);
    assert.equal(lattice359Circuit[0], 0);
    assert.equal(lattice359Circuit[2048], 0);
    let lattice359Edges = 0;
    let lattice359Corrupt = 0;
    let lattice359Repair = 0;
    let lattice359Denied = 0;
    let lattice359Accepted = 0;
    let lattice359Snapshots = 0;
    let lattice359ReceiptChecks = 0;
    let lattice359Retained = 0;
    const lattice359Reasons = [0,0,0,0];
    for (const prefix of [0,7,64]) {
      const backing = Buffer.alloc(prefix + 1389 + 13, 0xa5);
      const view = backing.subarray(prefix, prefix + 1389);
      const alias = backing.subarray(prefix, prefix + 1389);
      transferManifestFrame.copy(view);
      const independent = Buffer.from(view);
      const initial = captureTransferManifestFrame(view);
      const receipts = [initial];
      const seenEdges = new Set();
      const seenStates = new Set([0]);
      let state = 0;
      try {
        for (let step = 1; step < lattice359Circuit.length; step += 1) {
          const next = lattice359Circuit[step];
          const delta = state ^ next;
          assert.ok(delta > 0 && (delta & (delta - 1)) === 0);
          const bitIndex = Math.log2(delta);
          assert.ok(Number.isInteger(bitIndex) && bitIndex >= 0 && bitIndex < 8);
          const edge = state * 8 + bitIndex;
          assert.equal(seenEdges.has(edge), false);
          seenEdges.add(edge);
          seenStates.add(next);
          if ((next & delta) !== 0) lattice359Corrupt += 1;
          else lattice359Repair += 1;
          const [offset, bit] = lattice359Bits[bitIndex];
          alias[offset] ^= 1 << bit;
          // Rebuild an independent byte-level expectation for every arrival.
          const expected = Buffer.from(transferManifestFrame);
          for (let i = 0; i < 8; i += 1) {
            if ((next & (1 << i)) !== 0) {
              const [position, maskBit] = lattice359Bits[i];
              expected[position] ^= 1 << maskBit;
            }
          }
          assert.deepEqual(view, expected);
          if (next !== 0) {
            const first = Math.min(...lattice359Bits
              .filter((_, i) => (next & (1 << i)) !== 0)
              .map(([position]) => manifestRegionOf(position)));
            assert.throws(() => captureTransferManifestFrame(view), manifestRegionReasons[first]);
            lattice359Denied += 1;
            lattice359Reasons[first] += 1;
          } else {
            const receipt = captureTransferManifestFrame(view);
            assert.deepEqual(receipt, manifestFrameReceipt);
            assert.equal(receipts.includes(receipt), false);
            receipts.push(receipt);
            lattice359Accepted += 1;
          }
          assert.deepEqual(initial, manifestFrameReceipt);
          assert.equal(Object.isFrozen(initial), true);
          const latest = receipts[receipts.length - 1];
          assert.deepEqual(latest, manifestFrameReceipt);
          assert.equal(Object.isFrozen(latest), true);
          lattice359ReceiptChecks += 2;
          assert.deepEqual(captureTransferManifestFrame(independent), manifestFrameReceipt);
          lattice359Snapshots += 1;
          assert.ok(backing.subarray(0, prefix).every(byte => byte === 0xa5));
          assert.ok(backing.subarray(prefix + 1389).every(byte => byte === 0xa5));
          state = next;
          lattice359Edges += 1;
        }
        assert.equal(state, 0);
        assert.equal(seenStates.size, 256);
        assert.equal(seenEdges.size, 2048);
        for (let mask = 0; mask < 256; mask += 1) {
          for (let bit = 0; bit < 8; bit += 1) assert.ok(seenEdges.has(mask * 8 + bit));
        }
        assert.equal(receipts.length, 9);
        assert.equal(new Set(receipts).size, 9);
        for (const receipt of receipts) {
          assert.deepEqual(receipt, manifestFrameReceipt);
          assert.equal(Object.isFrozen(receipt), true);
          lattice359Retained += 1;
        }
        assert.deepEqual(view, transferManifestFrame);
      } finally { transferManifestFrame.copy(view); }
    }
    assert.equal(lattice359Edges, 6144);
    assert.equal(lattice359Corrupt, 3072);
    assert.equal(lattice359Repair, 3072);
    assert.equal(lattice359Denied, 6120);
    assert.equal(lattice359Accepted, 24);
    assert.deepEqual(lattice359Reasons, [4608,1152,288,72]);
    assert.equal(lattice359Snapshots, 6144);
    assert.equal(lattice359ReceiptChecks, 12288);
    assert.equal(lattice359Retained, 27);
    assert.deepEqual(captureTransferManifestFrame(transferManifestFrame), manifestFrameReceipt);
    assert.deepEqual(compileTransferManifest(transferChainSamples), transferManifestReceipt);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-MANIFEST-LATTICE v359 states=256 edges=6144' +
      ' corrupt=3072 repair=3072 denied=6120 accepted=24 snapshots=6144 receipts=12288 retained=27');

    // v360: all square faces of the bounded eight-bit fault hypercube.
    // Compare opposing paths, then swap their orders for a second cycle.
    // Each face is assigned to one of three offsets; no reset within a face.
    const confluence360Expected = mask => {
      const expected = Buffer.from(transferManifestFrame);
      for (let i = 0; i < 8; i += 1) {
        if ((mask & (1 << i)) !== 0) {
          const [offset, bit] = lattice359Bits[i];
          expected[offset] ^= 1 << bit;
        }
      }
      return expected;
    };
    const confluence360Stores = [0,7,64].map(prefix => ({
      prefix, independent: Buffer.from(transferManifestFrame),
      paths: [0,1].map(() => {
        const storage = Buffer.alloc(prefix + 1389 + 13, 0xa5);
        const view = storage.subarray(prefix, prefix + 1389);
        const alias = storage.subarray(prefix, prefix + 1389);
        transferManifestFrame.copy(view);
        return { storage, view, alias, receipts: [captureTransferManifestFrame(view)] };
      })
    }));
    let confluence360Faces = 0;
    let confluence360Transitions = 0;
    let confluence360Denied = 0;
    let confluence360Accepted = 0;
    let confluence360Meetings = 0;
    let confluence360Snapshots = 0;
    let confluence360ReceiptChecks = 0;
    const confluence360Reasons = [0,0,0,0];
    const confluence360Offsets = [0,0,0];
    const confluence360Seen = new Set();
    for (let base = 0; base < 256; base += 1) {
      for (let i = 0; i < 8; i += 1) {
        for (let j = i + 1; j < 8; j += 1) {
          if ((base & ((1 << i) | (1 << j))) !== 0) continue;
          const faceKey = base + ':' + i + ':' + j;
          assert.equal(confluence360Seen.has(faceKey), false);
          confluence360Seen.add(faceKey);
          const slot = confluence360Faces % 3;
          const { prefix, independent, paths } = confluence360Stores[slot];
          confluence360Offsets[slot] += 1;
          confluence360Faces += 1;
          const baseline = confluence360Expected(base);
          const states = [base,base];
          for (const { view } of paths) baseline.copy(view);
          try {
            for (let cycle = 0; cycle < 2; cycle += 1) {
              for (let step = 0; step < 4; step += 1) {
                for (let direction = 0; direction < 2; direction += 1) {
                  const { view, alias, receipts, storage } = paths[direction];
                  const index = ((cycle ^ direction ^ (step & 1)) === 0) ? i : j;
                  const [offset, bit] = lattice359Bits[index];
                  alias[offset] ^= 1 << bit;
                  states[direction] ^= 1 << index;
                  const state = states[direction];
                  assert.deepEqual(view, confluence360Expected(state));
                  if (state !== 0) {
                    const first = Math.min(...lattice359Bits
                      .filter((_, k) => (state & (1 << k)) !== 0)
                      .map(([position]) => manifestRegionOf(position)));
                    assert.throws(() => captureTransferManifestFrame(view), manifestRegionReasons[first]);
                    confluence360Denied += 1;
                    confluence360Reasons[first] += 1;
                  } else {
                    const current = captureTransferManifestFrame(view);
                    assert.deepEqual(current, manifestFrameReceipt);
                    assert.equal(receipts.includes(current), false);
                    assert.equal(Object.isFrozen(current), true);
                    receipts.push(current);
                    confluence360Accepted += 1;
                  }
                  for (const receipt of [receipts[0], receipts[receipts.length - 1]]) {
                    assert.deepEqual(receipt, manifestFrameReceipt);
                    assert.equal(Object.isFrozen(receipt), true);
                    confluence360ReceiptChecks += 1;
                  }
                  assert.ok(storage.subarray(0, prefix).every(byte => byte === 0xa5));
                  assert.ok(storage.subarray(prefix + 1389).every(byte => byte === 0xa5));
                  confluence360Transitions += 1;
                }
                if ((step & 1) !== 0) {
                  const target = step === 1 ? base ^ (1 << i) ^ (1 << j) : base;
                  assert.deepEqual(states, [target,target]);
                  assert.deepEqual(paths[0].view, paths[1].view);
                  confluence360Meetings += 1;
                } else {
                  assert.notEqual(states[0], states[1]);
                  assert.notDeepEqual(paths[0].view, paths[1].view);
                }
              }
              assert.deepEqual(states, [base,base]);
              assert.deepEqual(captureTransferManifestFrame(independent), manifestFrameReceipt);
              confluence360Snapshots += 1;
            }
          } finally {
            for (const { view } of paths) transferManifestFrame.copy(view);
          }
        }
      }
    }
    const confluence360Retained = new Set();
    for (const { paths, independent } of confluence360Stores) {
      assert.deepEqual(captureTransferManifestFrame(independent), manifestFrameReceipt);
      for (const { receipts, view } of paths) {
        assert.deepEqual(view, transferManifestFrame);
        for (const receipt of receipts) {
          assert.deepEqual(receipt, manifestFrameReceipt);
          assert.equal(Object.isFrozen(receipt), true);
          assert.equal(confluence360Retained.has(receipt), false);
          confluence360Retained.add(receipt);
        }
      }
    }
    assert.equal(confluence360Faces, 1792);
    assert.equal(confluence360Seen.size, 1792);
    assert.deepEqual(confluence360Offsets, [598,597,597]);
    assert.equal(confluence360Transitions, 28672);
    assert.equal(confluence360Denied, 28560);
    assert.equal(confluence360Accepted, 112);
    assert.deepEqual(confluence360Reasons, [21504,5376,1344,336]);
    assert.equal(confluence360Meetings, 7168);
    assert.equal(confluence360Snapshots, 3584);
    assert.equal(confluence360ReceiptChecks, 57344);
    assert.equal(confluence360Retained.size, 118);
    assert.deepEqual(captureTransferManifestFrame(transferManifestFrame), manifestFrameReceipt);
    assert.deepEqual(compileTransferManifest(transferChainSamples), transferManifestReceipt);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-MANIFEST-CONFLUENCE v360 faces=1792 transitions=28672' +
      ' denied=28560 accepted=112 meetings=7168 snapshots=3584 receipts=57344 retained=118');

    // v361: all three-dimensional subcubes of the bounded eight-bit corpus.
    // Six independent paths per cube, all permutation orders and reverse repair.
    // All historical receipts of the assigned offset are rechecked at both meetings.
    const cube361Orders = [[0,1,2],[0,2,1],[1,0,2],[1,2,0],[2,0,1],[2,1,0]];
    assert.equal(new Set(cube361Orders.map(order => order.join(','))).size, 6);
    const cube361Stores = [0,7,64].map(prefix => ({
      prefix, independent: Buffer.from(transferManifestFrame),
      paths: cube361Orders.map(() => {
        const storage = Buffer.alloc(prefix + 1389 + 13, 0xa5);
        const view = storage.subarray(prefix, prefix + 1389);
        const alias = storage.subarray(prefix, prefix + 1389);
        transferManifestFrame.copy(view);
        return { storage, view, alias, receipts: [captureTransferManifestFrame(view)] };
      })
    }));
    let cube361Cubes = 0;
    let cube361Transitions = 0;
    let cube361Denied = 0;
    let cube361Accepted = 0;
    let cube361Meetings = 0;
    let cube361Snapshots = 0;
    let cube361Cumulative = 0;
    const cube361Reasons = [0,0,0,0];
    const cube361Offsets = [0,0,0];
    const cube361Seen = new Set();
    for (let base = 0; base < 256; base += 1) {
      for (let i = 0; i < 8; i += 1) {
        for (let j = i + 1; j < 8; j += 1) {
          for (let k = j + 1; k < 8; k += 1) {
            const dimensions = [i,j,k];
            const selectedMask = (1 << i) | (1 << j) | (1 << k);
            if ((base & selectedMask) !== 0) continue;
            const key = base + ':' + dimensions.join(':');
            assert.equal(cube361Seen.has(key), false);
            cube361Seen.add(key);
            const slot = cube361Cubes % 3;
            const { prefix, independent, paths } = cube361Stores[slot];
            cube361Cubes += 1;
            cube361Offsets[slot] += 1;
            const states = Array(6).fill(base);
            const baseline = confluence360Expected(base);
            for (const { view } of paths) baseline.copy(view);
            try {
              for (let step = 0; step < 6; step += 1) {
                for (let p = 0; p < paths.length; p += 1) {
                  const { view, alias, storage, receipts } = paths[p];
                  const index = dimensions[cube361Orders[p][step < 3 ? step : 5 - step]];
                  const [offset, bit] = lattice359Bits[index];
                  alias[offset] ^= 1 << bit;
                  states[p] ^= 1 << index;
                  const state = states[p];
                  assert.deepEqual(view, confluence360Expected(state));
                  if (state !== 0) {
                    const first = Math.min(...lattice359Bits
                      .filter((_, b) => (state & (1 << b)) !== 0)
                      .map(([position]) => manifestRegionOf(position)));
                    assert.throws(() => captureTransferManifestFrame(view), manifestRegionReasons[first]);
                    cube361Denied += 1;
                    cube361Reasons[first] += 1;
                  } else {
                    const receipt = captureTransferManifestFrame(view);
                    assert.deepEqual(receipt, manifestFrameReceipt);
                    assert.equal(Object.isFrozen(receipt), true);
                    assert.equal(receipts.includes(receipt), false);
                    receipts.push(receipt);
                    cube361Accepted += 1;
                  }
                  assert.ok(storage.subarray(0, prefix).every(byte => byte === 0xa5));
                  assert.ok(storage.subarray(prefix + 1389).every(byte => byte === 0xa5));
                  cube361Transitions += 1;
                }
                if (step === 2 || step === 5) {
                  const target = step === 2 ? base | selectedMask : base;
                  assert.deepEqual(states, Array(6).fill(target));
                  for (const { view } of paths) assert.deepEqual(view, paths[0].view);
                  for (const { receipts } of paths) {
                    for (const receipt of receipts) {
                      assert.deepEqual(receipt, manifestFrameReceipt);
                      assert.equal(Object.isFrozen(receipt), true);
                      cube361Cumulative += 1;
                    }
                  }
                  assert.deepEqual(captureTransferManifestFrame(independent), manifestFrameReceipt);
                  cube361Snapshots += 1;
                  cube361Meetings += 1;
                } else {
                  // Intermediate layers contain three different states, each reached twice.
                  const counts = new Map();
                  for (const state of states) counts.set(state, (counts.get(state) || 0) + 1);
                  assert.equal(counts.size, 3);
                  assert.deepEqual([...counts.values()], [2,2,2]);
                  for (let a = 0; a < 6; a += 1) {
                    for (let b = a + 1; b < 6; b += 1) {
                      assert.equal(paths[a].view.equals(paths[b].view), states[a] === states[b]);
                    }
                  }
                }
              }
              assert.deepEqual(states, Array(6).fill(base));
            } finally {
              for (const { view } of paths) transferManifestFrame.copy(view);
            }
          }
        }
      }
    }
    const cube361Retained = new Set();
    const cube361ReceiptCounts = [];
    for (const { paths, independent } of cube361Stores) {
      let count = 0;
      assert.deepEqual(captureTransferManifestFrame(independent), manifestFrameReceipt);
      for (const { view, receipts } of paths) {
        assert.deepEqual(view, transferManifestFrame);
        for (const receipt of receipts) {
          assert.deepEqual(receipt, manifestFrameReceipt);
          assert.equal(Object.isFrozen(receipt), true);
          assert.equal(cube361Retained.has(receipt), false);
          cube361Retained.add(receipt);
          count += 1;
        }
      }
      cube361ReceiptCounts.push(count);
    }
    assert.equal(cube361Cubes, 1792);
    assert.equal(cube361Seen.size, 1792);
    assert.deepEqual(cube361Offsets, [598,597,597]);
    assert.equal(cube361Transitions, 64512);
    assert.equal(cube361Denied, 64176);
    assert.equal(cube361Accepted, 336);
    assert.deepEqual(cube361Reasons, [48192,12000,3132,852]);
    assert.equal(cube361Meetings, 3584);
    assert.equal(cube361Snapshots, 3584);
    assert.equal(cube361Cumulative, 416640);
    assert.deepEqual(cube361ReceiptCounts, [120,120,114]);
    assert.equal(cube361Retained.size, 354);
    assert.deepEqual(captureTransferManifestFrame(transferManifestFrame), manifestFrameReceipt);
    assert.deepEqual(compileTransferManifest(transferChainSamples), transferManifestReceipt);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-MANIFEST-CUBE v361 cubes=1792 transitions=64512' +
      ' denied=64176 accepted=336 meetings=3584 snapshots=3584 cumulative=416640 retained=354');

    // v362: every four-dimensional subcube of the bounded eight-bit corpus.
    // All 24 permutation paths, eight per offset, and reverse-order repairs.
    // Test-only; compare full bytes and independently verify each arrival.
    const tesseract362Orders = [...recovery357Permutations([0,1,2,3])];
    assert.equal(tesseract362Orders.length, 24);
    assert.equal(new Set(tesseract362Orders.map(order => order.join(','))).size, 24);
    const tesseract362Prefixes = [0,7,64];
    const tesseract362Independent = tesseract362Prefixes.map(prefix => {
      const storage = Buffer.alloc(prefix + 1389 + 13, 0x5a);
      const view = storage.subarray(prefix, prefix + 1389);
      transferManifestFrame.copy(view);
      return view;
    });
    const tesseract362Paths = tesseract362Orders.map((order, p) => {
      const slot = p % 3;
      const prefix = tesseract362Prefixes[slot];
      const storage = Buffer.alloc(prefix + 1389 + 13, 0xa5);
      const view = storage.subarray(prefix, prefix + 1389);
      const alias = storage.subarray(prefix, prefix + 1389);
      transferManifestFrame.copy(view);
      return { order, slot, prefix, storage, view, alias,
        receipts: [captureTransferManifestFrame(view)] };
    });
    let tesseract362Cubes = 0;
    let tesseract362Transitions = 0;
    let tesseract362Denied = 0;
    let tesseract362Accepted = 0;
    let tesseract362Meetings = 0;
    let tesseract362Snapshots = 0;
    let tesseract362Representative = 0;
    let tesseract362FullAudit = 0;
    const tesseract362Reasons = [0,0,0,0];
    const tesseract362OffsetTransitions = [0,0,0];
    const tesseract362Seen = new Set();
    // v363: pin the executed schedule using an independent Python itertools/hashlib oracle.
    const schedule363Hash = createHash('sha256');
    intrinsicReflectApply(intrinsicHashUpdate, schedule363Hash,
      [Buffer.from('PALACO-TESSERACT-SCHEDULE-v363\0', 'utf8')]);
    let schedule363Records = 0;
    let schedule363Bytes = 0;
    const tesseract362Audit = receipts => {
      for (const receipt of receipts) {
        assert.deepEqual(receipt, manifestFrameReceipt);
        assert.equal(Object.isFrozen(receipt), true);
      }
    };
    for (let base = 0; base < 256; base += 1) {
      for (let selected = 1; selected < 256; selected += 1) {
        if ((base & selected) !== 0) continue;
        const dimensions = [0,1,2,3,4,5,6,7].filter(i => (selected & (1 << i)) !== 0);
        if (dimensions.length !== 4) continue;
        const key = base * 256 + selected;
        assert.equal(tesseract362Seen.has(key), false);
        tesseract362Seen.add(key);
        tesseract362Cubes += 1;
        assert.ok(tesseract362Cubes <= 1120, 'v363 cube budget');
        for (const { order, slot } of tesseract362Paths) {
          const record = Buffer.from([base,selected,slot,...order]);
          assert.equal(record.length, 7);
          assert.ok(schedule363Records < 26880, 'v363 schedule record budget');
          intrinsicReflectApply(intrinsicHashUpdate, schedule363Hash, [record]);
          schedule363Records += 1;
          schedule363Bytes += record.length;
        }
        const states = Array(24).fill(base);
        const baseline = confluence360Expected(base);
        for (const { view } of tesseract362Paths) baseline.copy(view);
        try {
          for (let step = 0; step < 8; step += 1) {
            const groups = new Map();
            for (let p = 0; p < 24; p += 1) {
              assert.ok(tesseract362Transitions < 215040, 'v363 transition budget');
              const { order, slot, prefix, view, alias, storage, receipts } = tesseract362Paths[p];
              const index = dimensions[order[step < 4 ? step : 7 - step]];
              const [offset, bit] = lattice359Bits[index];
              alias[offset] ^= 1 << bit;
              states[p] ^= 1 << index;
              const state = states[p];
              assert.deepEqual(view, confluence360Expected(state));
              if (state !== 0) {
                const first = Math.min(...lattice359Bits
                  .filter((_, b) => (state & (1 << b)) !== 0)
                  .map(([position]) => manifestRegionOf(position)));
                assert.throws(() => captureTransferManifestFrame(view), manifestRegionReasons[first]);
                tesseract362Denied += 1;
                tesseract362Reasons[first] += 1;
              } else {
                assert.ok(tesseract362Accepted < 1680, 'v363 receipt budget');
                const receipt = captureTransferManifestFrame(view);
                tesseract362Audit([receipt]);
                assert.equal(receipts.includes(receipt), false);
                receipts.push(receipt);
                tesseract362Accepted += 1;
              }
              const group = groups.get(state);
              if (group) {
                assert.deepEqual(view, group.view);
                group.count += 1;
              } else groups.set(state, { view, count: 1 });
              assert.ok(storage.subarray(0, prefix).every(byte => byte === 0xa5));
              assert.ok(storage.subarray(prefix + 1389).every(byte => byte === 0xa5));
              tesseract362Transitions += 1;
              tesseract362OffsetTransitions[slot] += 1;
            }
            const groupCount = [4,6,4,1,4,6,4,1][step];
            assert.equal(groups.size, groupCount);
            for (const group of groups.values()) assert.equal(group.count, 24 / groupCount);
            if (step === 3 || step === 7) {
              const target = step === 3 ? base | selected : base;
              assert.deepEqual(states, Array(24).fill(target));
              for (const { receipts } of tesseract362Paths) {
                // Both oldest and latest receipt from all offsets, even while
                // the live buffers are corrupted; a full audit for zero-base cubes.
                tesseract362Audit([receipts[0], receipts[receipts.length - 1]]);
                tesseract362Representative += 2;
                if (base === 0) {
                  tesseract362Audit(receipts);
                  tesseract362FullAudit += receipts.length;
                }
              }
              for (const independent of tesseract362Independent) {
                assert.deepEqual(captureTransferManifestFrame(independent), manifestFrameReceipt);
                tesseract362Snapshots += 1;
              }
              tesseract362Meetings += 1;
            }
          }
          assert.deepEqual(states, Array(24).fill(base));
        } finally {
          for (const { view } of tesseract362Paths) transferManifestFrame.copy(view);
        }
      }
    }
    const tesseract362Retained = new Set();
    const tesseract362ReceiptCounts = [0,0,0];
    for (const { slot, receipts, view } of tesseract362Paths) {
      assert.deepEqual(view, transferManifestFrame);
      tesseract362Audit(receipts);
      for (const receipt of receipts) {
        assert.equal(tesseract362Retained.has(receipt), false);
        tesseract362Retained.add(receipt);
        tesseract362ReceiptCounts[slot] += 1;
      }
    }
    assert.equal(tesseract362Cubes, 1120);
    assert.equal(tesseract362Seen.size, 1120);
    assert.equal(tesseract362Transitions, 215040);
    assert.equal(tesseract362Denied, 213360);
    assert.equal(tesseract362Accepted, 1680);
    assert.deepEqual(tesseract362Reasons, [159360,39360,11160,3480]);
    assert.deepEqual(tesseract362OffsetTransitions, [71680,71680,71680]);
    assert.equal(tesseract362Meetings, 2240);
    assert.equal(tesseract362Snapshots, 6720);
    assert.equal(tesseract362Representative, 107520);
    assert.equal(tesseract362FullAudit, 120960);
    assert.deepEqual(tesseract362ReceiptCounts, [568,568,568]);
    assert.equal(tesseract362Retained.size, 1704);
    assert.deepEqual(captureTransferManifestFrame(transferManifestFrame), manifestFrameReceipt);
    assert.deepEqual(compileTransferManifest(transferChainSamples), transferManifestReceipt);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-MANIFEST-TESSERACT v362 cubes=1120 transitions=215040' +
      ' denied=213360 accepted=1680 meetings=2240 snapshots=6720 representative=107520' +
      ' fullAudit=120960 retained=1704 offsets=3 paths=24');

    // v363: independent factoradic scheduler and bounded cross-offset replay.
    assert.equal(schedule363Records, 26880);
    assert.equal(schedule363Bytes, 188160);
    assert.equal(intrinsicReflectApply(intrinsicHashDigest, schedule363Hash, ['hex']),
      '39f498e1f207a748e289e162e5d7aca0875650f14505c12f892246b9606743b3');
    const schedule363Unrank = rank => {
      if (!Number.isInteger(rank) || rank < 0 || rank >= 24) {
        throw new Error('v363 permutation rank');
      }
      const pool = [0,1,2,3];
      const order = [];
      for (const factor of [6,2,1,1]) {
        const index = Math.floor(rank / factor);
        rank %= factor;
        order.push(pool.splice(index, 1)[0]);
      }
      return order;
    };
    const schedule363Orders = Array.from({ length: 24 }, (_, i) => schedule363Unrank(i));
    assert.deepEqual(schedule363Orders, tesseract362Orders);
    for (const invalid of [-1,24,1.5,NaN,Infinity,'0',null]) {
      assert.throws(() => schedule363Unrank(invalid), /v363 permutation rank/);
    }
    const schedule363Seen = new Set();
    const schedule363Regions = [0,0,0,0];
    const schedule363OffsetCounts = [0,0,0];
    let schedule363Transitions = 0;
    let schedule363Denied = 0;
    let schedule363Accepted = 0;
    let schedule363Receipts = 0;
    // One bit per region; every permutation at every offset on a reference cube.
    // No additional full-corpus run; one live test backing per trajectory.
    for (let slot = 0; slot < 3; slot += 1) {
      const prefix = tesseract362Prefixes[slot];
      for (let rank = 0; rank < 24; rank += 1) {
        const key = slot * 24 + rank;
        assert.equal(schedule363Seen.has(key), false);
        schedule363Seen.add(key);
        const order = schedule363Orders[rank];
        const storage = Buffer.alloc(prefix + 1389 + 13, 0xa5);
        const view = storage.subarray(prefix, prefix + 1389);
        const alias = storage.subarray(prefix, prefix + 1389);
        transferManifestFrame.copy(view);
        const initial = captureTransferManifestFrame(view);
        let state = 0;
        try {
          for (const region of [...order,...order.slice().reverse()]) {
            assert.ok(schedule363Transitions < 576, 'v363 extra transition budget');
            const index = region * 2;
            const [offset, bit] = lattice359Bits[index];
            alias[offset] ^= 1 << bit;
            state ^= 1 << index;
            assert.deepEqual(view, confluence360Expected(state));
            if (state !== 0) {
              let first = 0;
              while ((state & (3 << (first * 2))) === 0) first += 1;
              assert.throws(() => captureTransferManifestFrame(view), manifestRegionReasons[first]);
              schedule363Denied += 1;
              schedule363Regions[first] += 1;
            } else {
              const restored = captureTransferManifestFrame(view);
              assert.deepEqual(restored, manifestFrameReceipt);
              assert.notEqual(restored, initial);
              assert.equal(Object.isFrozen(restored), true);
              schedule363Accepted += 1;
            }
            assert.deepEqual(initial, manifestFrameReceipt);
            assert.equal(Object.isFrozen(initial), true);
            schedule363Receipts += 1;
            assert.ok(storage.subarray(0, prefix).every(byte => byte === 0xa5));
            assert.ok(storage.subarray(prefix + 1389).every(byte => byte === 0xa5));
            schedule363Transitions += 1;
            schedule363OffsetCounts[slot] += 1;
          }
          assert.equal(state, 0);
          assert.deepEqual(view, transferManifestFrame);
        } finally { transferManifestFrame.copy(view); }
      }
    }
    assert.equal(schedule363Seen.size, 72);
    assert.equal(schedule363Transitions, 576);
    assert.equal(schedule363Denied, 504);
    assert.equal(schedule363Accepted, 72);
    assert.equal(schedule363Receipts, 576);
    assert.deepEqual(schedule363Regions, [288,120,60,36]);
    assert.deepEqual(schedule363OffsetCounts, [192,192,192]);
    assert.deepEqual(captureTransferManifestFrame(transferManifestFrame), manifestFrameReceipt);
    assert.deepEqual(compileTransferManifest(transferChainSamples), transferManifestReceipt);
    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-MANIFEST-SCHEDULE v363 records=26880 bytes=188160' +
      ' paths=72 transitions=576 denied=504 accepted=72 receipts=576 offsets=3' +
      ' sha256=39f498e1f207a748e289e162e5d7aca0875650f14505c12f892246b9606743b3');

    // v364: bounded, independent schedule verification, not an authority gate.
    // The full canonical order is rebuilt by factoradic rank, not from caller records.
    const schedule364Size = 188160;
    const schedule364Digest = '39f498e1f207a748e289e162e5d7aca0875650f14505c12f892246b9606743b3';
    const schedule364Domain = Buffer.from('PALACO-TESSERACT-SCHEDULE-v363\0', 'utf8');
    const schedule364Reference = Buffer.alloc(schedule364Size);
    let schedule364Position = 0;
    for (let base = 0; base < 256; base += 1) {
      for (let selected = 1; selected < 256; selected += 1) {
        if (base & selected) continue;
        let weight = 0;
        for (let m = selected; m !== 0; m &= m - 1) weight += 1;
        if (weight !== 4) continue;
        for (let rank = 0; rank < 24; rank += 1) {
          assert.ok(schedule364Position <= schedule364Size - 7);
          const record = [base,selected,rank % 3,...schedule363Unrank(rank)];
          for (const byte of record) schedule364Reference[schedule364Position++] = byte;
        }
      }
    }
    assert.equal(schedule364Position, schedule364Size);
    assert.equal(historicalSnapshotHash(schedule364Reference, schedule364Domain), schedule364Digest);

    // Check an atomic reservation before scanning or hashing the private snapshot.
    // Limits are fixed test-contract counts, not caller-provided authority.
    const schedule364Limits = Object.freeze([26880,188160,1]);
    const schedule364Reserve = (used, delta) => {
      if (!Array.isArray(used) || !Array.isArray(delta) ||
          used.length !== 3 || delta.length !== 3) throw new Error('v364 budget shape');
      const next = [];
      for (let i = 0; i < 3; i += 1) {
        if (!Number.isSafeInteger(used[i]) || !Number.isSafeInteger(delta[i]) ||
            used[i] < 0 || delta[i] < 0 || used[i] > schedule364Limits[i] ||
            delta[i] > schedule364Limits[i] - used[i]) throw new Error('v364 budget exceeded');
        next.push(used[i] + delta[i]);
      }
      return Object.freeze(next);
    };
    const verifySchedule364 = candidate => {
      // historicalSnapshot checks actual type, fixed backing and exact length
      // before allocating/copying. The caller cannot supply a budget or digest.
      const budget = schedule364Reserve([0,0,0], [26880,schedule364Size,1]);
      const copy = historicalSnapshot(candidate, budget[1]);
      for (let i = 0; i < budget[1]; i += 1) {
        if (copy[i] !== schedule364Reference[i]) throw new Error('v364 schedule order');
      }
      if (historicalSnapshotHash(copy, schedule364Domain) !== schedule364Digest) {
        throw new Error('v364 schedule digest');
      }
      return snapshotFreeze({ digest: schedule364Digest, records: budget[0], bytes: budget[1] });
    };
    const schedule364Receipt = verifySchedule364(schedule364Reference);
    assert.deepEqual(schedule364Receipt, { digest: schedule364Digest, records: 26880, bytes: 188160 });
    assert.equal(Object.isFrozen(schedule364Receipt), true);
    let schedule364Denied = 0;
    let schedule364Recovered = 0;
    let schedule364GetterCalls = 0;
    const schedule364Reject = (candidate, reason) => {
      assert.throws(() => verifySchedule364(candidate), reason);
      schedule364Denied += 1;
    };
    // All 56 individual bit changes in each of three representative records.
    const schedule364Mutable = Buffer.from(schedule364Reference);
    for (const record of [0,13440,26879]) {
      for (let field = 0; field < 7; field += 1) {
        for (let bit = 0; bit < 8; bit += 1) {
          const index = record * 7 + field;
          schedule364Mutable[index] ^= 1 << bit;
          try { schedule364Reject(schedule364Mutable, /v364 schedule order/); }
          finally { schedule364Mutable[index] ^= 1 << bit; }
          assert.deepEqual(verifySchedule364(schedule364Mutable), schedule364Receipt);
          schedule364Recovered += 1;
        }
      }
    }
    const duplicate364 = Buffer.from(schedule364Reference);
    duplicate364.copy(duplicate364, 7, 0, 7);
    schedule364Reject(duplicate364, /v364 schedule order/);
    const swap364 = Buffer.from(schedule364Reference);
    schedule364Reference.copy(swap364, 7, 0, 7);
    schedule364Reference.copy(swap364, 0, 7, 14);
    schedule364Reject(swap364, /v364 schedule order/);
    const rotated364 = Buffer.concat([schedule364Reference.subarray(7), schedule364Reference.subarray(0,7)]);
    schedule364Reject(rotated364, /v364 schedule order/);
    for (const invalid of [schedule364Reference.subarray(0,-7),
      Buffer.concat([schedule364Reference,Buffer.alloc(7)]),
      schedule364Reference.subarray(0,-1)]) {
      schedule364Reject(invalid, /historical snapshot size/);
    }
    schedule364Reject(new Proxy(schedule364Reference, { get() {
      schedule364GetterCalls += 1; throw new Error('unexpected v364 proxy');
    } }), /historical snapshot type/);
    let schedule364AliasAccepted = 0;
    for (const prefix of [0,7,64]) {
      const backing = new ArrayBuffer(prefix + schedule364Size + 13);
      const view = Buffer.from(backing,prefix,schedule364Size);
      const alias = Buffer.from(backing,prefix,schedule364Size);
      schedule364Reference.copy(view);
      const independent = Buffer.from(view);
      const receipt = verifySchedule364(view);
      for (const key of ['length','buffer','byteLength','byteOffset']) {
        intrinsicDefineProperty(view,key,{ configurable:true,get() {
          schedule364GetterCalls += 1; throw new Error('unexpected v364 getter');
        } });
      }
      assert.deepEqual(verifySchedule364(view),schedule364Receipt);
      schedule364AliasAccepted += 1;
      alias[2] ^= 1;
      try {
        schedule364Reject(view,/v364 schedule order/);
        assert.deepEqual(verifySchedule364(independent),receipt);
        schedule364AliasAccepted += 1;
      } finally { alias[2] ^= 1; }
      assert.deepEqual(verifySchedule364(view),receipt);
      schedule364AliasAccepted += 1;
      structuredClone(backing,{transfer:[backing]});
      schedule364Reject(view,/historical snapshot empty or detached backing/);
      assert.deepEqual(verifySchedule364(independent),receipt);
      schedule364AliasAccepted += 1;
      assert.deepEqual(receipt,schedule364Receipt);
      assert.equal(Object.isFrozen(receipt),true);
    }
    let schedule364BudgetDenied = 0;
    const used364 = Object.freeze([0,0,0]);
    for (const delta of [[26881,0,0],[0,188161,0],[0,0,2],[-1,0,0],
      [0,0.5,0],[0,0,NaN],[Infinity,0,0],['1',0,0],[Number.MAX_SAFE_INTEGER,0,0]]) {
      assert.throws(() => schedule364Reserve(used364,delta),/v364 budget exceeded/);
      assert.deepEqual(used364,[0,0,0]);
      schedule364BudgetDenied += 1;
    }
    const full364 = schedule364Reserve(used364,[26880,188160,1]);
    for (const delta of [[1,0,0],[0,1,0],[0,0,1]]) {
      assert.throws(() => schedule364Reserve(full364,delta),/v364 budget exceeded/);
      assert.deepEqual(full364,[26880,188160,1]);
      schedule364BudgetDenied += 1;
    }
    assert.deepEqual(schedule364Reserve(full364,[0,0,0]),full364);
    assert.equal(schedule364Denied,181);
    assert.equal(schedule364Recovered,168);
    assert.equal(schedule364AliasAccepted,12);
    assert.equal(schedule364BudgetDenied,12);
    assert.equal(schedule364GetterCalls,0);
    assert.deepEqual(verifySchedule364(schedule364Reference),schedule364Receipt);
    assert.deepEqual(captureTransferManifestFrame(transferManifestFrame),manifestFrameReceipt);
    assert.deepEqual(compileTransferManifest(transferChainSamples),transferManifestReceipt);
    assert.deepEqual(serializedReplay,originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-MANIFEST-SCHEDULE-GUARD v364 denied=181 recovered=168' +
      ' aliasAccepted=12 budgetDenied=12 getters=0 records=26880 bytes=188160');

    // v365: immutable, test-only reservation ledger; charge before work.
    // Recovery may resume only at a committed boundary. An uncertain charge
    // remains spent; it cannot be retried, refunded or converted to a receipt.
    const ledger365Domain = Buffer.from('PALACO-SCHEDULE-BUDGET-LEDGER-v365\0','utf8');
    const ledger365Root = historicalSnapshotHash(Buffer.from(schedule364Digest,'hex'),ledger365Domain);
    const ledger365Initial = () => Object.freeze({
      next:0, pending:'', phase:'OPEN', used:Object.freeze([0,0,0]),
      head:ledger365Root, count:0
    });
    const ledger365Advance = (state,event) => {
      if (typeof event !== 'string' || state.phase !== 'OPEN' || state.count >= 10) {
        throw new Error('v365 ledger transition');
      }
      let {next,pending,phase,used} = state;
      if (next < 4 && pending === '' && event === 'reserve:' + next) {
        used = schedule364Reserve(used,[6720,47040,0]);
        pending = 'chunk';
      } else if (pending === 'chunk' && event === 'commit:' + next) {
        next += 1;
        pending = '';
      } else if (next === 4 && pending === '' && event === 'hash:reserve') {
        used = schedule364Reserve(used,[0,0,1]);
        pending = 'hash';
      } else if (pending === 'hash' && event === 'hash:commit') {
        pending = '';
        phase = 'COMPLETE';
      } else if (pending !== '' && event === 'abort') {
        pending = '';
        phase = 'QUARANTINE';
      } else throw new Error('v365 ledger transition');
      const head = historicalSnapshotHash(Buffer.from(
        intrinsicJSONStringify([state.head,state.count,event]),'utf8'),ledger365Domain);
      return Object.freeze({next,pending,phase,used,head,count:state.count+1});
    };
    const ledger365Checkpoint = state => Object.freeze({head:state.head,count:state.count});
    // A trusted head/count must be supplied independently of the candidate log.
    // The pinned checkpoint below is a local test fixture, not an external witness.
    const ledger365Recover = (events,head,count) => {
      if (intrinsicIsProxy(events) || !intrinsicArrayIsArray(events) ||
          intrinsicGetPrototypeOf(events) !== intrinsicArrayPrototype ||
          !Number.isInteger(count) || count < 0 || count > 10 ||
          typeof head !== 'string' || !/^[0-9a-f]{64}$/.test(head)) {
        throw new Error('v365 recovery shape');
      }
      if (intrinsicGetOwnPropertyDescriptor(events,'length').value !== count ||
          intrinsicOwnKeys(events).length !== count+1) throw new Error('v365 recovery length');
      let state = ledger365Initial();
      for (let i=0;i<count;i+=1) {
        const d=intrinsicGetOwnPropertyDescriptor(events,String(i));
        if (!d || !intrinsicHasOwn(d,'value') || typeof d.value !== 'string') {
          throw new Error('v365 recovery entry');
        }
        state=ledger365Advance(state,d.value);
      }
      if (state.head !== head) throw new Error('v365 recovery head');
      return Object.freeze({state,resumable:state.phase==='OPEN' && state.pending==='',
        quarantined:state.phase==='QUARANTINE' || state.pending!==''});
    };
    // The recovery entry point cannot use an uncertain reservation as a resume token.
    const ledger365Resume = (recovery,event) => {
      if (!recovery.resumable || recovery.quarantined) throw new Error('v365 resume denied');
      return ledger365Advance(recovery.state,event);
    };
    const ledger365Events = Object.freeze(['reserve:0','commit:0','reserve:1','commit:1',
      'reserve:2','commit:2','reserve:3','commit:3','hash:reserve','hash:commit']);
    const ledger365States = [ledger365Initial()];
    let ledger365Denied=0;
    let ledger365Boundaries=0;
    let ledger365Interrupted=0;
    let ledger365Historical=0;
    let ledger365GetterCalls=0;
    let ledger365Chunks=0;
    let ledger365Hashes=0;
    const ledger365Deny = (operation,reason) => {
      assert.throws(operation,reason);
      ledger365Denied+=1;
    };
    // Exercise actual schedule bytes only after the corresponding charge.
    let ledger365Receipt;
    for (const event of ledger365Events) {
      const prior=ledger365States[ledger365States.length-1];
      const next=ledger365Advance(prior,event);
      if (event.startsWith('reserve:')) {
        const start=prior.next*47040;
        const chunk=Buffer.from(schedule364Reference.subarray(start,start+47040));
        assert.equal(chunk.length,47040);
        assert.equal(next.used[1],start+47040);
        assert.deepEqual(chunk,schedule364Reference.subarray(start,start+47040));
        ledger365Chunks+=1;
      } else if (event==='hash:reserve') {
        assert.equal(next.used[2],1);
        // Chunk scanning is separate from the final full verification call.
        // This is a logical schedule budget, not an aggregate CPU/byte-read limit.
        ledger365Receipt=verifySchedule364(schedule364Reference);
        ledger365Hashes+=1;
      } else if (event==='hash:commit') {
        assert.deepEqual(ledger365Receipt,schedule364Receipt);
      }
      assert.equal(Object.isFrozen(prior),true);
      assert.equal(Object.isFrozen(prior.used),true);
      ledger365States.push(next);
    }
    const ledger365Final=ledger365States[10];
    assert.equal(ledger365Final.phase,'COMPLETE');
    assert.deepEqual(ledger365Final.used,[26880,188160,1]);
    // Inject interruption at every prefix, including before any charge and
    // after completion. Recovery never replays expensive verification work.
    for (let cut=0;cut<=10;cut+=1) {
      const original=ledger365States[cut];
      const checkpoint=ledger365Checkpoint(original);
      const prefix=ledger365Events.slice(0,cut);
      const recovered=ledger365Recover(prefix,checkpoint.head,checkpoint.count);
      assert.deepEqual(recovered.state,original);
      if (original.pending!=='') {
        assert.equal(recovered.resumable,false);
        assert.equal(recovered.quarantined,true);
        ledger365Deny(()=>ledger365Resume(recovered,ledger365Events[cut]),/v365 resume denied/);
        const aborted=ledger365Advance(recovered.state,'abort');
        assert.equal(aborted.phase,'QUARANTINE');
        assert.deepEqual(aborted.used,original.used);
        const abortLog=[...prefix,'abort'];
        assert.deepEqual(ledger365Recover(abortLog,aborted.head,aborted.count).state,aborted);
        ledger365Deny(()=>ledger365Advance(aborted,ledger365Events[cut]),/v365 ledger transition/);
        ledger365Deny(()=>ledger365Advance(original,ledger365Events[cut-1]),/v365 ledger transition/);
        ledger365Interrupted+=1;
      } else if (original.phase==='OPEN') {
        assert.equal(recovered.resumable,true);
        let resumed=ledger365Resume(recovered,ledger365Events[cut]);
        for (const event of ledger365Events.slice(cut+1)) resumed=ledger365Advance(resumed,event);
        assert.deepEqual(resumed,ledger365Final);
        ledger365Boundaries+=1;
      } else {
        assert.equal(recovered.resumable,false);
        ledger365Deny(()=>ledger365Advance(original,'hash:reserve'),/v365 ledger transition/);
      }
      for (let i=0;i<=cut;i+=1) {
        const saved=ledger365States[i];
        assert.equal(Object.isFrozen(saved),true);
        assert.equal(Object.isFrozen(saved.used),true);
        assert.deepEqual(ledger365Recover(ledger365Events.slice(0,i),saved.head,saved.count).state,saved);
        ledger365Historical+=1;
      }
    }
    for (let i=0;i<10;i+=1) {
      const altered=ledger365Events.slice();
      altered[i]='abort';
      ledger365Deny(()=>ledger365Recover(altered,ledger365Final.head,10),
        i===9 ? /v365 recovery head/ : /v365 ledger transition/);
    }
    ledger365Deny(()=>ledger365Recover(ledger365Events.slice(0,9),ledger365Final.head,10),/v365 recovery length/);
    ledger365Deny(()=>ledger365Recover([...ledger365Events,'abort'],ledger365Final.head,10),/v365 recovery length/);
    ledger365Deny(()=>ledger365Recover(ledger365Events,ledger365Root,10),/v365 recovery head/);
    ledger365Deny(()=>ledger365Recover(ledger365Events,ledger365Final.head,11),/v365 recovery shape/);
    const getter365=ledger365Events.slice();
    intrinsicDefineProperty(getter365,'0',{get(){
      ledger365GetterCalls+=1;throw new Error('unexpected v365 getter');
    }});
    ledger365Deny(()=>ledger365Recover(getter365,ledger365Final.head,10),/v365 recovery entry/);
    ledger365Deny(()=>ledger365Recover(new Proxy(ledger365Events,{get(){
      ledger365GetterCalls+=1;throw new Error('unexpected v365 proxy');
    }}),ledger365Final.head,10),/v365 recovery shape/);
    assert.equal(ledger365Denied,32);
    assert.equal(ledger365Boundaries,5);
    assert.equal(ledger365Interrupted,5);
    assert.equal(ledger365Historical,66);
    assert.equal(ledger365Chunks,4);
    assert.equal(ledger365Hashes,1);
    assert.equal(ledger365GetterCalls,0);
    assert.deepEqual(verifySchedule364(schedule364Reference),schedule364Receipt);
    assert.deepEqual(compileTransferManifest(transferChainSamples),transferManifestReceipt);
    assert.deepEqual(serializedReplay,originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-MANIFEST-BUDGET-LEDGER v365 events=10 prefixes=11' +
      ' resumed=5 quarantined=5 denied=32 historical=66 chunks=4 hashes=1 getters=0');

    // v366: local single-writer POSIX persistence regression. Independent
    // Python hashlib fixture heads bind the exact event count and history.
    // These are test anchors, not externally authenticated production witnesses.
    const durable366Heads = Object.freeze([
      'aff8f9f2978abcb903a4f530027e59813b4d232389d288bf7b629952150693dd',
      'b3ddb17483baf7a16822cc2b26ec782cd1cc5cbb5416741ba015e52c0384208c',
      '462b2c070fe5e0062312d145212ab8212dbf523efa9df509e6ee543cc64fd1ee',
      '1b20aa05f461dce7a4426c77b44a984c2840e96252314f8d6d0aadc4052c258d',
      '06ea039309c906acb60717c70a602655d8964e02c03d90c2059bf51780136f63',
      'c47c9b3315135d4364e15c4436e5f5d5357e3f343da21ddb40f60aee8583601b',
      '4e1f7081cf450741c85e933562120d404a3fff34480c52e107b6a3c8a582b5dc',
      '28141de84f483991913d849a9f4ef284bbb78440062fa4358fc70731749dfee8',
      'ab956193e4f17fcf4c7d1429fd87b46665643e5e6e196c7ecfcb0b4393a81782',
      '41fb27e3993106e9ce9e1807252a25fcab91d727bed9459b0e82684800bcafc6',
      'b31cd0262c74c933745d911d319d5e07e43b53ccbb597e873641a8b6af0dc2f8'
    ]);
    const durable366AbortHeads = Object.freeze([
      '8d152da42b9b06f23a9751c50fbdd09c8159218c4a2be1f0e1802c81a78c7504',
      '247210598c0c724fb546c6ac8ce5a6c8fa7d5511894bc2a058c98ea56fb35a7b',
      '8480988ed8bf607f5f2aa7426cdfb2f8064c058d774af50bec08498442f25c4f',
      '032bc6f77dd08f747bc7f2466be69d06166f9e71bcf0d635906413ac639fbd63',
      '2bcf44930227014f5518a33658c18f1424aac6f6fa3f108d6e8f35f60dbb4d99'
    ]);
    assert.deepEqual(ledger365States.map(state=>state.head),durable366Heads);
    const durable366Limit = 1024;
    const durable366Encode = (events,state) => Buffer.from(intrinsicJSONStringify(
      [state.count,state.head,events]),'utf8');
    const durable366Decode = (bytes,expectedHead,expectedCount) => {
      if (!Buffer.isBuffer(bytes) || bytes.length===0 || bytes.length>durable366Limit) {
        throw new Error('v366 checkpoint size');
      }
      let parsed;
      try { parsed=JSON.parse(bytes.toString('utf8')); }
      catch { throw new Error('v366 checkpoint syntax'); }
      if (!Array.isArray(parsed) || parsed.length!==3 ||
          !Number.isInteger(parsed[0]) || typeof parsed[1]!=='string' ||
          !Array.isArray(parsed[2])) throw new Error('v366 checkpoint shape');
      if (parsed[0]!==expectedCount || parsed[1]!==expectedHead) {
        throw new Error('v366 checkpoint anchor');
      }
      const recovered=ledger365Recover(parsed[2],expectedHead,expectedCount);
      if (!bytes.equals(durable366Encode(parsed[2],recovered.state))) {
        throw new Error('v366 checkpoint canonical bytes');
      }
      return recovered;
    };
    const durable366Dir = mkdtempSync(join(tmpdir(),'palaco-budget-v366-'));
    const durable366Live = join(durable366Dir,'checkpoint.json');
    const durable366Stage = join(durable366Dir,'checkpoint.tmp');
    let durable366Accepted=0;
    let durable366Interrupted=0;
    let durable366Rollback=0;
    let durable366Forks=0;
    let durable366Malformed=0;
    let durable366Pending=0;
    const durable366Read = (path,head,count) => {
      const fd=openSync(path,'r');
      try {
        const stat=fstatSync(fd);
        if (!stat.isFile() || stat.size<1 || stat.size>durable366Limit) {
          throw new Error('v366 checkpoint size');
        }
        const bytes=Buffer.alloc(stat.size);
        let at=0;
        while(at<bytes.length) {
          const n=readSync(fd,bytes,at,bytes.length-at,null);
          if(n===0) throw new Error('v366 checkpoint truncated');
          at+=n;
        }
        if(readSync(fd,Buffer.alloc(1),0,1,null)!==0) throw new Error('v366 checkpoint size');
        return durable366Decode(bytes,head,count);
      } finally { closeSync(fd); }
    };
    const durable366Persist = (bytes,interrupt=false) => {
      assert.ok(bytes.length>0 && bytes.length<=durable366Limit);
      const fd=openSync(durable366Stage,'wx',0o600);
      try { writeFileSync(fd,bytes); fsyncSync(fd); }
      finally { closeSync(fd); }
      if (interrupt) return;
      renameSync(durable366Stage,durable366Live);
      // POSIX directory sync is required; do not silently downgrade on failure.
      const dirfd=openSync(durable366Dir,'r');
      try { fsyncSync(dirfd); } finally { closeSync(dirfd); }
    };
    const durable366Frames=ledger365States.map((state,i)=>
      durable366Encode(ledger365Events.slice(0,i),state));
    try {
      durable366Persist(durable366Frames[0]);
      assert.deepEqual(durable366Read(durable366Live,durable366Heads[0],0).state,ledger365States[0]);
      durable366Accepted+=1;
      for(let cut=1;cut<=10;cut+=1) {
        durable366Persist(durable366Frames[cut],true);
        // Simulated interruption after file sync but before rename.
        assert.deepEqual(durable366Read(durable366Live,durable366Heads[cut-1],cut-1).state,
          ledger365States[cut-1]);
        assert.throws(()=>durable366Read(durable366Live,durable366Heads[cut],cut),
          /v366 checkpoint anchor/);
        unlinkSync(durable366Stage);
        durable366Interrupted+=1;
        durable366Persist(durable366Frames[cut]);
        const recovered=durable366Read(durable366Live,durable366Heads[cut],cut);
        assert.deepEqual(recovered.state,ledger365States[cut]);
        assert.equal(recovered.quarantined,cut%2===1);
        if(recovered.quarantined) {
          assert.throws(()=>ledger365Resume(recovered,ledger365Events[cut]),/v365 resume denied/);
          durable366Pending+=1;
        }
        durable366Accepted+=1;
        for(let older=0;older<cut;older+=1) {
          assert.throws(()=>durable366Decode(durable366Frames[older],durable366Heads[cut],cut),
            /v366 checkpoint anchor/);
          durable366Rollback+=1;
        }
      }
      for(let cut=1;cut<10;cut+=2) {
        const aborted=ledger365Advance(ledger365States[cut],'abort');
        const anchor=durable366AbortHeads[(cut-1)/2];
        assert.equal(aborted.head,anchor);
        const frame=durable366Encode([...ledger365Events.slice(0,cut),'abort'],aborted);
        durable366Persist(frame);
        const restored=durable366Read(durable366Live,anchor,cut+1);
        assert.equal(restored.quarantined,true);
        assert.equal(restored.resumable,false);
        assert.deepEqual(restored.state.used,ledger365States[cut].used);
        assert.throws(()=>durable366Read(durable366Live,durable366Heads[cut+1],cut+1),
          /v366 checkpoint anchor/);
        assert.throws(()=>durable366Decode(durable366Frames[cut+1],anchor,cut+1),
          /v366 checkpoint anchor/);
        durable366Forks+=2;
        durable366Accepted+=1;
      }
      const full=durable366Frames[10];
      for(const [bytes,reason] of [
        [Buffer.alloc(0),/v366 checkpoint size/],
        [Buffer.alloc(1025),/v366 checkpoint size/],
        [full.subarray(0,-1),/v366 checkpoint syntax/],
        [Buffer.concat([full,Buffer.from(' ')]),/v366 checkpoint canonical bytes/],
        [Buffer.from('null'),/v366 checkpoint shape/],
        [Buffer.from('[]'),/v366 checkpoint shape/]
      ]) {
        assert.throws(()=>durable366Decode(bytes,durable366Heads[10],10),reason);
        durable366Malformed+=1;
      }
      durable366Persist(full);
      assert.deepEqual(durable366Read(durable366Live,durable366Heads[10],10).state,ledger365Final);
    } finally { rmSync(durable366Dir,{recursive:true,force:true}); }
    assert.equal(durable366Accepted,16);
    assert.equal(durable366Interrupted,10);
    assert.equal(durable366Rollback,55);
    assert.equal(durable366Forks,10);
    assert.equal(durable366Malformed,6);
    assert.equal(durable366Pending,5);
    assert.deepEqual(verifySchedule364(schedule364Reference),schedule364Receipt);
    assert.deepEqual(compileTransferManifest(transferChainSamples),transferManifestReceipt);
    assert.deepEqual(serializedReplay,originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-MANIFEST-DURABLE-BUDGET v366 anchors=16 accepted=16' +
      ' interrupted=10 rollbackDenied=55 forkDenied=10 malformed=6 pendingDenied=5');






















    assert.deepEqual(serializedReplay, originalReplaySnapshot);
    console.log('RESOURCE-REPLAY-EXHAUSTIVE v344 cases=6144 clean=3 quarantined=6141' +
      ' failures=33792 descriptors=67584 attempts=67551 sha256=' + exhaustiveDigest);
























    for (const invalid of [
      Buffer.concat([serializedReplay, Buffer.from([0])]),
      Buffer.concat([serializedReplay, serializedReplay]),
      Buffer.concat([Buffer.from([0]), serializedReplay]),
    ]) assert.throws(() => validateReplayFrame(invalid), /replay frame size/);
    for (const invalid of [null, undefined, 'frame', [], new Uint8Array(serializedReplay)]) {
      assert.throws(() => validateReplayFrame(invalid), /replay frame type/);
    }
    const maximalLength = Buffer.from(serializedReplay);
    maximalLength.writeBigUInt64BE(0xffffffffffffffffn, replayDomain.length);
    assert.throws(() => validateReplayFrame(maximalLength), /replay frame length/);
    assert.equal(validateReplayFrame(serializedReplay), expectedBoundWitness);




  } finally {
    leaf[0] = 'x';
    large.length = tailCount + 2;
    large.fill(0, 2);
    large[1] = padding;
  }
  verify(large, baseline);
  verify(small, Buffer.from('[["x"]]', 'utf8'));
}

const negativeCorpus = JSON.parse(
  readFileSync(new URL('../verification/contract-digest-v0-negative.json', import.meta.url), 'utf8')
);
assert.equal(negativeCorpus.profile, 'PALACO-CJSON-v0');
assert.equal(negativeCorpus.cases.length, 10);
const negativePatterns = {
  non_integer: /non-integer/,
  unsafe_integer: /safe range/,
  non_nfc: /non-NFC/,
  surrogate: /surrogate/,
  depth: /nesting depth/,
};
for (const testCase of negativeCorpus.cases) {
  let candidate;
  if (testCase.kind === 'literal') {
    candidate = testCase.value;
  } else if (testCase.kind === 'nested_arrays' || testCase.kind === 'nested_objects') {
    candidate = 0;
    for (let i = 0; i < testCase.depth; i += 1) {
      candidate = testCase.kind === 'nested_arrays' ? [candidate] : { child: candidate };
    }
  } else {
    throw new Error('unknown negative vector kind: ' + testCase.kind);
  }
  assert.ok(Object.hasOwn(negativePatterns, testCase.reason), testCase.name);
  assert.throws(() => canonicalBytes(candidate), negativePatterns[testCase.reason], testCase.name);
}

const rawVariants = JSON.parse(
  readFileSync(new URL('../verification/contract-digest-v0-raw-variants.json', import.meta.url), 'utf8')
);
assert.equal(rawVariants.profile, fixture.profile);
assert.equal(rawVariants.cases.length, 6);
const pinned = new Map(fixture.vectors.map((vector) => [vector.name, vector]));
for (const variant of rawVariants.cases) {
  const expected = pinned.get(variant.reference);
  assert.ok(expected, variant.name + ': expected reference');
  // Curated version-controlled JSON only. JSON.parse does not reject duplicate keys.
  const parsed = JSON.parse(variant.raw);
  assert.deepEqual(parsed, expected.value, variant.name + ': parsed value');
  assert.equal(intrinsicReflectApply(intrinsicBufferToString, canonicalBytes(parsed), ['hex']), expected.canonical_hex,
               variant.name + ': canonical bytes');
  assert.equal(digest(parsed), expected.sha256, variant.name + ': SHA-256');
}

console.log('PASS: 9 positive, 10 shared negative and 6 raw escape variants PALACO-CJSON-v0 vectors independently verified with Node.js; HOLD');
