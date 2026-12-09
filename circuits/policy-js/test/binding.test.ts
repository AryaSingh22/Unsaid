import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { bindingFromDigest, canonicalJson, CanonicalJsonError, registrationBinding } from '../src/binding.js';

test('JCS: members sorted by UTF-16 code units, no whitespace, nested objects too', () => {
  // UTF-16 order: U+20AC (€) < U+D83D (high surrogate of 😀) < U+FFFF, unlike code point order.
  assert.equal(
    canonicalJson({ b: 1, a: { z: [1, 'x', true, null], y: -0 }, '\uFFFF': 3, '\u{1F600}': 2, '€': 1 }),
    '{"a":{"y":0,"z":[1,"x",true,null]},"b":1,"€":1,"\u{1F600}":2,"\uFFFF":3}',
  );
});

test('JCS: strings and numbers as RFC 8785 (ECMAScript) writes them', () => {
  assert.equal(canonicalJson('a"\\\n\u0001é'), '"a\\"\\\\\\n\\u0001é"');
  assert.equal(canonicalJson(1e21), '1e+21');
  assert.equal(canonicalJson(19456), '19456');
  assert.equal(canonicalJson(0.1), '0.1');
});

test('JCS: refuses what is not JSON', () => {
  for (const bad of [Number.NaN, Infinity, undefined, () => 1, new Date(0), new Map(), 1n]) {
    assert.throws(() => canonicalJson(bad), CanonicalJsonError);
  }
  assert.throws(() => canonicalJson({ a: undefined }), CanonicalJsonError);
});

test('reg_binding: first 31 bytes of SHA-256(JCS(body without policy_proof)), big-endian', async () => {
  const body = {
    username: 'alice',
    email: 'alice@example.com',
    salt: 'AAAAAAAAAAAAAAAAAAAAAA',
    kdf: { alg: 'argon2id', m_kib: 19456, t: 2, p: 1 },
    public_key: 'BBBB',
  };
  const jcs =
    '{"email":"alice@example.com","kdf":{"alg":"argon2id","m_kib":19456,"p":1,"t":2},' +
    '"public_key":"BBBB","salt":"AAAAAAAAAAAAAAAAAAAAAA","username":"alice"}';
  const digest = createHash('sha256').update(jcs).digest();
  const expected = BigInt('0x' + digest.subarray(0, 31).toString('hex'));
  assert.equal(await registrationBinding(body), expected);
  assert.equal(bindingFromDigest(new Uint8Array(digest)), expected);
  // The proof is not part of the binding; member order is not either; any other field is.
  assert.equal(await registrationBinding({ policy_proof: 'xyz', ...body }), expected);
  assert.equal(await registrationBinding(Object.fromEntries(Object.entries(body).reverse())), expected);
  assert.notEqual(await registrationBinding({ ...body, username: 'bob' }), expected);
  assert.notEqual(await registrationBinding({ ...body, kdf: { ...body.kdf, t: 3 } }), expected);
  assert.ok(expected < 2n ** 248n);
});
