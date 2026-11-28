import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { encryptFile, decryptFile, sha256Hex, hashToken, randomToken, safeEqualHex, wrapKey, unwrapKey } from '../crypto.js';

const MASTER = crypto.randomBytes(32).toString('hex');
const OTHER = crypto.randomBytes(32).toString('hex');

describe('file encryption', () => {
  test('round-trips arbitrary bytes', () => {
    for (const size of [1, 15, 16, 17, 1000, 300000]) {
      const plain = crypto.randomBytes(size);
      const { blob, wrappedKey } = encryptFile(plain, MASTER);
      assert.ok(decryptFile(blob, wrappedKey, MASTER).equals(plain), `size ${size}`);
    }
  });

  test('ciphertext does not contain the plaintext and has the documented layout', () => {
    const plain = Buffer.from('%PDF-1.7 very recognisable plaintext marker'.repeat(10));
    const { blob } = encryptFile(plain, MASTER);
    assert.equal(blob.length, 12 + 16 + plain.length);
    assert.equal(blob.indexOf('recognisable'), -1);
  });

  test('every file gets a fresh key and IV', () => {
    const plain = Buffer.from('same content');
    const a = encryptFile(plain, MASTER);
    const b = encryptFile(plain, MASTER);
    assert.notEqual(a.wrappedKey, b.wrappedKey);
    assert.ok(!a.blob.equals(b.blob));
  });

  test('detects a flipped ciphertext bit', () => {
    const { blob, wrappedKey } = encryptFile(crypto.randomBytes(500), MASTER);
    const bad = Buffer.from(blob);
    bad[40] ^= 0x01;
    assert.throws(() => decryptFile(bad, wrappedKey, MASTER), /DECRYPT_FAILED/);
  });

  test('detects a tampered tag, a tampered IV and truncation', () => {
    const { blob, wrappedKey } = encryptFile(crypto.randomBytes(200), MASTER);
    for (const idx of [0, 12]) {
      const bad = Buffer.from(blob);
      bad[idx] ^= 0xff;
      assert.throws(() => decryptFile(bad, wrappedKey, MASTER), /DECRYPT_FAILED/);
    }
    assert.throws(() => decryptFile(blob.subarray(0, blob.length - 1), wrappedKey, MASTER), /DECRYPT_FAILED/);
    assert.throws(() => decryptFile(blob.subarray(0, 10), wrappedKey, MASTER), /DECRYPT_FAILED/);
  });

  test('fails with the wrong master key and with a tampered wrapped key', () => {
    const { blob, wrappedKey } = encryptFile(crypto.randomBytes(64), MASTER);
    assert.throws(() => decryptFile(blob, wrappedKey, OTHER), /DECRYPT_FAILED/);
    const raw = Buffer.from(wrappedKey, 'base64');
    raw[30] ^= 0x01;
    assert.throws(() => decryptFile(blob, raw.toString('base64'), MASTER), /DECRYPT_FAILED/);
  });

  test('a wrapped key cannot be swapped between files', () => {
    const a = encryptFile(Buffer.from('file A'), MASTER);
    const b = encryptFile(Buffer.from('file B'), MASTER);
    assert.throws(() => decryptFile(a.blob, b.wrappedKey, MASTER), /DECRYPT_FAILED/);
  });

  test('key wrapping round-trips and rejects a malformed master key', () => {
    const key = crypto.randomBytes(32);
    assert.ok(unwrapKey(wrapKey(key, MASTER), MASTER).equals(key));
    assert.throws(() => wrapKey(key, 'abcd'));
  });
});

describe('hashing and tokens', () => {
  test('sha256Hex matches the known vector for "abc"', () => {
    assert.equal(sha256Hex(Buffer.from('abc')), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });

  test('tokens are 256-bit, unique, and hashed deterministically', () => {
    const t1 = randomToken();
    const t2 = randomToken();
    assert.match(t1, /^[0-9a-f]{64}$/);
    assert.notEqual(t1, t2);
    assert.equal(hashToken(t1), hashToken(t1));
    assert.notEqual(hashToken(t1), t1);
    assert.match(hashToken(t1), /^[0-9a-f]{64}$/);
  });

  test('safeEqualHex compares correctly and never throws on odd input', () => {
    assert.equal(safeEqualHex('abcd', 'abcd'), true);
    assert.equal(safeEqualHex('abcd', 'abce'), false);
    assert.equal(safeEqualHex('abcd', 'abc'), false);
    assert.equal(safeEqualHex(undefined, 'abc'), false);
  });
});
