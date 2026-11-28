// Cryptographic helpers. Only node:crypto, so it is testable with no dependencies.
//
// Per-file encryption: AES-256-GCM with a random 32-byte file key and a random
// 12-byte IV. The blob uploaded to IPFS is  iv(12) || tag(16) || ciphertext.
// The file key is wrapped with MASTER_KEY (AES-256-GCM, separate random IV) and
// stored base64 in the database as  iv(12) || tag(16) || wrapped(32).
import crypto from 'node:crypto';

const IV_LEN = 12;
const TAG_LEN = 16;
const WRAP_AAD = Buffer.from('credify:file-key:v1');

export const sha256Hex = (data) => crypto.createHash('sha256').update(data).digest('hex');

/** 256-bit random token, hex encoded (64 chars). */
export const randomToken = () => crypto.randomBytes(32).toString('hex');

/** Tokens are stored only as their SHA-256. High-entropy, so a fast hash is appropriate. */
export const hashToken = (token) => sha256Hex(Buffer.from(String(token), 'utf8'));

export function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return crypto.timingSafeEqual(ba, bb);
}

function masterBuffer(masterKeyHex) {
  const key = Buffer.from(String(masterKeyHex), 'hex');
  if (key.length !== 32) throw new Error('MASTER_KEY must be 32 bytes');
  return key;
}

export function wrapKey(fileKey, masterKeyHex) {
  const iv = crypto.randomBytes(IV_LEN);
  const c = crypto.createCipheriv('aes-256-gcm', masterBuffer(masterKeyHex), iv);
  c.setAAD(WRAP_AAD);
  const wrapped = Buffer.concat([c.update(fileKey), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), wrapped]).toString('base64');
}

export function unwrapKey(wrappedB64, masterKeyHex) {
  const buf = Buffer.from(String(wrappedB64), 'base64');
  if (buf.length !== IV_LEN + TAG_LEN + 32) throw new Error('DECRYPT_FAILED');
  const iv = buf.subarray(0, IV_LEN);
  const tag = buf.subarray(IV_LEN, IV_LEN + TAG_LEN);
  const data = buf.subarray(IV_LEN + TAG_LEN);
  try {
    const d = crypto.createDecipheriv('aes-256-gcm', masterBuffer(masterKeyHex), iv);
    d.setAAD(WRAP_AAD);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(data), d.final()]);
  } catch {
    throw new Error('DECRYPT_FAILED');
  }
}

/** Encrypts plaintext with a fresh random key. Returns the blob to upload and the wrapped key to store. */
export function encryptFile(plain, masterKeyHex) {
  const fileKey = crypto.randomBytes(32);
  const iv = crypto.randomBytes(IV_LEN);
  const c = crypto.createCipheriv('aes-256-gcm', fileKey, iv);
  const ct = Buffer.concat([c.update(plain), c.final()]);
  const blob = Buffer.concat([iv, c.getAuthTag(), ct]);
  const wrappedKey = wrapKey(fileKey, masterKeyHex);
  fileKey.fill(0);
  return { blob, wrappedKey };
}

/** Decrypts a blob. Throws Error('DECRYPT_FAILED') on any tampering or wrong key. */
export function decryptFile(blob, wrappedKeyB64, masterKeyHex) {
  if (!Buffer.isBuffer(blob) || blob.length < IV_LEN + TAG_LEN) throw new Error('DECRYPT_FAILED');
  const fileKey = unwrapKey(wrappedKeyB64, masterKeyHex);
  try {
    const iv = blob.subarray(0, IV_LEN);
    const tag = blob.subarray(IV_LEN, IV_LEN + TAG_LEN);
    const data = blob.subarray(IV_LEN + TAG_LEN);
    const d = crypto.createDecipheriv('aes-256-gcm', fileKey, iv);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(data), d.final()]);
  } catch {
    throw new Error('DECRYPT_FAILED');
  } finally {
    fileKey.fill(0);
  }
}
