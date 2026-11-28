import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { loadConfig, ConfigError } from '../config.js';
import { sniffMime, sanitizeName, isCrossOrigin, shareStatus, contentDisposition, validate, HttpError } from '../util.js';

const KEY = crypto.randomBytes(32).toString('hex');

describe('config: the server refuses to start without a valid MASTER_KEY', () => {
  test('missing key', () => assert.throws(() => loadConfig({}), ConfigError));
  test('too short', () => assert.throws(() => loadConfig({ MASTER_KEY: 'abcd' }), /MASTER_KEY/));
  test('not hex', () => assert.throws(() => loadConfig({ MASTER_KEY: 'z'.repeat(64) }), ConfigError));
  test('63 and 65 characters', () => {
    assert.throws(() => loadConfig({ MASTER_KEY: KEY.slice(1) }), ConfigError);
    assert.throws(() => loadConfig({ MASTER_KEY: `${KEY}a` }), ConfigError);
  });
  test('all-same-character key is rejected as non-random', () => assert.throws(() => loadConfig({ MASTER_KEY: '0'.repeat(64) }), /not random/));
  test('a valid key loads', () => assert.equal(loadConfig({ MASTER_KEY: KEY }).masterKey, KEY));
});

describe('config: optional services are reported as disabled, not faked', () => {
  test('pinata and chain are off by default', () => {
    const c = loadConfig({ MASTER_KEY: KEY });
    assert.equal(c.pinata.enabled, false);
    assert.equal(c.chain.enabled, false);
  });
  test('pinata needs both JWT and gateway', () => {
    assert.equal(loadConfig({ MASTER_KEY: KEY, PINATA_JWT: 'x' }).pinata.enabled, false);
    const c = loadConfig({ MASTER_KEY: KEY, PINATA_JWT: 'x', PINATA_GATEWAY: 'https://g.mypinata.cloud/' });
    assert.equal(c.pinata.enabled, true);
    assert.equal(c.pinata.gateway, 'g.mypinata.cloud');
  });
  test('chain needs both RPC URL and contract; a malformed address is an error', () => {
    assert.equal(loadConfig({ MASTER_KEY: KEY, RPC_URL: 'http://x' }).chain.enabled, false);
    assert.equal(loadConfig({ MASTER_KEY: KEY, RPC_URL: 'http://x', CONTRACT_ADDRESS: `0x${'1'.repeat(40)}` }).chain.enabled, true);
    assert.throws(() => loadConfig({ MASTER_KEY: KEY, CONTRACT_ADDRESS: '0x123' }), /CONTRACT_ADDRESS/);
  });
  test('numeric settings are validated', () => {
    assert.throws(() => loadConfig({ MASTER_KEY: KEY, PORT: 'abc' }), ConfigError);
    assert.throws(() => loadConfig({ MASTER_KEY: KEY, MIN_CONFIRMATIONS: '0' }), ConfigError);
  });
});

describe('file signature sniffing ignores the claimed type', () => {
  const pad = (b) => Buffer.concat([b, Buffer.alloc(32)]);
  test('PDF', () => assert.equal(sniffMime(pad(Buffer.from('%PDF-1.4\n'))), 'application/pdf'));
  test('PNG', () => assert.equal(sniffMime(pad(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))), 'image/png'));
  test('JPEG', () => assert.equal(sniffMime(pad(Buffer.from([0xff, 0xd8, 0xff, 0xe0]))), 'image/jpeg'));
  test('rejects HTML, SVG, ZIP, executables and too-short input', () => {
    for (const s of ['<html><script>alert(1)</script>', '<svg xmlns="http://www.w3.org/2000/svg"/>', 'PK\x03\x04 zip data here', 'MZ\x90\x00 exe header here']) {
      assert.equal(sniffMime(pad(Buffer.from(s, 'latin1'))), null, s);
    }
    assert.equal(sniffMime(Buffer.from('%PDF')), null);
    assert.equal(sniffMime(null), null);
  });
  test('a PDF extension on PNG bytes is identified by its bytes', () => {
    assert.equal(sniffMime(pad(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))), 'image/png');
  });
});

describe('names and headers', () => {
  test('sanitizeName strips paths and control characters and caps length', () => {
    assert.equal(sanitizeName('../../etc/passwd'), 'passwd');
    assert.equal(sanitizeName('C:\\Users\\me\\id card.pdf'), 'id card.pdf');
    assert.equal(sanitizeName('a\u0000b\nc.pdf'), 'abc.pdf');
    assert.equal(sanitizeName(''), 'document');
    const long = sanitizeName(`${'x'.repeat(300)}.pdf`);
    assert.ok(long.length <= 120 && long.endsWith('.pdf'));
  });
  test('contentDisposition keeps an ASCII fallback and an encoded UTF-8 name', () => {
    const h = contentDisposition('attachment', 'mark sheet ü.pdf');
    assert.match(h, /^attachment; filename="mark_sheet__\.pdf"; filename\*=UTF-8''mark%20sheet%20%C3%BC\.pdf$/);
    assert.ok(!/["\r\n]/.test(contentDisposition('inline', 'a"b\r\nc').slice('inline; filename="'.length, -1).split('"')[0]));
  });
});

describe('origin check for state-changing requests', () => {
  const req = (method, headers) => ({ method, headers });
  test('safe methods are never blocked', () => assert.equal(isCrossOrigin(req('GET', { 'sec-fetch-site': 'cross-site' })), false));
  test('same-origin and user-initiated requests pass', () => {
    assert.equal(isCrossOrigin(req('POST', { 'sec-fetch-site': 'same-origin' })), false);
    assert.equal(isCrossOrigin(req('POST', { 'sec-fetch-site': 'none' })), false);
  });
  test('cross-site and same-site-different-origin are blocked', () => {
    assert.equal(isCrossOrigin(req('POST', { 'sec-fetch-site': 'cross-site' })), true);
    assert.equal(isCrossOrigin(req('DELETE', { 'sec-fetch-site': 'same-site' })), true);
  });
  test('falls back to Origin vs Host when Sec-Fetch-Site is absent', () => {
    assert.equal(isCrossOrigin(req('POST', { origin: 'https://app.example', host: 'app.example' })), false);
    assert.equal(isCrossOrigin(req('POST', { origin: 'https://evil.example', host: 'app.example' })), true);
    assert.equal(isCrossOrigin(req('POST', { origin: 'null', host: 'app.example' })), true);
    assert.equal(isCrossOrigin(req('POST', { origin: 'not a url', host: 'app.example' })), true);
  });
  test('no Origin and no Sec-Fetch-Site (curl, server to server) is allowed', () => assert.equal(isCrossOrigin(req('POST', { host: 'app.example' })), false));
  test('a configured APP_ORIGIN is allowed', () => {
    assert.equal(isCrossOrigin(req('POST', { origin: 'https://app.example', host: 'internal:3000', 'sec-fetch-site': 'same-site' }), ['https://app.example']), false);
  });
});

describe('share status', () => {
  const now = 1_000_000;
  test('active, expired, revoked (revoked wins)', () => {
    assert.equal(shareStatus({ expires_at: now + 1, revoked_at: null }, now), 'active');
    assert.equal(shareStatus({ expires_at: now, revoked_at: null }, now), 'expired');
    assert.equal(shareStatus({ expires_at: now + 99, revoked_at: now - 1 }, now), 'revoked');
    assert.equal(shareStatus({ expires_at: now - 99, revoked_at: now - 1 }, now), 'revoked');
  });
});

describe('validate()', () => {
  const schema = { safeParse: (d) => (d?.ok ? { success: true, data: d } : { success: false, error: { issues: [{ path: ['email'], message: 'Bad email' }] } }) };
  test('returns data or throws a 400 HttpError with field messages', () => {
    assert.deepEqual(validate(schema, { ok: true }), { ok: true });
    try {
      validate(schema, {});
      assert.fail('should throw');
    } catch (e) {
      assert.ok(e instanceof HttpError);
      assert.equal(e.status, 400);
      assert.equal(e.details.fields.email, 'Bad email');
    }
  });
});
