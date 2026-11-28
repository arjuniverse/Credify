import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { startServer, client, newUser } from './helpers.js';

describe('authentication and sessions', () => {
  let s;
  before(async () => { s = await startServer(); });
  after(async () => { await s.close(); });

  test('register logs in, /me works, logout ends the session', async () => {
    const c = client(s.base);
    const { user } = await newUser(c, { displayName: 'Asha' });
    assert.equal(user.displayName, 'Asha');
    assert.equal((await c.get('/api/auth/me')).status, 200);
    assert.equal((await c.post('/api/auth/logout')).status, 200);
    assert.equal((await c.get('/api/auth/me')).status, 401);
  });

  test('session cookie is HttpOnly and SameSite=Lax, and no token is exposed in the body', async () => {
    const c = client(s.base);
    const email = `cookie-${crypto.randomBytes(3).toString('hex')}@example.test`;
    const res = await c.post('/api/auth/register', { json: { email, password: 'a long enough password' } });
    const cookie = res.setCookie.find((x) => x.startsWith('credify_sid='));
    assert.ok(cookie, 'session cookie set');
    assert.match(cookie, /HttpOnly/i);
    assert.match(cookie, /SameSite=Lax/i);
    assert.ok(!JSON.stringify(res.data).includes(c.cookie('credify_sid')));
  });

  test('the session token is stored only as a hash', async () => {
    const c = client(s.base);
    await newUser(c);
    const token = c.cookie('credify_sid');
    const hash = crypto.createHash('sha256').update(token).digest('hex');
    const rows = s.db.prepare('SELECT token_hash FROM sessions').all().map((r) => r.token_hash);
    assert.ok(rows.includes(hash));
    assert.ok(!rows.includes(token));
  });

  test('passwords are stored as argon2id hashes', async () => {
    const c = client(s.base);
    const { email } = await newUser(c, { password: 'unique-password-xyz-123' });
    const row = s.db.prepare('SELECT password_hash FROM users WHERE email = ?').get(email);
    assert.match(row.password_hash, /^\$argon2id\$/);
    assert.ok(!row.password_hash.includes('unique-password'));
  });

  test('login succeeds with the right password and fails identically for wrong password and unknown email', async () => {
    const c = client(s.base);
    const { email, password } = await newUser(c);
    c.clear();
    assert.equal((await c.post('/api/auth/login', { json: { email, password } })).status, 200);
    c.clear();
    const wrong = await c.post('/api/auth/login', { json: { email, password: 'nope-nope-nope' } });
    const unknown = await c.post('/api/auth/login', { json: { email: 'nobody@example.test', password: 'nope-nope-nope' } });
    assert.equal(wrong.status, 401);
    assert.equal(unknown.status, 401);
    assert.deepEqual(wrong.data, unknown.data);
  });

  test('duplicate emails (any case) are rejected; weak passwords and bad emails fail validation', async () => {
    const c = client(s.base);
    const { email } = await newUser(c);
    c.clear();
    assert.equal((await c.post('/api/auth/register', { json: { email: email.toUpperCase(), password: 'another long password' } })).status, 409);
    assert.equal((await c.post('/api/auth/register', { json: { email: 'x@example.test', password: 'short' } })).status, 400);
    const bad = await c.post('/api/auth/register', { json: { email: 'not-an-email', password: 'another long password' } });
    assert.equal(bad.status, 400);
    assert.equal(bad.data.error.code, 'validation_error');
    assert.ok(bad.data.error.details.fields.email);
  });

  test('protected routes return 401 with the standard error shape', async () => {
    const c = client(s.base);
    for (const [method, path] of [['get', '/api/documents'], ['get', '/api/shares'], ['get', '/api/activity'], ['get', '/api/documents/stats']]) {
      const res = await c[method](path);
      assert.equal(res.status, 401, path);
      assert.equal(res.data.error.code, 'unauthenticated');
      assert.equal(typeof res.data.error.message, 'string');
    }
  });

  test('profile can be updated and is validated', async () => {
    const c = client(s.base);
    await newUser(c);
    const ok = await c.patch('/api/auth/profile', { json: { displayName: 'New Name', defaultShareHours: 72 } });
    assert.equal(ok.data.user.displayName, 'New Name');
    assert.equal(ok.data.user.defaultShareHours, 72);
    assert.equal((await c.patch('/api/auth/profile', { json: { defaultShareHours: 9999 } })).status, 400);
  });

  test('cross-origin state-changing requests are rejected, same-origin allowed', async () => {
    const c = client(s.base);
    const body = { json: { email: 'a@example.test', password: 'whatever-whatever' } };
    const cross = await c.post('/api/auth/login', { ...body, headers: { 'sec-fetch-site': 'cross-site' } });
    assert.equal(cross.status, 403);
    assert.equal(cross.data.error.code, 'cross_origin_blocked');
    assert.equal((await c.post('/api/auth/login', { ...body, headers: { origin: 'https://evil.example' } })).status, 403);
    assert.equal((await c.post('/api/auth/login', { ...body, headers: { origin: s.base } })).status, 401);
    assert.equal((await c.post('/api/auth/login', { ...body, headers: { 'sec-fetch-site': 'same-origin' } })).status, 401);
  });

  test('responses carry a Content-Security-Policy without inline script allowance', async () => {
    const res = await client(s.base).get('/');
    const csp = res.headers.get('content-security-policy');
    assert.ok(csp);
    assert.match(csp, /script-src 'self'(;|$)/);
    assert.ok(!/unsafe-inline[^;]*script|script-src[^;]*unsafe-inline/.test(csp));
  });
});

describe('rate limiting', () => {
  let s;
  before(async () => { s = await startServer({ env: { RATE_LIMIT_AUTH_MAX: '3' } }); });
  after(async () => { await s.close(); });

  test('auth endpoints return 429 after the limit', async () => {
    const c = client(s.base);
    const statuses = [];
    for (let i = 0; i < 6; i += 1) statuses.push((await c.post('/api/auth/login', { json: { email: 'x@example.test', password: 'whatever-whatever' } })).status);
    assert.deepEqual(statuses.slice(0, 3), [401, 401, 401]);
    assert.ok(statuses.slice(3).every((x) => x === 429), statuses.join(','));
  });
});
