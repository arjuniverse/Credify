import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { startServer, client, newUser, uploadFile, randomPng, sha256 } from './helpers.js';

describe('sharing, expiry and revocation', () => {
  let s;
  let owner;
  let buf;
  let doc;
  before(async () => {
    s = await startServer();
    owner = client(s.base);
    await newUser(owner);
    buf = randomPng(3000);
    doc = (await uploadFile(owner, buf, { name: 'Marksheet.png' })).data.document;
  });
  after(async () => { await s.close(); });

  const mkShare = async (hours = 2, label = 'University') => {
    const res = await owner.post(`/api/documents/${doc.id}/shares`, { json: { label, hours } });
    assert.equal(res.status, 201);
    return { token: res.data.url.split('/s/')[1], share: res.data.share, url: res.data.url };
  };
  const anon = () => client(s.base);

  test('token is 256-bit random, shown once, and only its hash is stored', async () => {
    const { token, url, share } = await mkShare();
    assert.match(token, /^[0-9a-f]{64}$/);
    assert.ok(url.includes('/#/s/'));
    const hash = crypto.createHash('sha256').update(token).digest('hex');
    const row = s.db.prepare('SELECT token_hash FROM shares WHERE id = ?').get(share.id);
    assert.equal(row.token_hash, hash);
    const dump = JSON.stringify(s.db.prepare('SELECT * FROM shares').all());
    assert.ok(!dump.includes(token), 'raw token must not be in the database');
    const list = JSON.stringify((await owner.get('/api/shares')).data);
    assert.ok(!list.includes(token), 'raw token must not be listed afterwards');
  });

  test('validates label and expiry range (1 hour to 30 days)', async () => {
    for (const json of [{ label: '', hours: 2 }, { label: 'x', hours: 0 }, { label: 'x', hours: 721 }, { label: 'x', hours: 1.5 }, { label: 'x' }]) {
      assert.equal((await owner.post(`/api/documents/${doc.id}/shares`, { json })).status, 400, JSON.stringify(json));
    }
    assert.equal((await owner.post(`/api/documents/${doc.id}/shares`, { json: { label: 'min', hours: 1 } })).status, 201);
    assert.equal((await owner.post(`/api/documents/${doc.id}/shares`, { json: { label: 'max', hours: 720 } })).status, 201);
  });

  test('recipient needs no login and sees metadata, expiry and anchoring state', async () => {
    const { token } = await mkShare();
    const res = await anon().get(`/api/public/shares/${token}`);
    assert.equal(res.status, 200);
    assert.equal(res.data.document.name, 'Marksheet.png');
    assert.equal(res.data.document.sha256, doc.sha256);
    assert.equal(res.data.document.anchor.status, 'none');
    assert.ok(res.data.share.expiresAt > Date.now());
    assert.ok(!('wrapped_key' in res.data.document));
  });

  test('download returns identical bytes, so the browser can verify the hash itself', async () => {
    const { token } = await mkShare();
    const res = await anon().get(`/api/public/shares/${token}/file`);
    assert.equal(res.status, 200);
    assert.equal(sha256(res.data), doc.sha256);
    assert.match(res.headers.get('content-disposition'), /^attachment/);
  });

  test('unknown or malformed tokens return 404', async () => {
    assert.equal((await anon().get(`/api/public/shares/${'0'.repeat(64)}`)).status, 404);
    assert.equal((await anon().get('/api/public/shares/not-a-token')).status, 404);
    assert.equal((await anon().get(`/api/public/shares/${'0'.repeat(64)}/file`)).status, 404);
  });

  test('expired links return 410 on every public endpoint', async () => {
    const { token, share } = await mkShare();
    s.db.prepare('UPDATE shares SET expires_at = ? WHERE id = ?').run(Date.now() - 1000, share.id);
    for (const suffix of ['', '/file', '/chain']) {
      const res = await anon().get(`/api/public/shares/${token}${suffix}`);
      assert.equal(res.status, 410, suffix);
      assert.equal(res.data.error.code, 'expired');
    }
    const listed = (await owner.get('/api/shares')).data.shares.find((x) => x.id === share.id);
    assert.equal(listed.status, 'expired');
  });

  test('revocation takes effect immediately on every endpoint and is idempotent', async () => {
    const { token, share } = await mkShare();
    assert.equal((await anon().get(`/api/public/shares/${token}/file`)).status, 200);
    assert.equal((await owner.del(`/api/shares/${share.id}`)).status, 200);
    for (const suffix of ['', '/file', '/chain']) {
      const res = await anon().get(`/api/public/shares/${token}${suffix}`);
      assert.equal(res.status, 410, suffix);
      assert.equal(res.data.error.code, 'revoked');
    }
    assert.equal((await owner.del(`/api/shares/${share.id}`)).status, 200);
    const log = (await owner.get('/api/activity')).data.activity.filter((a) => a.type === 'share.revoked');
    assert.equal(log.length >= 1, true);
  });

  test('revoking one link does not affect another link to the same document', async () => {
    const a = await mkShare(2, 'A');
    const b = await mkShare(2, 'B');
    await owner.del(`/api/shares/${a.share.id}`);
    assert.equal((await anon().get(`/api/public/shares/${a.token}`)).status, 410);
    assert.equal((await anon().get(`/api/public/shares/${b.token}`)).status, 200);
  });

  test('accesses are counted and logged to the owner; opening the page alone is not a download', async () => {
    const { token, share } = await mkShare(2, 'Employer HR');
    await anon().get(`/api/public/shares/${token}`);
    let row = s.db.prepare('SELECT access_count FROM shares WHERE id = ?').get(share.id);
    assert.equal(row.access_count, 0);
    await anon().get(`/api/public/shares/${token}/file`);
    await anon().get(`/api/public/shares/${token}/file`);
    row = s.db.prepare('SELECT access_count, last_access_at FROM shares WHERE id = ?').get(share.id);
    assert.equal(row.access_count, 2);
    assert.ok(row.last_access_at);
    const listed = (await owner.get('/api/shares')).data.shares.find((x) => x.id === share.id);
    assert.equal(listed.accessCount, 2);
    const log = (await owner.get('/api/activity')).data.activity;
    assert.ok(log.some((a) => a.type === 'share.accessed' && a.message.includes('Employer HR')));
    assert.ok(log.some((a) => a.type === 'share.viewed'));
  });

  test('a share never serves a tampered file, and the failed attempt is logged and not counted', async () => {
    const o = client(s.base);
    await newUser(o);
    const d = (await uploadFile(o, randomPng())).data.document;
    const { data } = await o.post(`/api/documents/${d.id}/shares`, { json: { label: 'Tamper test', hours: 2 } });
    const token = data.url.split('/s/')[1];
    const entry = s.pinata.store.get(d.cid);
    entry.buf[30] ^= 0x01;
    const res = await anon().get(`/api/public/shares/${token}/file`);
    assert.equal(res.status, 502);
    assert.equal(res.data.error.code, 'integrity_check_failed');
    assert.equal(s.db.prepare('SELECT access_count FROM shares WHERE id = ?').get(data.share.id).access_count, 0);
    assert.ok((await o.get('/api/activity')).data.activity.some((a) => a.type === 'share.access_failed'));
  });

  test('the public chain endpoint reports what the chain says, and uses the hash the recipient computed', async () => {
    const { token } = await mkShare();
    let res = await anon().get(`/api/public/shares/${token}/chain`);
    assert.equal(res.data.configured, true);
    assert.equal(res.data.record.found, false);
    s.chain.records.set(doc.sha256, { owner: `0x${'22'.repeat(20)}`, anchoredAt: 1700000000, revoked: false });
    res = await anon().get(`/api/public/shares/${token}/chain`);
    assert.equal(res.data.record.found, true);
    assert.equal(res.data.record.owner, `0x${'22'.repeat(20)}`);
    const other = 'c'.repeat(64);
    res = await anon().get(`/api/public/shares/${token}/chain?hash=${other}`);
    assert.equal(res.data.checkedHash, other);
    assert.equal(res.data.record.found, false, 'a different local hash must not match the recorded anchor');
  });

  test('public share endpoints are rate-limited', async () => {
    const lim = await startServer({ env: { RATE_LIMIT_PUBLIC_MAX: '3' } });
    try {
      const c = client(lim.base);
      const out = [];
      for (let i = 0; i < 5; i += 1) out.push((await c.get(`/api/public/shares/${'0'.repeat(64)}`)).status);
      assert.deepEqual(out, [404, 404, 404, 429, 429]);
    } finally { await lim.close(); }
  });
});
