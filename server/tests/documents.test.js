import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { startServer, client, newUser, uploadFile, randomPng, sha256, PNG_SIG } from './helpers.js';

describe('documents: upload, integrity and storage', () => {
  let s;
  let c;
  before(async () => {
    s = await startServer();
    c = client(s.base);
    await newUser(c);
  });
  after(async () => { await s.close(); });

  test('uploads a file, stores only ciphertext under a random name, and shows the real CID', async () => {
    const buf = randomPng();
    const res = await uploadFile(c, buf, { name: 'Passport scan.png' });
    assert.equal(res.status, 201);
    const d = res.data.document;
    assert.equal(d.sha256, sha256(buf));
    assert.equal(d.mime, 'image/png');
    assert.equal(d.anchor.status, 'none');
    const up = s.pinata.uploads.at(-1);
    assert.equal(up.cid, d.cid, 'the CID shown is the CID Pinata returned');
    assert.ok(!/passport/i.test(up.name), 'the user file name is not sent to Pinata');
    const stored = s.pinata.store.get(d.cid).buf;
    assert.equal(stored.indexOf(PNG_SIG), -1, 'plaintext signature must not appear in what Pinata holds');
    assert.ok(!stored.includes(buf.subarray(10, 40)), 'no plaintext fragment in stored object');
  });

  test('download returns the identical bytes; wrapped key is not exposed by the API', async () => {
    const buf = randomPng(5000);
    const { data } = await uploadFile(c, buf);
    assert.ok(!('wrapped_key' in data.document) && !('wrappedKey' in data.document));
    const res = await c.get(`/api/documents/${data.document.id}/file?download=1`);
    assert.equal(res.status, 200);
    assert.ok(res.data.equals(buf));
    assert.equal(res.headers.get('content-type'), 'image/png');
    assert.match(res.headers.get('content-disposition'), /^attachment/);
    assert.equal(res.headers.get('content-security-policy'), 'sandbox');
  });

  test('rejects a client/server SHA-256 mismatch', async () => {
    const res = await uploadFile(c, randomPng(), { hash: 'a'.repeat(64) });
    assert.equal(res.status, 422);
    assert.equal(res.data.error.code, 'hash_mismatch');
  });

  test('rejects a missing or malformed hash', async () => {
    assert.equal((await uploadFile(c, randomPng(), { hash: 'xyz' })).status, 400);
  });

  test('sniffs the real type: HTML renamed .pdf with a PDF MIME is refused', async () => {
    const html = Buffer.from('<html><script>alert(1)</script></html>'.padEnd(64, ' '));
    const res = await uploadFile(c, html, { name: 'resume.pdf', type: 'application/pdf' });
    assert.equal(res.status, 415);
  });

  test('a PNG uploaded with a wrong claimed MIME is accepted and identified by its bytes', async () => {
    const res = await uploadFile(c, randomPng(), { name: 'photo.pdf', type: 'application/pdf' });
    assert.equal(res.status, 201);
    assert.equal(res.data.document.mime, 'image/png');
  });

  test('rejects empty files and files over 10 MB', async () => {
    assert.equal((await uploadFile(c, Buffer.alloc(0))).status, 400);
    const big = Buffer.concat([PNG_SIG, Buffer.alloc(10 * 1024 * 1024 + 10, 1)]);
    const res = await uploadFile(c, big);
    assert.equal(res.status, 413);
    assert.equal(res.data.error.code, 'file_too_large');
  });

  test('detects duplicates per user (same bytes, different name)', async () => {
    const buf = randomPng();
    assert.equal((await uploadFile(c, buf, { name: 'a.png' })).status, 201);
    const dup = await uploadFile(c, buf, { name: 'b.png' });
    assert.equal(dup.status, 409);
    assert.equal(dup.data.error.code, 'duplicate');
  });

  test('the same file can be uploaded by a different user', async () => {
    const buf = randomPng();
    assert.equal((await uploadFile(c, buf)).status, 201);
    const other = client(s.base);
    await newUser(other);
    assert.equal((await uploadFile(other, buf)).status, 201);
  });

  test('refuses to serve a file whose stored ciphertext was tampered with', async () => {
    const { data } = await uploadFile(c, randomPng());
    const entry = s.pinata.store.get(data.document.cid);
    entry.buf[entry.buf.length - 1] ^= 0xff;
    const res = await c.get(`/api/documents/${data.document.id}/file`);
    assert.equal(res.status, 502);
    assert.equal(res.data.error.code, 'integrity_check_failed');
  });

  test('refuses to serve when the decrypted bytes do not match the recorded SHA-256', async () => {
    const { data } = await uploadFile(c, randomPng());
    s.db.prepare('UPDATE documents SET sha256 = ? WHERE id = ?').run('b'.repeat(64), data.document.id);
    const res = await c.get(`/api/documents/${data.document.id}/file`);
    assert.equal(res.status, 502);
    assert.equal(res.data.error.code, 'integrity_check_failed');
  });

  test('enforces the per-user document cap', async () => {
    const small = await startServer({ env: { MAX_DOCS_PER_USER: '2' } });
    try {
      const cc = client(small.base);
      await newUser(cc);
      assert.equal((await uploadFile(cc, randomPng())).status, 201);
      assert.equal((await uploadFile(cc, randomPng())).status, 201);
      const third = await uploadFile(cc, randomPng());
      assert.equal(third.status, 409);
      assert.equal(third.data.error.code, 'document_limit');
    } finally { await small.close(); }
  });

  test('stats and search reflect real data', async () => {
    const cc = client(s.base);
    await newUser(cc);
    await uploadFile(cc, randomPng(), { name: 'Degree Certificate.png' });
    await uploadFile(cc, randomPng(), { name: 'Marksheet.png' });
    const stats = (await cc.get('/api/documents/stats')).data;
    assert.equal(stats.total, 2);
    assert.equal(stats.anchored, 0);
    assert.equal(stats.activeLinks, 0);
    const found = (await cc.get('/api/documents?q=degree')).data.documents;
    assert.equal(found.length, 1);
    assert.equal(found[0].name, 'Degree Certificate.png');
    assert.equal((await cc.get('/api/documents?q=%25')).data.documents.length, 0, 'LIKE wildcards are escaped');
  });

  test('delete soft-deletes, unpins, revokes every share, and logs it', async () => {
    const cc = client(s.base);
    await newUser(cc);
    const original = randomPng();
    const { data } = await uploadFile(cc, original);
    const id = data.document.id;
    const cid = data.document.cid;
    const share = await cc.post(`/api/documents/${id}/shares`, { json: { label: 'Bank', hours: 2 } });
    assert.equal(share.status, 201);
    const token = share.data.url.split('/s/')[1];
    assert.equal((await client(s.base).get(`/api/public/shares/${token}`)).status, 200);

    assert.equal((await cc.del(`/api/documents/${id}`)).status, 200);
    assert.equal(s.pinata.store.has(cid), false, 'unpinned');
    const row = s.db.prepare('SELECT deleted_at FROM documents WHERE id = ?').get(id);
    assert.ok(row.deleted_at, 'soft-deleted, row retained');
    assert.equal((await cc.get(`/api/documents/${id}`)).status, 404);
    assert.equal((await client(s.base).get(`/api/public/shares/${token}`)).status, 410);
    const open = s.db.prepare('SELECT COUNT(*) n FROM shares WHERE document_id = ? AND revoked_at IS NULL').get(id).n;
    assert.equal(open, 0);
    const log = (await cc.get('/api/activity')).data.activity.map((a) => a.type);
    assert.ok(log.includes('document.deleted'));
    // a deleted document no longer blocks the same bytes (duplicate index ignores soft-deleted rows)
    assert.equal((await uploadFile(cc, original)).status, 201);
  });

  test('if unpinning fails the document is NOT deleted', async () => {
    const cc = client(s.base);
    await newUser(cc);
    const { data } = await uploadFile(cc, randomPng());
    const original = s.pinata.unpin;
    s.pinata.unpin = async () => { throw new Error('pinata down'); };
    try {
      const res = await cc.del(`/api/documents/${data.document.id}`);
      assert.equal(res.status, 502);
      assert.equal((await cc.get(`/api/documents/${data.document.id}`)).status, 200);
    } finally { s.pinata.unpin = original; }
  });
});

describe('documents: cross-user authorisation (IDOR)', () => {
  let s;
  let alice;
  let bob;
  let docId;
  let shareId;
  before(async () => {
    s = await startServer();
    alice = client(s.base);
    bob = client(s.base);
    await newUser(alice);
    await newUser(bob);
    const up = await uploadFile(alice, randomPng());
    docId = up.data.document.id;
    shareId = (await alice.post(`/api/documents/${docId}/shares`, { json: { label: 'Someone', hours: 5 } })).data.share.id;
  });
  after(async () => { await s.close(); });

  test('another user gets 404 (not 403) for every document route', async () => {
    const attempts = [
      ['get', `/api/documents/${docId}`],
      ['get', `/api/documents/${docId}/file`],
      ['get', `/api/documents/${docId}/file?download=1`],
      ['del', `/api/documents/${docId}`],
      ['post', `/api/documents/${docId}/anchor/prepare`],
      ['post', `/api/documents/${docId}/anchor`, { json: { txHash: `0x${'a'.repeat(64)}` } }],
      ['post', `/api/documents/${docId}/anchor/check`],
      ['post', `/api/documents/${docId}/shares`, { json: { label: 'x', hours: 1 } }]
    ];
    for (const [method, path, opts] of attempts) {
      const res = await bob[method](path, opts);
      assert.equal(res.status, 404, `${method.toUpperCase()} ${path} -> ${res.status}`);
    }
  });

  test('a nonexistent id looks identical to someone else\'s id', async () => {
    const mine = await bob.get(`/api/documents/${docId}`);
    const nothing = await bob.get(`/api/documents/${crypto.randomUUID()}`);
    assert.equal(mine.status, nothing.status);
    assert.deepEqual(mine.data, nothing.data);
  });

  test('another user cannot list, see or revoke someone else\'s shares', async () => {
    assert.deepEqual((await bob.get('/api/shares')).data.shares, []);
    assert.equal((await bob.del(`/api/shares/${shareId}`)).status, 404);
    const still = s.db.prepare('SELECT revoked_at FROM shares WHERE id = ?').get(shareId);
    assert.equal(still.revoked_at, null);
  });

  test('lists, stats, search and activity are scoped to the owner', async () => {
    assert.deepEqual((await bob.get('/api/documents')).data.documents, []);
    assert.equal((await bob.get('/api/documents/stats')).data.total, 0);
    assert.equal((await bob.get('/api/documents?q=')).data.documents.length, 0);
    const bobLog = (await bob.get('/api/activity')).data.activity.map((a) => a.type);
    assert.ok(!bobLog.some((t) => t.startsWith('document') || t.startsWith('share')));
    assert.equal((await alice.get(`/api/documents/${docId}`)).status, 200);
  });

  test('the document is untouched after bob\'s attempts', async () => {
    const d = (await alice.get(`/api/documents/${docId}`)).data.document;
    assert.equal(d.anchor.status, 'none');
    assert.equal((await alice.get(`/api/documents/${docId}/file`)).status, 200);
  });
});

describe('services that are not configured are disabled, not faked', () => {
  test('uploads return 503 without Pinata, and anchoring returns 503 without a chain', async () => {
    const s = await startServer({ pinata: null, chain: null });
    try {
      const c = client(s.base);
      await newUser(c);
      const up = await uploadFile(c, randomPng());
      assert.equal(up.status, 503);
      assert.equal(up.data.error.code, 'storage_not_configured');
      const cfg = (await c.get('/api/public/config')).data;
      assert.equal(cfg.storage.enabled, false);
      assert.equal(cfg.chain.enabled, false);
      assert.equal((await c.post(`/api/documents/${crypto.randomUUID()}/anchor/prepare`)).status, 503);
    } finally { await s.close(); }
  });
});
