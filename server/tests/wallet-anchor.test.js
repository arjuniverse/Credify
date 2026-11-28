import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { ethers } from 'ethers';
import { startServer, client, newUser, uploadFile, randomPng } from './helpers.js';

async function linkWallet(c, wallet) {
  const { data } = await c.post('/api/wallet/nonce', { json: { address: wallet.address, purpose: 'link' } });
  const signature = await wallet.signMessage(data.message);
  return { message: data.message, signature, res: await c.post('/api/wallet/link', { json: { message: data.message, signature } }) };
}

describe('wallet linking (EIP-4361-style, no gas)', () => {
  let s;
  before(async () => { s = await startServer(); });
  after(async () => { await s.close(); });

  test('message follows the SIEWE layout, carries a nonce and an expiry', async () => {
    const c = client(s.base);
    await newUser(c);
    const w = ethers.Wallet.createRandom();
    const { data } = await c.post('/api/wallet/nonce', { json: { address: w.address.toLowerCase(), purpose: 'link' } });
    assert.match(data.message, /wants you to sign in with your Ethereum account:\n0x[0-9a-fA-F]{40}\n/);
    assert.ok(data.message.includes(w.address), 'address is checksummed');
    assert.match(data.message, /\nNonce: [0-9a-f]{32}\n/);
    assert.match(data.message, /Expiration Time: /);
    assert.match(data.message, /does not send a transaction and costs no gas/);
    assert.ok(data.expiresAt > Date.now());
  });

  test('links a wallet from a valid signature and logs it', async () => {
    const c = client(s.base);
    await newUser(c);
    const w = ethers.Wallet.createRandom();
    const { res } = await linkWallet(c, w);
    assert.equal(res.status, 200);
    assert.equal(res.data.user.walletAddress, w.address);
    assert.equal((await c.get('/api/auth/me')).data.user.walletAddress, w.address);
    assert.ok((await c.get('/api/activity')).data.activity.some((a) => a.type === 'wallet.linked'));
  });

  test('the nonce is one-time: replaying the same proof fails', async () => {
    const c = client(s.base);
    await newUser(c);
    const w = ethers.Wallet.createRandom();
    const { message, signature } = await linkWallet(c, w);
    await c.del('/api/wallet');
    const replay = await c.post('/api/wallet/link', { json: { message, signature } });
    assert.equal(replay.status, 400);
    assert.equal(replay.data.error.code, 'challenge_used');
  });

  test('an expired challenge is rejected', async () => {
    const c = client(s.base);
    await newUser(c);
    const w = ethers.Wallet.createRandom();
    const { data } = await c.post('/api/wallet/nonce', { json: { address: w.address, purpose: 'link' } });
    s.db.prepare('UPDATE wallet_nonces SET expires_at = ? WHERE message = ?').run(Date.now() - 1, data.message);
    const res = await c.post('/api/wallet/link', { json: { message: data.message, signature: await w.signMessage(data.message) } });
    assert.equal(res.status, 400);
    assert.equal(res.data.error.code, 'challenge_expired');
  });

  test('the wrong account signing is rejected (user selected one account, signed with another)', async () => {
    const c = client(s.base);
    await newUser(c);
    const claimed = ethers.Wallet.createRandom();
    const actual = ethers.Wallet.createRandom();
    const { data } = await c.post('/api/wallet/nonce', { json: { address: claimed.address, purpose: 'link' } });
    const res = await c.post('/api/wallet/link', { json: { message: data.message, signature: await actual.signMessage(data.message) } });
    assert.equal(res.status, 401);
    assert.equal(res.data.error.code, 'signature_mismatch');
    assert.equal((await c.get('/api/auth/me')).data.user.walletAddress, null);
  });

  test('a message the server did not issue (or an edited one) is rejected', async () => {
    const c = client(s.base);
    await newUser(c);
    const w = ethers.Wallet.createRandom();
    const forged = `evil.example wants you to sign in with your Ethereum account:\n${w.address}\n\nSteal.\n\nNonce: ${crypto.randomBytes(16).toString('hex')}`;
    assert.equal((await c.post('/api/wallet/link', { json: { message: forged, signature: await w.signMessage(forged) } })).status, 400);
    const { data } = await c.post('/api/wallet/nonce', { json: { address: w.address, purpose: 'link' } });
    const edited = data.message.replace('Version: 1', 'Version: 2');
    assert.equal((await c.post('/api/wallet/link', { json: { message: edited, signature: await w.signMessage(edited) } })).status, 400);
  });

  test('a link challenge cannot be used by a different logged-in user', async () => {
    const a = client(s.base);
    const b = client(s.base);
    await newUser(a);
    await newUser(b);
    const w = ethers.Wallet.createRandom();
    const { data } = await a.post('/api/wallet/nonce', { json: { address: w.address, purpose: 'link' } });
    const res = await b.post('/api/wallet/link', { json: { message: data.message, signature: await w.signMessage(data.message) } });
    assert.equal(res.status, 400);
  });

  test('one wallet per account, one account per wallet', async () => {
    const a = client(s.base);
    const b = client(s.base);
    await newUser(a);
    await newUser(b);
    const w = ethers.Wallet.createRandom();
    assert.equal((await linkWallet(a, w)).res.status, 200);
    assert.equal((await linkWallet(b, w)).res.data.error.code, 'wallet_taken');
    const w2 = ethers.Wallet.createRandom();
    assert.equal((await linkWallet(a, w2)).res.data.error.code, 'wallet_already_linked');
  });

  test('wallet sign-in works only for accounts that linked a wallet', async () => {
    const c = client(s.base);
    const { user } = await newUser(c);
    const w = ethers.Wallet.createRandom();
    const attempt = async (wallet) => {
      const anon = client(s.base);
      const { data } = await anon.post('/api/wallet/nonce', { json: { address: wallet.address, purpose: 'login' } });
      return { anon, res: await anon.post('/api/wallet/login', { json: { message: data.message, signature: await wallet.signMessage(data.message) } }) };
    };
    const before = await attempt(w);
    assert.equal(before.res.status, 401);
    assert.equal(before.res.data.error.code, 'wallet_not_linked');
    await linkWallet(c, w);
    const after = await attempt(w);
    assert.equal(after.res.status, 200);
    assert.equal(after.res.data.user.id, user.id);
    assert.equal((await after.anon.get('/api/auth/me')).status, 200);
  });

  test('a login challenge cannot be used to link a wallet, and vice versa', async () => {
    const c = client(s.base);
    await newUser(c);
    const w = ethers.Wallet.createRandom();
    const { data } = await c.post('/api/wallet/nonce', { json: { address: w.address, purpose: 'login' } });
    const res = await c.post('/api/wallet/link', { json: { message: data.message, signature: await w.signMessage(data.message) } });
    assert.equal(res.status, 400);
  });

  test('requesting a link nonce requires being logged in; bad addresses are rejected', async () => {
    const anon = client(s.base);
    const w = ethers.Wallet.createRandom();
    assert.equal((await anon.post('/api/wallet/nonce', { json: { address: w.address, purpose: 'link' } })).status, 401);
    const c = client(s.base);
    await newUser(c);
    assert.equal((await c.post('/api/wallet/nonce', { json: { address: '0x123', purpose: 'link' } })).status, 400);
  });

  test('unlinking works', async () => {
    const c = client(s.base);
    await newUser(c);
    await linkWallet(c, ethers.Wallet.createRandom());
    const res = await c.del('/api/wallet');
    assert.equal(res.data.user.walletAddress, null);
    assert.equal((await c.del('/api/wallet')).status, 409);
  });
});

describe('anchoring: the server verifies the transaction, not the browser', () => {
  let s;
  let c;
  let w;
  let doc;
  const tx = () => `0x${crypto.randomBytes(32).toString('hex')}`;

  before(async () => {
    s = await startServer();
    c = client(s.base);
    await newUser(c);
    w = ethers.Wallet.createRandom();
    await linkWallet(c, w);
    doc = (await uploadFile(c, randomPng())).data.document;
  });
  after(async () => { await s.close(); });

  test('prepare requires a linked wallet', async () => {
    const o = client(s.base);
    await newUser(o);
    const d = (await uploadFile(o, randomPng())).data.document;
    const res = await o.post(`/api/documents/${d.id}/anchor/prepare`);
    assert.equal(res.status, 409);
    assert.equal(res.data.error.code, 'wallet_required');
  });

  test('prepare returns calldata addressed to the contract, from the linked wallet', async () => {
    const res = await c.post(`/api/documents/${doc.id}/anchor/prepare`);
    assert.equal(res.status, 200);
    assert.equal(res.data.to, s.chain.contractAddress);
    assert.equal(res.data.from, w.address);
    assert.equal(res.data.docHash, `0x${doc.sha256}`);
  });

  test('a hash already registered on chain by anyone cannot be anchored again', async () => {
    const d = (await uploadFile(c, randomPng())).data.document;
    s.chain.records.set(d.sha256, { owner: `0x${'33'.repeat(20)}`, anchoredAt: 1, revoked: false });
    const res = await c.post(`/api/documents/${d.id}/anchor/prepare`);
    assert.equal(res.status, 409);
    assert.equal(res.data.error.code, 'already_registered_on_chain');
  });

  test('submitting a hash with no receipt yet stays PENDING and is never marked anchored', async () => {
    const hash = tx();
    const res = await c.post(`/api/documents/${doc.id}/anchor`, { json: { txHash: hash } });
    assert.equal(res.status, 200);
    assert.equal(res.data.document.anchor.status, 'pending');
    assert.equal(res.data.document.anchor.txHash, hash);
    assert.equal(res.data.document.anchor.block, null);
    assert.equal(res.data.document.anchor.wallet, w.address);
  });

  test('pending documents cannot be submitted again; check keeps them pending until confirmed', async () => {
    const dup = await c.post(`/api/documents/${doc.id}/anchor`, { json: { txHash: tx() } });
    assert.equal(dup.status, 409);
    assert.equal((await c.post(`/api/documents/${doc.id}/anchor/check`)).data.document.anchor.status, 'pending');
  });

  test('confirmed by the server -> anchored with block number, logged, counted in stats', async () => {
    const d = (await uploadFile(c, randomPng())).data.document;
    const hash = tx();
    s.chain.txs.set(hash, { state: 'pending', confirmations: 1 });
    await c.post(`/api/documents/${d.id}/anchor`, { json: { txHash: hash } });
    s.chain.txs.set(hash, { state: 'confirmed', block: 4242 });
    const res = await c.post(`/api/documents/${d.id}/anchor/check`);
    assert.equal(res.data.document.anchor.status, 'anchored');
    assert.equal(res.data.document.anchor.block, 4242);
    assert.ok((await c.get('/api/activity')).data.activity.some((a) => a.type === 'anchor.confirmed' && a.message.includes('4242')));
    const stats = (await c.get('/api/documents/stats')).data;
    assert.ok(stats.anchored >= 1);
    assert.equal((await c.post(`/api/documents/${d.id}/anchor/prepare`)).data.error.code, 'already_anchored');
  });

  test('a reverted or mismatching transaction is marked failed with the reason, and can be retried', async () => {
    const d = (await uploadFile(c, randomPng())).data.document;
    const bad = tx();
    s.chain.txs.set(bad, { state: 'failed', reason: 'No matching Anchored event (hash, wallet and CID) was found in the transaction.' });
    const res = await c.post(`/api/documents/${d.id}/anchor`, { json: { txHash: bad } });
    assert.equal(res.data.document.anchor.status, 'failed');
    assert.match(res.data.document.anchor.error, /No matching Anchored event/);
    assert.equal(res.data.document.anchor.block, null);
    const good = tx();
    s.chain.txs.set(good, { state: 'confirmed', block: 77 });
    const retry = await c.post(`/api/documents/${d.id}/anchor`, { json: { txHash: good } });
    assert.equal(retry.data.document.anchor.status, 'anchored');
    assert.equal(retry.data.document.anchor.error, null);
  });

  test('a transaction hash cannot be reused for a second document', async () => {
    const d1 = (await uploadFile(c, randomPng())).data.document;
    const d2 = (await uploadFile(c, randomPng())).data.document;
    const hash = tx();
    await c.post(`/api/documents/${d1.id}/anchor`, { json: { txHash: hash } });
    const res = await c.post(`/api/documents/${d2.id}/anchor`, { json: { txHash: hash } });
    assert.equal(res.status, 409);
    assert.equal(res.data.error.code, 'tx_in_use');
  });

  test('a transaction never found on chain for 2 hours is marked failed (dropped)', async () => {
    const d = (await uploadFile(c, randomPng())).data.document;
    await c.post(`/api/documents/${d.id}/anchor`, { json: { txHash: tx() } });
    s.db.prepare('UPDATE documents SET anchor_submitted_at = ? WHERE id = ?').run(Date.now() - 3 * 3600 * 1000, d.id);
    const res = await c.post(`/api/documents/${d.id}/anchor/check`);
    assert.equal(res.data.document.anchor.status, 'failed');
    assert.match(res.data.document.anchor.error, /never found/);
  });

  test('RPC trouble leaves a pending document pending rather than failing or anchoring it', async () => {
    const d = (await uploadFile(c, randomPng())).data.document;
    await c.post(`/api/documents/${d.id}/anchor`, { json: { txHash: tx() } });
    const original = s.chain.verifyAnchorTx;
    s.chain.verifyAnchorTx = async () => { throw new Error('rpc down'); };
    try {
      assert.equal((await c.post(`/api/documents/${d.id}/anchor/check`)).data.document.anchor.status, 'pending');
    } finally { s.chain.verifyAnchorTx = original; }
  });

  test('malformed tx hashes are rejected; unlinking is blocked while anchoring is pending', async () => {
    const d = (await uploadFile(c, randomPng())).data.document;
    assert.equal((await c.post(`/api/documents/${d.id}/anchor`, { json: { txHash: '0x12' } })).status, 400);
    await c.post(`/api/documents/${d.id}/anchor`, { json: { txHash: tx() } });
    const res = await c.del('/api/wallet');
    assert.equal(res.status, 409);
    assert.equal(res.data.error.code, 'anchors_pending');
  });
});
