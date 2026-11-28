// Test harness. FakePinata and FakeChain are TEST DOUBLES for external services; they exist only
// in tests. The application itself never simulates storage or anchoring: when a service is not
// configured the feature is disabled (see config.js and the 503 responses).
import crypto from 'node:crypto';
import { loadConfig } from '../config.js';
import { openDb } from '../db.js';
import { createApp } from '../index.js';

export function fakePinata() {
  const store = new Map(); // cid -> { id, buf }
  const uploads = [];
  let n = 0;
  return {
    store,
    uploads,
    async upload(buf, name) {
      n += 1;
      const id = `file-${n}`;
      const cid = `bafyfake${n}x${crypto.randomBytes(4).toString('hex')}`;
      store.set(cid, { id, buf: Buffer.from(buf) });
      uploads.push({ name, size: buf.length, cid });
      return { id, cid };
    },
    async download(cid) {
      const e = store.get(cid);
      if (!e) throw new Error('not found');
      return Buffer.from(e.buf);
    },
    async unpin(id) {
      for (const [cid, e] of store) if (e.id === id) store.delete(cid);
    }
  };
}

export function fakeChain() {
  const records = new Map(); // hash -> { owner, anchoredAt, revoked }
  const txs = new Map(); // txHash -> result returned by verifyAnchorTx
  return {
    records,
    txs,
    contractAddress: `0x${'11'.repeat(20)}`,
    chainId: 11155111,
    encodeAnchor() {
      return { to: this.contractAddress, chainId: this.chainId, data: '0xabcdef' };
    },
    async verify(hash) {
      const r = records.get(hash);
      return r ? { found: true, ...r } : { found: false };
    },
    async verifyAnchorTx({ txHash }) {
      return txs.get(txHash) || { state: 'pending', notFound: true };
    }
  };
}

export async function startServer({ pinata = fakePinata(), chain = fakeChain(), env = {} } = {}) {
  const config = loadConfig({
    MASTER_KEY: crypto.randomBytes(32).toString('hex'),
    DB_PATH: ':memory:',
    RATE_LIMIT_AUTH_MAX: '10000',
    RATE_LIMIT_PUBLIC_MAX: '10000',
    RATE_LIMIT_API_MAX: '10000',
    ...env
  });
  const db = openDb(':memory:');
  const app = createApp({ config, db, pinata, chain });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    base,
    db,
    config,
    pinata,
    chain,
    close: () => new Promise((resolve) => { server.close(resolve); server.closeAllConnections?.(); })
  };
}

/** Minimal cookie-jar HTTP client. */
export function client(base) {
  let jar = {};
  async function request(method, path, { json, form, headers = {} } = {}) {
    const h = { ...headers };
    const cookie = Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ');
    if (cookie) h.cookie = cookie;
    let body;
    if (json !== undefined) {
      h['content-type'] = 'application/json';
      body = JSON.stringify(json);
    } else if (form) body = form;
    const res = await fetch(base + path, { method, headers: h, body, redirect: 'manual' });
    const setCookie = res.headers.getSetCookie?.() || [];
    for (const c of setCookie) {
      const [pair] = c.split(';');
      const i = pair.indexOf('=');
      const k = pair.slice(0, i);
      const v = pair.slice(i + 1);
      if (v === '') delete jar[k];
      else jar[k] = v;
    }
    const type = res.headers.get('content-type') || '';
    const data = type.includes('json') ? await res.json() : Buffer.from(await res.arrayBuffer());
    return { status: res.status, data, headers: res.headers, setCookie };
  }
  return {
    request,
    get: (p, o) => request('GET', p, o),
    post: (p, o) => request('POST', p, o),
    patch: (p, o) => request('PATCH', p, o),
    del: (p, o) => request('DELETE', p, o),
    cookie: (name) => jar[name],
    clear: () => { jar = {}; }
  };
}

let counter = 0;
export async function newUser(c, overrides = {}) {
  counter += 1;
  const email = overrides.email || `user${counter}-${crypto.randomBytes(3).toString('hex')}@example.test`;
  const password = overrides.password || 'correct horse battery staple';
  const res = await c.post('/api/auth/register', { json: { email, password, displayName: overrides.displayName } });
  if (res.status !== 201) throw new Error(`register failed: ${res.status} ${JSON.stringify(res.data)}`);
  return { email, password, user: res.data.user };
}

export const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
export const randomPng = (extra = 200) => Buffer.concat([PNG_SIG, crypto.randomBytes(extra)]);
export const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');

export async function uploadFile(c, buf, { name = 'id-card.png', hash, type = 'image/png' } = {}) {
  const form = new FormData();
  form.append('sha256', hash ?? sha256(buf));
  form.append('file', new Blob([buf], { type }), name);
  return c.post('/api/documents', { form });
}
