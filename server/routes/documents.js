import crypto from 'node:crypto';
import { Router } from 'express';
import multer from 'multer';
import { z } from 'zod';
import {
  HttpError,
  asyncHandler,
  validate,
  sniffMime,
  sanitizeName,
  contentDisposition
} from '../util.js';
import { requireAuth } from '../middleware.js';
import { logActivity } from '../db.js';
import { sha256Hex, encryptFile } from '../crypto.js';
import { readDocument } from '../files.js';

const NOT_FOUND_TIMEOUT_MS = 2 * 60 * 60 * 1000;

export function docView(row) {
  return {
    id: row.id,
    name: row.name,
    mime: row.mime,
    size: row.size,
    sha256: row.sha256,
    cid: row.cid,
    createdAt: row.created_at,
    anchor: {
      status: row.anchor_status,
      txHash: row.anchor_tx,
      block: row.anchor_block,
      error: row.anchor_error,
      wallet: row.anchor_wallet,
      submittedAt: row.anchor_submitted_at
    }
  };
}

const uploadFields = z.object({ sha256: z.string().regex(/^[0-9a-fA-F]{64}$/, 'Missing or malformed SHA-256.') });
const txSchema = z.object({ txHash: z.string().regex(/^0x[0-9a-fA-F]{64}$/, 'Malformed transaction hash.') });

export function documentRoutes({ config, db, pinata, chain }) {
  const r = Router();
  r.use(requireAuth);

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: config.maxFileBytes, files: 1, fields: 4, parts: 6 }
  });

  /** Every document query is scoped to the owner. Unknown, deleted or someone else's all look the same: 404. */
  const getDoc = (req) => {
    const doc = db
      .prepare('SELECT * FROM documents WHERE id = ? AND user_id = ? AND deleted_at IS NULL')
      .get(String(req.params.id), req.user.id);
    if (!doc) throw new HttpError(404, 'not_found', 'Document not found.');
    return doc;
  };
  const fresh = (id) => db.prepare('SELECT * FROM documents WHERE id = ?').get(id);

  const needStorage = (req, res, next) =>
    pinata ? next() : next(new HttpError(503, 'storage_not_configured', 'File storage is not configured on this server (Pinata).'));
  const needChain = (req, res, next) =>
    chain ? next() : next(new HttpError(503, 'chain_not_configured', 'Blockchain anchoring is not configured on this server (RPC and contract).'));

  r.get('/', (req, res) => {
    const q = String(req.query.q || '').trim().slice(0, 80);
    const rows = q
      ? db
          .prepare(
            `SELECT * FROM documents WHERE user_id = ? AND deleted_at IS NULL AND name LIKE ? ESCAPE '\\' ORDER BY created_at DESC LIMIT 500`
          )
          .all(req.user.id, `%${q.replace(/[\\%_]/g, '\\$&')}%`)
      : db.prepare('SELECT * FROM documents WHERE user_id = ? AND deleted_at IS NULL ORDER BY created_at DESC LIMIT 500').all(req.user.id);
    res.json({ documents: rows.map(docView) });
  });

  r.get('/stats', (req, res) => {
    const d = db
      .prepare(
        `SELECT COUNT(*) AS total,
                COALESCE(SUM(anchor_status = 'anchored'), 0) AS anchored,
                COALESCE(SUM(anchor_status = 'pending'), 0) AS pending,
                COALESCE(SUM(size), 0) AS bytes
         FROM documents WHERE user_id = ? AND deleted_at IS NULL`
      )
      .get(req.user.id);
    const links = db
      .prepare('SELECT COUNT(*) AS n FROM shares WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?')
      .get(req.user.id, Date.now()).n;
    res.json({ total: d.total, anchored: d.anchored, pending: d.pending, bytes: d.bytes, activeLinks: links, maxDocuments: config.maxDocsPerUser });
  });

  r.post(
    '/',
    needStorage,
    upload.single('file'),
    asyncHandler(async (req, res) => {
      const { sha256: clientHash } = validate(uploadFields, req.body);
      const file = req.file;
      if (!file || file.size === 0) throw new HttpError(400, 'no_file', 'Choose a file to upload.');

      const mime = sniffMime(file.buffer);
      if (!mime) throw new HttpError(415, 'unsupported_type', 'Only PDF, PNG and JPEG files are accepted.');

      const serverHash = sha256Hex(file.buffer);
      if (serverHash !== clientHash.toLowerCase()) {
        throw new HttpError(422, 'hash_mismatch', 'The file changed in transit: the browser and server SHA-256 values differ. Try again.');
      }

      const count = db.prepare('SELECT COUNT(*) AS n FROM documents WHERE user_id = ? AND deleted_at IS NULL').get(req.user.id).n;
      if (count >= config.maxDocsPerUser) {
        throw new HttpError(409, 'document_limit', `You have reached the limit of ${config.maxDocsPerUser} documents. Delete one to add another.`);
      }
      const dup = db.prepare('SELECT id, name FROM documents WHERE user_id = ? AND sha256 = ? AND deleted_at IS NULL').get(req.user.id, serverHash);
      if (dup) {
        throw new HttpError(409, 'duplicate', `This file is already in your vault as “${dup.name}”.`, { documentId: dup.id });
      }

      const name = sanitizeName(Buffer.from(file.originalname, 'latin1').toString('utf8'));
      const { blob, wrappedKey } = encryptFile(file.buffer, config.masterKey);

      let pinned;
      try {
        // Only ciphertext and a random object name leave the server. The user's file name stays in our DB.
        pinned = await pinata.upload(blob, `credify-${crypto.randomUUID()}.bin`);
      } catch (err) {
        console.error('[storage] upload failed', err.message);
        throw new HttpError(502, 'storage_unavailable', 'Could not pin the file to IPFS. Nothing was saved. Try again shortly.');
      }

      const id = crypto.randomUUID();
      try {
        db.prepare(
          `INSERT INTO documents (id, user_id, name, mime, size, sha256, cid, pinata_file_id, wrapped_key, created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?)`
        ).run(id, req.user.id, name, mime, file.size, serverHash, pinned.cid, pinned.id, wrappedKey, Date.now());
      } catch (err) {
        await pinata.unpin(pinned.id).catch(() => {});
        if (String(err.code).startsWith('SQLITE_CONSTRAINT')) {
          throw new HttpError(409, 'duplicate', 'This file is already in your vault.');
        }
        throw err;
      }
      logActivity(db, req.user.id, 'document.uploaded', `Uploaded “${name}”`, { documentId: id });
      res.status(201).json({ document: docView(fresh(id)) });
    })
  );

  r.get('/:id', (req, res) => {
    const doc = getDoc(req);
    const links = db
      .prepare('SELECT COUNT(*) AS n FROM shares WHERE document_id = ? AND revoked_at IS NULL AND expires_at > ?')
      .get(doc.id, Date.now()).n;
    res.json({ document: { ...docView(doc), activeLinks: links } });
  });

  r.get(
    '/:id/file',
    needStorage,
    asyncHandler(async (req, res) => {
      const doc = getDoc(req);
      const plain = await readDocument({ pinata, config, doc });
      const download = req.query.download === '1';
      if (download) logActivity(db, req.user.id, 'document.downloaded', `Downloaded “${doc.name}”`, { documentId: doc.id });
      res.status(200).set({
        'Content-Type': doc.mime,
        'Content-Length': String(plain.length),
        'Content-Disposition': contentDisposition(download ? 'attachment' : 'inline', doc.name),
        'Content-Security-Policy': 'sandbox',
        'Cache-Control': 'private, no-store'
      });
      res.end(plain);
    })
  );

  r.delete(
    '/:id',
    needStorage,
    asyncHandler(async (req, res) => {
      const doc = getDoc(req);
      try {
        await pinata.unpin(doc.pinata_file_id);
      } catch (err) {
        console.error('[storage] unpin failed', err.message);
        throw new HttpError(502, 'unpin_failed', 'Could not remove the file from IPFS storage, so nothing was deleted. Try again.');
      }
      const now = Date.now();
      db.transaction(() => {
        db.prepare('UPDATE documents SET deleted_at = ? WHERE id = ?').run(now, doc.id);
        db.prepare('UPDATE shares SET revoked_at = ? WHERE document_id = ? AND revoked_at IS NULL').run(now, doc.id);
        logActivity(
          db,
          req.user.id,
          'document.deleted',
          doc.anchor_status === 'anchored'
            ? `Deleted “${doc.name}” (its on-chain record remains)`
            : `Deleted “${doc.name}”`,
          { documentId: doc.id }
        );
      })();
      res.json({ ok: true });
    })
  );

  // ---- Anchoring ---------------------------------------------------------

  /** Returns calldata for the browser to send from the user's linked wallet. */
  r.post(
    '/:id/anchor/prepare',
    needChain,
    asyncHandler(async (req, res) => {
      const doc = getDoc(req);
      if (!req.user.wallet_address) throw new HttpError(409, 'wallet_required', 'Link a wallet in Settings before anchoring.');
      if (doc.anchor_status === 'anchored') throw new HttpError(409, 'already_anchored', 'This document is already anchored.');
      if (doc.anchor_status === 'pending') throw new HttpError(409, 'already_pending', 'An anchoring transaction is already pending.');
      let existing;
      try {
        existing = await chain.verify(doc.sha256);
      } catch (err) {
        console.error('[chain] verify failed', err.message);
        throw new HttpError(502, 'chain_unavailable', 'The blockchain could not be reached. Try again shortly.');
      }
      if (existing.found) {
        throw new HttpError(
          409,
          'already_registered_on_chain',
          'This exact file hash is already registered on chain. Registration is first-come, so it cannot be anchored again.'
        );
      }
      res.json({ ...chain.encodeAnchor(doc.sha256, doc.cid), from: req.user.wallet_address, docHash: `0x${doc.sha256}` });
    })
  );

  async function refreshAnchor(doc) {
    if (doc.anchor_status !== 'pending') return doc;
    let result;
    try {
      result = await chain.verifyAnchorTx({
        txHash: doc.anchor_tx,
        docHash: doc.sha256,
        owner: doc.anchor_wallet,
        cid: doc.cid
      });
    } catch (err) {
      console.error('[chain] receipt check failed', err.message);
      return doc; // RPC trouble: stay pending, try again later
    }
    const fail = (reason) => {
      const changed = db
        .prepare("UPDATE documents SET anchor_status = 'failed', anchor_error = ? WHERE id = ? AND anchor_status = 'pending'")
        .run(reason, doc.id).changes;
      if (changed) logActivity(db, doc.user_id, 'anchor.failed', `Anchoring failed for “${doc.name}”: ${reason}`, { documentId: doc.id });
    };
    if (result.state === 'failed') fail(result.reason);
    else if (result.state === 'pending') {
      if (result.notFound && Date.now() - doc.anchor_submitted_at > NOT_FOUND_TIMEOUT_MS) {
        fail('The transaction was never found on chain (it may have been dropped).');
      }
    } else if (result.state === 'confirmed') {
      const changed = db
        .prepare("UPDATE documents SET anchor_status = 'anchored', anchor_block = ?, anchor_error = NULL WHERE id = ? AND anchor_status = 'pending'")
        .run(result.block, doc.id).changes;
      if (changed) {
        logActivity(db, doc.user_id, 'anchor.confirmed', `Anchored “${doc.name}” in block ${result.block}`, {
          documentId: doc.id,
          block: result.block
        });
      }
    }
    return fresh(doc.id);
  }

  /** The browser reports a tx hash. We mark it pending, then verify it ourselves over RPC. */
  r.post(
    '/:id/anchor',
    needChain,
    asyncHandler(async (req, res) => {
      const { txHash } = validate(txSchema, req.body);
      const doc = getDoc(req);
      if (!req.user.wallet_address) throw new HttpError(409, 'wallet_required', 'Link a wallet in Settings before anchoring.');
      if (doc.anchor_status === 'anchored' || doc.anchor_status === 'pending') {
        throw new HttpError(409, 'already_anchored', 'This document already has an anchoring transaction.');
      }
      const hash = txHash.toLowerCase();
      const used = db.prepare('SELECT 1 FROM documents WHERE anchor_tx = ? AND id != ?').get(hash, doc.id);
      if (used) throw new HttpError(409, 'tx_in_use', 'That transaction is already linked to another document.');
      db.prepare(
        `UPDATE documents SET anchor_status = 'pending', anchor_tx = ?, anchor_block = NULL, anchor_error = NULL,
                anchor_wallet = ?, anchor_submitted_at = ? WHERE id = ?`
      ).run(hash, req.user.wallet_address, Date.now(), doc.id);
      logActivity(db, req.user.id, 'anchor.submitted', `Submitted anchoring transaction for “${doc.name}”`, { documentId: doc.id, txHash: hash });
      res.json({ document: docView(await refreshAnchor(fresh(doc.id))) });
    })
  );

  /** Polled by the browser while a document is pending. */
  r.post(
    '/:id/anchor/check',
    needChain,
    asyncHandler(async (req, res) => {
      const doc = getDoc(req);
      res.json({ document: docView(await refreshAnchor(doc)) });
    })
  );

  return r;
}
