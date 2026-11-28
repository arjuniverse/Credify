import { Router } from 'express';
import { HttpError, asyncHandler, contentDisposition } from '../util.js';
import { hashToken } from '../crypto.js';
import { logActivity } from '../db.js';
import { readDocument } from '../files.js';

export function publicRoutes({ config, db, pinata, chain, limiters }) {
  const r = Router();

  /** What the browser needs to know about what is (not) configured on this server. */
  r.get('/config', (req, res) => {
    res.json({
      storage: { enabled: Boolean(pinata) },
      chain: {
        enabled: Boolean(chain),
        chainId: config.chain.chainId,
        chainName: config.chain.chainName,
        explorerUrl: config.chain.explorerUrl || null,
        contractAddress: chain ? config.chain.contractAddress : null
      },
      contactEmail: config.contactEmail || null,
      maxFileBytes: config.maxFileBytes
    });
  });

  // ---- Public share endpoints (no login). Unknown token 404, expired or revoked 410. ----

  function resolveShare(rawToken) {
    const token = String(rawToken);
    if (!/^[0-9a-f]{64}$/.test(token)) throw new HttpError(404, 'not_found', 'This link does not exist.');
    const row = db
      .prepare(
        `SELECT s.id AS share_id, s.user_id, s.label, s.expires_at, s.revoked_at, s.access_count,
                d.id AS doc_id, d.name, d.mime, d.size, d.sha256, d.cid, d.wrapped_key, d.deleted_at,
                d.anchor_status, d.anchor_tx, d.anchor_block
         FROM shares s JOIN documents d ON d.id = s.document_id WHERE s.token_hash = ?`
      )
      .get(hashToken(token));
    if (!row) throw new HttpError(404, 'not_found', 'This link does not exist.');
    if (row.revoked_at || row.deleted_at) throw new HttpError(410, 'revoked', 'The owner has revoked this link.');
    if (row.expires_at <= Date.now()) throw new HttpError(410, 'expired', 'This link has expired.');
    return row;
  }

  r.get(
    '/shares/:token',
    limiters.public,
    asyncHandler(async (req, res) => {
      const row = resolveShare(req.params.token);
      logActivity(db, row.user_id, 'share.viewed', `Link for ${row.label} was opened (“${row.name}”)`, { shareId: row.share_id });
      res.set('Cache-Control', 'no-store').json({
        share: { label: row.label, expiresAt: row.expires_at },
        document: {
          name: row.name,
          mime: row.mime,
          size: row.size,
          sha256: row.sha256,
          cid: row.cid,
          anchor: { status: row.anchor_status, txHash: row.anchor_tx, block: row.anchor_block }
        }
      });
    })
  );

  r.get(
    '/shares/:token/file',
    limiters.public,
    asyncHandler(async (req, res) => {
      if (!pinata) throw new HttpError(503, 'storage_not_configured', 'File storage is not configured on this server.');
      const row = resolveShare(req.params.token);
      let plain;
      try {
        plain = await readDocument({ pinata, config, doc: { cid: row.cid, wrapped_key: row.wrapped_key, sha256: row.sha256 } });
      } catch (err) {
        logActivity(db, row.user_id, 'share.access_failed', `A download of “${row.name}” was refused: ${err.code || 'error'}`, { shareId: row.share_id });
        throw err;
      }
      // Count the access only if the link is still valid at this moment.
      const counted = db
        .prepare('UPDATE shares SET access_count = access_count + 1, last_access_at = ? WHERE id = ? AND revoked_at IS NULL AND expires_at > ?')
        .run(Date.now(), row.share_id, Date.now()).changes;
      if (!counted) throw new HttpError(410, 'revoked', 'This link is no longer valid.');
      logActivity(db, row.user_id, 'share.accessed', `${row.label} downloaded “${row.name}”`, { shareId: row.share_id });
      res.status(200).set({
        'Content-Type': row.mime,
        'Content-Length': String(plain.length),
        'Content-Disposition': contentDisposition('attachment', row.name),
        'Content-Security-Policy': 'sandbox',
        'Cache-Control': 'private, no-store'
      });
      res.end(plain);
    })
  );

  /** Looks up the on-chain record for the shared file's hash. The recipient compares it to their own hash. */
  r.get(
    '/shares/:token/chain',
    limiters.public,
    asyncHandler(async (req, res) => {
      const row = resolveShare(req.params.token);
      if (!chain) return res.json({ configured: false });
      // The recipient's browser sends the hash it computed itself, so the chain is checked
      // against the bytes they actually received. Falls back to the recorded hash.
      const asked = String(req.query.hash || '').toLowerCase();
      const checkedHash = /^[0-9a-f]{64}$/.test(asked) ? asked : row.sha256;
      let record;
      try {
        record = await chain.verify(checkedHash);
      } catch (err) {
        console.error('[chain] verify failed', err.message);
        throw new HttpError(502, 'chain_unavailable', 'The blockchain could not be reached.');
      }
      res.set('Cache-Control', 'no-store').json({
        configured: true,
        chainName: config.chain.chainName,
        explorerUrl: config.chain.explorerUrl || null,
        contractAddress: config.chain.contractAddress,
        checkedHash,
        record
      });
    })
  );

  return r;
}
