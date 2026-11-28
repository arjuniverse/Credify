import crypto from 'node:crypto';
import { Router } from 'express';
import { z } from 'zod';
import { HttpError, asyncHandler, validate, shareStatus } from '../util.js';
import { requireAuth } from '../middleware.js';
import { logActivity } from '../db.js';
import { hashToken, randomToken } from '../crypto.js';

const createSchema = z.object({
  label: z.string().trim().min(1, 'Add a recipient label.').max(80, 'Label is too long.'),
  hours: z.number().int().min(1, 'Minimum expiry is 1 hour.').max(720, 'Maximum expiry is 30 days.')
});

function shareView(row) {
  return {
    id: row.id,
    documentId: row.document_id,
    documentName: row.document_name,
    label: row.label,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    accessCount: row.access_count,
    lastAccessAt: row.last_access_at,
    createdAt: row.created_at,
    status: shareStatus(row)
  };
}

export function shareRoutes({ config, db }) {
  const r = Router();

  r.get('/shares', requireAuth, (req, res) => {
    const rows = db
      .prepare(
        `SELECT s.*, d.name AS document_name FROM shares s JOIN documents d ON d.id = s.document_id
         WHERE s.user_id = ? ORDER BY s.created_at DESC LIMIT 200`
      )
      .all(req.user.id);
    res.json({ shares: rows.map(shareView) });
  });

  r.post(
    '/documents/:id/shares',
    requireAuth,
    asyncHandler(async (req, res) => {
      const { label, hours } = validate(createSchema, req.body);
      const doc = db
        .prepare('SELECT * FROM documents WHERE id = ? AND user_id = ? AND deleted_at IS NULL')
        .get(String(req.params.id), req.user.id);
      if (!doc) throw new HttpError(404, 'not_found', 'Document not found.');

      const token = randomToken(); // 256 bits. Only its hash is stored, so the link cannot be shown again.
      const now = Date.now();
      const id = crypto.randomUUID();
      db.prepare(
        `INSERT INTO shares (id, document_id, user_id, label, token_hash, expires_at, created_at) VALUES (?,?,?,?,?,?,?)`
      ).run(id, doc.id, req.user.id, label, hashToken(token), now + hours * 3600 * 1000, now);
      logActivity(db, req.user.id, 'share.created', `Created a link to “${doc.name}” for ${label}`, { documentId: doc.id, shareId: id });

      const origin = config.appOrigin || `${req.protocol}://${req.get('host')}`;
      const row = db.prepare('SELECT s.*, d.name AS document_name FROM shares s JOIN documents d ON d.id = s.document_id WHERE s.id = ?').get(id);
      res.status(201).json({ share: shareView(row), url: `${origin}/#/s/${token}` });
    })
  );

  r.delete('/shares/:id', requireAuth, (req, res) => {
    const row = db
      .prepare('SELECT s.*, d.name AS document_name FROM shares s JOIN documents d ON d.id = s.document_id WHERE s.id = ? AND s.user_id = ?')
      .get(String(req.params.id), req.user.id);
    if (!row) throw new HttpError(404, 'not_found', 'Share not found.');
    if (!row.revoked_at) {
      db.prepare('UPDATE shares SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL').run(Date.now(), row.id);
      logActivity(db, req.user.id, 'share.revoked', `Revoked the link to “${row.document_name}” for ${row.label}`, {
        documentId: row.document_id,
        shareId: row.id
      });
    }
    const updated = db.prepare('SELECT s.*, d.name AS document_name FROM shares s JOIN documents d ON d.id = s.document_id WHERE s.id = ?').get(row.id);
    res.json({ share: shareView(updated) });
  });

  r.get('/activity', requireAuth, (req, res) => {
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 100, 1), 200);
    const rows = db.prepare('SELECT id, type, message, created_at FROM activity WHERE user_id = ? ORDER BY id DESC LIMIT ?').all(req.user.id, limit);
    res.json({ activity: rows.map((a) => ({ id: a.id, type: a.type, message: a.message, createdAt: a.created_at })) });
  });

  return r;
}
