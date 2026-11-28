import crypto from 'node:crypto';
import rateLimit from 'express-rate-limit';
import { hashToken, randomToken } from './crypto.js';
import { HttpError, isCrossOrigin } from './util.js';

export const SESSION_COOKIE = 'credify_sid';

function cookieOptions(config) {
  return {
    httpOnly: true,
    sameSite: 'lax',
    secure: config.isProd,
    path: '/',
    maxAge: config.sessionTtlDays * 86400 * 1000
  };
}

export function createSession(db, config, userId, res) {
  const token = randomToken();
  const now = Date.now();
  db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(now);
  db.prepare('INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at) VALUES (?,?,?,?,?)').run(
    crypto.randomUUID(),
    userId,
    hashToken(token),
    now,
    now + config.sessionTtlDays * 86400 * 1000
  );
  res.cookie(SESSION_COOKIE, token, cookieOptions(config));
}

export function destroySession(db, config, req, res) {
  if (req.sessionId) db.prepare('DELETE FROM sessions WHERE id = ?').run(req.sessionId);
  res.clearCookie(SESSION_COOKIE, { ...cookieOptions(config), maxAge: undefined });
}

/** Loads req.user from the session cookie. The raw token is never stored, only its hash. */
export function sessionMiddleware(db) {
  const stmt = db.prepare(
    `SELECT u.*, s.id AS session_id FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > ?`
  );
  return (req, res, next) => {
    req.user = null;
    req.sessionId = null;
    const token = req.cookies?.[SESSION_COOKIE];
    if (typeof token === 'string' && /^[0-9a-f]{64}$/.test(token)) {
      const row = stmt.get(hashToken(token), Date.now());
      if (row) {
        req.user = row;
        req.sessionId = row.session_id;
      }
    }
    next();
  };
}

export function requireAuth(req, res, next) {
  if (!req.user) return next(new HttpError(401, 'unauthenticated', 'Please log in to continue.'));
  next();
}

export function originCheck(config) {
  const allowed = config.appOrigin ? [config.appOrigin] : [];
  return (req, res, next) => {
    if (isCrossOrigin(req, allowed)) {
      return next(new HttpError(403, 'cross_origin_blocked', 'Cross-origin requests are not allowed.'));
    }
    next();
  };
}

export function createLimiters(config) {
  const make = (limit, windowMs) =>
    rateLimit({
      windowMs,
      limit,
      standardHeaders: 'draft-7',
      legacyHeaders: false,
      handler: (req, res, next) =>
        next(new HttpError(429, 'rate_limited', 'Too many requests. Please wait a moment and try again.'))
    });
  return {
    auth: make(config.rateLimit.authMax, 15 * 60 * 1000),
    public: make(config.rateLimit.publicMax, 60 * 1000),
    api: make(config.rateLimit.apiMax, 60 * 1000)
  };
}

export function errorHandler() {
  // eslint-disable-next-line no-unused-vars
  return (err, req, res, next) => {
    if (res.headersSent) return next(err);
    const send = (status, code, message, details) =>
      res.status(status).json({ error: { code, message, ...(details ? { details } : {}) } });

    if (err instanceof HttpError) return send(err.status, err.code, err.message, err.details);
    if (err?.code === 'LIMIT_FILE_SIZE') return send(413, 'file_too_large', 'File is larger than the 10 MB limit.');
    if (err?.name === 'MulterError') return send(400, 'upload_error', 'The upload could not be read.');
    if (err?.type === 'entity.parse.failed') return send(400, 'invalid_json', 'Request body is not valid JSON.');
    if (err?.type === 'entity.too.large') return send(413, 'payload_too_large', 'Request body is too large.');
    console.error('[error]', req.method, req.path, err);
    return send(500, 'internal_error', 'Something went wrong on the server.');
  };
}
