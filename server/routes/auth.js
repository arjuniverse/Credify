import crypto from 'node:crypto';
import { Router } from 'express';
import { z } from 'zod';
import argon2 from 'argon2';
import { HttpError, asyncHandler, validate, publicUser } from '../util.js';
import { createSession, destroySession, requireAuth } from '../middleware.js';
import { logActivity } from '../db.js';

const ARGON = { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 };
// Verified against when the email is unknown, so login timing does not reveal which emails exist.
const DUMMY_HASH = await argon2.hash('credify-dummy-password', ARGON);

const registerSchema = z.object({
  email: z.string().trim().toLowerCase().email('Enter a valid email address.').max(254),
  password: z.string().min(10, 'Use at least 10 characters.').max(128, 'Use at most 128 characters.'),
  displayName: z.string().trim().max(80, 'Name is too long.').optional()
});

const loginSchema = z.object({
  email: z.string().trim().toLowerCase().max(254),
  password: z.string().min(1, 'Enter your password.').max(128)
});

const profileSchema = z.object({
  displayName: z.string().trim().max(80, 'Name is too long.').optional(),
  defaultShareHours: z.number().int().min(1).max(720).optional()
});

export function authRoutes({ config, db, limiters }) {
  const r = Router();

  r.post(
    '/register',
    limiters.auth,
    asyncHandler(async (req, res) => {
      const { email, password, displayName } = validate(registerSchema, req.body);
      if (db.prepare('SELECT 1 FROM users WHERE email = ?').get(email)) {
        throw new HttpError(409, 'email_taken', 'An account with this email already exists.', { fields: { email: 'This email is already registered.' } });
      }
      const hash = await argon2.hash(password, ARGON);
      const id = crypto.randomUUID();
      try {
        db.prepare('INSERT INTO users (id, email, password_hash, display_name, created_at) VALUES (?,?,?,?,?)').run(
          id,
          email,
          hash,
          displayName || email.split('@')[0],
          Date.now()
        );
      } catch (err) {
        if (String(err.code).startsWith('SQLITE_CONSTRAINT')) {
          throw new HttpError(409, 'email_taken', 'An account with this email already exists.', { fields: { email: 'This email is already registered.' } });
        }
        throw err;
      }
      logActivity(db, id, 'account.created', 'Account created');
      createSession(db, config, id, res);
      const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
      res.status(201).json({ user: publicUser(user) });
    })
  );

  r.post(
    '/login',
    limiters.auth,
    asyncHandler(async (req, res) => {
      const { email, password } = validate(loginSchema, req.body);
      const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
      let ok = false;
      try {
        ok = await argon2.verify(user ? user.password_hash : DUMMY_HASH, password);
      } catch {
        ok = false;
      }
      if (!user || !ok) throw new HttpError(401, 'invalid_credentials', 'Email or password is incorrect.');
      createSession(db, config, user.id, res);
      logActivity(db, user.id, 'auth.login', 'Logged in with email and password');
      res.json({ user: publicUser(user) });
    })
  );

  r.post('/logout', (req, res) => {
    destroySession(db, config, req, res);
    res.json({ ok: true });
  });

  r.get('/me', requireAuth, (req, res) => res.json({ user: publicUser(req.user) }));

  r.patch(
    '/profile',
    requireAuth,
    asyncHandler(async (req, res) => {
      const body = validate(profileSchema, req.body);
      const name = body.displayName ?? req.user.display_name;
      const hours = body.defaultShareHours ?? req.user.default_share_hours;
      db.prepare('UPDATE users SET display_name = ?, default_share_hours = ? WHERE id = ?').run(name, hours, req.user.id);
      const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
      res.json({ user: publicUser(user) });
    })
  );

  return r;
}
