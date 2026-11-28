import crypto from 'node:crypto';
import { Router } from 'express';
import { z } from 'zod';
import { ethers } from 'ethers';
import { HttpError, asyncHandler, validate, publicUser } from '../util.js';
import { createSession, requireAuth } from '../middleware.js';
import { logActivity } from '../db.js';

const NONCE_TTL_MS = 5 * 60 * 1000;

const nonceSchema = z.object({
  address: z.string().refine((a) => ethers.isAddress(a), 'Not a valid wallet address.'),
  purpose: z.enum(['link', 'login'])
});
const proofSchema = z.object({
  message: z.string().min(20).max(2000),
  signature: z.string().regex(/^0x[0-9a-fA-F]{130}$/, 'Malformed signature.')
});

/** EIP-4361 (Sign-In with Ethereum) style message. Signing it costs no gas and sends no transaction. */
function buildMessage({ origin, address, purpose, chainId, nonce, issuedAt, expiresAt }) {
  const host = new URL(origin).host;
  const statement =
    purpose === 'link'
      ? 'Link this wallet to your Credify account. This does not send a transaction and costs no gas.'
      : 'Sign in to Credify. This does not send a transaction and costs no gas.';
  return [
    `${host} wants you to sign in with your Ethereum account:`,
    address,
    '',
    statement,
    '',
    `URI: ${origin}`,
    'Version: 1',
    `Chain ID: ${chainId}`,
    `Nonce: ${nonce}`,
    `Issued At: ${new Date(issuedAt).toISOString()}`,
    `Expiration Time: ${new Date(expiresAt).toISOString()}`
  ].join('\n');
}

export function walletRoutes({ config, db, limiters }) {
  const r = Router();

  const originOf = (req) => config.appOrigin || `${req.protocol}://${req.get('host')}`;

  /** Looks up and consumes a one-time nonce, then recovers the signer. Throws HttpError on any problem. */
  function consumeProof({ message, signature }, purpose, userId) {
    const m = /^Nonce: ([A-Za-z0-9]{16,64})$/m.exec(message);
    const row = m && db.prepare('SELECT * FROM wallet_nonces WHERE nonce = ?').get(m[1]);
    if (!row || row.message !== message || row.purpose !== purpose) {
      throw new HttpError(400, 'invalid_challenge', 'This sign-in request is not valid. Start again.');
    }
    if (row.used_at) throw new HttpError(400, 'challenge_used', 'This sign-in request was already used. Start again.');
    if (row.expires_at <= Date.now()) throw new HttpError(400, 'challenge_expired', 'This sign-in request expired. Start again.');
    if (purpose === 'link' && row.user_id !== userId) {
      throw new HttpError(400, 'invalid_challenge', 'This sign-in request is not valid. Start again.');
    }
    let recovered;
    try {
      recovered = ethers.verifyMessage(message, signature);
    } catch {
      throw new HttpError(400, 'bad_signature', 'The signature could not be read.');
    }
    if (recovered.toLowerCase() !== row.address.toLowerCase()) {
      throw new HttpError(401, 'signature_mismatch', 'The signature came from a different wallet account than the one you selected.');
    }
    // One-time use, enforced atomically.
    const used = db.prepare('UPDATE wallet_nonces SET used_at = ? WHERE nonce = ? AND used_at IS NULL').run(Date.now(), row.nonce);
    if (used.changes !== 1) throw new HttpError(400, 'challenge_used', 'This sign-in request was already used. Start again.');
    return ethers.getAddress(recovered);
  }

  r.post(
    '/nonce',
    limiters.auth,
    asyncHandler(async (req, res) => {
      const { address, purpose } = validate(nonceSchema, req.body);
      if (purpose === 'link' && !req.user) throw new HttpError(401, 'unauthenticated', 'Please log in to continue.');
      const checksummed = ethers.getAddress(address);
      const now = Date.now();
      db.prepare('DELETE FROM wallet_nonces WHERE expires_at <= ?').run(now - 60 * 60 * 1000);
      const nonce = crypto.randomBytes(16).toString('hex');
      const expiresAt = now + NONCE_TTL_MS;
      const message = buildMessage({
        origin: originOf(req),
        address: checksummed,
        purpose,
        chainId: config.chain.chainId,
        nonce,
        issuedAt: now,
        expiresAt
      });
      db.prepare('INSERT INTO wallet_nonces (nonce, purpose, user_id, address, message, expires_at) VALUES (?,?,?,?,?,?)').run(
        nonce,
        purpose,
        purpose === 'link' ? req.user.id : null,
        checksummed,
        message,
        expiresAt
      );
      res.json({ message, expiresAt });
    })
  );

  r.post(
    '/link',
    requireAuth,
    limiters.auth,
    asyncHandler(async (req, res) => {
      const proof = validate(proofSchema, req.body);
      if (req.user.wallet_address) {
        throw new HttpError(409, 'wallet_already_linked', 'This account already has a wallet. Unlink it first.');
      }
      const address = consumeProof(proof, 'link', req.user.id);
      try {
        db.prepare('UPDATE users SET wallet_address = ? WHERE id = ?').run(address, req.user.id);
      } catch (err) {
        if (String(err.code).startsWith('SQLITE_CONSTRAINT')) {
          throw new HttpError(409, 'wallet_taken', 'This wallet is already linked to another Credify account.');
        }
        throw err;
      }
      logActivity(db, req.user.id, 'wallet.linked', `Linked wallet ${address}`);
      const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
      res.json({ user: publicUser(user) });
    })
  );

  r.post(
    '/login',
    limiters.auth,
    asyncHandler(async (req, res) => {
      const proof = validate(proofSchema, req.body);
      const address = consumeProof(proof, 'login', null);
      const user = db.prepare('SELECT * FROM users WHERE wallet_address = ?').get(address);
      if (!user) {
        throw new HttpError(401, 'wallet_not_linked', 'No Credify account has this wallet linked. Log in with email and link it in Settings first.');
      }
      createSession(db, config, user.id, res);
      logActivity(db, user.id, 'auth.login', 'Logged in with wallet');
      res.json({ user: publicUser(user) });
    })
  );

  r.delete('/', requireAuth, (req, res) => {
    if (!req.user.wallet_address) throw new HttpError(409, 'no_wallet', 'No wallet is linked.');
    const pending = db
      .prepare("SELECT COUNT(*) AS n FROM documents WHERE user_id = ? AND deleted_at IS NULL AND anchor_status = 'pending'")
      .get(req.user.id).n;
    if (pending > 0) {
      throw new HttpError(409, 'anchors_pending', 'Wait for pending anchoring transactions to finish before unlinking.');
    }
    db.prepare('UPDATE users SET wallet_address = NULL WHERE id = ?').run(req.user.id);
    logActivity(db, req.user.id, 'wallet.unlinked', `Unlinked wallet ${req.user.wallet_address}`);
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    res.json({ user: publicUser(user) });
  });

  return r;
}
