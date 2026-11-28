// Small shared helpers. No external imports (testable with no dependencies).

export class HttpError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export const asyncHandler = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

/** Validates data with a zod-like schema (anything with safeParse). Throws a 400 HttpError. */
export function validate(schema, data) {
  const result = schema.safeParse(data ?? {});
  if (result.success) return result.data;
  const fields = {};
  for (const issue of result.error.issues) {
    const key = issue.path.join('.') || '_';
    if (!fields[key]) fields[key] = issue.message;
  }
  const first = Object.values(fields)[0] || 'Invalid request';
  throw new HttpError(400, 'validation_error', first, { fields });
}

export const isHex = (s, len) => typeof s === 'string' && new RegExp(`^[0-9a-fA-F]{${len}}$`).test(s);

/** Identify the real file type from its first bytes. Never trust the client MIME type. */
export function sniffMime(buf) {
  if (!buf || buf.length < 8) return null;
  if (buf.subarray(0, 5).toString('latin1') === '%PDF-') return 'application/pdf';
  if (buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  return null;
}

export function sanitizeName(name) {
  let n = String(name || '').replace(/\\/g, '/').split('/').pop();
  n = n.replace(/[\u0000-\u001f\u007f]/g, '').replace(/\s+/g, ' ').trim();
  if (n.length > 120) {
    const dot = n.lastIndexOf('.');
    const ext = dot > 0 && n.length - dot <= 8 ? n.slice(dot) : '';
    n = n.slice(0, 120 - ext.length) + ext;
  }
  return n || 'document';
}

export function contentDisposition(type, name) {
  const fallback = name.replace(/[^A-Za-z0-9._-]/g, '_') || 'document';
  return `${type}; filename="${fallback}"; filename*=UTF-8''${encodeURIComponent(name)}`;
}

export function publicUser(u) {
  return {
    id: u.id,
    email: u.email,
    displayName: u.display_name,
    defaultShareHours: u.default_share_hours,
    walletAddress: u.wallet_address,
    createdAt: u.created_at
  };
}

export function shareStatus(row, now = Date.now()) {
  if (row.revoked_at) return 'revoked';
  if (row.expires_at <= now) return 'expired';
  return 'active';
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * True when a state-changing request looks cross-origin and must be rejected.
 * Uses Sec-Fetch-Site when the browser sends it, otherwise compares Origin with Host.
 * Requests with neither header (curl, server-to-server) carry no ambient browser
 * credentials from another site, so they are allowed.
 */
export function isCrossOrigin({ method, headers }, allowedOrigins = []) {
  if (SAFE_METHODS.has(String(method).toUpperCase())) return false;
  const origin = headers.origin;
  if (origin && allowedOrigins.includes(origin)) return false;
  const sfs = headers['sec-fetch-site'];
  if (sfs) return !(sfs === 'same-origin' || sfs === 'none');
  if (origin) {
    if (origin === 'null') return true;
    try {
      return new URL(origin).host !== headers.host;
    } catch {
      return true;
    }
  }
  return false;
}
