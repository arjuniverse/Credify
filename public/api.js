// Thin API client. Session lives in an HttpOnly cookie; nothing is kept in localStorage.

export class ApiError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

async function parse(res) {
  const type = res.headers.get('content-type') || '';
  const data = type.includes('application/json') ? await res.json().catch(() => null) : null;
  if (!res.ok) {
    throw new ApiError(res.status, data?.error?.code || 'error', data?.error?.message || `Request failed (${res.status})`, data?.error?.details);
  }
  return data;
}

export async function api(path, { method = 'GET', json, signal } = {}) {
  let res;
  try {
    res = await fetch(`/api${path}`, {
      method,
      credentials: 'same-origin',
      headers: json !== undefined ? { 'Content-Type': 'application/json' } : {},
      body: json !== undefined ? JSON.stringify(json) : undefined,
      signal
    });
  } catch (e) {
    if (e.name === 'AbortError') throw e;
    throw new ApiError(0, 'network', 'Could not reach the server. Check your connection and try again.');
  }
  return parse(res);
}

/** Fetches a binary response (document bytes). Returns { blob }. */
export async function fetchBlob(path) {
  let res;
  try {
    res = await fetch(`/api${path}`, { credentials: 'same-origin' });
  } catch {
    throw new ApiError(0, 'network', 'Could not reach the server. Check your connection and try again.');
  }
  if (!res.ok) await parse(res);
  return { blob: await res.blob() };
}

export const hasSubtle = () => Boolean(globalThis.crypto?.subtle);

export async function sha256Hex(buffer) {
  if (!hasSubtle()) throw new Error('This browser cannot compute SHA-256 here. Use HTTPS or localhost.');
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function hashFile(file) {
  return sha256Hex(await file.arrayBuffer());
}

/**
 * Uploads with real progress. onProgress(fraction) tracks bytes sent.
 * onSent() fires when the browser has finished sending, i.e. when the server really
 * starts encrypting and pinning. Resolves with the created document.
 */
export function uploadDocument(file, sha256, { onProgress, onSent } = {}) {
  return new Promise((resolve, reject) => {
    const form = new FormData();
    form.append('sha256', sha256);
    form.append('file', file, file.name);
    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/documents');
    xhr.withCredentials = true;
    xhr.responseType = 'json';
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && onProgress) onProgress(e.loaded / e.total);
    };
    xhr.upload.onload = () => onSent && onSent();
    xhr.onerror = () => reject(new ApiError(0, 'network', 'Could not reach the server. Check your connection and try again.'));
    xhr.onload = () => {
      const data = xhr.response;
      if (xhr.status >= 200 && xhr.status < 300 && data?.document) return resolve(data.document);
      reject(new ApiError(xhr.status, data?.error?.code || 'error', data?.error?.message || `Upload failed (${xhr.status})`, data?.error?.details));
    };
    xhr.send(form);
  });
}
