// Reading stored documents back. Every read re-verifies integrity before bytes leave the server.
import { decryptFile, safeEqualHex, sha256Hex } from './crypto.js';
import { HttpError } from './util.js';

export async function readDocument({ pinata, config, doc }) {
  let blob;
  try {
    blob = await pinata.download(doc.cid);
  } catch (err) {
    console.error('[storage] download failed', err.message);
    throw new HttpError(502, 'storage_unavailable', 'The file could not be fetched from IPFS storage. Try again shortly.');
  }
  let plain;
  try {
    plain = decryptFile(blob, doc.wrapped_key, config.masterKey);
  } catch {
    throw new HttpError(502, 'integrity_check_failed', 'The stored file failed decryption. It was not served.');
  }
  if (!safeEqualHex(sha256Hex(plain), doc.sha256)) {
    throw new HttpError(502, 'integrity_check_failed', 'The stored file does not match its recorded SHA-256. It was not served.');
  }
  return plain;
}
