// Pinata (private network) client. Server-side only; the JWT never reaches the browser.
// Endpoint status:
//   download link POST https://api.pinata.cloud/v3/files/private/download_link { url, date, expires, method }
//                 -> VERIFIED against docs.pinata.cloud (Nov 2026); response is { data: "<signed url>" }.
//   upload        POST https://uploads.pinata.cloud/v3/files (multipart: file, network=private, name)
//   delete        DELETE https://api.pinata.cloud/v3/files/private/{id}
//                 -> upload and delete were written from the v3 API shape and were NOT verified or run
//                    against a live Pinata account. Test them with a real JWT before relying on them.
const API = 'https://api.pinata.cloud/v3/files/private';
const UPLOAD = 'https://uploads.pinata.cloud/v3/files';

export function createPinata(config) {
  const { jwt, gateway } = config.pinata;
  const headers = { Authorization: `Bearer ${jwt}` };
  const maxBytes = config.maxFileBytes + 64; // plaintext limit + IV + tag

  async function createDownloadLink(cid) {
    if (!/^[A-Za-z0-9]+$/.test(cid)) throw new Error('Invalid CID');
    const res = await fetch(`${API}/download_link`, {
      method: 'POST',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url: `https://${gateway}/files/${cid}`,
        date: Math.floor(Date.now() / 1000),
        expires: 60,
        method: 'GET'
      }),
      signal: AbortSignal.timeout(15000)
    });
    if (!res.ok) throw new Error(`Pinata download link failed (${res.status})`);
    const body = await res.json();
    if (typeof body?.data !== 'string') throw new Error('Pinata returned no download link');
    return body.data;
  }

  return {
    /** Uploads ciphertext under a random name (never the user's file name). Returns { id, cid }. */
    async upload(buffer, name) {
      const form = new FormData();
      form.append('network', 'private');
      form.append('name', name);
      form.append('file', new Blob([buffer], { type: 'application/octet-stream' }), name);
      const res = await fetch(UPLOAD, { method: 'POST', headers, body: form, signal: AbortSignal.timeout(60000) });
      if (!res.ok) throw new Error(`Pinata upload failed (${res.status})`);
      const body = await res.json();
      const data = body?.data;
      if (!data?.id || !data?.cid) throw new Error('Pinata upload returned no id/cid');
      return { id: data.id, cid: data.cid };
    },

    /** Fetches the stored ciphertext through a short-lived signed link. */
    async download(cid) {
      const link = await createDownloadLink(cid);
      const res = await fetch(link, { signal: AbortSignal.timeout(60000) });
      if (!res.ok) throw new Error(`Pinata fetch failed (${res.status})`);
      const declared = Number(res.headers.get('content-length') || 0);
      if (declared > maxBytes) throw new Error('Stored object is larger than expected');
      const buf = Buffer.from(await res.arrayBuffer());
      if (buf.length > maxBytes) throw new Error('Stored object is larger than expected');
      return buf;
    },

    /** Unpins a file. A file that is already gone (404) counts as success. */
    async unpin(id) {
      if (!/^[A-Za-z0-9-]+$/.test(id)) throw new Error('Invalid file id');
      const res = await fetch(`${API}/${id}`, { method: 'DELETE', headers, signal: AbortSignal.timeout(15000) });
      if (!res.ok && res.status !== 404) throw new Error(`Pinata delete failed (${res.status})`);
    }
  };
}
