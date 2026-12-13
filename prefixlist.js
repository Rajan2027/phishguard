// The local blocklist: a sorted list of 32-bit hash prefixes, one per listed hostname, downloaded from the server
// and checked in the browser. The server only hears about a site if it matches an entry here.
// Used by the background service worker (importScripts); pure apart from the IndexedDB helpers.
(function (root) {
  'use strict';

  // Same cap as the server. 1,000,000 prefixes is 4 MB.
  const MAX_PREFIXES = 1000000;

  // Wire format: ascending, strictly increasing, 4 bytes per prefix, big-endian. Anything else is rejected,
  // so a corrupt download or a misbehaving server can never replace a good list.
  function parse(buffer, expectedCount) {
    if (!(buffer instanceof ArrayBuffer)) throw new Error('not a buffer');
    if (buffer.byteLength % 4 !== 0) throw new Error('length is not a multiple of 4');
    const n = buffer.byteLength / 4;
    if (n > MAX_PREFIXES) throw new Error('list too large');
    if (expectedCount !== undefined && n !== expectedCount) throw new Error('count does not match the header');
    const view = new DataView(buffer);
    const out = new Uint32Array(n);
    let prev = -1;
    for (let i = 0; i < n; i++) {
      const v = view.getUint32(i * 4, false);
      if (v <= prev) throw new Error('not strictly ascending');
      out[i] = v;
      prev = v;
    }
    return out;
  }

  function contains(sorted, x) {
    let lo = 0;
    let hi = sorted.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      if (sorted[mid] === x) return true;
      if (sorted[mid] < x) lo = mid + 1; else hi = mid - 1;
    }
    return false;
  }

  // First 32 bits of a SHA-256 hex string.
  const prefix32 = hashHex => parseInt(hashHex.slice(0, 8), 16) >>> 0;

  // ---- persistence (IndexedDB: holds binary efficiently and needs no extra permission) ----
  const DB = 'phishguard';
  const STORE = 'kv';
  const KEY = 'prefix-list';

  const openDb = idb => new Promise((resolve, reject) => {
    const req = idb.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });

  const run = (db, mode, fn) => new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, mode);
    const req = fn(tx.objectStore(STORE));
    tx.oncomplete = () => resolve(req.result);
    tx.onerror = tx.onabort = () => reject(tx.error);
  });

  // Returns { prefixes, etag } or null. A stored list is validated again, so corruption is never trusted.
  async function load(idb) {
    try {
      const db = await openDb(idb);
      const rec = await run(db, 'readonly', s => s.get(KEY));
      db.close();
      if (!rec || !rec.buffer) return null;
      return { prefixes: parse(rec.buffer), etag: rec.etag || '' };
    } catch (e) { return null; }
  }

  async function save(idb, record) { // record: { buffer, etag }
    const db = await openDb(idb);
    await run(db, 'readwrite', s => s.put(record, KEY));
    db.close();
  }

  root.PhishGuardPrefixes = { MAX_PREFIXES, parse, contains, prefix32, load, save };
})(globalThis);
