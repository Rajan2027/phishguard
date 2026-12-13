// The blocklist lifecycle in the real background worker, against a fake server and fake IndexedDB.
require('fake-indexeddb/auto');
const assert = require('node:assert');
const crypto = require('node:crypto');
const PG = require('../detector.js');
require('../prefixlist.js');

const area = () => {
  const s = {};
  return {
    s,
    async get(k) { return k == null ? { ...s } : Object.fromEntries((Array.isArray(k) ? k : [k]).filter(x => x in s).map(x => [x, s[x]])); },
    async set(o) { Object.assign(s, o); },
    async remove(k) { for (const x of [].concat(k)) delete s[x]; }
  };
};
const local = area(), session = area();
const updates = [];
let navListener, msgListener;
const badges = [];
const noop = { addListener() {} };

// Time travel: the worker's one-hour refresh and ten-minute retry are driven by Date.now.
let skew = 0;
const realNow = Date.now;
Date.now = () => realNow() + skew;
const hours = h => { skew += h * 3600000; };

function boot() { // a fresh service-worker start: new module state, same IndexedDB and storage
  navListener = null;
  global.chrome = {
    storage: { local, session },
    runtime: { getURL: p => 'chrome-extension://test/' + p, onMessage: { addListener: f => { msgListener = f; } } },
    tabs: { update: (id, o) => { updates.push([id, o]); }, onRemoved: noop },
    action: { setBadgeText: o => badges.push(o), setBadgeBackgroundColor() {} },
    permissions: { onAdded: noop, onRemoved: noop },
    webNavigation: { onBeforeNavigate: { addListener: f => { navListener = f; } } }
  };
  global.importScripts = () => { require('../detector.js'); require('../prefixlist.js'); };
  delete require.cache[require.resolve('../background.js')];
  require('../background.js');
}

// ---- the fake server ----
const LISTED = 'quiet-and-clean.example';
// host -> [trust level, category]; anything not listed here is block / phishing
const serverLevels = { 'warned.example': ['warn', 'phishing'], 'lowconf.example': ['info', 'phishing'], 'malware.example': ['block', 'malware'],
  'garbage-level.example': ['bogus', 'phishing'], 'odd-category.example': ['block', 'spam'] };
let serverHosts = [LISTED, 'other-listed.example', ...Object.keys(serverLevels)];
let mode = 'ok';
const calls = [];
const hdr = h => ({ get: k => h[Object.keys(h).find(x => x.toLowerCase() === k.toLowerCase())] ?? null });
const listBytes = async hosts => {
  const ps = [...new Set((await Promise.all(hosts.map(h => PG.hostHash(h)))).map(x => parseInt(x.slice(0, 8), 16)))].sort((a, b) => a - b);
  const b = Buffer.alloc(ps.length * 4);
  ps.forEach((v, i) => b.writeUInt32BE(v, i * 4));
  return b;
};
global.fetch = async (url, opts = {}) => {
  calls.push({ url, method: opts.method || 'GET', headers: opts.headers || {}, body: opts.body, cache: opts.cache });
  if (mode === 'down') throw new Error('offline');
  if (url.endsWith('/v3/prefixes')) {
    let buf = await listBytes(serverHosts);
    const claimed = buf.length / 4; // what the X-Prefix-Count header says, whatever the body turns out to be
    if (mode === 'bad-order') buf = Buffer.concat([buf.subarray(4, 8), buf.subarray(0, 4), buf.subarray(8)]);
    if (mode === 'bad-size') buf = buf.subarray(0, buf.length - 1);
    if (mode === 'truncated') buf = buf.subarray(0, buf.length - 4); // a clean 4-byte cut: only the header reveals it
    const etag = '"' + crypto.createHash('sha256').update(buf).digest('hex').slice(0, 32) + '"';
    if ((opts.headers || {})['If-None-Match'] === etag) return { ok: false, status: 304, headers: hdr({}) };
    return { ok: true, status: 200, headers: hdr({ ETag: etag, 'X-Prefix-Count': String(claimed) }), arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length) };
  }
  if (url.endsWith('/v3/confirm')) {
    if (mode === 'confirm-500') return { ok: false, status: 500 };
    if (mode === 'confirm-throws') throw new Error('boom');
    const { prefixes } = JSON.parse(opts.body);
    const all = await Promise.all(serverHosts.map(async h => ({ h, hash: await PG.hostHash(h) })));
    const matches = Object.fromEntries(prefixes.map(p => [p, all.filter(x => x.hash.startsWith(p)).map(x => {
      const [level, category] = serverLevels[x.h] || ['block', 'phishing'];
      return { hash: x.hash, level, category, feeds: 1 };
    })]));
    return { ok: true, status: 200, json: async () => ({ prefixLength: 8, matches }) };
  }
  throw new Error('unexpected request: ' + url);
};

const tick = (ms = 25) => new Promise(r => setTimeout(r, ms));
const nav = (tabId, host) => navListener({ tabId, frameId: 0, url: 'https://' + host + '/' });
const fresh = () => { updates.length = 0; calls.length = 0; for (const k of Object.keys(session.s)) delete session.s[k]; };
const seen = () => calls.map(c => c.method + ' ' + new URL(c.url).pathname);
let tab = 1;
const blocked = async host => { fresh(); await nav(tab++, host); await tick(); return updates.length === 1; };

(async () => {
  const listedHash = await PG.hostHash(LISTED);
  boot();

  // 0. off by default: no download, no requests, nothing
  await nav(tab++, LISTED);
  assert.deepStrictEqual([calls.length, updates.length], [0, 0], 'disabled: nothing happens');
  await local.set({ lookupsEnabled: true });

  // 1. the first lookup downloads the list once, then confirms the single match: only a 32-bit prefix is sent
  fresh(); await nav(tab++, LISTED);
  assert.deepStrictEqual(seen(), ['GET /v3/prefixes', 'POST /v3/confirm']);
  assert.strictEqual(calls[0].cache, 'no-store');
  assert.strictEqual(calls[0].headers['If-None-Match'], undefined, 'first download is unconditional');
  assert.deepStrictEqual(JSON.parse(calls[1].body), { prefixes: [listedHash.slice(0, 8)] });
  assert.ok(!calls[1].body.includes(LISTED) && !calls[1].body.includes(listedHash.slice(8)), 'neither the hostname nor the rest of the hash is sent');
  assert.strictEqual(updates.length, 1, 'blocked');
  assert.ok(Object.values(session.s).some(v => v && v.reasons && v.reasons.includes('Listed in a phishing feed')));

  // 2. sites that are not on the list send NOTHING, not even a prefix
  fresh();
  await nav(tab++, 'harmless-site.example');
  await nav(tab++, 'www.bbc.co.uk');
  for (let i = 0; i < 200; i++) await nav(tab++, 'site-' + i + '.example');
  assert.deepStrictEqual([calls.length, updates.length], [0, 0], '202 unlisted sites: zero requests');

  // 2b. trust levels: a verified listing stops the visit; an unverified one only with other evidence; low-confidence never
  const visit = async (host, scheme = 'https') => {
    fresh();
    await navListener({ tabId: tab++, frameId: 0, url: scheme + '://' + host + '/' });
    await tick();
    const rec = Object.values(session.s).find(v => v && v.reasons);
    return { blocked: updates.length === 1, reasons: rec ? rec.reasons : [], seen: seen() };
  };
  let v = await visit('malware.example');
  assert.ok(v.blocked && v.reasons[0] === 'Listed in a malware feed', 'verified malware listing blocks: ' + JSON.stringify(v));
  v = await visit('warned.example');
  assert.strictEqual(v.blocked, false, 'an unverified listing alone does not stop a visit (45 < 60)');
  v = await visit('warned.example', 'http');
  assert.ok(v.blocked && v.reasons[0] === 'Reported by an unverified phishing feed' && v.reasons.includes('Connection is not encrypted (HTTP)'), 'unverified + no encryption (45 + 15) does: ' + JSON.stringify(v));
  v = await visit('lowconf.example', 'http');
  assert.strictEqual(v.blocked, false, 'low confidence is only a nudge (20 + 15 = 35)');
  v = await visit('garbage-level.example');
  assert.strictEqual(v.blocked, false, 'a matching hash with an unusable level is ignored, never treated as a block');
  v = await visit('odd-category.example');
  assert.ok(v.blocked && v.reasons[0] === 'Listed in a phishing feed', 'an unknown category reads as phishing');
  assert.deepStrictEqual(v.seen, ['POST /v3/confirm'], 'one confirm, no list download');
  assert.ok(JSON.parse(calls[0].body).prefixes.every(p => /^[0-9a-f]{8}$/.test(p)), 'only 32-bit prefixes are ever sent');

  // 2b'. a cached hit keeps its level (the second visit makes no request and gets the same verdict, not a stronger one)
  fresh();
  const once = () => navListener({ tabId: tab++, frameId: 0, url: 'http://warned.example/' }).then(() => tick());
  await once();
  assert.deepStrictEqual(seen(), ['POST /v3/confirm']);
  calls.length = 0; updates.length = 0;
  const cachedTab = tab;
  await once();
  assert.deepStrictEqual(seen(), [], 'served from the cache: no request');
  assert.strictEqual(session.s['block:' + cachedTab].reasons[0], 'Reported by an unverified phishing feed', 'still unverified, not upgraded');
  const cachedNone = tab;
  await navListener({ tabId: tab++, frameId: 0, url: 'https://lowconf.example/' }); await tick();
  assert.strictEqual(session.s['block:' + cachedNone], undefined, 'a cached low-confidence hit does not block either');

  // 2c. the toolbar badge follows the same levels
  const badge = async (host, hasPassword = false) => {
    badges.length = 0;
    msgListener({ type: 'report', hasPassword, links: [] }, { tab: { id: tab++, url: 'https://' + host + '/' } });
    await tick(60);
    return badges.length ? badges[badges.length - 1].text : null;
  };
  assert.strictEqual(await badge('malware.example'), '!', 'verified: red');
  assert.strictEqual(await badge('warned.example'), '?', 'unverified alone: amber');
  assert.strictEqual(await badge('warned.example', true), '!', 'unverified on a page with a password field: red');
  assert.strictEqual(await badge('lowconf.example'), '', 'low confidence: nothing');
  assert.strictEqual(await badge('garbage-level.example'), '', 'unusable level: nothing');
  assert.strictEqual(await badge('harmless-site.example'), '', 'unlisted: nothing');

  // 3. a service-worker restart: the list comes back from IndexedDB, no download, only the confirm
  boot();
  assert.ok(await blocked(LISTED));
  assert.deepStrictEqual(seen(), ['POST /v3/confirm'], 'restored from IndexedDB without downloading');

  // 4. an hour later the refresh is conditional (using the stored ETag) and does not block the lookup
  hours(2); fresh();
  await nav(tab++, 'harmless-site.example'); await tick();
  assert.deepStrictEqual(seen(), ['GET /v3/prefixes']);
  assert.match(calls[0].headers['If-None-Match'], /^"[0-9a-f]{32}"$/, 'conditional on the persisted ETag');
  assert.ok(await blocked(LISTED), 'still protected after a 304');

  // 5. the server list changes: the stale list is used once while refreshing, then the new entry is caught
  serverHosts.push('new-listed.example');
  hours(2); fresh();
  await nav(tab++, 'new-listed.example'); await tick();
  assert.strictEqual(updates.length, 0, 'this lookup used the list it had');
  assert.ok(seen().includes('GET /v3/prefixes'));
  assert.ok(await blocked('new-listed.example'), 'caught after the refresh');

  // 6. an invalid list is rejected, the old one keeps working, and failures are not retried in a loop
  serverHosts.push('after-bad-list.example');
  const storedBefore_bad_order = local.s.prefixListFetchedAt;
  hours(2); mode = 'bad-order'; fresh();
  await nav(tab++, 'harmless-site.example'); await tick();
  assert.deepStrictEqual(seen(), ['GET /v3/prefixes']);
  assert.strictEqual(local.s.prefixListFetchedAt, storedBefore_bad_order, 'bad-order: a rejected list leaves the stored list untouched');
  mode = 'ok';
  assert.ok(await blocked(LISTED), 'old list still in use');
  assert.strictEqual(seen().includes('GET /v3/prefixes'), false, 'no immediate retry');
  assert.strictEqual(await blocked('after-bad-list.example'), false, 'the rejected list was not adopted');
  const storedBefore_bad_size = local.s.prefixListFetchedAt;
  hours(0.25); mode = 'bad-size'; fresh(); // 15 minutes later a retry is allowed; a truncated list is rejected too
  await nav(tab++, 'harmless-site.example'); await tick();
  assert.deepStrictEqual(seen(), ['GET /v3/prefixes']);
  assert.strictEqual(local.s.prefixListFetchedAt, storedBefore_bad_size, 'bad-size: a rejected list leaves the stored list untouched');
  mode = 'ok';
  serverHosts.push('extra-listed.example'); // so a body cut by one entry can never equal the list the client already holds (that would be a legitimate 304)
  const storedBefore_truncated = local.s.prefixListFetchedAt;
  hours(0.25); mode = 'truncated'; fresh(); // cut at a clean 4-byte boundary: valid bytes, but fewer than the header promised
  await nav(tab++, 'harmless-site.example'); await tick();
  assert.deepStrictEqual(seen(), ['GET /v3/prefixes']);
  assert.strictEqual(local.s.prefixListFetchedAt, storedBefore_truncated, 'truncated: a rejected list leaves the stored list untouched');
  mode = 'ok';
  hours(0.25); fresh(); // and when the server is healthy again the good list is adopted
  await nav(tab++, 'harmless-site.example'); await tick();
  assert.ok(await blocked('after-bad-list.example'), 'adopted once valid');

  // 7. confirmation failures fail open (an unconfirmed local match is not treated as listed) and are not cached
  for (const m of ['confirm-500', 'confirm-throws']) {
    mode = m;
    assert.strictEqual(await blocked(LISTED), false, m + ': fail open');
  }
  mode = 'ok';
  assert.ok(await blocked(LISTED), 'recovers, because failures are not cached');

  // 8. corrupt stored data is ignored and replaced by a fresh download
  await PhishGuardPrefixes.save(indexedDB, { buffer: new ArrayBuffer(5), etag: '"x"' });
  delete local.s.prefixListFetchedAt;
  boot();
  assert.ok(await blocked(LISTED));
  assert.deepStrictEqual(seen(), ['GET /v3/prefixes', 'POST /v3/confirm']);

  // 9. first run with the server down: no crash, no protection, and no hammering
  await PhishGuardPrefixes.save(indexedDB, { buffer: new ArrayBuffer(5), etag: '"x"' });
  delete local.s.prefixListFetchedAt;
  boot(); mode = 'down';
  assert.strictEqual(await blocked(LISTED), false);
  assert.deepStrictEqual(seen(), ['GET /v3/prefixes']);
  assert.strictEqual(await blocked(LISTED), false);
  assert.deepStrictEqual(seen(), [], 'second lookup right away does not try again');
  mode = 'ok'; hours(0.25);
  assert.ok(await blocked(LISTED), 'works as soon as the retry window passes');

  console.log('blocklist lifecycle tests passed');
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
