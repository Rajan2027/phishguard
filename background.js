importScripts('tldts.umd.min.js', 'detector.js', 'prefixlist.js');

// Dev default. Change this (and host_permissions in manifest.json) for production.
const API = 'http://localhost:3000';
const CACHE_TTL = 60 * 60 * 1000;
const CACHE_MAX = 2000;
const AGE_TTL = 6 * 60 * 60 * 1000;
const COLORS = { high: '#c5221f', medium: '#b06000' };

async function isTrusted(reg) {
  const { allowlist = [] } = await chrome.storage.local.get('allowlist');
  return allowlist.includes(reg);
}

// ---- Local blocklist ----------------------------------------------------------------------------------------
// A sorted list of 32-bit hash prefixes is downloaded from the server and checked in the browser, so for almost every
// site nothing at all is sent anywhere. Only when a site's prefix is on the list does the extension ask the server to
// confirm, sending that 32-bit prefix (never the hostname); it compares the full hashes itself.
// Off unless the user enabled it (lookupsEnabled).
const LIST_MAX_AGE = 60 * 60 * 1000;  // refresh hourly
const LIST_STALE_AFTER = 24 * 60 * 60 * 1000; // a list this old is not trusted as current protection
const FETCH_TIMEOUT = 10000;

const LIST_RETRY = 10 * 60 * 1000;    // after a failed attempt, wait this long
let list = null;                      // { prefixes: Uint32Array, etag, fetchedAt }
let loadPromise = null;
let lastAttempt = 0;
let syncing = null;

// Fetch the list (conditionally). Anything wrong with the response leaves the current list untouched.
function syncList() {
  if (syncing) return syncing;
  syncing = (async () => {
    lastAttempt = Date.now();
    try {
      const headers = list && list.etag ? { 'If-None-Match': list.etag } : {};
      const res = await fetch(API + '/v3/prefixes', { headers, cache: 'no-store', signal: AbortSignal.timeout(20000) });
      if (res.status === 304 && list) {
        list.fetchedAt = Date.now();
        await chrome.storage.local.set({ prefixListFetchedAt: list.fetchedAt });
      } else if (res.ok) {
        const buffer = await res.arrayBuffer();
        const count = Number(res.headers.get('X-Prefix-Count'));
        const prefixes = PhishGuardPrefixes.parse(buffer, Number.isInteger(count) ? count : undefined); // throws if invalid
        const etag = res.headers.get('ETag') || '';
        await PhishGuardPrefixes.save(indexedDB, { buffer, etag });
        list = { prefixes, etag, fetchedAt: Date.now() };
        await chrome.storage.local.set({ prefixListFetchedAt: list.fetchedAt });
      }
    } catch (e) { /* offline, or an invalid list: keep what we have */ }
  })().finally(() => { syncing = null; });
  return syncing;
}

async function getList() {
  loadPromise = loadPromise || (async () => {
    list = await PhishGuardPrefixes.load(indexedDB);
    if (list) list.fetchedAt = (await chrome.storage.local.get('prefixListFetchedAt')).prefixListFetchedAt || 0;
  })();
  await loadPromise;
  const now = Date.now();
  if (!list) {
    if (now - lastAttempt > LIST_RETRY) await syncList(); // first run: wait for the first download
  } else if (now - list.fetchedAt > LIST_MAX_AGE && now - lastAttempt > LIST_RETRY) {
    syncList(); // refresh in the background; this lookup uses the list we have
  }
  if (list && now - list.fetchedAt > LIST_STALE_AFTER) return null; // refresh failed for a day: report no protection, not stale protection
  return list;
}

// Returns the hits for `hosts` found on the blocklist: [{ host, level, category }]. `level` says how far the listing's
// feed is trusted (block / warn / info) and is decided by the server; see PhishGuard.applyListing for what each means.
async function lookupHosts(hosts) {
  const { lookupsEnabled } = await chrome.storage.local.get('lookupsEnabled');
  if (!lookupsEnabled) return [];
  const current = await getList();
  if (!current) return []; // no list yet and none could be fetched: no blocklist protection this time

  const { repCache = {} } = await chrome.storage.session.get('repCache');
  const now = Date.now();
  const hits = [];
  const maybe = new Map(); // 32-bit prefix (8 hex chars) -> [{ host, hash }] for sites that matched the local list
  for (const h of new Set(hosts)) {
    const c = repCache[h];
    if (c && now - c.t < CACHE_TTL) { if (c.hit) hits.push({ host: h, level: c.hit.level, category: c.hit.category }); continue; }
    const hash = await PhishGuard.hostHash(h);
    if (!PhishGuardPrefixes.contains(current.prefixes, PhishGuardPrefixes.prefix32(hash))) continue; // not listed; nothing is sent
    const p = hash.slice(0, PhishGuard.PREFIX_LEN);
    if (!maybe.has(p)) maybe.set(p, []);
    maybe.get(p).push({ host: h, hash });
  }
  if (!maybe.size) return hits;

  try {
    const res = await fetch(API + '/v3/confirm', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ prefixes: [...maybe.keys()].slice(0, 100) }),
      signal: AbortSignal.timeout(10000)
    });
    if (!res.ok) return hits;
    const data = await res.json();
    if (!data || data.prefixLength !== PhishGuard.PREFIX_LEN || typeof data.matches !== 'object' || data.matches === null) return hits;
    for (const [p, entries] of maybe) {
      const bucket = Array.isArray(data.matches[p]) ? data.matches[p] : [];
      for (const { host, hash } of entries) {
        // Compare full hashes ourselves. An entry with an unusable level is ignored, never treated as a block.
        // The API returns full hashes plus classification metadata, never hostnames.
        // Bind the returned classification to the hostname held locally by this worker.
        const hit = PhishGuard.strongestListing(PhishGuard.cleanHits(
          bucket.filter(m => m && m.hash === hash).map(m => ({ host, level: m.level, category: m.category }))));
        repCache[host] = { hit: hit ? { level: hit.level, category: hit.category } : null, t: now };
        if (hit) hits.push(hit);
      }
    }
    const keys = Object.keys(repCache);
    if (keys.length > CACHE_MAX) {
      keys.sort((a, b) => repCache[a].t - repCache[b].t).slice(0, keys.length - CACHE_MAX).forEach(k => delete repCache[k]);
    }
    await chrome.storage.session.set({ repCache });
  } catch (e) { /* server unreachable: a local match we couldn't confirm is not treated as listed */ }
  return hits;
}

// Returns { domain: ageInDays } for domains whose registration date is known.
// Separate opt-in (ageEnabled): unlike blocklist lookups this sends registrable domain names
// to the server, which queries a public registration database. Cached for the session.
async function ageLookup(domains) {
  const { ageEnabled } = await chrome.storage.local.get('ageEnabled');
  if (!ageEnabled) return {};

  const { ageCache = {} } = await chrome.storage.session.get('ageCache');
  const now = Date.now();
  const stamps = {}; // domain -> registeredAt ms
  const unknown = [];
  for (const d of new Set(domains)) {
    const c = ageCache[d];
    if (c && now - c.t < AGE_TTL) { if (c.reg != null) stamps[d] = c.reg; }
    else unknown.push(d);
  }

  const batch = unknown.slice(0, 20);
  if (batch.length) {
    try {
      const res = await fetch(API + '/v1/age', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domains: batch }),
        signal: AbortSignal.timeout(FETCH_TIMEOUT)
      });
      if (res.ok) {
        const data = await res.json();
        for (const d of batch) {
          const v = data.ages ? data.ages[d] : null;
          const ok = Number.isFinite(v) && v > 0 && v <= now; // a registration time in the future is bogus
          ageCache[d] = { reg: ok ? v : null, t: now };
          if (ok) stamps[d] = v;
        }
        const keys = Object.keys(ageCache);
        if (keys.length > CACHE_MAX) {
          keys.sort((a, b) => ageCache[a].t - ageCache[b].t)
            .slice(0, keys.length - CACHE_MAX)
            .forEach(k => delete ageCache[k]);
        }
        await chrome.storage.session.set({ ageCache });
      }
    } catch (e) { /* server unreachable: no age signal */ }
  }

  const out = {};
  for (const [d, ts] of Object.entries(stamps)) out[d] = Math.max(0, (now - ts) / 86400000);
  return out;
}

// ---- Pre-load blocking (optional "webNavigation" permission, granted from the popup) ----
// Decide before the page renders; if it's high-risk, replace the navigation with blocked.html.
async function assessForBlock(url) {
  // analyzeChain sees through mail-scanner and social-network wrappers to the real destination.
  const page = PhishGuard.analyzeChain(url);
  if (!page || await isTrusted(page.reg)) return null;
  const hosts = [...new Set([...(page.via || []), page.host])];
  const [hits, ages] = await Promise.all([lookupHosts(hosts), ageLookup([page.reg])]);
  const res = { score: page.score, level: page.level, reasons: [...page.reasons] };
  PhishGuard.applyListing(res, PhishGuard.strongestListing(hits)); // block stops the visit; warn only does with other evidence
  PhishGuard.applyAge(res, ages[page.reg]);
  return res.level === 'high' ? { host: page.host, reg: page.reg, reasons: res.reasons } : null;
}

const fromBlockedPage = sender =>
  !!(sender.tab && sender.url && sender.url.startsWith(chrome.runtime.getURL('blocked.html')));

async function getBlockRecord(tabId) {
  const key = 'block:' + tabId;
  return [key, (await chrome.storage.session.get(key))[key]];
}

// Let the tab through for this session; optionally trust the whole registrable domain.
// Shared-hosting domains are never trusted as a whole (every tenant would be trusted with them).
async function releaseBlocked(tabId, trust) {
  const [key, rec] = await getBlockRecord(tabId);
  if (!rec) return;
  if (trust) {
    if (!rec.reg || PhishGuard.isSharedHosting(rec.reg)) return;
    const { allowlist = [] } = await chrome.storage.local.get('allowlist');
    if (!allowlist.includes(rec.reg)) await chrome.storage.local.set({ allowlist: [...allowlist, rec.reg] });
  }
  await chrome.storage.session.set({ ['bypass:' + tabId + ':' + rec.host]: true });
  try { await chrome.tabs.update(tabId, { url: rec.url }); }
  catch (e) { return; } // tab gone or navigation refused: keep the block record
  await chrome.storage.session.remove(key);
}

// "Report as safe": an explicit click sends this one hostname for human review.
// Deliberately not gated by the lookup settings, because the person asked for it.
async function sendFeedback(tabId) {
  const [, rec] = await getBlockRecord(tabId);
  if (!rec) return false;
  try {
    const res = await fetch(API + '/v1/feedback', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: rec.host, feedback_type: 'false_positive' }),
      signal: AbortSignal.timeout(FETCH_TIMEOUT)
    });
    return res.ok;
  } catch (e) { return false; }
}

const latestNav = new Map(); // tabId -> most recent main-frame URL, so slow checks can't hijack a newer navigation

async function onBeforeNavigate(d) {
  if (d.frameId !== 0 || d.tabId < 0) return;
  latestNav.set(d.tabId, d.url);
  let verdict;
  try { verdict = await assessForBlock(d.url); } catch (e) { return; } // never block on an internal error
  
  if (!verdict) return;
  // Keyed by the destination host, the same host "Continue anyway" and "Always trust" store, so a
  // wrapped link isn't blocked again after the person chose to continue.
  const bypassKey = 'bypass:' + d.tabId + ':' + verdict.host;
  if ((await chrome.storage.session.get(bypassKey))[bypassKey]) return;
  if (latestNav.get(d.tabId) !== d.url) return;
  await chrome.storage.session.set({
    ['block:' + d.tabId]: { url: d.url, host: verdict.host, reg: verdict.reg, reasons: verdict.reasons }
  });
  try { await chrome.tabs.update(d.tabId, { url: chrome.runtime.getURL('blocked.html') }); } catch (e) { /* tab closed */ }
}

let navRegistered = false;
function registerNav() {
  if (navRegistered || !chrome.webNavigation) return; // permission not granted
  navRegistered = true;
  chrome.webNavigation.onBeforeNavigate.addListener(onBeforeNavigate);
}
registerNav(); // on every worker start, if the permission is already granted
chrome.permissions.onAdded.addListener(registerNav);
chrome.permissions.onRemoved.addListener(() => { navRegistered = false; });

// Only plausible lowercase ASCII hostnames (what URL parsing yields) are looked up or sent to the server.
function isHostname(h) {
  return typeof h === 'string' && h.length <= 253 && /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(h);
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg) return;
  if (msg.type === 'report' && sender.tab) {
    handleReport(msg, sender.tab);
  } else if (msg.type === 'lookup' && Array.isArray(msg.hosts)) {
    const hosts = msg.hosts.filter(isHostname).slice(0, 100);
    lookupHosts(hosts).then(hits => sendResponse({ hits }));
    return true; // keep the channel open for the async response
  } else if (msg.type === 'age' && Array.isArray(msg.domains)) {
    const domains = msg.domains.filter(isHostname).slice(0, 20);
    ageLookup(domains).then(ages => sendResponse({ ages }));
    return true;
  } else if ((msg.type === 'continue' || msg.type === 'trust') && fromBlockedPage(sender)) {
    // Only our own blocked page may release a blocked tab. The URL comes from the stored
    // record, never from the message.
    releaseBlocked(sender.tab.id, msg.type === 'trust');
  } else if (msg.type === 'feedback' && fromBlockedPage(sender)) {
    sendFeedback(sender.tab.id).then(ok => sendResponse({ ok }));
    return true;
  } else if ((msg.type === 'isBypassed' || msg.type === 'bypass') && sender.tab && sender.tab.url) {
    // "Continue anyway" is remembered per tab and host, for this browser session only.
    // Stored here, not in the page's own storage, so a page can't pre-set it to skip the warning.
    let host;
    try { host = new URL(sender.tab.url).hostname; } catch (e) { return; }
    const key = 'bypass:' + sender.tab.id + ':' + host;
    if (msg.type === 'bypass') {
      chrome.storage.session.set({ [key]: true });
    } else {
      chrome.storage.session.get(key).then(r => sendResponse({ bypassed: !!r[key] }));
      return true;
    }
  }
});

async function handleReport(msg, tab) {
  // Judge the page from the browser-supplied URL, not from anything the page sent.
  const page = PhishGuard.analyzeUrl(tab.url || '');
  const trusted = page ? await isTrusted(page.reg) : false;
  // Link records come from the content script: keep only the fields the popup shows, as bounded strings.
  const links = (Array.isArray(msg.links) ? msg.links : []).slice(0, 50)
    .filter(l => l && typeof l.href === 'string' && Array.isArray(l.reasons))
    .map(l => ({
      href: l.href.slice(0, 2048),
      text: typeof l.text === 'string' ? l.text.slice(0, 60) : '',
      level: ['low', 'medium', 'high'].includes(l.level) ? l.level : 'low',
      reasons: l.reasons.filter(r => typeof r === 'string').slice(0, 5).map(r => r.slice(0, 200))
    }));
  // Page signals come from our content script, but treat them as untrusted input anyway: clamp and trim.
  const s = msg.signals && typeof msg.signals === 'object' ? msg.signals : {};
  const sig = {
    score: Number.isFinite(s.score) ? Math.max(0, Math.min(100, s.score)) : 0,
    reasons: Array.isArray(s.reasons) ? s.reasons.filter(r => typeof r === 'string').slice(0, 5).map(r => r.slice(0, 200)) : []
  };
  const pageHits = page && !trusted ? await lookupHosts([page.host]) : [];

  await chrome.storage.session.set({
    ['tab:' + tab.id]: { hasPassword: msg.hasPassword === true, links, signals: sig, ts: Date.now() }
  });

  let text = '';
  let color = COLORS.medium;
  let pageLevel = trusted || !page ? 'low' : page.level;
  if (page && !trusted) {
    const ages = await ageLookup([page.reg]);
    const res = { score: page.score, level: page.level, reasons: [] };
    PhishGuard.applyListing(res, PhishGuard.strongestListing(pageHits));
    PhishGuard.applyAge(res, ages[page.reg]);
    res.score = Math.min(100, res.score + sig.score);
    pageLevel = PhishGuard.levelFor(res.score);
  }
  const highLinks = links.filter(l => l.level === 'high').length;

  if (pageLevel === 'high' || (pageLevel === 'medium' && msg.hasPassword)) {
    text = '!'; color = COLORS.high;
  } else if (pageLevel === 'medium') {
    text = '?';
  } else if (links.length) {
    text = String(links.length);
    color = highLinks ? COLORS.high : COLORS.medium;
  }
  chrome.action.setBadgeText({ tabId: tab.id, text });
  chrome.action.setBadgeBackgroundColor({ tabId: tab.id, color });
}

chrome.tabs.onRemoved.addListener(async tabId => {
  const all = await chrome.storage.session.get(null);
  const prefix = 'bypass:' + tabId + ':';
  latestNav.delete(tabId);
  const stale = Object.keys(all).filter(k => k === 'tab:' + tabId || k === 'block:' + tabId || k.startsWith(prefix));
  if (stale.length) chrome.storage.session.remove(stale);
});
