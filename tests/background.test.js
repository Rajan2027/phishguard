// Exercises background.js against a stubbed chrome.* API.
const assert = require('node:assert');
const crypto = require('node:crypto');

function area() {
  const s = {};
  return {
    s,
    async get(k) {
      if (k == null) return { ...s };
      return Object.fromEntries((Array.isArray(k) ? k : [k]).filter(x => x in s).map(x => [x, s[x]]));
    },
    async set(o) { Object.assign(s, o); },
    async remove(k) { for (const x of [].concat(k)) delete s[x]; }
  };
}
const local = area(), session = area();
const updates = [];
const badges = [];
let navListener, msgListener;
const noopEvent = { addListener() {} };

global.chrome = {
  storage: { local, session },
  runtime: { getURL: p => 'chrome-extension://test/' + p, onMessage: { addListener: f => { msgListener = f; } } },
  tabs: { update: (id, o) => { updates.push([id, o]); }, onRemoved: noopEvent },
  action: { setBadgeText: o => badges.push(o), setBadgeBackgroundColor() {} },
  permissions: { onAdded: noopEvent, onRemoved: noopEvent },
  webNavigation: { onBeforeNavigate: { addListener: f => { navListener = f; } } }
};
global.importScripts = () => require('../detector.js');
require('../background.js');
assert.ok(navListener, 'navigation listener registered when the permission is present');

const BAD = 'https://paypa1.com/login';
const nav = (tabId, url, frameId = 0) => navListener({ tabId, frameId, url });
const reset = () => { updates.length = 0; for (const k of Object.keys(session.s)) delete session.s[k]; };

(async () => {
  // High-risk main-frame navigation is redirected to blocked.html with a stored record
  await nav(1, BAD);
  assert.deepStrictEqual(updates, [[1, { url: 'chrome-extension://test/blocked.html' }]]);
  assert.strictEqual(session.s['block:1'].url, BAD);
  assert.strictEqual(session.s['block:1'].host, 'paypa1.com');
  assert.ok(session.s['block:1'].reasons.length > 0);

  // Clean pages, subframes and non-web URLs are left alone
  reset();
  await nav(2, 'https://www.google.com/');
  await nav(3, BAD, 1);
  await nav(4, 'chrome://settings');
  assert.strictEqual(updates.length, 0);

  // A "continue anyway" bypass and the user's allowlist are respected
  await session.set({ 'bypass:5:paypa1.com': true });
  await nav(5, BAD);
  assert.strictEqual(updates.length, 0, 'bypassed host');
  await local.set({ allowlist: ['paypa1.com'] });
  await nav(6, BAD);
  assert.strictEqual(updates.length, 0, 'allowlisted domain');
  await local.set({ allowlist: [] });

  // A slow check must not hijack a newer navigation in the same tab
  reset();
  await Promise.all([nav(7, BAD), nav(7, 'https://www.google.com/')]);
  assert.strictEqual(updates.length, 0, 'superseded navigation ignored');

  // "continue" works only from our blocked page, and uses the stored URL
  reset();
  await nav(8, BAD);
  updates.length = 0;
  msgListener({ type: 'continue', url: 'https://evil.example/' }, { tab: { id: 8 }, url: 'https://evil.example/page' });
  await new Promise(r => setTimeout(r, 10));
  assert.strictEqual(updates.length, 0, 'ignored from a web page');
  msgListener({ type: 'continue', url: 'https://evil.example/' }, { tab: { id: 8 }, url: 'chrome-extension://test/blocked.html' });
  await new Promise(r => setTimeout(r, 10));
  assert.deepStrictEqual(updates, [[8, { url: BAD }]], 'navigates to the stored URL, not the message');
  assert.strictEqual(session.s['bypass:8:paypa1.com'], true);
  assert.ok(!('block:8' in session.s));

  // (The blocklist lookup flow has its own suite: tests/blocklist.test.js.)

  // Block records carry the registrable domain
  reset();
  await nav(10, BAD);
  assert.strictEqual(session.s['block:10'].reg, 'paypa1.com');

  // "Always trust" from the blocked page: allowlists the domain, bypasses, navigates to the stored URL
  updates.length = 0;
  msgListener({ type: 'trust' }, { tab: { id: 10 }, url: 'https://evil.example/' });
  await new Promise(r => setTimeout(r, 10));
  assert.strictEqual(updates.length, 0, 'ignored from a web page');
  assert.ok(!(local.s.allowlist || []).includes('paypa1.com'));
  msgListener({ type: 'trust' }, { tab: { id: 10 }, url: 'chrome-extension://test/blocked.html' });
  await new Promise(r => setTimeout(r, 10));
  assert.deepStrictEqual(local.s.allowlist, ['paypa1.com']);
  assert.deepStrictEqual(updates, [[10, { url: BAD }]]);
  assert.strictEqual(session.s['bypass:10:paypa1.com'], true);
  local.s.allowlist = [];

  // Shared-hosting domains are never trusted as a whole, even if the message is sent anyway
  reset();
  const TENANT = 'http://paypal-login.weebly.com/';
  await nav(11, TENANT);
  assert.strictEqual(session.s['block:11'].reg, 'weebly.com');
  updates.length = 0;
  msgListener({ type: 'trust' }, { tab: { id: 11 }, url: 'chrome-extension://test/blocked.html' });
  await new Promise(r => setTimeout(r, 10));
  assert.ok(!(local.s.allowlist || []).includes('weebly.com'), 'shared host not allowlisted');
  assert.strictEqual(updates.length, 0, 'tab stays blocked');

  // "Report as safe" sends the stored hostname, and only when asked from the blocked page
  const sent = [];
  global.fetch = async (url, opts) => { sent.push([url, JSON.parse(opts.body)]); return { ok: true, json: async () => ({ ok: true }) }; };
  let reply;
  msgListener({ type: 'feedback', host: 'forged.example' }, { tab: { id: 11 }, url: 'https://evil.example/' }, r => { reply = r; });
  await new Promise(r => setTimeout(r, 10));
  assert.strictEqual(sent.length, 0, 'ignored from a web page');
  msgListener({ type: 'feedback', host: 'forged.example' }, { tab: { id: 11 }, url: 'chrome-extension://test/blocked.html' }, r => { reply = r; });
  await new Promise(r => setTimeout(r, 10));
  assert.deepStrictEqual(sent, [['http://localhost:3000/v1/feedback', { domain: 'paypal-login.weebly.com', feedback_type: 'false_positive' }]], 'uses the stored host, not the message');
  assert.deepStrictEqual(reply, { ok: true });
  global.fetch = async () => { throw new Error('offline'); };
  msgListener({ type: 'feedback' }, { tab: { id: 11 }, url: 'chrome-extension://test/blocked.html' }, r => { reply = r; });
  await new Promise(r => setTimeout(r, 10));
  assert.deepStrictEqual(reply, { ok: false }, 'reports failure when the server is unreachable');

// A wrapped link is judged by where it ends up, and "continue anyway" is keyed to that destination
  reset();
  const WRAPPED = 'https://nam12.safelinks.protection.outlook.com/?url=' + encodeURIComponent('https://paypa1.example/login');
  await nav(12, WRAPPED);
  assert.strictEqual(updates.length, 1, 'wrapper around a lookalike is blocked');
  assert.strictEqual(session.s['block:12'].host, 'paypa1.example');
  assert.strictEqual(session.s['block:12'].url, WRAPPED, 'the original (wrapped) URL is what gets restored');
  assert.ok(session.s['block:12'].reasons[0].startsWith('Link passes through nam12.safelinks'));
  updates.length = 0;
  msgListener({ type: 'continue' }, { tab: { id: 12 }, url: 'chrome-extension://test/blocked.html' });
  await new Promise(r => setTimeout(r, 10));
  assert.deepStrictEqual(updates, [[12, { url: WRAPPED }]]);
  updates.length = 0;
  await nav(12, WRAPPED);
  assert.strictEqual(updates.length, 0, 'not blocked again after choosing to continue');
  await nav(13, 'https://nam12.safelinks.protection.outlook.com/?url=' + encodeURIComponent('https://www.bbc.co.uk/news'));
  assert.strictEqual(updates.length, 0, 'a wrapper around a harmless site is left alone');

// ---- page signals in the toolbar badge and the stored tab record ----
  reset();
  const report = async (tabId, url, extra) => {
    badges.length = 0;
    msgListener({ type: 'report', links: [], ...extra }, { tab: { id: tabId, url } });
    await new Promise(r => setTimeout(r, 30));
    return badges.length ? badges[badges.length - 1].text : null;
  };
  const NEUTRAL = 'https://unknown-site.example/';
  assert.strictEqual(await report(30, NEUTRAL, { hasPassword: true, signals: { score: 80, reasons: ['x'] } }), '!', 'strong signals: red');
  assert.deepStrictEqual(session.s['tab:30'].signals, { score: 80, reasons: ['x'] });
  assert.strictEqual(await report(31, NEUTRAL, { hasPassword: true, signals: { score: 30, reasons: ['y'] } }), '!', 'medium + password field: red');
  assert.strictEqual(await report(32, NEUTRAL, { hasPassword: false, signals: { score: 30, reasons: ['y'] } }), '?', 'medium without a password field: amber');
  assert.strictEqual(await report(33, NEUTRAL, { hasPassword: true, signals: { score: 10, reasons: [] } }), '', 'weak signals alone: nothing');
  // untrusted input is clamped and trimmed, never trusted
  await report(34, NEUTRAL, { hasPassword: true, signals: { score: 'banana', reasons: 'nope' } });
  assert.deepStrictEqual(session.s['tab:34'].signals, { score: 0, reasons: [] });
  await report(35, NEUTRAL, { hasPassword: true, signals: { score: 9999, reasons: Array(20).fill('r'.repeat(500)) } });
  assert.strictEqual(session.s['tab:35'].signals.score, 100);
  assert.strictEqual(session.s['tab:35'].signals.reasons.length, 5);
  assert.strictEqual(session.s['tab:35'].signals.reasons[0].length, 200);
  await report(36, NEUTRAL, { hasPassword: true });
  assert.deepStrictEqual(session.s['tab:36'].signals, { score: 0, reasons: [] }, 'missing signals are fine');
  // a domain the user trusts is not second-guessed
  await local.set({ allowlist: ['unknown-site.example'] });
  assert.strictEqual(await report(37, NEUTRAL, { hasPassword: true, signals: { score: 90, reasons: ['z'] } }), '', 'trusted domain ignores signals');
  await local.set({ allowlist: [] });

  console.log('all background tests passed');
})().catch(e => { console.error(e); process.exit(1); });
