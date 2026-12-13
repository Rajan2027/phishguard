// Runs the real popup.html + popup.js in jsdom against a stubbed chrome.* API.
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM, VirtualConsole } = require('jsdom');

const html = fs.readFileSync(path.join(__dirname, '..', 'popup.html'), 'utf8');
const tick = ms => new Promise(r => setTimeout(r, ms));

async function run({ url, record, allowlist = [], hits = [] }) {
  const dom = new JSDOM(html, { url: 'chrome-extension://test/popup.html', virtualConsole: new VirtualConsole() });
  global.document = dom.window.document;
  const local = { allowlist };
  global.chrome = {
    storage: {
      local: { get: async k => ({ [k]: local[k] }), set: async o => Object.assign(local, o) },
      session: { get: async k => (record ? { [k]: record } : {}) }
    },
    permissions: { contains: async () => false },
    tabs: { query: async () => [{ id: 5, url }] },
    runtime: { sendMessage: async m => (m.type === 'lookup' ? { hits } : m.type === 'age' ? { ages: {} } : undefined) }
  };
  delete require.cache[require.resolve('../popup.js')];
  require('../detector.js');
  require('../popup.js');
  await tick(40);
  const $ = id => dom.window.document.getElementById(id);
  return {
    title: $('title').textContent,
    level: $('head').className,
    reasons: [...dom.window.document.querySelectorAll('#reasonList li')].map(li => li.textContent),
    trustHidden: $('trust').hidden
  };
}

(async () => {
  const NEUTRAL = 'https://unknown-site.example/';

  let r = await run({ url: NEUTRAL });
  assert.deepStrictEqual([r.title, r.level, r.reasons], ['No warning signs found', 'low', []]);

  // signals the content script saw on this tab are scored and listed
  r = await run({ url: NEUTRAL, record: { links: [], signals: { score: 80, reasons: ['Password form submits to a different site (other-site.example)'] } } });
  assert.deepStrictEqual([r.title, r.level], ['This site looks like phishing', 'high']);
  assert.deepStrictEqual(r.reasons, ['Password form submits to a different site (other-site.example)']);

  r = await run({ url: NEUTRAL, record: { links: [], signals: { score: 30, reasons: ['Asks for a password on an unencrypted page'] } } });
  assert.deepStrictEqual([r.title, r.level], ['This site has warning signs', 'medium']);

  // signals add to the URL's own score: 10 (keyword) + 20 (http password) is still only low; + a cross-site form tips it
  r = await run({ url: 'https://account-check.example/', record: { links: [], signals: { score: 80, reasons: ['Brand claim'] } } });
  assert.strictEqual(r.level, 'high');
  assert.ok(r.reasons.length >= 2, 'URL reasons and page reasons are both shown');

  // a domain the user trusts shows no warning
  r = await run({ url: NEUTRAL, allowlist: ['unknown-site.example'], record: { links: [], signals: { score: 90, reasons: ['x'] } } });
  assert.deepStrictEqual([r.title, r.level, r.reasons], ['Trusted by you', 'low', []]);

  // old-format records without a signals field still work
  r = await run({ url: NEUTRAL, record: { links: [] } });
  assert.strictEqual(r.level, 'low');

  // shared hosting can't be trusted as a whole
  r = await run({ url: 'https://some-tenant.weebly.com/' });
  assert.strictEqual(r.trustHidden, true);

  // blocklist listings, by trust level
  const hit = (level, category = 'phishing') => [{ host: 'unknown-site.example', level, category }];
  r = await run({ url: NEUTRAL, hits: hit('block') });
  assert.deepStrictEqual([r.title, r.level, r.reasons], ['This site looks like phishing', 'high', ['Listed in a phishing feed']]);
  r = await run({ url: NEUTRAL, hits: hit('block', 'malware') });
  assert.deepStrictEqual(r.reasons, ['Listed in a malware feed']);
  r = await run({ url: NEUTRAL, hits: hit('warn') });
  assert.deepStrictEqual([r.title, r.level, r.reasons], ['This site has warning signs', 'medium', ['Reported by an unverified phishing feed']]);
  r = await run({ url: NEUTRAL, hits: hit('warn'), record: { links: [], signals: { score: 30, reasons: ['Password form submits to a different site (x.example)'] } } });
  assert.deepStrictEqual([r.level, r.reasons.length], ['high', 2], 'an unverified listing plus what the page itself shows reaches high');
  r = await run({ url: NEUTRAL, hits: hit('info') });
  assert.deepStrictEqual([r.title, r.level, r.reasons], ['No strong warning signs', 'low', ['Mentioned in a low-confidence phishing feed']], 'a nudge is shown, but the verdict stays calm');
  r = await run({ url: NEUTRAL, hits: [{ host: 'unknown-site.example', level: 'bogus' }, null, 'x', { level: 'block' }] });
  assert.deepStrictEqual([r.title, r.reasons], ['No warning signs found', []], 'malformed hits are ignored');
  r = await run({ url: NEUTRAL, allowlist: ['unknown-site.example'], hits: hit('block') });
  assert.strictEqual(r.title, 'Trusted by you', 'the user trusting a domain still wins');

  console.log('popup tests passed');
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
