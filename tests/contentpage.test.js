// Page-level warning scenarios. Each scenario needs a fresh content-script run, so this file
// re-runs itself once per scenario in a child process.
const assert = require('node:assert');
const { spawnSync } = require('node:child_process');
const { setup, tick } = require('./helpers/dom');

const fs = require('node:fs');
const path = require('node:path');
const IP_PAGE = 'http://192.0.2.10/account/verify';
const listing = (level, category) => m => (m.type === 'lookup' ? { hits: m.hosts.map(host => ({ host, level, category })) } : undefined);
const form = (action, extra = '') => `<form action="${action}" method="post"><input type="password" name="p">${extra}</form>`;
const page = (title, body, head = '') => `<!doctype html><html><head><title>${title}</title>${head}</head><body>${body}</body></html>`;
const PHISH_REASON = 'Page presents itself as a PayPal sign-in but is on account-check.example';
const SCENARIOS = {
  // url, html, respond, local, late(document), dialog (expected), reasons (expected in dialog), signalScore (expected in report)
  back:       { url: IP_PAGE, dialog: true },
  continue:   { url: IP_PAGE, dialog: true },
  bypassed:   { url: IP_PAGE, dialog: false, respond: m => (m.type === 'isBypassed' ? { bypassed: true } : undefined) },
  trusted:    { url: 'https://paypa1.example/login', dialog: false, local: { allowlist: ['paypa1.example'] } },
  listed:     { url: 'https://quiet-and-clean.example/', dialog: true, reasons: ['Listed in a phishing feed'], respond: listing('block', 'phishing') },
  // ---- trust levels for the page's own listing ----
  'listed-malware':    { url: 'https://quiet-and-clean.example/', dialog: true, reasons: ['Listed in a malware feed'], respond: listing('block', 'malware') },
  'listed-warn':       { url: 'https://quiet-and-clean.example/', dialog: false, respond: listing('warn', 'phishing') }, // 45 + 10 for two hyphens: stays below the warning level
  'listed-warn-weak':  { url: 'https://login-portal.example/', dialog: false, respond: listing('warn', 'phishing') }, // 45 + 10 for one login keyword: one weak habit is not enough
  'listed-warn-many':  { url: 'https://login-secure-account.example/', dialog: true, reasons: ['Reported by an unverified phishing feed'], respond: listing('warn', 'phishing') }, // already 30 on its own: several habits together are
  'listed-warn-http':  { url: 'http://quiet-and-clean.example/', dialog: true, reasons: ['Reported by an unverified phishing feed', 'Connection is not encrypted (HTTP)'], respond: listing('warn', 'phishing') },
  'listed-info':       { url: 'http://quiet-and-clean.example/', dialog: false, respond: listing('info', 'phishing') },
  'listed-warn-login': { url: 'https://members-area.example/login', dialog: true, signalScore: 30, reasons: ['Reported by an unverified phishing feed', 'Password form submits to a different site (other-site.example)'],
    html: '<!doctype html><title>Members</title><form action="https://collector.other-site.example/post"><input type="password"></form>', respond: listing('warn', 'phishing') },
  'listed-garbage':    { url: 'https://quiet-and-clean.example/', dialog: false, respond: m => (m.type === 'lookup' ? { hits: [{ host: m.hosts[0], level: 'bogus', category: 'x' }, { host: 5, level: 'block' }, null, 'block', { host: m.hosts[0], level: 'constructor' }] } : undefined) },
  'age-only': { url: 'https://fresh-site.example/', dialog: false, respond: m => (m.type === 'age' ? { ages: { 'fresh-site.example': 3 } } : undefined) },
  clean:      { url: 'https://www.google.com/', dialog: false },

  // ---- page-content signals ----
  'brand-login-cross-site': { url: 'https://account-check.example/signin', dialog: true, signalScore: 80,
    html: page('PayPal - Log in', '<h1>Log in</h1>' + form('https://collector.other-site.example/post')),
    reasons: [PHISH_REASON, 'Password form submits to a different site (other-site.example)'] },
  'brand-login-mailto': { url: 'https://login-check.example/', dialog: true,
    html: page('Microsoft sign in', form('mailto:thief@evil.example')),
    reasons: ['Password form sends data somewhere other than a web address (mailto:)'] },
  'late-rendered-form': { url: 'https://account-check.example/signin', dialog: true, wait: 900, reasons: [PHISH_REASON],
    html: page('Loading', '<p>Loading…</p>'),
    late: doc => { doc.title = 'PayPal - Log in'; doc.body.insertAdjacentHTML('beforeend', form('https://account-check.example/post')); } },
  'demo-login-page': { url: 'https://demo-host.example/login-test.html', dialog: true, signalScore: 80,
    html: fs.readFileSync(path.join(__dirname, '..', 'store', 'test-login-page.html'), 'utf8'),
    reasons: ['Password form submits to a different site (example.net)', 'Page presents itself as a PayPal sign-in but is on demo-host.example'] },
  'cross-site-only':   { url: 'https://members.example/login', dialog: false, signalScore: 30,
    html: page('Members', form('https://collector.other-site.example/post')) },
  'plain-http-login':  { url: 'http://some-site.example/login', dialog: false, signalScore: 20,
    html: page('Members', form('http://some-site.example/login')) },
  'formaction-trick':  { url: 'https://neutral-site.example/', dialog: false, signalScore: 30,
    html: page('Welcome', form('/login', '<button formaction="https://collector.other-site.example/x">Go</button>')) },
  'clobbered-action':  { url: 'https://neutral-site.example/', dialog: false, signalScore: 30,
    html: page('Welcome', form('https://collector.other-site.example/real', '<input name="action" value="/harmless">')) },
  'same-site-login':   { url: 'https://www.paypal.com/signin', dialog: false, signalScore: 0,
    html: page('PayPal - Log in', form('https://www.paypal.com/signin')) },
  'sso-redirect':      { url: 'https://intranet.example/login', dialog: false, signalScore: 0,
    html: page('Intranet', form('https://login.microsoftonline.com/common/login')) },
  'dev-server':        { url: 'http://localhost:3000/login', dialog: false, signalScore: 0,
    html: page('PayPal - Log in', form('https://collector.other-site.example/post')) },
  'no-password-field': { url: 'https://account-check.example/', dialog: false, signalScore: 0,
    html: page('PayPal - Log in', '<form action="https://collector.other-site.example/post"><input name="email"></form>') }
};

const name = process.argv[2];
if (!name) {
  for (const n of Object.keys(SCENARIOS)) {
    const r = spawnSync(process.execPath, [__filename, n], { encoding: 'utf8' });
    assert.strictEqual(r.status, 0, 'scenario "' + n + '" failed:\n' + r.stdout + r.stderr);
  }
  console.log('page-level warning scenarios passed (' + Object.keys(SCENARIOS).length + ')');
} else {
  const sc = SCENARIOS[name];
  const state = setup({ url: sc.url, html: sc.html, local: sc.local, respond: sc.respond || (() => undefined) });
  (async () => {
    require('../content.js');
    await tick(60);
    if (sc.late) {
      assert.strictEqual(state.dialogOpen(), false, name + ': nothing to warn about before the form appears');
      sc.late(state.window.document);
      await tick(sc.wait || 900);
    }
    assert.strictEqual(state.dialogOpen(), sc.dialog, name + ': dialog open?');
    if (sc.signalScore !== undefined) {
      assert.strictEqual(state.lastReport().signals.score, sc.signalScore, name + ': reported signal score');
    }
    if (sc.dialog && sc.reasons) {
      const shown = [...state.shadow.querySelectorAll('li')].map(li => li.textContent);
      for (const r of sc.reasons) assert.ok(shown.includes(r), name + ': dialog should list "' + r + '", got ' + JSON.stringify(shown));
    }
    if (sc.dialog) {
      assert.strictEqual(state.shadow.querySelector('h1').textContent, 'This site looks like phishing');
      if (name === 'listed') {
        assert.ok([...state.shadow.querySelectorAll('li')].some(li => li.textContent === 'Listed in a phishing feed'));
      }
      if (name === 'back' || name === 'listed' || name === 'brand-login-cross-site') {
        assert.strictEqual(state.shadow.activeElement.textContent, 'Go back to safety', 'safe choice is focused');
        state.shadow.querySelector('.safe').click();
        await tick(10);
        assert.strictEqual(state.history.backCalls, 1, 'went back');
        assert.ok(!state.messages.some(m => m.type === 'bypass'));
      }
      if (name === 'continue') {
        state.shadow.querySelector('.risk').click();
        await tick(10);
        assert.strictEqual(state.history.backCalls, 0);
        assert.ok(state.messages.some(m => m.type === 'bypass'), 'asked the background to remember the choice');
      }
    }
    process.exit(0);
  })().catch(e => { console.error(e); process.exit(1); });
}
