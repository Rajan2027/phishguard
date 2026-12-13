// Fuzzing the DOM-facing code: the snapshot collector and the real content script.
//   FUZZ_RUNS=2000 node tests/fuzz-dom.test.js        FUZZ_SEED=123 to replay
const assert = require('node:assert');
const fc = require('fast-check');
const { setup, tick } = require('./helpers/dom');

const runs = Number(process.env.FUZZ_RUNS) || 300;
const seed = process.env.FUZZ_SEED ? Number(process.env.FUZZ_SEED) : 42;

// Any exception that escapes the code under test lands here instead of being swallowed by a promise.
const escaped = [];
process.on('uncaughtException', e => escaped.push(e));
process.on('unhandledRejection', e => escaped.push(e));

const anyString = fc.string({ unit: 'binary', maxLength: 100 });
const hostile = fc.constantFrom('http://[', 'https://', 'https://@', 'javascript:alert(1)', 'data:text/html,x', 'http://999.999.999.999',
  'https://xn--', 'https://xn--a.xn--b', 'mailto:a@b.example', '#', '', ' ', '//evil.example/x', '?q=1', 'https://l.facebook.com/l.php?u=%',
  'https://www.google.com/url?q=https://paypa1.example/', 'https://x.example/?url=https://y.example/?url=https://z.example/',
  'https://' + 'a'.repeat(300) + '.example/', 'http://\u0000', 'https://pаypal.com/');
const href = fc.oneof(hostile, anyString, fc.webUrl(), fc.webUrl().map(u => u + '?url=' + encodeURIComponent('https://paypa1.example/login')));

const state = setup({
  url: 'https://page.example/',
  html: '<!doctype html><body></body>',
  // The background worker's answers are garbage half the time: the content script must cope.
  respond: (() => {
    const junk = fc.sample(fc.oneof(fc.constant(undefined), fc.constant(null), fc.anything(), fc.record({ listed: fc.anything() }), fc.record({ hits: fc.anything() }), fc.record({ hits: fc.array(fc.record({ host: anyString, level: fc.anything(), category: fc.anything() }), { maxLength: 8 }) }), fc.record({ ages: fc.anything() }), fc.record({ bypassed: fc.anything() })), { numRuns: 200, seed });
    let i = 0;
    return msg => (msg.type === 'report' ? undefined : junk[i++ % junk.length]);
  })()
});
const { document } = state.window;

(async () => {
  // ---- snapshot.js against arbitrary markup ----
  const PARTS = ['<form action="', '<form>', '</form>', '<input type=password>', '<input type="password" name="action">', '<button formaction="', '<iframe src="', '<iframe hidden src="x">',
    '<base href="', '<title>', '</title>', '<h1>', '<h2>', '</h1>', '<meta property="og:site_name" content="', '">', '<', '>', '"', "'", '&amp;', '\u0000', 'https://x.example/', '/path', '  '];
  const markup = fc.oneof(
    fc.array(fc.oneof(fc.constantFrom(...PARTS), anyString), { maxLength: 40 }).map(a => a.join('')),
    // repetitive, well-formed pages that push the collector past its caps. (No iframes here: jsdom builds a whole
    // Window per iframe, which exhausts memory over hundreds of runs. snapshot.test.js covers the iframe cap.)
    fc.array(fc.constantFrom('<h1>One</h1>', '<h2>Two</h2>', '<form action="/a"><input type=password></form>',
      '<form action="https://c.example/"><input type=password><button formaction="https://d.example/">x</button></form>'),
      { minLength: 25, maxLength: 70, size: 'max' }).map(a => a.join(''))
  );
  fc.assert(fc.property(markup, html => {
    document.documentElement.innerHTML = html;
    const s = PhishGuardPage.collect(document, 'https://page.example/');
    assert.strictEqual(typeof s.hasPassword, 'boolean');
    assert.ok(s.title.length <= 200 && s.siteName.length <= 200);
    assert.ok(s.headings.length <= 3 && s.headings.every(h => typeof h === 'string' && h.length <= 120));
    assert.ok(s.forms.length <= 10 && s.forms.every(f => f.actions.every(a => typeof a === 'string')));
    assert.ok(s.hiddenFrames.length <= 10 && s.hiddenFrames.every(a => typeof a === 'string'));
    // and what it produces always scores cleanly
    const r = PhishGuard.analyzePageSignals(s);
    assert.ok(Number.isInteger(r.score) && r.score >= 0 && r.score <= 100);
  }), { numRuns: runs, seed });
  document.documentElement.innerHTML = '<head></head><body></body>';

  // ---- the real content script against hostile links and a misbehaving background ----
  const hrefs = fc.sample(href, { numRuns: 1500, seed });
  const texts = fc.sample(anyString, { numRuns: 1500, seed: seed + 1 });
  hrefs.forEach((h, i) => {
    const a = document.createElement('a');
    a.setAttribute('href', h);
    a.textContent = texts[i];
    document.body.appendChild(a);
  });
  require('../content.js');
  await tick(400);

  // more links arrive later, and the page keeps mutating
  for (let i = 0; i < 20; i++) {
    const a = document.createElement('a');
    a.setAttribute('href', hrefs[i * 7]);
    document.body.appendChild(a);
  }
  await tick(900);

  assert.deepStrictEqual(escaped.map(String), [], 'nothing escaped the content script');
  const rep = state.lastReport();
  assert.ok(rep && Array.isArray(rep.links), 'a report was sent');
  assert.ok(rep.links.length <= 50);
  for (const l of rep.links) assert.ok(typeof l.href === 'string' && Number.isInteger(l.score) && ['medium', 'high'].includes(l.level) && l.reasons.every(r => typeof r === 'string'));
  for (const a of document.querySelectorAll('a')) {
    assert.ok(!(a.classList.contains('pg-high') && a.classList.contains('pg-medium')), 'never both classes');
  }
  // clicking anything must not throw either
  for (const a of [...document.querySelectorAll('a')].slice(0, 300)) a.dispatchEvent(new state.window.MouseEvent('click', { bubbles: true, cancelable: true }));
  await tick(50);
  assert.deepStrictEqual(escaped.map(String), [], 'clicking hostile links threw nothing');

  console.log('DOM fuzz tests passed (' + runs + ' snapshot runs, ' + hrefs.length + ' hostile links)');
  process.exit(0);
})().catch(e => { console.error(e, escaped); process.exit(1); });
