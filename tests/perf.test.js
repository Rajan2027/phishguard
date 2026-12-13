// Performance guards. Budgets are deliberately generous (CI runners are slow and noisy): they exist to catch
// algorithmic regressions (quadratic scans, unbounded work on hostile input), not to benchmark.
// jsdom's DOM is far slower than a real browser's, so the content-script numbers are pessimistic.
//   node tests/perf.test.js            run everything and print the measurements
const assert = require('node:assert');
const { spawnSync } = require('node:child_process');
const PG = require('../detector.js');

const ms = f => { const t = process.hrtime.bigint(); f(); return Number(process.hrtime.bigint() - t) / 1e6; };
const best = (n, f) => Math.min(...Array.from({ length: n }, () => ms(f)));
const log = (...a) => console.log('  ', ...a);

// ---- child mode: one content-script scan in a fresh jsdom ----
if (process.argv[2] === 'content') {
  const { setup, tick } = require('./helpers/dom');
  const N = Number(process.argv[3]);
  const state = setup({ url: 'https://page.example/', html: '<!doctype html><body></body>', respond: () => undefined });
  const { document } = state.window;
  const words = ['news', 'shop', 'mail', 'login', 'secure', 'account', 'docs', 'cdn', 'api', 'blog'];
  for (let i = 0; i < N; i++) {
    const a = document.createElement('a');
    a.setAttribute('href', i % 20 === 0 ? 'https://l.facebook.com/l.php?u=' + encodeURIComponent('https://' + words[i % 10] + i + '.example/x')
      : 'https://' + words[i % 10] + '.' + words[(i * 7) % 10] + i + '.com/' + words[i % 7] + '/' + i);
    a.textContent = 'link ' + i;
    document.body.appendChild(a);
  }
  const waitFor = async (pred, from) => { const t = Date.now(); while (!state.messages.slice(from).some(pred)) { if (Date.now() - t > 60000) throw new Error('timed out'); await tick(2); } };
  (async () => {
    const t0 = process.hrtime.bigint();
    require('../content.js');
    await waitFor(m => m.type === 'age', 0);
    const initial = Number(process.hrtime.bigint() - t0) / 1e6;
    await tick(100);
    const a = document.createElement('a');
    a.setAttribute('href', 'https://new-link.example/');
    document.body.appendChild(a);
    const before = state.messages.length;
    const t1 = process.hrtime.bigint();
    await waitFor(m => m.type === 'lookup', before); // a scan's synchronous part is done by the time this is visible
    const rescan = Number(process.hrtime.bigint() - t1) / 1e6 - 500; // minus the 500 ms debounce
    console.log(JSON.stringify({ N, initial, rescan }));
    process.exit(0);
  })().catch(e => { console.error(e); process.exit(1); });
  return;
}

// ---- 1. detector throughput and scaling on a realistic mix ----
const words = ['news', 'shop', 'mail', 'login', 'secure', 'account', 'docs', 'cdn', 'api', 'blog', 'support', 'my', 'app', 'static', 'img'];
const tlds = ['com', 'org', 'net', 'io', 'co.uk', 'de', 'example', 'xyz'];
let seed = 7;
const rnd = () => (seed = (seed * 1664525 + 1013904223) % 4294967296) / 4294967296;
const pick = a => a[Math.floor(rnd() * a.length)];
const mk = () => {
  const r = rnd();
  const host = (rnd() < 0.5 ? pick(words) + '.' : '') + pick(words) + (rnd() < 0.3 ? '-' + pick(words) : '') + '.' + pick(tlds);
  const path = '/' + pick(words) + '/' + Math.floor(rnd() * 1e6) + (rnd() < 0.4 ? '?id=' + Math.floor(rnd() * 1e6) + '&ref=' + pick(words) : '');
  if (r < 0.03) return 'https://nam12.safelinks.protection.outlook.com/?url=' + encodeURIComponent('https://' + host + path);
  if (r < 0.08) return 'https://' + pick(['m\u00fcnchen', 'b\u00fccher', 'caf\u00e9', 'p\u0430ypal', '\u044f\u043d\u0434\u0435\u043a\u0441']) + '.' + pick(tlds) + path;
  return 'https://' + host + path;
};
const urls = Array.from({ length: 40000 }, mk);
urls.slice(0, 3000).forEach(u => PG.analyzeChain(u)); // warm up the JIT

const t10 = best(3, () => urls.slice(0, 10000).forEach(u => PG.analyzeChain(u)));
const t40 = best(3, () => urls.forEach(u => PG.analyzeChain(u)));
const perUrl = t40 / urls.length * 1000;
log(`detector: ${perUrl.toFixed(1)} µs per URL (${(1e6 / perUrl).toFixed(0)}/s); 10k -> 40k scales ${(t40 / t10).toFixed(2)}x (4.00 = linear)`);
assert.ok(perUrl < 150, `analyzeChain too slow: ${perUrl.toFixed(1)} µs per URL (budget 150)`);
assert.ok(t40 / t10 < 8, `analyzeChain does not scale linearly: 4x the input took ${(t40 / t10).toFixed(1)}x as long`);

// ---- 2. hostile inputs must not stall a tab ----
const rep = (n, c) => c.repeat(n);
const hostile = {
  'a 100,000-character hostname label': () => PG.analyzeChain('https://' + rep(100000, 'a') + '.com/'),
  '100,000 hyphens in a label': () => PG.analyzeChain('https://' + rep(100000, '-') + '.com/'),
  'a 50,000-character brand-like label': () => PG.analyzeChain('https://' + rep(50000, 'paypa1') + '.com/'),
  'a 1 MB path': () => PG.analyzeChain('https://example.com/' + rep(1e6, 'a')),
  '20,000 query parameters': () => PG.analyzeChain('https://example.com/?' + Array.from({ length: 20000 }, (_, i) => 'p' + i + '=' + i).join('&')),
  '20,000 url= redirect parameters': () => PG.analyzeChain('https://example.com/?' + Array.from({ length: 20000 }, () => 'url=x').join('&')),
  'a 50,000-character punycode label': () => PG.analyzeChain('https://xn--' + rep(50000, 'a') + '.com/'),
  'a 5,000-character mixed-alphabet label': () => PG.analyzeChain('https://' + Array.from({ length: 2500 }, () => 'a\u0430').join('') + '.com/'),
  '10,000 subdomains': () => PG.analyzeChain('https://' + rep(10000, 'a.') + 'com/'),
  'three nested wrappers around 100 KB': () => { let u = 'https://paypa1.example/' + rep(100000, 'x'); for (let i = 0; i < 3; i++) u = 'https://l.facebook.com/l.php?u=' + encodeURIComponent(u); PG.analyzeChain(u); },
  'a 1 MB URL-shaped link text': () => PG.analyzeLink('https://example.com/', 'https://' + rep(1e6, 'a') + '.com/'),
  'a 1 MB dotted link text': () => PG.analyzeLink('https://example.com/', rep(1e6, 'a.')),
  'page signals with a 1 MB title and 5,000 forms': () => PG.analyzePageSignals({ pageUrl: 'https://x.example/', hasPassword: true, title: rep(1e6, 'sign in paypal '), headings: [rep(1e6, 'x')],
    forms: Array.from({ length: 5000 }, () => ({ actions: ['https://a.example/'] })), hiddenFrames: Array.from({ length: 5000 }, () => 'https://b.example/') })
};
let worst = ['', 0];
for (const [name, f] of Object.entries(hostile)) {
  const t = ms(f);
  if (t > worst[1]) worst = [name, t];
  assert.ok(t < 250, `${name} took ${t.toFixed(0)} ms (budget 250)`);
}
log(`hostile inputs: all ${Object.keys(hostile).length} under 250 ms; slowest was ${worst[0]} at ${worst[1].toFixed(1)} ms`);

// ---- 3. content script on pages with thousands of links ----
const run = N => {
  const r = spawnSync(process.execPath, [__filename, 'content', String(N)], { encoding: 'utf8', timeout: 120000 });
  assert.strictEqual(r.status, 0, 'content perf child failed:\n' + r.stdout + r.stderr);
  return JSON.parse(r.stdout.trim().split('\n').pop());
};
const small = run(1000), large = run(4000);
log(`content script (jsdom): 1,000 links ${small.initial.toFixed(0)} ms, 4,000 links ${large.initial.toFixed(0)} ms (${(large.initial / small.initial).toFixed(1)}x for 4x links); rescan after one new link: ${small.rescan.toFixed(0)} ms / ${large.rescan.toFixed(0)} ms`);
assert.ok(large.initial < 6000, `initial scan of 4,000 links took ${large.initial.toFixed(0)} ms (budget 6000)`);
assert.ok(large.rescan < 2000, `rescan with 4,000 links took ${large.rescan.toFixed(0)} ms (budget 2000)`);
assert.ok(large.initial / small.initial < 10, 'initial scan grows faster than linearly');

console.log('performance tests passed');
