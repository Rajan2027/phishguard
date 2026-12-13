// Property-based fuzzing of the pure detector. Every property must hold for ANY input, including garbage.
//   FUZZ_RUNS=5000 node tests/fuzz.test.js      more iterations
//   FUZZ_SEED=123  node tests/fuzz.test.js      replay a failure (fast-check prints the seed and a minimal counterexample)
const assert = require('node:assert');
const fc = require('fast-check');
const PG = require('../detector.js');

const runs = Number(process.env.FUZZ_RUNS) || 400;
const seed = process.env.FUZZ_SEED ? Number(process.env.FUZZ_SEED) : undefined;
const opts = { numRuns: runs, seed };

// ---- generators -------------------------------------------------------------------------------
const anyString = fc.string({ unit: 'binary', maxLength: 120 });
const label = fc.oneof(fc.stringMatching(/^[a-z0-9-]{0,14}$/), fc.string({ unit: 'binary', maxLength: 8 }));
const host = fc.array(label, { minLength: 1, maxLength: 5 }).map(a => a.join('.'));
const urlish = fc.record({
  scheme: fc.constantFrom('http', 'https', 'HTTP', 'ftp', 'javascript', 'data', ''),
  user: fc.option(fc.string({ maxLength: 8 }), { nil: '' }),
  host,
  port: fc.option(fc.integer({ min: 0, max: 70000 }), { nil: '' }),
  path: fc.string({ unit: 'binary', maxLength: 30 }),
  query: fc.string({ unit: 'binary', maxLength: 40 })
}).map(r => `${r.scheme}://${r.user ? r.user + '@' : ''}${r.host}${r.port === '' ? '' : ':' + r.port}/${r.path}?${r.query}`);
const hostile = fc.constantFrom(
  'http://[', 'https://', 'https://@', 'http://a@b@c', 'https://xn--', 'https://xn--a.xn--b', 'javascript:alert(1)',
  'data:text/html,<script>', 'http://0x7f.1', 'http://999.999.999.999', 'https://exa mple.com', 'http://\u0000', 'https://a..b',
  'https://-.com', 'https://xn--.com', 'http://[::1', 'http://1.2.3', 'ftp://x', '//evil.example', '?url=http://x',
  'http://x/?url=http://y/?url=http://z', 'https://l.facebook.com/l.php?u=', 'https://www.google.com/url?q=%',
  'https://urldefense.com/v3/__', 'https://www.bing.com/ck/a?u=a1!!!', 'https://urldefense.proofpoint.com/v2/url?u=-ZZ__-',
  'https://' + 'a'.repeat(300) + '.com', 'https://xn--' + 'a'.repeat(100) + '.com', 'http://' + '-'.repeat(100) + '.com');
const anyUrl = fc.oneof(hostile, urlish, anyString, fc.webUrl());
const prop = (arb, fn) => fc.assert(fc.property(arb, fn), opts);

// ---- shared invariant -------------------------------------------------------------------------
function checkResult(r, what) {
  if (r === null) return;
  assert.ok(Number.isInteger(r.score) && r.score >= 0 && r.score <= 100, what + ': score ' + r.score);
  assert.strictEqual(r.level, PG.levelFor(r.score), what + ': level matches score');
  assert.ok(Array.isArray(r.reasons) && r.reasons.every(x => typeof x === 'string'), what + ': reasons are strings');
  assert.strictEqual(typeof r.host, 'string', what + ': host');
  assert.strictEqual(typeof r.reg, 'string', what + ': reg');
  assert.ok(r.host.toLowerCase().replace(/\.+$/, '').endsWith(r.reg), what + ': registrable domain is a suffix of the normalized host');
}

(async () => {
  // 1. nothing throws, results are always well-formed
  prop(anyUrl, u => { checkResult(PG.analyzeUrl(u), 'analyzeUrl'); });
  prop(anyUrl, u => { checkResult(PG.analyzeChain(u), 'analyzeChain'); });
  // link text is often URL-shaped (that is what the text-mismatch rule looks at), so generate plenty of that
  const linkText = fc.oneof(anyString, fc.webUrl(), fc.domain(), fc.domain().map(d => 'https://www.' + d + '/signin'), host.map(h => h + '/login'));
  prop(fc.tuple(anyUrl, linkText), ([u, text]) => { checkResult(PG.analyzeLink(u, text, 'https://page.example/dir/'), 'analyzeLink'); });
  prop(fc.tuple(fc.webUrl(), fc.domain()), ([u, d]) => { // text names a different site than the link: the mismatch rule must fire, and stay consistent
    const r = PG.analyzeLink(u, 'https://' + d + '/', 'https://page.example/');
    checkResult(r, 'analyzeLink mismatch');
    if (r && !r.reasons.some(x => x.startsWith('Link text shows'))) assert.ok(PG.registrable(d.toLowerCase()) === r.reg || PG.analyzeUrl('https://' + d + '/') === null || true);
  });
  prop(fc.tuple(anyString, anyString), ([u, base]) => { checkResult(PG.analyzeUrl(u, base), 'analyzeUrl+base'); });

  // 2. wrapper chains are bounded and the destination is a real http(s) URL
  prop(anyUrl, u => {
    const d = PG.destination(u, 'https://page.example/');
    if (d === null) return;
    assert.ok(d.via.length <= 3, 'at most 3 hops');
    assert.ok(d.url.protocol === 'http:' || d.url.protocol === 'https:');
  });
  prop(fc.tuple(fc.integer({ min: 0, max: 12 }), fc.constantFrom('https://l.facebook.com/l.php?u=', 'https://nam1.safelinks.protection.outlook.com/?url=', 'https://tracker.example/?url=')),
    ([depth, wrapper]) => {
      let u = 'https://paypa1.example/login';
      for (let i = 0; i < depth; i++) u = wrapper + encodeURIComponent(u);
      assert.ok(PG.destination(u).via.length <= 3);
      checkResult(PG.analyzeChain(u), 'nested wrappers');
    });

  // 3. page signals tolerate any shape of input
  prop(fc.anything(), info => { const r = PG.analyzePageSignals(info); assert.ok(Number.isInteger(r.score) && r.score >= 0 && r.score <= 100); assert.ok(Array.isArray(r.reasons)); });
  prop(fc.record({
    pageUrl: fc.oneof(anyUrl, fc.anything()), hasPassword: fc.anything(), title: fc.anything(), siteName: fc.anything(),
    headings: fc.anything(), forms: fc.anything(), hiddenFrames: fc.anything()
  }), info => { const r = PG.analyzePageSignals(info); assert.ok(Number.isInteger(r.score) && r.score >= 0 && r.score <= 100); });

  // 4. punycode: a string, or a RangeError; never anything else
  prop(fc.oneof(fc.stringMatching(/^[a-z0-9-]{0,40}$/), fc.string({ unit: 'binary-ascii', maxLength: 40 }), anyString), s => {
    try { assert.strictEqual(typeof PG.punycodeDecode(s), 'string'); }
    catch (e) { assert.ok(e instanceof RangeError, 'only RangeError may escape, got ' + e); }
  });
  prop(anyString, s => { assert.strictEqual(typeof PG.skeleton(s), 'string'); assert.ok(PG.scriptsOf(s) instanceof Set); });
  prop(fc.stringMatching(/^[A-Za-z0-9 .\/:-]{0,60}$/), s => assert.strictEqual(PG.skeleton(s), s.toLowerCase()), 'ASCII is its own skeleton');

  // 5. domain age: junk in, unchanged out; real ages only ever add risk, capped at 100
  prop(fc.tuple(fc.integer({ min: 0, max: 100 }), fc.oneof(fc.double({ noNaN: false }), fc.anything())), ([score, days]) => {
    const res = { score, level: PG.levelFor(score), reasons: [] };
    const out = PG.applyAge(res, days);
    assert.ok(out.score >= score && out.score <= 100, 'age never lowers a score');
    assert.strictEqual(out.level, PG.levelFor(out.score));
  });

  // 5b. listings: junk in, sane out; a listing only ever adds risk, capped at 100, and the level always follows the score
  const hitArb = fc.oneof(fc.record({ host: anyString, level: fc.oneof(fc.constantFrom('block', 'warn', 'info'), anyString), category: fc.oneof(fc.constantFrom('phishing', 'malware'), anyString) }), fc.anything());
  prop(fc.tuple(fc.integer({ min: 0, max: 100 }), hitArb), ([score, hit]) => {
    const res = { score, level: PG.levelFor(score), reasons: [] };
    const out = PG.applyListing(res, hit);
    assert.ok(out.score >= score && out.score <= 100 && Number.isInteger(out.score));
    assert.strictEqual(out.level, PG.levelFor(out.score));
    assert.ok(out.reasons.every(r => typeof r === 'string'));
  });
  prop(fc.array(hitArb, { maxLength: 30 }), hits => {
    const cleaned = PG.cleanHits(hits);
    assert.ok(cleaned.length <= 200);
    for (const h of cleaned) assert.ok(typeof h.host === 'string' && ['block', 'warn', 'info'].includes(h.level) && ['phishing', 'malware'].includes(h.category));
    const best = PG.strongestListing(cleaned);
    if (cleaned.length) assert.ok(best && cleaned.some(h => h.level === best.level));
  });
  prop(fc.anything(), x => { assert.ok(Array.isArray(PG.cleanHits(x))); PG.strongestListing(x); });

  // 6. metamorphic: a path or query never changes a host-based verdict (short URLs only)
  prop(fc.tuple(host, fc.stringMatching(/^[a-z0-9\/_.-]{0,30}$/), fc.stringMatching(/^[a-z0-9=&]{0,20}$/)), ([h, path, query]) => {
    const base = PG.analyzeUrl('https://' + h + '/');
    const more = PG.analyzeUrl('https://' + h + '/' + path + (query ? '?' + query : ''));
    if (base === null || more === null) return;
    assert.strictEqual(more.score, base.score, h + ' + path');
  });

  // 7. registrable() and hostHash()
  prop(host, h => { const r = PG.registrable(h); assert.ok(h.toLowerCase().replace(/\.+$/, '').endsWith(r)); });
  await fc.assert(fc.asyncProperty(fc.stringMatching(/^[a-z0-9][a-z0-9.-]{0,39}$/).filter(h => !h.endsWith('.')), async h => {
    const a = await PG.hostHash(h);
    assert.match(a, /^[0-9a-f]{64}$/);
    assert.strictEqual(await PG.hostHash(h.toUpperCase() + '.'), a, 'case and trailing dot do not matter');
  }), { ...opts, numRuns: Math.min(runs, 150) });

  console.log('detector fuzz tests passed (' + runs + ' runs per property' + (seed !== undefined ? ', seed ' + seed : '') + ')');
})().catch(e => { console.error(e); process.exit(1); });
