const assert = require('node:assert');
const { cleanHits, strongestListing, applyListing, analyzeIdn, punycodeDecode, skeleton, scriptsOf, analyzePageSignals, analyzeUrl, analyzeLink, analyzeChain, destination, applyAge, isSharedHosting, registrable } = require('../detector.js');

const level = u => analyzeUrl(u).level;

// Should be low risk
assert.strictEqual(level('https://www.google.com/search?q=hi'), 'low');
assert.strictEqual(level('https://accounts.google.com/signin'), 'low');
assert.strictEqual(level('https://github.com/anthropics'), 'low');
assert.strictEqual(level('https://www.bbc.co.uk/news'), 'low');

// Should be flagged
assert.strictEqual(level('https://paypa1.com/login'), 'high');
assert.strictEqual(level('https://rnicrosoft.com'), 'high');
assert.strictEqual(level('https://paypal.com.secure-verify.top/login'), 'high');
assert.strictEqual(level('http://203.0.113.20/bank/login'), 'high'); // public IP (private ranges are deliberately exempt, see below)
assert.strictEqual(level('https://google.com@evil.example/'), 'high');
assert.notStrictEqual(level('https://paypal-secure-login.com'), 'low');
assert.notStrictEqual(level('https://xn--pypal-4ve.com'), 'low');

// Link text mismatch
const m = analyzeLink('https://evil.example/x', 'https://www.paypal.com/signin', 'https://mail.example');
assert.ok(m.reasons.some(r => r.includes('Link text shows')));
assert.ok(m.score >= 50);

// Non-web schemes are ignored
assert.strictEqual(analyzeUrl('mailto:a@b.com'), null);
assert.strictEqual(analyzeUrl('javascript:alert(1)'), null);

// Domain age
const fresh = applyAge({ score: 0, level: 'low', reasons: [] }, 3.4);
assert.strictEqual(fresh.score, 40);
assert.strictEqual(fresh.level, 'medium');
assert.deepStrictEqual(fresh.reasons, ['Domain was registered 3 days ago']);
assert.strictEqual(applyAge({ score: 0, level: 'low', reasons: [] }, 20).score, 25);
assert.strictEqual(applyAge({ score: 0, level: 'low', reasons: [] }, 60).score, 10);
assert.strictEqual(applyAge({ score: 0, level: 'low', reasons: [] }, 400).score, 0);
assert.strictEqual(applyAge({ score: 0, level: 'low', reasons: [] }, null).score, 0);
assert.strictEqual(applyAge({ score: 30, level: 'medium', reasons: [] }, 2).level, 'high');
assert.ok(applyAge({ score: 0, level: 'low', reasons: [] }, 0.2).reasons[0].includes('today'));
assert.strictEqual(applyAge({ score: 90, level: 'high', reasons: [] }, 1).score, 100);

// Regression: legitimate sites the harness showed being flagged (see eval/evaluate.js). All must stay below "medium".
for (const u of ['https://www.amazon.co.uk/dp/B08N5WRWNW', 'https://www.google.de/search?q=wetter', 'https://www.amazon.in/', 'https://paypal.me/someone',
                 'https://www.ample.com/', 'https://www.apply.com/', 'https://www.offices.com/locations',
                 'https://login.microsoftonline.com/common/oauth2/authorize', 'https://my-account.shopify.com/settings',
                 'https://www.sbi.co.in/web/personal-banking', 'https://signin.aws.amazon.com/signin']) {
  assert.strictEqual(analyzeUrl(u).level, 'low', u + ' => ' + analyzeUrl(u).score + ' ' + analyzeUrl(u).reasons.join('; '));
}
// Regression: imitation hidden inside a hyphenated name, or via doubled letters, must be caught as "high"
for (const u of ['https://paypa1-secure.example/login', 'https://gooogle-docs.example/view', 'https://goggle.com/signin',
                 'https://faceb00k-login.example/', 'https://microsofft-support.xyz/verify']) {
  assert.strictEqual(analyzeUrl(u).level, 'high', u);
}
// Brand words glued on or used as a separate word are "medium": outlined, never click-blocking
for (const u of ['https://appleid-locked.example/unlock', 'https://amazon-prime-renewal.example/billing',
                 'https://paypalsecure.example/', 'https://securepaypal.example/']) {
  assert.strictEqual(analyzeUrl(u).level, 'medium', u);
}

// Local and private-network addresses are never phishing from the visitor's point of view
for (const u of ['http://localhost:3000/', 'http://127.0.0.1:8080/admin', 'http://192.168.1.1/login', 'http://10.0.0.5:8080/',
                 'http://172.20.0.2/', 'http://169.254.1.1/', 'http://[::1]:3000/', 'http://printer.local/', 'https://app.localhost/']) {
  assert.strictEqual(analyzeUrl(u).level, 'low', u);
}
// ...but a public IP, a nearby-looking public range, and the user@ trick on a local host still count
assert.strictEqual(analyzeUrl('http://192.0.2.10/account/verify').level, 'high');
assert.strictEqual(analyzeUrl('http://172.32.0.1/login').level, 'high', '172.32.x is public');
assert.strictEqual(analyzeUrl('http://11.0.0.1/login').level, 'high', '11.x is public');
assert.notStrictEqual(analyzeUrl('http://google.com@192.168.1.1/').level, 'low', 'userinfo trick is still flagged');

// ---- Redirect unwrapping ----
const enc = encodeURIComponent;
const PH = 'https://paypa1.example/login';
const chain = u => analyzeChain(u);
const wrapped = {
  safelinks: 'https://nam12.safelinks.protection.outlook.com/?url=' + enc(PH) + '&data=05%7C01',
  google: 'https://www.google.com/url?sa=t&q=' + enc(PH),
  googleUrlParam: 'https://www.google.co.uk/url?url=' + enc(PH),
  facebook: 'https://l.facebook.com/l.php?u=' + enc(PH),
  instagram: 'https://l.instagram.com/?u=' + enc(PH),
  youtube: 'https://www.youtube.com/redirect?q=' + enc(PH),
  linkedin: 'https://www.linkedin.com/safety/go?url=' + enc(PH),
  slack: 'https://slack-redir.net/link?url=' + enc(PH),
  proofpointV2: 'https://urldefense.proofpoint.com/v2/url?u=https-3A__paypa1.example_login&d=x&c=y',
  proofpointV3: 'https://urldefense.com/v3/__https://paypa1.example/login__;!!AbC$',
  bing: 'https://www.bing.com/ck/a?!&&p=abc&u=a1' + Buffer.from(PH).toString('base64url') + '&ntb=1'
};
for (const [name, u] of Object.entries(wrapped)) {
  const r = chain(u);
  assert.strictEqual(r.host, 'paypa1.example', name + ': judged by destination host');
  assert.strictEqual(r.level, 'high', name);
  assert.ok(r.via.length === 1 && r.reasons[0].startsWith('Link passes through '), name + ': explains the wrapper');
  assert.strictEqual(r.url, PH, name + ': reports the destination');
}
// a benign destination behind a wrapper is benign
const safe = chain('https://nam12.safelinks.protection.outlook.com/?url=' + enc('https://www.bbc.co.uk/news'));
assert.strictEqual(safe.level, 'low');
assert.strictEqual(safe.host, 'www.bbc.co.uk');
// wrappers nest, and the depth is bounded
const double = chain('https://l.facebook.com/l.php?u=' + enc(wrapped.safelinks));
assert.deepStrictEqual([double.host, double.via.length], ['paypa1.example', 2]);
// open-redirect style parameters: only matter when the destination is suspicious
const open = chain('https://tracker.example.net/click?url=' + enc(PH));
assert.strictEqual(open.level, 'high');
assert.strictEqual(open.score, 70, 'destination 60 + 10 for the open redirect');
assert.strictEqual(chain('https://accounts.example.com/oauth?redirect_uri=' + enc('https://www.google.com/')).host, 'accounts.example.com', 'harmless redirect_uri is left alone');
assert.strictEqual(chain('https://www.google.com/search?q=' + enc(PH)).host, 'www.google.com', 'a search query is not a redirect');
assert.strictEqual(chain('https://www.example.org/login?next=' + enc('https://www.example.org/home')).host, 'www.example.org', 'same-site next= ignored');
assert.strictEqual(chain('https://x.example/?url=javascript:alert(1)').host, 'x.example', 'non-http targets ignored');
assert.strictEqual(chain('https://nam12.safelinks.protection.outlook.com/?foo=1').host, 'nam12.safelinks.protection.outlook.com', 'no url param: unchanged');
// destination() gives the real target for hostname lookups
assert.strictEqual(destination(wrapped.facebook).url.hostname, 'paypa1.example');
assert.deepStrictEqual(destination(wrapped.facebook).via, ['l.facebook.com']);
assert.strictEqual(destination('mailto:a@b.example'), null);
// Safe Links around the REAL brand no longer trips the link-text check (it used to compare against outlook.com)
const ok = analyzeLink('https://nam12.safelinks.protection.outlook.com/?url=' + enc('https://www.paypal.com/signin'), 'https://www.paypal.com/signin');
assert.strictEqual(ok.level, 'low');
assert.ok(!ok.reasons.some(r => r.includes('Link text shows')));
// ...while a wrapper hiding a different site behind brand-looking text still is
const lie = analyzeLink('https://nam12.safelinks.protection.outlook.com/?url=' + enc('https://evil.example/x'), 'https://www.paypal.com/signin');
assert.ok(lie.reasons.some(r => r.includes('Link text shows')) && lie.score >= 50);

// ---- Page-content signals ----
const pg = (over = {}) => ({ pageUrl: 'https://members.example/login', hasPassword: true, title: 'Welcome', siteName: '', headings: [],
  forms: [{ actions: ['https://members.example/login'] }], hiddenFrames: [], ...over });
const sig = o => analyzePageSignals(pg(o));
assert.deepStrictEqual(sig({}), { score: 0, reasons: [] }, 'an ordinary same-site login form is clean');
assert.strictEqual(sig({ hasPassword: false, forms: [{ actions: ['https://evil.example/'] }], title: 'PayPal login' }).score, 0, 'nothing is judged without a password field');
const cross = sig({ forms: [{ actions: ['https://collector.other-site.example/post'] }] });
assert.deepStrictEqual([cross.score, cross.reasons[0]], [30, 'Password form submits to a different site (other-site.example)']);
assert.strictEqual(sig({ forms: [{ actions: ['https://login.microsoftonline.com/x'] }] }).score, 0, 'a known identity provider is fine');
assert.strictEqual(sig({ forms: [{ actions: ['https://acme.okta.com/login'] }] }).score, 0);
assert.strictEqual(sig({ forms: [{ actions: ['http://203.0.113.5/p'] }] }).score, 30, 'form posting to a bare IP is flagged');
assert.strictEqual(sig({ forms: [{ actions: ['mailto:thief@evil.example'] }] }).score, 40);
assert.strictEqual(sig({ forms: [{ actions: ['http://members.example/login'] }] }).reasons[0], 'Password form submits over an unencrypted connection');
assert.strictEqual(sig({ pageUrl: 'http://members.example/login', forms: [{ actions: ['http://members.example/login'] }] }).score, 20, 'plain-http page: password on an unencrypted page');
assert.strictEqual(sig({ forms: [{ actions: ['https://members.example/a', 'https://x.other-site.example/b'] }] }).score, 30, 'worst target counts once');
// brand claims
const claim = sig({ pageUrl: 'https://account-check.example/', title: 'PayPal - Log in', forms: [{ actions: ['https://account-check.example/'] }] });
assert.deepStrictEqual([claim.score, claim.reasons[0]], [50, 'Page presents itself as a PayPal sign-in but is on account-check.example']);
assert.strictEqual(sig({ title: 'Sign in', headings: ['Welcome back to Microsoft 365'] }).score, 50, 'login word anywhere, brand in the first heading');
assert.strictEqual(sig({ pageUrl: 'https://www.paypal.com/signin', title: 'PayPal - Log in', forms: [{ actions: ['https://www.paypal.com/signin'] }] }).score, 0, 'the real brand is fine');
assert.strictEqual(sig({ pageUrl: 'https://login.live.com/', title: 'Sign in to Microsoft', forms: [{ actions: ['https://login.live.com/post'] }] }).score, 0, 'brand-owned domain is fine');
assert.strictEqual(sig({ title: 'Office Supplies - Log in' }).score, 0, 'common words are not brand claims');
assert.strictEqual(sig({ title: 'Chase Hill Farm members login' }).score, 0);
assert.strictEqual(sig({ title: 'How to reset your PayPal password' }).score, 50, 'login word + brand + password field is enough (known trade-off)');
assert.strictEqual(sig({ title: 'Google Analytics tips' }).score, 0, 'brand without a login word');
// hidden frames
assert.strictEqual(sig({ hiddenFrames: ['https://collector.other-site.example/f'] }).score, 10);
assert.strictEqual(sig({ hiddenFrames: ['https://www.googletagmanager.com/ns.html'] }).score, 0, 'tag managers are ordinary');
assert.strictEqual(sig({ hiddenFrames: ['https://members.example/f'] }).score, 0, 'same-site frames are ordinary');
// local and intranet pages are exempt; score is capped
assert.strictEqual(analyzePageSignals(pg({ pageUrl: 'http://localhost:3000/login', forms: [{ actions: ['https://evil.example/'] }], title: 'PayPal login' })).score, 0);
assert.strictEqual(analyzePageSignals(pg({ pageUrl: 'http://192.168.1.1/login' , forms: [{ actions: ['mailto:a@b.example'] }] })).score, 0);
assert.strictEqual(sig({ pageUrl: 'http://account-check.example/', title: 'PayPal - Log in', forms: [{ actions: ['mailto:a@b.example'] }], hiddenFrames: ['https://x.other.example/'] }).score, 100, 'capped at 100');
assert.deepStrictEqual(analyzePageSignals(null), { score: 0, reasons: [] });

// ---- International domain names ----
const nodeUrl = require('node:url');
// 1. The punycode decoder agrees with Node's own, across many scripts, and round-trips
for (const word of ['münchen', 'bücher', 'пример', 'яндекс', '日本語', '例え', 'παράδειγμα', 'مثال', 'p\u0430ypal', 'i❤', 'ひらがな', '한국어', 'αβγ', 'ÿ', 'ǆungla', 'añejo', 'ñandú', 'ελληνικά', 'ไทย', 'עברית']) {
  const ascii = nodeUrl.domainToASCII(word + '.example').split('.')[0];
  assert.ok(ascii.startsWith('xn--'), word + ' should encode');
  assert.strictEqual(punycodeDecode(ascii.slice(4)), nodeUrl.domainToUnicode(ascii + '.example').split('.')[0], 'agrees with node for ' + word);
  assert.strictEqual(punycodeDecode(ascii.slice(4)), word.normalize('NFKC').toLowerCase(), 'round-trips ' + word); // IDNA maps compatibility characters (ǆ -> dž)
}
assert.throws(() => punycodeDecode('!!'), RangeError);
assert.throws(() => punycodeDecode('zzzzzzzzzzzzzzzzzzzzzzzz'), RangeError, 'overflow is rejected');
assert.strictEqual(punycodeDecode(''), '');
assert.deepStrictEqual(analyzeIdn('xn--!!.example', 'xn--!!.example').findings, [[30, 'Contains invalid punycode']]);
const bad = analyzeUrl('https://xn--a.example/');
assert.ok(bad === null || bad.reasons.some(r => /invalid punycode/.test(r)), 'a malformed xn-- name is rejected or flagged');

// 2. Skeletons and scripts
assert.strictEqual(skeleton('\u0440\u0430\u0443\u0440\u0430l'), 'paypal', 'Cyrillic look-alikes fold to Latin');
assert.strictEqual(skeleton('payp\u00e1l'), 'paypal', 'accents are stripped');
assert.strictEqual(skeleton('\u0430\u0440\u0440\u04cf\u0435'), 'apple');
assert.strictEqual(skeleton('m\u00fcnchen'), 'munchen');
assert.strictEqual(skeleton('\u044f\u043d\u0434\u0435\u043a\u0441'), '\u044f\u043d\u0434e\u043ac', 'only letters with a Latin twin are folded; the rest stay, so a real Russian word can never spell a brand');
assert.deepStrictEqual([...scriptsOf('p\u0430ypal')].sort(), ['Cyrillic', 'Latin']);
assert.deepStrictEqual([...scriptsOf('\u6771\u4eactokyo-2')].sort(), ['Han', 'Latin'], 'digits and hyphens belong to no script');

// 3. Spoofs are caught, with the right explanation
const U = s => analyzeUrl('https://' + s + '/');
const spoofs = {
  'p\u0430ypal.com': ['high', 'Mixes alphabets', 'imitate paypal.com'],                 // one Cyrillic letter
  '\u0430\u0440\u0440\u04cf\u0435.com': ['high', null, 'imitate apple.com'],              // entirely Cyrillic "apple"
  'payp\u00e1l.com': ['high', null, 'imitate paypal.com'],                                // accent only
  'g\u043e\u043egle.com': ['high', 'Mixes alphabets', 'imitate google.com'],              // two Cyrillic o
  '\u0261oogle.com': ['high', null, 'imitate google.com'],                                // Latin script-g
  'micr\u03bfsoft.com': ['high', 'Mixes alphabets', 'imitate microsoft.com'],             // Greek omicron
  'face\u0431ook.com': ['high', 'Mixes alphabets', null]                                 // б has no twin, but the folded name is one edit from facebook: caught by the fuzzy match too
};
for (const [host, [level, mixed, imitate]] of Object.entries(spoofs)) {
  const r = U(host);
  assert.strictEqual(r.level, level, host + ' => ' + r.score + ' ' + r.reasons.join('; '));
  assert.strictEqual(r.reasons.some(x => x.startsWith('Mixes alphabets')), !!mixed, host + ' mixed?');
  assert.strictEqual(r.reasons.some(x => x.includes(imitate || '\u0000')), !!imitate, host + ' imitation?');
  assert.ok(r.host.startsWith('xn--'), 'the reported host is the safe, encoded form');
}
assert.ok(U('face\u0431ook.com').reasons.some(r => r.startsWith('Looks like facebook.com')));
// a lookalike hidden in a subdomain, and inside a hyphenated name
assert.strictEqual(U('\u0430pple.com.evil.example').level, 'high');
assert.ok(U('\u0430pple.com.evil.example').reasons.some(r => r.includes('imitate apple.com')));
assert.strictEqual(U('p\u0430ypal-secure.example').level, 'high');
// mixed alphabets with no brand: outlined, not click-stopping; whole-script look-alikes alone: a small nudge
assert.strictEqual(U('exam\u0440le.com').level, 'medium');
assert.strictEqual(U('exam\u0440le.com').score, 50);
const scope = U('\u0455\u0441\u043e\u0440\u0435.com');
assert.deepStrictEqual([scope.score, scope.reasons], [20, ['Name is made entirely of look-alike letters from another alphabet']]);
assert.strictEqual(U('\u03b1\u0431.example').level, 'medium', 'Greek and Cyrillic inside one label');
assert.strictEqual(U('\u03b1\u03b2.\u0430\u0431.example').score, 0, 'different alphabets in different labels is not mixing: each label is judged on its own');

// 4. Honest international names are untouched
for (const host of ['m\u00fcnchen.example', 'b\u00fccher.example', 'caf\u00e9.example', 'www.m\u00fcller-gmbh.example', 'se\u00f1or.example',
    '\u044f\u043d\u0434\u0435\u043a\u0441.\u0440\u0444', '\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444', '\u03c0\u03b1\u03c1\u03ac\u03b4\u03b5\u03b9\u03b3\u03bc\u03b1.gr',
    '\u65e5\u672c\u8a9e.jp', '\u4f8b\u3048.jp', '\u0645\u062b\u0627\u0644.example', '\u05e2\u05d1\u05e8\u05d9\u05ea.example', '\ud55c\uad6d\uc5b4.kr',
    'NTT\u30c9\u30b3\u30e2.jp', '\u6771\u4eactokyo.example', 'tokyo\u6771\u4eac.example']) {
  const r = U(host);
  assert.strictEqual(r.score, 0, host + ' should be clean, got ' + r.score + ': ' + r.reasons.join('; '));
}
// the "xn--" prefix is not several hyphens; real hyphens still are
assert.ok(!U('m\u00fcnchen.example').reasons.some(r => r.includes('hyphens')));
assert.ok(U('a-b-c.example').reasons.some(r => r.includes('hyphens')));
// ASCII names never touch the IDN code
assert.strictEqual(analyzeUrl('https://www.google.com/').score, 0);

// ---- Bounded work on hostile input (behaviour, so it holds regardless of timing) ----
// A hostname over 253 characters cannot resolve, so it is not analysed at all: no verdict, no work.
const longHost = analyzeUrl('https://login.' + 'a'.repeat(260) + '.example/');
assert.deepStrictEqual([longHost.score, longHost.level, longHost.reasons], [0, 'low', []], 'over-long hostnames are skipped');
assert.ok(analyzeUrl('https://login.' + 'a'.repeat(100) + '.example/').score > 0, 'the same shape under the limit is still analysed');
// Link text that is far too long to be a displayed address is not compared with the destination.
const longText = 'https://www.paypal.com/' + 'x'.repeat(420);
assert.ok(!analyzeLink('https://evil.example/', longText).reasons.some(r => r.startsWith('Link text shows')), 'long text is not examined');
assert.ok(analyzeLink('https://evil.example/', 'https://www.paypal.com/' + 'x'.repeat(100)).reasons.some(r => r.startsWith('Link text shows')), 'plausible text still is');
// Page signals only consider a bounded amount of what a page supplies.
assert.strictEqual(analyzePageSignals({ pageUrl: 'https://x.example/', hasPassword: true,
  forms: [...Array(25).fill({ actions: ['https://x.example/'] }), { actions: ['mailto:late@evil.example'] }] }).score, 0, 'only the first 20 forms are read');

// ---- Blocklist listings by trust level ----
const fresh0 = () => ({ score: 0, level: 'low', reasons: [] });
let lr = applyListing(fresh0(), { level: 'block', category: 'phishing' });
assert.deepStrictEqual([lr.score, lr.level, lr.reasons], [100, 'high', ['Listed in a phishing feed']], 'block keeps its full effect and its original wording');
lr = applyListing(fresh0(), { level: 'block', category: 'malware' });
assert.deepStrictEqual([lr.score, lr.reasons], [100, ['Listed in a malware feed']]);
lr = applyListing(fresh0(), { level: 'warn', category: 'phishing' });
assert.deepStrictEqual([lr.score, lr.level, lr.reasons], [45, 'medium', ['Reported by an unverified phishing feed']], 'warn alone: outlined, not blocked');
lr = applyListing({ score: 15, level: 'low', reasons: ['Connection is not encrypted (HTTP)'] }, { level: 'warn', category: 'phishing' });
assert.deepStrictEqual([lr.score, lr.level], [60, 'high'], 'warn plus 15 points of other evidence reaches the warning level');
assert.strictEqual(applyListing({ score: 10, level: 'low', reasons: [] }, { level: 'warn' }).level, 'medium', 'but 10 points (a hyphenated name, a login keyword) do not');
assert.deepStrictEqual(lr.reasons, ['Reported by an unverified phishing feed', 'Connection is not encrypted (HTTP)'], 'listing reason first');
lr = applyListing(fresh0(), { level: 'info', category: 'malware' });
assert.deepStrictEqual([lr.score, lr.level, lr.reasons], [20, 'low', ['Mentioned in a low-confidence malware feed']], 'info is only a nudge');
assert.strictEqual(applyListing({ score: 95, level: 'high', reasons: [] }, { level: 'warn' }).score, 100, 'capped at 100');
assert.strictEqual(applyListing(fresh0(), { level: 'warn', category: 'bogus' }).reasons[0], 'Reported by an unverified phishing feed', 'unknown category reads as phishing');
for (const bad of [null, undefined, {}, { level: 'maybe' }, { level: '__proto__' }, { level: 'constructor' }, { level: 3 }, 'block']) {
  assert.deepStrictEqual(applyListing(fresh0(), bad), fresh0(), 'ignored: ' + JSON.stringify(bad));
}
assert.deepStrictEqual(strongestListing([{ level: 'info' }, { level: 'block', category: 'malware' }, { level: 'warn' }]), { level: 'block', category: 'malware' });
assert.strictEqual(strongestListing([{ level: 'warn', host: 'a' }, { level: 'warn', host: 'b' }]).host, 'a', 'first wins a tie');
assert.strictEqual(strongestListing([]), null);
assert.strictEqual(strongestListing(null), null);
assert.strictEqual(strongestListing([{ level: 'bogus' }, null]), null);
assert.deepStrictEqual(cleanHits([{ host: 'a.example', level: 'warn', category: 'malware' }, { host: 'b.example', level: 'block', category: 'weird' }, { host: '', level: 'block' }, { host: 'c.example', level: 'maybe' },
  { host: 5, level: 'block' }, null, 'x', { host: 'x'.repeat(300), level: 'block' }, { host: 'd.example', level: 'constructor' }]),
  [{ host: 'a.example', level: 'warn', category: 'malware' }, { host: 'b.example', level: 'block', category: 'phishing' }]);
assert.deepStrictEqual([cleanHits(undefined), cleanHits('nope'), cleanHits({ hits: [] })], [[], [], []]);
assert.strictEqual(cleanHits(Array.from({ length: 1000 }, (_, i) => ({ host: 'h' + i + '.example', level: 'info' }))).length, 200, 'bounded');

// Shared hosting can never be trusted as a whole
assert.ok(isSharedHosting(registrable('evil-tenant.weebly.com')));
assert.ok(isSharedHosting(registrable('someone.github.io')));
assert.ok(isSharedHosting(registrable('x.s3.amazonaws.com')));
assert.ok(!isSharedHosting(registrable('www.example.com')));
assert.strictEqual(registrable('login.example.com.mx'), 'example.com.mx', 'uses the full Public Suffix List');
assert.strictEqual(registrable('tenant.github.io'), 'tenant.github.io', 'shared-hosting tenant remains its own registrable domain');

console.log('all detector tests passed');

// Hash-prefix lookups: client and server must agree byte for byte.
(async () => {
  const { hostHash, PREFIX_LEN } = require('../detector.js');
  const crypto = require('node:crypto');
  const expect = h => crypto.createHash('sha256').update(h).digest('hex');
  assert.strictEqual(await hostHash('bad-bank-login.example'), expect('bad-bank-login.example'));
  assert.strictEqual(await hostHash('Bad-Bank-Login.EXAMPLE.'), expect('bad-bank-login.example'), 'lowercased, trailing dot stripped');
  assert.strictEqual(PREFIX_LEN, 8, 'a 32-bit prefix, matching the server');
  console.log('hash tests passed');
})().catch(e => { console.error(e); process.exit(1); });
