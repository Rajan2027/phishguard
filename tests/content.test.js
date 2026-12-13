// Runs the real content.js against store/test-page.html in jsdom, with chrome.* stubbed.
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { setup, tick } = require('./helpers/dom');

const html = fs.readFileSync(path.join(__dirname, '..', 'store', 'test-page.html'), 'utf8');

// what the blocklist says about hosts the page links to: host -> [trust level, category]
const HITS = {
  'clean-looking.example': ['block', 'phishing'], 'unverified-host.example': ['warn', 'phishing'], 'unverified-http.example': ['warn', 'phishing'],
  'lowconf-host.example': ['info', 'phishing'], 'malware-host.example': ['block', 'malware'],
  'l.facebook.com': ['block', 'phishing'] // stub only: the wrapper host is listed, the destination (bbc.co.uk) is clean
};

const state = setup({
  url: 'https://test.example/',
  html,
  respond: msg => {
    if (msg.type === 'lookup') return { hits: msg.hosts.filter(h => HITS[h]).map(h => ({ host: h, level: HITS[h][0], category: HITS[h][1] })) };
    if (msg.type === 'age') return { ages: Object.fromEntries(msg.domains.filter(d => d === 'brand-new.example').map(d => [d, 2])) };
    if (msg.type === 'isBypassed') return { bypassed: false };
  }
});

(async () => {
  require('../content.js');
  await tick(60);
  const { document } = state.window;

  // 1. Each test-page link gets exactly the outline its label promises.
  for (const a of document.querySelectorAll('a[data-expect]')) {
    const want = a.dataset.expect;
    assert.strictEqual(a.classList.contains('pg-high'), want === 'high', a.href + ' high?');
    assert.strictEqual(a.classList.contains('pg-medium'), want === 'medium', a.href + ' medium?');
  }

  // 2. The report to the background lists the 12 flagged links, worst first.
  const rep = state.lastReport();
  assert.strictEqual(rep.links.length, 12);
  assert.ok(rep.links[0].score >= rep.links[5].score);
  assert.ok(!rep.links.some(l => /google\.com\/$|github\.com\/$/.test(l.href)), 'controls are not reported');
  assert.strictEqual(rep.hasPassword, false);

  // 3. The page's link hostnames and domains were sent for lookup, nothing else.
  const lookups = state.messages.filter(m => m.type === 'lookup').flatMap(m => m.hosts);
  assert.ok(lookups.includes('paypa1.example') && lookups.includes('www.google.com'));
  assert.ok(lookups.includes('nam12.safelinks.protection.outlook.com'), 'the wrapper host is checked too');
  assert.ok(rep.links.some(l => l.href === 'https://paypa1.example/login' && l.reasons[0].startsWith('Link passes through ')),
    'wrapped links are reported by destination, with the wrapper explained');
  const ageMsgs = state.messages.filter(m => m.type === 'age');
  assert.ok(ageMsgs.some(m => m.domains.includes('paypa1.example')));
  const own = ageMsgs.filter(m => m.domains.includes('test.example'));
  assert.ok(own.length > 0 && own.every(m => m.domains.length === 1), 'the page’s own domain is asked about on its own, never in the link batch');

  // 4. Clicking a high-risk link is stopped and a dialog explains why.
  const link = document.querySelector('a[href="https://paypa1.example/login"]');
  const seen = [];
  document.addEventListener('click', e => seen.push(e.defaultPrevented), true); // registered after the guard
  const click = () => { const ev = new state.window.MouseEvent('click', { bubbles: true, cancelable: true }); link.dispatchEvent(ev); return ev; };

  assert.ok(click().defaultPrevented, 'navigation stopped');
  await tick(5);
  assert.ok(state.dialogOpen());
  assert.strictEqual(state.shadow.querySelector('h1').textContent, 'This link looks risky');
  assert.ok([...state.shadow.querySelectorAll('li')].some(li => li.textContent === 'Looks like paypal.com but is a different domain'));

  state.shadow.querySelector('.safe').click(); // "Don’t open it"
  await tick(5);
  assert.ok(!state.dialogOpen());
  assert.ok(click().defaultPrevented, 'still guarded after declining');
  await tick(5);

  state.shadow.querySelector('.risk').click(); // "Open anyway"
  await tick(5);
  assert.strictEqual(seen[seen.length - 1], false, 'the re-fired click is allowed through');
  assert.ok(!click().defaultPrevented, 'an approved link is no longer intercepted');

  // 4b. A wrapped link is stopped too, and the dialog names the destination, not the wrapper.
  const wrappedLink = document.querySelector('a[href^="https://nam12.safelinks"][data-expect="high"]');
  wrappedLink.dispatchEvent(new state.window.MouseEvent('click', { bubbles: true, cancelable: true }));
  await tick(5);
  assert.ok(state.dialogOpen());
  assert.strictEqual(state.shadow.querySelector('.host').textContent, 'paypa1.example');
  assert.ok([...state.shadow.querySelectorAll('li')].some(li => li.textContent.startsWith('Link passes through nam12.safelinks.protection.outlook.com')));
  state.shadow.querySelector('.safe').click();
  await tick(5);

  // 5. Medium-risk links are outlined but never intercepted.
  const medium = document.querySelector('a[data-expect="medium"]');
  const mev = new state.window.MouseEvent('click', { bubbles: true, cancelable: true });
  medium.dispatchEvent(mev);
  assert.ok(!mev.defaultPrevented && !state.dialogOpen());

  // 6. Links added later are scanned, including blocklist and domain-age results.
  document.body.insertAdjacentHTML('beforeend',
    '<a href="https://clean-looking.example/x">listed</a><a href="https://brand-new.example/">young</a>' +
    '<a href="https://unverified-host.example/">warn</a><a href="http://unverified-http.example/">warn-http</a>' +
    '<a href="https://lowconf-host.example/">info</a><a href="https://malware-host.example/">malware</a>' +
    '<a href="https://l.facebook.com/l.php?u=https%3A%2F%2Fwww.bbc.co.uk%2Fnews" id="wrapped-bad">wrapped</a>');
  await tick(800);
  const links = state.lastReport().links;
  const listed = links.find(l => l.href === 'https://clean-looking.example/x');
  assert.ok(listed && listed.level === 'high' && listed.reasons.includes('Listed in a phishing feed'));
  const young = links.find(l => l.href === 'https://brand-new.example/');
  assert.ok(young && young.level === 'medium' && young.reasons.includes('Domain was registered 2 days ago'));

  // 7. Trust levels decide what a listing does: verified stops the click, unverified only outlines, low-confidence is quiet.
  const byHref = h => state.lastReport().links.find(l => l.href === h);
  const warn = byHref('https://unverified-host.example/');
  assert.ok(warn && warn.level === 'medium' && warn.score === 45 && warn.reasons[0] === 'Reported by an unverified phishing feed', 'unverified: outlined');
  assert.strictEqual(byHref('https://lowconf-host.example/'), undefined, 'low-confidence alone is not worth flagging');
  assert.ok(![...document.querySelectorAll('a')].find(a => a.href === 'https://lowconf-host.example/').classList.contains('pg-medium'));
  const warnHttp = byHref('http://unverified-http.example/');
  assert.ok(warnHttp && warnHttp.level === 'high' && warnHttp.reasons[0] === 'Reported by an unverified phishing feed' && warnHttp.reasons.includes('Connection is not encrypted (HTTP)'), 'unverified plus other evidence reaches high');
  const mal = byHref('https://malware-host.example/');
  assert.ok(mal && mal.level === 'high' && mal.reasons[0] === 'Listed in a malware feed', 'verified malware listing');

  const wrapped = byHref('https://www.bbc.co.uk/news');
  assert.ok(wrapped && wrapped.level === 'high' && wrapped.reasons[0] === 'Listed in a phishing feed', 'a listed wrapper host condemns the link even when the destination is clean');
  const clickOn = a => { const ev = new state.window.MouseEvent('click', { bubbles: true, cancelable: true }); a.dispatchEvent(ev); return ev; };
  const anchor = h => [...document.querySelectorAll('a')].find(a => a.href === h);
  assert.ok(!clickOn(anchor('https://unverified-host.example/')).defaultPrevented && !state.dialogOpen(), 'an unverified listing never intercepts a click on its own');
  assert.ok(clickOn(anchor('https://malware-host.example/')).defaultPrevented, 'a verified listing does');
  await tick(5);
  assert.ok(state.dialogOpen());
  assert.ok([...state.shadow.querySelectorAll('li')].some(li => li.textContent === 'Listed in a malware feed'));
  state.shadow.querySelector('.safe').click();
  await tick(5);

  console.log('content script integration tests passed');
  process.exit(0); // the content script's MutationObserver keeps the loop alive otherwise
})().catch(e => { console.error(e); process.exit(1); });
