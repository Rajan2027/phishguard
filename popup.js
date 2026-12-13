(async () => {
  const $ = id => document.getElementById(id);
  const el = (tag, text, cls) => {
    const n = document.createElement(tag);
    if (text != null) n.textContent = text; // textContent only: page data is untrusted
    if (cls) n.className = cls;
    return n;
  };

  for (const [id, key] of [['lookups', 'lookupsEnabled'], ['age', 'ageEnabled']]) {
    const stored = await chrome.storage.local.get(key);
    $(id).checked = !!stored[key];
    $(id).addEventListener('change', e => chrome.storage.local.set({ [key]: e.target.checked }));
  }

  const blockBox = $('block');
  blockBox.checked = await chrome.permissions.contains({ permissions: ['webNavigation'] });
  blockBox.addEventListener('change', async e => {
    if (e.target.checked) {
      blockBox.checked = await chrome.permissions.request({ permissions: ['webNavigation'] });
    } else {
      await chrome.permissions.remove({ permissions: ['webNavigation'] });
    }
  });

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const page = tab && tab.url ? PhishGuard.analyzeUrl(tab.url) : null;

  if (!page) {
    $('title').textContent = 'This page can’t be checked';
    $('host').textContent = 'PhishGuard only checks http and https pages.';
    return;
  }

  const { allowlist = [] } = await chrome.storage.local.get('allowlist');
  const trusted = allowlist.includes(page.reg);
  const stored = await chrome.storage.session.get('tab:' + tab.id);
  const data = stored['tab:' + tab.id]; // what the content script saw on this tab
  const reasons = [...page.reasons];
  let level = trusted ? 'low' : page.level;

  if (!trusted) {
    const resp = await chrome.runtime.sendMessage({ type: 'lookup', hosts: [page.host] });
    const hit = PhishGuard.strongestListing(PhishGuard.cleanHits(resp && resp.hits));
    const ageResp = await chrome.runtime.sendMessage({ type: 'age', domains: [page.reg] });
    const days = ageResp && ageResp.ages ? ageResp.ages[page.reg] : null;
    const res = PhishGuard.applyAge(PhishGuard.applyListing({ score: page.score, level, reasons }, hit), days);
    const sig = data && data.signals;
    if (sig && sig.score > 0) { // what the page itself shows: login form, claimed brand, where the password goes
      res.score = Math.min(100, res.score + sig.score);
      res.reasons.push(...sig.reasons);
      res.level = PhishGuard.levelFor(res.score);
    }
    level = res.level;
  }

  $('head').className = level;
  $('host').textContent = page.host;
  $('title').textContent = trusted ? 'Trusted by you'
    : level === 'high' ? 'This site looks like phishing'
    : level === 'medium' ? 'This site has warning signs'
    : reasons.length ? 'No strong warning signs'
    : 'No warning signs found';

  if (!trusted && reasons.length) {
    $('reasons').hidden = false;
    for (const r of reasons) $('reasonList').appendChild(el('li', r));
  }

  if (data && data.links.length) {
    $('links').hidden = false;
    $('linksTitle').textContent = data.links.length + (data.links.length === 1 ? ' risky link on this page' : ' risky links on this page');
    for (const l of data.links.slice(0, 8)) {
      const box = el('div', null, 'link');
      box.appendChild(el('div', l.href.length > 70 ? l.href.slice(0, 70) + '…' : l.href, 'dest'));
      box.appendChild(el('div', l.reasons.join('. '), 'why'));
      $('linkList').appendChild(box);
    }
  }

  $('actions').hidden = false;
  $('trust').textContent = trusted ? 'Stop trusting ' + page.reg : 'Trust ' + page.reg;
  if (!trusted && PhishGuard.isSharedHosting(page.reg)) {
    $('trust').hidden = true;
    $('note').textContent = 'This is a shared hosting domain, so it can’t be trusted as a whole.';
  }
  $('trust').addEventListener('click', async () => {
    const next = trusted ? allowlist.filter(d => d !== page.reg) : [...allowlist, page.reg];
    await chrome.storage.local.set({ allowlist: next });
    $('trust').disabled = true;
    $('note').textContent = 'Saved. Reload the page to apply.';
  });
})();
