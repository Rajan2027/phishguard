// Runs on every http(s) page: scans links, checks hostnames and domain age,
// guards clicks, warns on risky pages, reports findings.
(async () => {
  'use strict';

  const { allowlist = [] } = await chrome.storage.local.get('allowlist');
  const trusted = new Set(allowlist);

  const style = document.createElement('style');
  style.textContent =
    'a.pg-high{outline:2px solid #c5221f!important;outline-offset:2px!important}' +
    'a.pg-medium{outline:2px dashed #b06000!important;outline-offset:2px!important}';
  document.documentElement.appendChild(style);

  const seen = new WeakMap(); // anchor -> last inspected href/text signature
  const flagged = new Map();      // anchor -> result
  const queried = new Set();      // hostnames already sent for blocklist lookup
  const hitsByHost = new Map();   // hostname -> { level, category } for hosts found on the blocklist
  const ageQueried = new Set();   // registrable domains already sent for age lookup
  const ageDays = new Map();      // registrable domain -> age in days
  const pageReg = PhishGuard.registrable(location.hostname.toLowerCase());
  const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
  let timer = null;

  // Every hostname a link involves: any wrappers it passes through, then where it really leads.
  function hostsOf(a) {
    const d = PhishGuard.destination(a.getAttribute('href'), location.href);
    return d ? [...new Set([...d.via, d.url.hostname.toLowerCase()])] : [];
  }
  const finalHostOf = a => { const hs = hostsOf(a); return hs.length ? hs[hs.length - 1] : null; };

  // Score a link with everything known so far: heuristics, feed listing, domain age.
  function evaluate(a) {
    const res = PhishGuard.analyzeLink(a.getAttribute('href'), a.textContent, location.href);
    if (!res || trusted.has(res.reg)) return null;
    // A listing for the destination or for any wrapper it passes through. Block stops everything else mattering.
    const hit = PhishGuard.strongestListing([res.host, ...(res.via || [])].map(h => hitsByHost.get(h)).filter(Boolean));
    if (hit) PhishGuard.applyListing(res, hit);
    if (!(hit && hit.level === 'block') && ageDays.has(res.reg)) PhishGuard.applyAge(res, ageDays.get(res.reg));
    return res;
  }

  function refresh(a) {
    // Clear any previous classification before evaluating the current destination.
    a.classList.remove('pg-medium', 'pg-high');
    flagged.delete(a);
    const res = evaluate(a);
    if (!res || res.level === 'low') return;
    a.classList.add('pg-' + res.level);
    flagged.set(a, { href: res.url, text: (a.textContent || '').trim().slice(0, 60), ...res });
  }

  function scan() {
    for (const a of document.querySelectorAll('a[href]')) {
      const signature = (a.getAttribute('href') || '') + '\0' + (a.textContent || '');
      if (seen.get(a) === signature) continue;
      seen.set(a, signature);
      refresh(a);
    }
    report();
    lookupNew();
    ageNew();
    evaluatePage();
  }

  // Which new hostnames are on the server blocklist?
  async function lookupNew() {
    const hosts = [];
    for (const a of document.querySelectorAll('a[href]')) {
      for (const h of hostsOf(a)) {
        if (!queried.has(h)) { queried.add(h); hosts.push(h); }
      }
    }
    const found = [];
    for (let i = 0; i < hosts.length && i < 300; i += 100) {
      try {
        const resp = await chrome.runtime.sendMessage({ type: 'lookup', hosts: hosts.slice(i, i + 100) });
        for (const h of PhishGuard.cleanHits(resp && resp.hits)) { hitsByHost.set(h.host, { level: h.level, category: h.category }); found.push(h.host); }
      } catch (e) { return; }
    }
    if (!found.length) return;
    for (const a of document.querySelectorAll('a[href]')) {
      if (hostsOf(a).some(h => hitsByHost.has(h))) refresh(a);
    }
    report();
  }

  // How old are the domains this page links to? (Up to 30 per page; the page's own domain is checked separately.)
  async function ageNew() {
    const regs = [];
    for (const a of document.querySelectorAll('a[href]')) {
      const h = finalHostOf(a);
      if (!h || IPV4.test(h) || h.startsWith('[')) continue;
      const reg = PhishGuard.registrable(h);
      if (reg === pageReg || trusted.has(reg) || ageQueried.has(reg)) continue;
      if (ageQueried.size >= 30) break;
      ageQueried.add(reg);
      regs.push(reg);
    }
    let any = false;
    for (let i = 0; i < regs.length; i += 20) {
      try {
        const resp = await chrome.runtime.sendMessage({ type: 'age', domains: regs.slice(i, i + 20) });
        for (const [d, days] of Object.entries((resp && resp.ages) || {})) {
          if (typeof days === 'number') { ageDays.set(d, days); any = true; }
        }
      } catch (e) { return; }
    }
    if (!any) return;
    for (const a of document.querySelectorAll('a[href]')) {
      const h = finalHostOf(a);
      if (h && ageDays.has(PhishGuard.registrable(h))) refresh(a);
    }
    report();
  }

  // What the page itself shows (login form, claimed brand, where the password goes). Never throws.
  function currentSignals() {
    try { return PhishGuard.analyzePageSignals(PhishGuardPage.collect(document, location.href)); }
    catch (e) { return { score: 0, reasons: [] }; }
  }

  function report() {
    for (const a of flagged.keys()) if (!a.isConnected) flagged.delete(a);
    const links = [...flagged.values()]
      .sort((x, y) => y.score - x.score)
      .slice(0, 50)
      .map(({ href, text, score, level, reasons }) => ({ href, text, score, level, reasons }));
    const sig = currentSignals();
    chrome.runtime.sendMessage({
      type: 'report',
      hasPassword: !!document.querySelector('input[type="password"]'),
      links,
      signals: { score: sig.score, reasons: sig.reasons }
    }).catch(() => {});
  }

  function schedule() {
    clearTimeout(timer);
    timer = setTimeout(scan, 500);
  }

  // Intercept clicks on high-risk links and ask first.
  const approved = new WeakSet();
  function guard(e) {
    const a = e.target.closest && e.target.closest('a[href]');
    const res = a && flagged.get(a);
    if (!res || res.level !== 'high' || approved.has(a)) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    PhishGuardUI.ask({
      title: 'This link looks risky',
      host: res.host,
      reasons: res.reasons,
      safeLabel: 'Don’t open it',
      riskLabel: 'Open anyway'
    }).then(proceed => {
      if (proceed) { approved.add(a); a.click(); }
    });
  }
  document.addEventListener('click', guard, true);
  document.addEventListener('auxclick', guard, true);

  // If the page itself is high-risk, warn before the person interacts with it. The page's own URL (heuristics,
  // blocklist, domain age) is judged once; what the page shows (login form and so on) is re-read on every
  // change, because login forms are often rendered by script after load. Warns at most once per page.
  let pageWarned = false;
  let basePromise = null;

  async function pageBase(page) {
    const res = { score: page.score, level: page.level, reasons: [...page.reasons] };
    try {
      const r = await chrome.runtime.sendMessage({ type: 'lookup', hosts: [page.host] });
      PhishGuard.applyListing(res, PhishGuard.strongestListing(PhishGuard.cleanHits(r && r.hits)));
      const a = await chrome.runtime.sendMessage({ type: 'age', domains: [page.reg] });
      PhishGuard.applyAge(res, a && a.ages ? a.ages[page.reg] : null);
    } catch (e) { /* extension restarting: keep the local heuristics */ }
    return res;
  }

  async function evaluatePage() {
    if (pageWarned) return;
    const page = PhishGuard.analyzeUrl(location.href);
    if (!page || trusted.has(page.reg)) return;
    basePromise = basePromise || pageBase(page);
    const base = await basePromise;
    if (pageWarned) return;

    const sig = currentSignals();
    const res = { score: Math.min(100, base.score + sig.score), reasons: [...base.reasons, ...sig.reasons] };
    if (PhishGuard.levelFor(res.score) !== 'high') return;

    pageWarned = true;
    try {
      const b = await chrome.runtime.sendMessage({ type: 'isBypassed' });
      if (b && b.bypassed) return;
    } catch (e) { /* ask anyway */ }
    const proceed = await PhishGuardUI.ask({
      title: 'This site looks like phishing',
      host: page.host,
      reasons: res.reasons,
      safeLabel: 'Go back to safety',
      riskLabel: 'Continue anyway'
    });
    if (proceed) chrome.runtime.sendMessage({ type: 'bypass' }).catch(() => {});
    else if (history.length > 1) history.back();
    else location.href = 'about:blank';
  }

  new MutationObserver(schedule).observe(document.documentElement, {
    childList: true, subtree: true, attributes: true,
    attributeFilter: ['href', 'action', 'formaction', 'type', 'src']
  });
  scan();
})();
