// Reads the DOM into a plain object for PhishGuard.analyzePageSignals. DOM-dependent, so it lives apart
// from the pure scoring code. Content scripts only.
(function (root) {
  'use strict';

  // Resolve against the document's base URL (a page can set <base href>). Never use form.action: a page can
  // clobber that property with <input name="action">, but getAttribute can't be fooled that way.
  const abs = (doc, v) => { try { return new URL(v, doc.baseURI).href; } catch (e) { return null; } };

  function isHiddenFrame(f) {
    const num = v => { const n = parseFloat(v); return Number.isFinite(n) ? n : null; };
    const w = num(f.getAttribute('width'));
    const h = num(f.getAttribute('height'));
    const style = (f.getAttribute('style') || '').toLowerCase().replace(/\s+/g, '');
    return f.hasAttribute('hidden') || (w !== null && w <= 2) || (h !== null && h <= 2) ||
      /display:none|visibility:hidden|width:0|height:0/.test(style);
  }

  function collect(doc, pageUrl) {
    const forms = [];
    for (const f of doc.querySelectorAll('form')) {
      if (forms.length >= 10) break;
      if (!f.querySelector('input[type="password"]')) continue;
      const actions = [abs(doc, f.getAttribute('action') || '')];
      for (const b of f.querySelectorAll('[formaction]')) actions.push(abs(doc, b.getAttribute('formaction')));
      forms.push({ actions: actions.filter(Boolean) });
    }
    const og = doc.querySelector('meta[property="og:site_name"]');
    return {
      pageUrl,
      hasPassword: !!doc.querySelector('input[type="password"]'),
      title: (doc.title || '').slice(0, 200),
      siteName: og ? (og.getAttribute('content') || '').slice(0, 200) : '',
      headings: [...doc.querySelectorAll('h1, h2')].slice(0, 3).map(h => (h.textContent || '').trim().slice(0, 120)),
      forms,
      hiddenFrames: [...doc.querySelectorAll('iframe[src]')].filter(isHiddenFrame)
        .map(f => abs(doc, f.getAttribute('src'))).filter(Boolean).slice(0, 10)
    };
  }

  root.PhishGuardPage = { collect };
})(globalThis);
