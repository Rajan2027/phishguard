// In-page warning dialog. Lives in a closed shadow root so the host page's CSS and
// scripts can't restyle or read it. ask() resolves true if the user chooses to proceed.
(function (root) {
  'use strict';

  const CSS = `
    :host { all: initial; }
    .backdrop { position: fixed; inset: 0; display: flex; align-items: center; justify-content: center;
      background: rgba(16,38,63,.6); font: 15px/1.5 system-ui, "Segoe UI", sans-serif; }
    .dialog { box-sizing: border-box; width: min(480px, calc(100vw - 32px)); max-height: calc(100vh - 32px);
      overflow: auto; background: #f9fbfd; color: #10263f; border: 2px solid #a8231b;
      border-radius: 6px; padding: 24px; }
    .head { display: flex; align-items: flex-start; gap: 12px; margin: 0 0 4px; }
    .mark { flex: none; width: 26px; height: 26px; margin-top: 1px; color: #a8231b; }
    h1 { margin: 0; font: 600 21px/1.25 Georgia, "Times New Roman", serif; letter-spacing: -0.01em; }
    .host { margin: 0 0 16px 38px; color: #3a4d66; word-break: break-all; font: 14px/1.4 ui-monospace, Consolas, monospace; }
    .lead { margin: 0 0 6px; font-weight: 600; }
    ul { margin: 0 0 20px; padding-left: 20px; }
    li { margin: 4px 0; }
    .actions { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
    button { font: inherit; cursor: pointer; border-radius: 3px; padding: 9px 16px; }
    .safe { background: #1a5791; color: #f9fbfd; border: 1px solid #1a5791; font-weight: 600; }
    .risk { background: transparent; color: #3a4d66; border: 1px solid #6f87a2; }
    button:focus-visible { outline: 3px solid #1a5791; outline-offset: 2px; }
    @media (prefers-color-scheme: dark) {
      .dialog { background: #1b2430; color: #e6ecf3; border-color: #f0a29b; }
      .mark { color: #f0a29b; }
      .host, .risk { color: #a4b1c2; }
      .risk { border-color: #56687e; }
      .safe { background: #9cc0e6; color: #141b24; border-color: #9cc0e6; }
      button:focus-visible { outline-color: #9cc0e6; }
    }
  `;

  let isOpen = false;

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text; // textContent only: every string here may come from a page
    return n;
  }

  function alertIcon() {
    const NS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('class', 'mark'); svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('fill', 'none'); svg.setAttribute('stroke', 'currentColor'); svg.setAttribute('stroke-width', '1.75');
    svg.setAttribute('stroke-linecap', 'square'); svg.setAttribute('stroke-linejoin', 'miter');
    for (const d of ['M12 3.5l9.5 17h-19z', 'M12 10v5M12 17.8v.2']) {
      const p = document.createElementNS(NS, 'path'); p.setAttribute('d', d); svg.appendChild(p);
    }
    return svg;
  }

  // opts: { title, host, reasons[], safeLabel, riskLabel }
  function ask(opts) {
    if (isOpen) return Promise.resolve(false);
    isOpen = true;
    const prevFocus = document.activeElement;

    return new Promise(resolve => {
      const hostEl = document.createElement('div');
      hostEl.style.cssText = 'all:initial;position:fixed;inset:0;z-index:2147483647;';
      const shadow = hostEl.attachShadow({ mode: 'closed' });

      const style = el('style');
      style.textContent = CSS;
      const backdrop = el('div', 'backdrop');
      const dlg = el('div', 'dialog');
      dlg.setAttribute('role', 'alertdialog');
      dlg.setAttribute('aria-modal', 'true');
      dlg.setAttribute('aria-labelledby', 't');
      dlg.setAttribute('aria-describedby', 'd');

      const h = el('h1', null, opts.title);
      h.id = 't';
      const head = el('div', 'head');
      head.append(alertIcon(), h);
      const lead = el('p', 'lead', 'PhishGuard found these warning signs:');
      lead.id = 'd';
      const list = el('ul');
      for (const r of opts.reasons || []) list.appendChild(el('li', null, r));
      const actions = el('div', 'actions');
      const safe = el('button', 'safe', opts.safeLabel);
      const risk = el('button', 'risk', opts.riskLabel);
      safe.type = risk.type = 'button';
      actions.append(safe, risk);

      dlg.append(head, el('p', 'host', opts.host));
      if (list.children.length) dlg.append(lead, list);
      dlg.append(actions);
      backdrop.appendChild(dlg);
      shadow.append(style, backdrop);

      let reattaches = 0;
      const obs = new MutationObserver(() => {
        // If the page rips the dialog out, put it back (bounded, so a fight can't loop forever).
        if (!hostEl.isConnected && reattaches++ < 20) document.documentElement.appendChild(hostEl);
      });

      function finish(result) {
        obs.disconnect();
        hostEl.remove();
        isOpen = false;
        if (prevFocus && prevFocus.focus) prevFocus.focus();
        resolve(result);
      }

      safe.addEventListener('click', () => finish(false));
      risk.addEventListener('click', () => finish(true));
      dlg.addEventListener('keydown', e => {
        if (e.key === 'Escape') { e.preventDefault(); finish(false); }
        else if (e.key === 'Tab') { // two-button focus trap
          const active = shadow.activeElement;
          if (e.shiftKey && active === safe) { e.preventDefault(); risk.focus(); }
          else if (!e.shiftKey && active === risk) { e.preventDefault(); safe.focus(); }
        }
      });

      document.documentElement.appendChild(hostEl);
      obs.observe(document.documentElement, { childList: true });
      safe.focus(); // default focus is the safe choice
    });
  }

  root.PhishGuardUI = { ask };
})(globalThis);
