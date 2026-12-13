const assert = require('node:assert');
const { JSDOM } = require('jsdom');

const dom = new JSDOM('<!doctype html><body><button id="orig">x</button></body>');
global.document = dom.window.document;
global.MutationObserver = dom.window.MutationObserver;

// warning.js uses a closed shadow root; open it here so the test can reach the buttons.
const orig = dom.window.Element.prototype.attachShadow;
let shadow;
dom.window.Element.prototype.attachShadow = function () { shadow = orig.call(this, { mode: 'open' }); return shadow; };

require('../warning.js');
const { ask } = globalThis.PhishGuardUI;
const opts = { title: 'T', host: 'evil.example', reasons: ['r1', 'r2'], safeLabel: 'Safe', riskLabel: 'Risk' };
const tick = () => new Promise(r => setTimeout(r, 0));

(async () => {
  // Safe button -> false, dialog removed
  let p = ask(opts);
  assert.strictEqual(shadow.querySelectorAll('li').length, 2);
  assert.strictEqual(shadow.activeElement, shadow.querySelector('.safe'), 'safe button is focused by default');
  shadow.querySelector('.safe').click();
  assert.strictEqual(await p, false);
  assert.strictEqual(document.documentElement.children.length, 2); // head + body only

  // Risk button -> true
  p = ask(opts);
  shadow.querySelector('.risk').click();
  assert.strictEqual(await p, true);

  // Escape -> false
  p = ask(opts);
  shadow.querySelector('.dialog').dispatchEvent(new dom.window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  assert.strictEqual(await p, false);

  // A second dialog while one is open resolves false immediately
  p = ask(opts);
  assert.strictEqual(await ask(opts), false);
  shadow.querySelector('.safe').click();
  await p;

  // Page-supplied text is rendered as text, never as markup
  p = ask({ ...opts, host: '<img src=x onerror=alert(1)>', reasons: ['<b>bold</b>'] });
  assert.strictEqual(shadow.querySelectorAll('img, b').length, 0);
  shadow.querySelector('.safe').click();
  await p;

  // If the page removes the dialog, it comes back
  p = ask(opts);
  const hostEl = [...document.documentElement.children].find(n => n.shadowRoot);
  hostEl.remove();
  await tick();
  assert.ok(hostEl.isConnected, 'dialog re-attached');
  shadow.querySelector('.safe').click();
  await p;

  console.log('all warning tests passed');
})().catch(e => { console.error(e); process.exit(1); });
