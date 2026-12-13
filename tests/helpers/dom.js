// jsdom + stubbed chrome.* harness for running the real content script against real DOM.
// Call setup() once per process, before requiring content.js.
const { JSDOM, VirtualConsole } = require('jsdom');

const tick = ms => new Promise(r => setTimeout(r, ms));

function setup({ url, html = '<!doctype html><body></body>', respond = () => undefined, local = {} }) {
  const dom = new JSDOM(html, { url, virtualConsole: new VirtualConsole() }); // quiet: jsdom can't navigate
  const w = dom.window;
  const state = {
    dom, window: w, shadow: null, messages: [],
    history: { length: 2, backCalls: 0, back() { this.backCalls++; } }
  };

  Object.assign(global, { document: w.document, location: w.location, MutationObserver: w.MutationObserver, history: state.history });
  global.chrome = {
    storage: { local: { get: async () => ({ ...local }) } },
    runtime: { sendMessage: async msg => { state.messages.push(msg); return respond(msg); } }
  };

  // warning.js uses a closed shadow root; open it here so tests can reach the dialog.
  const orig = w.Element.prototype.attachShadow;
  w.Element.prototype.attachShadow = function () { state.shadow = orig.call(this, { mode: 'open' }); return state.shadow; };

  require('../../detector.js');
  require('../../warning.js');
  require('../../snapshot.js');
  state.dialogOpen = () => !!state.shadow && state.shadow.host.isConnected;
  state.lastReport = () => state.messages.filter(m => m.type === 'report').pop();
  return state;
}

module.exports = { setup, tick };
