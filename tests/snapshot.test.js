// snapshot.js reads the real DOM; the scoring is tested separately. These cover the page tricks it must see through.
const assert = require('node:assert');
const { setup } = require('./helpers/dom');

const state = setup({ url: 'https://shop.example/account/login' });
const { document } = state.window;
const collect = html => { document.documentElement.innerHTML = html; return PhishGuardPage.collect(document, 'https://shop.example/account/login'); };

// forms without a password field are ignored; relative actions resolve against the page
let s = collect('<body><form action="/search"><input name=q></form><form action="/session"><input type=password></form></body>');
assert.strictEqual(s.hasPassword, true);
assert.deepStrictEqual(s.forms, [{ actions: ['https://shop.example/session'] }]);

// an empty action means "this page"
s = collect('<body><form><input type=password></form></body>');
assert.deepStrictEqual(s.forms[0].actions, ['https://shop.example/account/login']);

// <base href> changes where relative actions really go
s = collect('<head><base href="https://collector.example.net/"></head><body><form action="post"><input type=password></form></body>');
assert.deepStrictEqual(s.forms[0].actions, ['https://collector.example.net/post']);

// formaction on a button overrides the form's own action: both are reported
s = collect('<body><form action="/session"><input type=password><button formaction="https://collector.example.net/x">Go</button></form></body>');
assert.deepStrictEqual(s.forms[0].actions, ['https://shop.example/session', 'https://collector.example.net/x']);

// DOM clobbering: in real browsers <input name="action"> shadows form.action (it returns the input element,
// not the URL). jsdom doesn't emulate that, so simulate it, then check the attribute is still what's read.
document.documentElement.innerHTML = '<body><form action="https://collector.example.net/real"><input name="action" value="/harmless"><input type=password></form></body>';
const clobbered = document.querySelector('form');
Object.defineProperty(clobbered, 'action', { get: () => clobbered.querySelector('input[name="action"]') });
assert.strictEqual(typeof clobbered.action, 'object', 'the property is clobbered, as in a real browser');
s = PhishGuardPage.collect(document, 'https://shop.example/account/login');
assert.deepStrictEqual(s.forms[0].actions, ['https://collector.example.net/real']);

// title, og:site_name and the first headings
s = collect('<head><title>' + 'T'.repeat(300) + '</title><meta property="og:site_name" content="PayPal"></head><body><h1>One</h1><h2>Two</h2><h2>Three</h2><h2>Four</h2></body>');
assert.strictEqual(s.title.length, 200);
assert.strictEqual(s.siteName, 'PayPal');
assert.deepStrictEqual(s.headings, ['One', 'Two', 'Three']);

// hidden frames: by attribute, size or inline style; visible frames are not reported
s = collect(`<body>
  <iframe src="https://a.example/1" width="0" height="0"></iframe>
  <iframe src="https://a.example/2" style="display: none"></iframe>
  <iframe src="https://a.example/3" hidden></iframe>
  <iframe src="https://a.example/4" style="visibility:hidden"></iframe>
  <iframe src="https://a.example/5" width="600" height="400"></iframe>
</body>`);
assert.deepStrictEqual(s.hiddenFrames, ['https://a.example/1', 'https://a.example/2', 'https://a.example/3', 'https://a.example/4']);

// no password field anywhere
s = collect('<body><form action="/x"><input name=q></form></body>');
assert.strictEqual(s.hasPassword, false);
assert.deepStrictEqual(s.forms, []);

// caps keep a hostile page from producing a huge snapshot
s = collect('<body>' + '<form action="/a"><input type=password></form>'.repeat(30) + '</body>');
assert.strictEqual(s.forms.length, 10);

// every list the snapshot returns is capped, so a hostile page cannot make it (or the message to the background) huge
s = collect('<body>' + '<h1>h</h1><h2>h</h2>'.repeat(20) + '<iframe hidden src="https://a.example/f"></iframe>'.repeat(30) + '</body>');
assert.strictEqual(s.headings.length, 3);
assert.strictEqual(s.hiddenFrames.length, 10);
s = collect('<head><title>' + 'x'.repeat(5000) + '</title><meta property="og:site_name" content="' + 'y'.repeat(5000) + '"></head><body><h1>' + 'z'.repeat(5000) + '</h1></body>');
assert.deepStrictEqual([s.title.length, s.siteName.length, s.headings[0].length], [200, 200, 120]);

console.log('snapshot tests passed');
