// Keeps store/test-page.html honest: every link's data-expect label must match the detector's real verdict.
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { analyzeLink } = require('../detector.js');

const html = fs.readFileSync(path.join(__dirname, '..', 'store', 'test-page.html'), 'utf8');
const links = [...html.matchAll(/<a href="([^"]+)" data-expect="(\w+)">([^<]*)<\/a>/g)];
assert.ok(links.length >= 8, 'found the test links');
for (const [, href, expect, text] of links) {
  const res = analyzeLink(href, text, 'https://test.example/');
  assert.strictEqual(res.level, expect, href + ' expected ' + expect + ' but got ' + res.level + ' (' + res.score + ': ' + res.reasons.join('; ') + ')');
}
console.log('test page verdicts match (' + links.length + ' links)');
