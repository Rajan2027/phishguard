const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { parseRows, parseList, metricsAt, evaluate, ruleKey } = require('../eval/evaluate');

// metrics on hand-made scores
const mk = (label, score) => ({ label, score, reasons: [] });
const rows = [mk('phish', 90), mk('phish', 70), mk('phish', 20), mk('benign', 65), mk('benign', 10), mk('benign', 0), mk('benign', 0)];
const m = metricsAt(rows, 60);
assert.deepStrictEqual([m.tp, m.fp, m.tn, m.fn], [2, 1, 3, 1]);
assert.ok(Math.abs(m.recall - 2 / 3) < 1e-9 && Math.abs(m.fpr - 0.25) < 1e-9 && Math.abs(m.precision - 2 / 3) < 1e-9);
assert.strictEqual(m.fpPer1000, 250);
assert.strictEqual(metricsAt(rows, 100).tp, 0);
assert.strictEqual(metricsAt(rows, 100).precision, null, 'no positives predicted -> precision undefined');

// parsing
assert.deepStrictEqual(parseRows('# c\nurl,label\nhttps://a.example/?x=1,2,phish\nhttps://b.example,BENIGN\n'),
  [{ url: 'https://a.example/?x=1,2', label: 'phish' }, { url: 'https://b.example', label: 'benign' }]);
assert.throws(() => parseRows('https://a.example'), /bad line/);
assert.deepStrictEqual(parseList('# x\nhttps://a.example\n\nhttps://b.example\n', 'phish').map(r => r.url), ['https://a.example', 'https://b.example']);

// end to end on the sample file, plus every rule message maps to a named rule
const res = evaluate(parseRows(fs.readFileSync(path.join(__dirname, '..', 'eval', 'sample.csv'), 'utf8')));
assert.ok(res.counts.phish > 20 && res.counts.benign > 20 && res.counts.skipped === 0);
assert.strictEqual(res.sweep.length, 10);
assert.ok(res.rules.every(r => r.rule !== 'other'), 'unmapped rule: ' + res.rules.filter(r => r.rule === 'other').length);
assert.strictEqual(ruleKey('Domain was registered 3 days ago'), 'young-domain');

// Regression guard on the author's own sample (NOT an accuracy claim): the click-blocking tier must stay free of
// false positives there, and must not lose the recall it has today.
const atBlock = evaluate(parseRows(fs.readFileSync(path.join(__dirname, '..', 'eval', 'sample.csv'), 'utf8')), { threshold: 60 }).atThreshold;
assert.strictEqual(atBlock.fp, 0, 'false positives at the click-blocking threshold');
assert.ok(atBlock.recall >= 0.6, 'recall at the click-blocking threshold: ' + atBlock.recall);

console.log('eval harness tests passed');
