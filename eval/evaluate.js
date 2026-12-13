// Measures the detector against labelled URLs.
//   node eval/evaluate.js data.csv [--threshold 60] [--top 10] [--json]
//   node eval/evaluate.js --benign benign.txt --phish phish.txt     (one URL per line)
// data.csv lines: <url>,<phish|benign>   (an optional "url,label" header and # comments are ignored)
const fs = require('node:fs');
const { analyzeChain } = require('../detector.js'); // judges where a link ends up, like the extension does

const THRESHOLDS = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100];

function parseRows(text) {
  const rows = [];
  for (const line of text.split(/\r?\n/)) {
    const s = line.trim();
    if (!s || s.startsWith('#') || /^url\s*,\s*label$/i.test(s)) continue;
    const m = s.match(/^(.*),\s*(phish|benign)\s*$/i); // URLs may contain commas; the label is after the last one
    if (!m) throw new Error('bad line (expected "url,label"): ' + s.slice(0, 80));
    rows.push({ url: m[1].trim().replace(/^"|"$/g, ''), label: m[2].toLowerCase() });
  }
  return rows;
}

function parseList(text, label) {
  return text.split(/\r?\n/).map(s => s.trim()).filter(s => s && !s.startsWith('#')).map(url => ({ url, label }));
}

function scoreRows(rows) {
  const scored = [];
  let skipped = 0;
  for (const r of rows) {
    const a = analyzeChain(r.url);
    if (!a) { skipped++; continue; } // not an http(s) URL
    scored.push({ ...r, score: a.score, level: a.level, reasons: a.reasons });
  }
  return { scored, skipped };
}

// Treat "score >= threshold" as "predicted phishing".
function metricsAt(scored, threshold) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const r of scored) {
    const pred = r.score >= threshold;
    if (r.label === 'phish') pred ? tp++ : fn++;
    else pred ? fp++ : tn++;
  }
  const recall = tp + fn ? tp / (tp + fn) : null;
  const fpr = fp + tn ? fp / (fp + tn) : null;
  return { threshold, tp, fp, tn, fn, recall, fpr, precision: tp + fp ? tp / (tp + fp) : null, fpPer1000: fpr === null ? null : fpr * 1000 };
}

const RULES = [
  [/^Looks like/, 'lookalike-brand'], [/^Uses the name/, 'same-name-other-domain'], [/^Contains "/, 'contains-brand'],
  [/^Uses a raw IP/, 'ip-host'], [/punycode/, 'punycode'], [/^Has a user@/, 'userinfo'], [/not encrypted/, 'http'],
  [/^Uses a top-level domain/, 'abuse-tld'], [/^Shortened link/, 'shortener'], [/^Uses an unusual port/, 'port'],
  [/subdomains/, 'subdomain-chain'], [/hyphens/, 'hyphens'], [/^Very long URL/, 'long-url'],
  [/login or account keyword/, 'keyword'], [/^Link text shows/, 'text-mismatch'], [/registered/, 'young-domain'],
  [/^Link passes through/, 'redirect-wrapper'],
  [/^Mixes alphabets/, 'mixed-script'], [/look-alike (characters|letters)/, 'homoglyph']
];
const ruleKey = reason => (RULES.find(([re]) => re.test(reason)) || [null, 'other'])[1];

// How often each rule fires on phishing vs benign URLs: shows which rules carry signal and which are noise.
function ruleStats(scored) {
  const nPhish = scored.filter(r => r.label === 'phish').length;
  const nBenign = scored.length - nPhish;
  const stats = {};
  for (const r of scored) {
    for (const key of new Set(r.reasons.map(ruleKey))) {
      const s = stats[key] || (stats[key] = { rule: key, phish: 0, benign: 0 });
      s[r.label]++;
    }
  }
  return Object.values(stats)
    .map(s => ({ ...s, phishPct: nPhish ? s.phish / nPhish : null, benignPct: nBenign ? s.benign / nBenign : null }))
    .sort((a, b) => b.phish + b.benign - (a.phish + a.benign));
}

function evaluate(rows, { threshold = 60, top = 10 } = {}) {
  const { scored, skipped } = scoreRows(rows);
  return {
    counts: { total: scored.length, phish: scored.filter(r => r.label === 'phish').length, benign: scored.filter(r => r.label === 'benign').length, skipped },
    atThreshold: metricsAt(scored, threshold),
    sweep: THRESHOLDS.map(t => metricsAt(scored, t)),
    rules: ruleStats(scored),
    falsePositives: scored.filter(r => r.label === 'benign' && r.score >= threshold).sort((a, b) => b.score - a.score).slice(0, top),
    misses: scored.filter(r => r.label === 'phish' && r.score < threshold).slice(0, top)
  };
}

const pct = x => (x === null ? '  n/a' : (x * 100).toFixed(1).padStart(5) + '%');

function report(res, threshold) {
  const c = res.counts;
  const out = [];
  out.push(`URLs scored: ${c.total} (${c.phish} phish, ${c.benign} benign; ${c.skipped} skipped as non-http)`);
  out.push('', 'threshold   recall   false-pos-rate   precision   false alarms per 1,000 benign links');
  for (const m of res.sweep) {
    out.push(`${String(m.threshold).padStart(9)}  ${pct(m.recall)}   ${pct(m.fpr).padStart(14)}   ${pct(m.precision)}   ${m.fpPer1000 === null ? 'n/a' : m.fpPer1000.toFixed(1)}`);
  }
  out.push('', 'rule            fires on phish   fires on benign');
  for (const r of res.rules) out.push(`${r.rule.padEnd(24)} ${pct(r.phishPct)} (${r.phish})   ${pct(r.benignPct)} (${r.benign})`);
  out.push('', `False positives at threshold ${threshold} (benign flagged):`);
  for (const r of res.falsePositives) out.push(`  ${r.score}  ${r.url}\n      ${r.reasons.join('; ')}`);
  if (!res.falsePositives.length) out.push('  none');
  out.push('', `Misses at threshold ${threshold} (phishing not flagged):`);
  for (const r of res.misses) out.push(`  ${r.score}  ${r.url}`);
  if (!res.misses.length) out.push('  none');
  out.push('', 'Reminder: on a balanced sample, precision looks far better than it will in real browsing, where almost every link is benign.',
    'Judge the false alarms per 1,000 benign links column, and use benign URLs that look like real browsing.');
  return out.join('\n');
}

module.exports = { parseRows, parseList, scoreRows, metricsAt, ruleStats, evaluate, report, ruleKey };

if (require.main === module) {
  const args = process.argv.slice(2);
  const flag = f => { const i = args.indexOf(f); return i >= 0 ? args[i + 1] : undefined; };
  const threshold = Number(flag('--threshold') || 60);
  const top = Number(flag('--top') || 10);
  let rows;
  if (flag('--benign') || flag('--phish')) {
    rows = [
      ...(flag('--benign') ? parseList(fs.readFileSync(flag('--benign'), 'utf8'), 'benign') : []),
      ...(flag('--phish') ? parseList(fs.readFileSync(flag('--phish'), 'utf8'), 'phish') : [])
    ];
  } else if (args[0] && !args[0].startsWith('--')) {
    rows = parseRows(fs.readFileSync(args[0], 'utf8'));
  } else {
    console.error('usage: node eval/evaluate.js data.csv [--threshold 60] [--top 10] [--json]\n   or: node eval/evaluate.js --benign benign.txt --phish phish.txt');
    process.exit(1);
  }
  const res = evaluate(rows, { threshold, top });
  console.log(args.includes('--json') ? JSON.stringify(res, null, 2) : report(res, threshold));
}
