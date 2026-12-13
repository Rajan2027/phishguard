const assert = require('assert');
const PG = require('../detector.js');

// evilbing.com must not be treated as the Bing redirect wrapper (label-boundary match).
const target = Buffer.from('https://example.org/').toString('base64url');
const fake = PG.analyzeChain('https://evilbing.com/ck/a?u=a1' + target);
assert.ok(fake, 'analysis returned');
assert.strictEqual(fake.host, 'evilbing.com', 'look-alike wrapper host is judged itself, not unwrapped');
const real = PG.analyzeChain('https://www.bing.com/ck/a?u=a1' + target);
assert.strictEqual(real.host, 'example.org', 'real bing.com wrapper still unwraps');
console.log('hardening regression tests passed');
