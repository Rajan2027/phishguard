require('fake-indexeddb/auto');
const assert = require('node:assert');
const fc = require('fast-check');
const PG = require('../detector.js');
require('../prefixlist.js');
const P = globalThis.PhishGuardPrefixes;

const toAb = buf => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length);
const build = nums => { const b = Buffer.alloc(nums.length * 4); nums.forEach((v, i) => b.writeUInt32BE(v, i * 4)); return toAb(b); };

(async () => {
  // GOLDEN VECTOR: the exact bytes the server's tests/prefixes.test.js asserts. If one side changes, both fail.
  const GOLDEN = '3e3cc36eb8e74533e8d39256';
  const parsed = P.parse(toAb(Buffer.from(GOLDEN, 'hex')));
  assert.deepStrictEqual(Array.from(parsed), [0x3e3cc36e, 0xb8e74533, 0xe8d39256]);
  const fromHosts = (await Promise.all(['a.example', 'b.example', 'c.example'].map(async h => P.prefix32(await PG.hostHash(h))))).sort((a, b) => a - b);
  assert.deepStrictEqual(fromHosts, Array.from(parsed), 'hashing a hostname here yields the same prefix the server lists');
  assert.strictEqual(PG.PREFIX_LEN, 8);

  // parse validates everything
  assert.deepStrictEqual(Array.from(P.parse(build([]))), []);
  assert.throws(() => P.parse(build([5, 3])), /ascending/, 'descending');
  assert.throws(() => P.parse(build([5, 5])), /ascending/, 'duplicates');
  assert.throws(() => P.parse(toAb(Buffer.from('0102030405', 'hex'))), /multiple of 4/);
  assert.throws(() => P.parse(build([1, 2, 3]), 4), /count/, 'header count must match');
  assert.deepStrictEqual(Array.from(P.parse(build([1, 2, 3]), 3)), [1, 2, 3]);
  assert.throws(() => P.parse(new Uint8Array(8)), /not a buffer/, 'a view is not an ArrayBuffer');
  assert.throws(() => P.parse(null), /not a buffer/);
  assert.throws(() => P.parse(new ArrayBuffer((P.MAX_PREFIXES + 1) * 4)), /too large/, 'cap enforced before any parsing work');
  assert.strictEqual(P.parse(build([0, 0xffffffff])).length, 2, 'extremes are fine');

  // contains: a correct binary search, including the edges
  const set = P.parse(build([0, 7, 100, 4000000000, 0xffffffff]));
  for (const x of [0, 7, 100, 4000000000, 0xffffffff]) assert.ok(P.contains(set, x), 'member ' + x);
  for (const x of [1, 6, 8, 99, 101, 3999999999, 0xfffffffe]) assert.ok(!P.contains(set, x), 'non-member ' + x);
  assert.ok(!P.contains(new Uint32Array(0), 5));
  assert.strictEqual(P.prefix32('ffffffff' + '0'.repeat(56)), 0xffffffff, 'unsigned, not negative');
  assert.strictEqual(P.prefix32('0000000a' + 'f'.repeat(56)), 10);

  // properties: valid lists round-trip and search agrees with a Set; invalid input only ever throws Error
  fc.assert(fc.property(fc.uniqueArray(fc.integer({ min: 0, max: 0xffffffff }), { maxLength: 300 }), nums => {
    const sorted = [...nums].sort((a, b) => a - b);
    const arr = P.parse(build(sorted));
    assert.deepStrictEqual(Array.from(arr), sorted);
    const members = new Set(sorted);
    for (const x of [...sorted.slice(0, 20), 0, 1, 0xffffffff, 12345]) assert.strictEqual(P.contains(arr, x), members.has(x));
  }), { numRuns: 300 });
  fc.assert(fc.property(fc.uint8Array({ maxLength: 64 }), bytes => {
    try { const a = P.parse(toAb(Buffer.from(bytes))); for (let i = 1; i < a.length; i++) assert.ok(a[i] > a[i - 1]); }
    catch (e) { assert.ok(e instanceof Error); }
  }), { numRuns: 1000 });

  // storage round trip through (fake) IndexedDB, and corruption is never trusted
  assert.strictEqual(await P.load(indexedDB), null, 'nothing stored yet');
  await P.save(indexedDB, { buffer: build([1, 2, 3]), etag: '"abc"' });
  const loaded = await P.load(indexedDB);
  assert.deepStrictEqual([Array.from(loaded.prefixes), loaded.etag], [[1, 2, 3], '"abc"']);
  await P.save(indexedDB, { buffer: build([3, 2, 1]), etag: '"bad"' });
  assert.strictEqual(await P.load(indexedDB), null, 'a stored list that fails validation is discarded');
  await P.save(indexedDB, { buffer: 'not a buffer', etag: '' });
  assert.strictEqual(await P.load(indexedDB), null);
  assert.strictEqual(await P.load(undefined), null, 'no IndexedDB at all: no list, no crash');

  // a full-size list is fast enough: parse 1,000,000 prefixes, then 100,000 lookups
  const N = P.MAX_PREFIXES;
  const big = new Uint32Array(N);
  for (let i = 0; i < N; i++) big[i] = i * 4000 + (i % 7);
  const bigBuf = build(Array.from(big));
  let t = process.hrtime.bigint();
  const bigParsed = P.parse(bigBuf);
  const parseMs = Number(process.hrtime.bigint() - t) / 1e6;
  t = process.hrtime.bigint();
  let hits = 0;
  for (let i = 0; i < 100000; i++) if (P.contains(bigParsed, (i * 40037) >>> 0)) hits++;
  const lookupMs = Number(process.hrtime.bigint() - t) / 1e6;
  console.log('  1M-prefix list: parse ' + parseMs.toFixed(0) + ' ms, 100k lookups ' + lookupMs.toFixed(0) + ' ms');
  assert.ok(parseMs < 1500 && lookupMs < 500, 'parse ' + parseMs + ' ms, lookups ' + lookupMs + ' ms');

  console.log('prefix list tests passed');
})().catch(e => { console.error(e); process.exit(1); });
