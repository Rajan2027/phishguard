const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const AdmZip = require('adm-zip');
const { build, normalizeApi } = require('../scripts/build');

(async () => {
  // origin validation
  assert.strictEqual(normalizeApi('https://api.phishguard.example'), 'https://api.phishguard.example');
  assert.strictEqual(normalizeApi('http://localhost:3000'), 'http://localhost:3000');
  for (const bad of ['http://api.example.com', 'https://api.example.com/v1', 'https://u:p@api.example.com', 'not a url', 'https://api.example.com/?x=1']) {
    assert.throws(() => normalizeApi(bad), /--api/, bad);
  }

  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-build-'));
  const r = await build({ api: 'https://api.phishguard.example', outDir: out });

  // production origin stamped into manifest and background, no dev address left
  const manifest = JSON.parse(fs.readFileSync(path.join(r.stage, 'manifest.json'), 'utf8'));
  assert.deepStrictEqual(manifest.host_permissions, ['https://api.phishguard.example/*']);
  assert.deepStrictEqual(manifest.optional_permissions, ['webNavigation']);
  assert.ok(fs.readFileSync(path.join(r.stage, 'background.js'), 'utf8').includes("const API = 'https://api.phishguard.example';"));

  // the zip has the manifest at its root and nothing but extension files
  const names = new AdmZip(r.zipPath).getEntries().map(e => e.entryName);
  assert.ok(names.includes('manifest.json'), 'manifest at zip root');
  assert.ok(names.includes('icons/icon128.png'));
  for (const n of names) {
    assert.ok(!/^(tests|node_modules|store|tools|scripts|dist)\//.test(n) && !/package(-lock)?\.json$/.test(n), 'unexpected file in zip: ' + n);
  }
  assert.deepStrictEqual(names.filter(n => n.endsWith('.js')).sort(),
    ['background.js', 'blocked.js', 'content.js', 'detector.js', 'popup.js', 'prefixlist.js', 'snapshot.js', 'tldts.umd.min.js', 'warning.js']);

  // a localhost build is allowed (for testing) and keeps the dev origin
  const dev = await build({ api: 'http://localhost:3000', outDir: fs.mkdtempSync(path.join(os.tmpdir(), 'pg-dev-')) });
  assert.deepStrictEqual(JSON.parse(fs.readFileSync(path.join(dev.stage, 'manifest.json'), 'utf8')).host_permissions, ['http://localhost:3000/*']);

  // the source tree itself is unchanged by building
  assert.ok(fs.readFileSync(path.join(__dirname, '..', 'background.js'), 'utf8').includes("http://localhost:3000"));

  // The extension ships its own copy of tldts. It must stay byte-identical to the installed package so that
  // the tests and the shipped extension use the same version. After a tldts update, run:
  //   Copy-Item node_modules\tldts\dist\index.umd.min.js tldts.umd.min.js   (PowerShell)
  //   cp node_modules/tldts/dist/index.umd.min.js tldts.umd.min.js                (macOS, Linux)
  const root = path.join(__dirname, '..');
  const shipped = fs.readFileSync(path.join(root, 'tldts.umd.min.js'));
  const installed = fs.readFileSync(path.join(root, 'node_modules', 'tldts', 'dist', 'index.umd.min.js'));
  assert.ok(shipped.equals(installed),
    'tldts.umd.min.js differs from node_modules/tldts/dist/index.umd.min.js (installed tldts ' +
    require('tldts/package.json').version + '). Copy the installed build over the bundled file.');

  console.log('all build tests passed');
})().catch(e => { console.error(e); process.exit(1); });
