// Usage: node scripts/build.js --api https://api.example.com [--out dist]
// Stages only the files the extension needs, points it at your production API, verifies the
// result, and writes dist/phishguard-<version>.zip (manifest at the zip root, as the store expects).
const fs = require('node:fs');
const path = require('node:path');
const { ZipArchive } = require('archiver'); // archiver 8+: class export, not a factory function

const ROOT = path.join(__dirname, '..');
const INCLUDE = [
  'manifest.json', 'background.js', 'content.js', 'tldts.umd.min.js', 'tldts.LICENSE', 'detector.js', 'warning.js', 'snapshot.js', 'prefixlist.js',
  'popup.html', 'popup.js', 'blocked.html', 'blocked.js', 'icons'
];

function normalizeApi(api) {
  let u;
  try { u = new URL(api); } catch (e) { throw new Error('--api must be a valid URL'); }
  const local = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
  if (u.protocol !== 'https:' && !(local && u.protocol === 'http:')) {
    throw new Error('--api must use https (plain http is allowed only for localhost)');
  }
  if (u.pathname !== '/' || u.search || u.hash || u.username || u.password) {
    throw new Error('--api must be an origin only, like https://api.example.com');
  }
  return u.origin;
}

function listFiles(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap(e =>
    e.isDirectory() ? listFiles(path.join(dir, e.name)) : [path.join(dir, e.name)]);
}

async function build({ api, outDir = path.join(ROOT, 'dist'), root = ROOT }) {
  const origin = normalizeApi(api);
  const isLocal = /^http:\/\/(localhost|127\.0\.0\.1)/.test(origin);
  const stage = path.join(outDir, 'phishguard');
  fs.rmSync(stage, { recursive: true, force: true });
  fs.mkdirSync(stage, { recursive: true });

  for (const item of INCLUDE) {
    const from = path.join(root, item);
    if (!fs.existsSync(from)) throw new Error('missing required file: ' + item);
    fs.cpSync(from, path.join(stage, item), { recursive: true });
  }

  // manifest: production API origin only
  const manifestPath = path.join(stage, 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  manifest.host_permissions = [origin + '/*'];
  if (manifest.description.length > 132) throw new Error('manifest description is over 132 characters');
  for (const f of Object.values(manifest.icons || {})) {
    if (!fs.existsSync(path.join(stage, f))) throw new Error('manifest icon missing: ' + f);
  }
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n');

  // background: production API origin
  const bgPath = path.join(stage, 'background.js');
  const bg = fs.readFileSync(bgPath, 'utf8');
  const re = /const API = '[^']*';/g;
  if ((bg.match(re) || []).length !== 1) throw new Error('could not find the API constant in background.js');
  fs.writeFileSync(bgPath, bg.replace(re, "const API = '" + origin + "';"));

  // verify: no dev leftovers in a production build
  if (!isLocal) {
    for (const f of listFiles(stage)) {
      if (/\.(png)$/.test(f)) continue;
      if (/https?:\/\/(localhost|127\.0\.0\.1)/.test(fs.readFileSync(f, 'utf8'))) { // a dev server URL, not mere mentions of localhost
        throw new Error('dev address left in ' + path.relative(stage, f));
      }
    }
  }

  // Remove stale versioned packages so CI cannot accidentally publish an older build.
  for (const name of fs.readdirSync(outDir)) {
    if (/^phishguard-.*\.zip$/i.test(name)) fs.rmSync(path.join(outDir, name), { force: true });
  }
  const zipPath = path.join(outDir, 'phishguard-' + manifest.version + '.zip');
  await new Promise((resolve, reject) => {
    const out = fs.createWriteStream(zipPath);
    const zip = new ZipArchive({ zlib: { level: 9 } });
    out.on('close', resolve);
    zip.on('error', reject);
    zip.pipe(out);
    zip.directory(stage, false);
    zip.finalize();
  });
  return { zipPath, origin, version: manifest.version, stage };
}

module.exports = { build, normalizeApi };

if (require.main === module) {
  const args = process.argv.slice(2);
  const get = flag => { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : undefined; };
  const api = get('--api');
  if (!api) {
    console.error('usage: node scripts/build.js --api https://api.example.com [--out dist]');
    process.exit(1);
  }
  build({ api, outDir: get('--out') ? path.resolve(get('--out')) : undefined })
    .then(r => console.log('built ' + path.relative(process.cwd(), r.zipPath) + '  (v' + r.version + ', API ' + r.origin + ')'))
    .catch(e => { console.error('build failed: ' + e.message); process.exit(1); });
}
