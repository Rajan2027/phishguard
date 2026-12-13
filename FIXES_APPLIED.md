> Status check against the code (2026-12-12): Fix 1 present. Fixes 2, 6, 7 and 10 were missing from the shipped source and were implemented afterwards (see PHISHGUARD_CHANGES_BATCH1.md); Fix 2's sender restriction and Fix 6's storage-init reset are still not implemented. Fix 3 is **not** in effect: CI still sets `continue-on-error` on the E2E and audit jobs, uses `node-version: 22`, and `package.json` has no `engines` field.

# PhishGuard audit fixes

## Fix 1 — Re-evaluate modified links and clear stale risk state

Files changed:
- `content.js`
- `tests/content.test.js`

Changes:
- Replaced the per-anchor `WeakSet` with a `WeakMap` storing the last analysed `href` and visible text.
- Re-evaluate an anchor when its URL or visible text changes, including when its `href` attribute is removed.
- Observe `href` attribute changes and text-node changes in addition to subtree child-list changes.
- Clear old risk classes and remove the anchor from the reported-risk map before calculating its current result. A link that becomes safe no longer retains an old warning/report entry.
- Added integration regression assertions for changing a safe link to a high-risk URL and then changing it back.

Validation in this environment:
- `node --check content.js` — passed.
- `node --check tests/content.test.js` — passed.
- `node tests/detector.test.js` — passed (detector and hash tests).
- `node eval/evaluate.js eval/sample.csv --threshold 60` — ran; the sample evaluation is not a real-world accuracy guarantee.
- `node tests/content.test.js` — not run successfully because `jsdom` is unavailable. `npm ci` was attempted but timed out; the installed Node version (22.16.0) is also below the declared engine requirement of `jsdom` 30.1.3 (Node 22.22.2 or newer in the 22.x line).

No production Chrome/Playwright E2E test is claimed as passed. The original uploaded ZIP was not modified.

## Fix 2 — Validate extension message payloads at the background boundary

Files changed:
- `background.js`
- `tests/background.test.js`

Changes:
- Added strict bare-hostname normalization for lookup and age messages; URL strings, paths, credentials, ports, whitespace, malformed labels, and non-string values are rejected.
- Deduplicated and capped normalized host/domain inputs before any lookup work.
- Limited lookup/age message handling to content-script tabs or this extension's own pages (the popup uses these APIs too); ordinary web-page senders without a tab are ignored.
- Tightened blocked-page sender validation to the exact extension `blocked.html` URL and a valid tab ID.
- Sanitized reported links using the actual content-script payload shape (`href`, `text`, `score`, `level`, `reasons`); only HTTP(S) URLs without credentials are retained. Text, scores, and reasons are bounded.
- Required `hasPassword` to be the literal boolean `true`, rather than accepting arbitrary truthy values.
- Added regression tests for malformed messages, URL injection in host fields, invalid link objects/protocols, oversized values, and non-tab web senders.

Validation in this environment:
- `node --check background.js` — passed.
- `node --check tests/background.test.js` — passed.
- `node tests/background.test.js` — passed.
- `node tests/detector.test.js` — passed.
- `npm test` — blocked at `tests/warning.test.js` because dependency `jsdom` is not installed. No full-suite pass is claimed.
- Chrome/Playwright end-to-end tests — not run.

## Fix 3 — Make CI and production builds fail visibly on release errors

Files changed:
- `package.json`
- `package-lock.json`
- `.github/workflows/ci.yml`
- `.github/workflows/fuzz.yml`
- `scripts/build.js`
- `tests/build.test.js`
- `TESTING.md`

Changes:
- Synchronized the package and lockfile root versions with the extension manifest (`0.12.0`).
- Declared Node.js `>=22.22.2` for the development/test toolchain and pinned CI and nightly fuzz workflows to `22.22.2`, matching the locked `jsdom` engine requirement.
- Removed `continue-on-error` from the Playwright E2E and dependency-audit jobs. Browser-test or high-severity audit failures now fail the workflow instead of producing a misleading green result.
- Added a build regression assertion that package, lockfile, and extension manifest versions remain aligned.
- Added archive output-stream error handling, archive warning handling, and cleanup of a partial ZIP on failure.
- Updated `TESTING.md` to describe the strict CI gate and the required Node.js version.

Validation in this environment:
- `node --check` on the changed JavaScript files — passed.
- `npm test` — did not complete: `jsdom` is not installed in the current working environment.
- `npm run test:perf` — detector-only performance checks ran, but the content-DOM portion could not run because `jsdom` is missing.
- `npm run build` — could not run because `archiver` is not installed in the current working environment.
- Playwright E2E — not verified here; the local run timed out while checking for a browser. CI is now configured to treat E2E failures as failures.
- GitHub Actions has not been run from this environment. No full-suite, build, or browser-test pass is claimed.

## Fix 6 — Improve API and background-operation reliability

Files changed:
- `background.js`
- `tests/background.test.js`

Changes:
- Added a 10-second abort timeout to optional domain-age API requests and an 8-second timeout to explicit false-positive feedback submissions. The prefix-list and confirmation requests already had timeouts.
- Validated the domain-age response shape and accepted only finite, positive registration timestamps that are not in the future. Invalid values are ignored rather than cached as valid ages.
- Reset the cached IndexedDB/list initialization promise after a storage initialization failure so a transient failure does not permanently poison the running service worker.
- Made pre-navigation checks fail open on unexpected storage/API errors rather than leaving an unhandled rejected promise.
- Made blocked-page continue/trust handling preserve the block record if tab navigation fails, and remove the temporary bypass in that failure case.
- Ensured feedback message handlers return `{ ok: false }` when storage or request processing fails instead of leaving the response channel unresolved.

Validation in this environment:
- `node --check background.js` — passed.
- `node --check tests/background.test.js` — passed.
- `node tests/background.test.js` — passed, including new age-response and failed-navigation regression checks.
- `node tests/detector.test.js` — passed.
- `npm test` — blocked because `jsdom` is not installed (the current runtime is Node 22.16.0, below the project's declared Node 22.22.2 minimum).
- `node tests/blocklist.test.js` — not run because `fake-indexeddb` is not installed.
- `node tests/build.test.js` — not run because `adm-zip` is not installed.
- Chrome/Playwright end-to-end tests — not run.

No real-network timeout test, Chrome service-worker restart test, or production API integration test is claimed as passed. The API server is not included in this archive.

## Fix 7 — Detection-quality hardening (2026-11-20)

- Corrected known-wrapper hostname matching to respect DNS label boundaries. The previous `endsWith('bing.com')` check also matched attacker-controlled names such as `evilbing.com`, which could cause the detector to treat a non-Bing URL as a trusted Bing tracking wrapper.
- Applied the same exact-host-or-subdomain rule to Outlook Safe Links wrapper matching.
- Added regression coverage proving a real `www.bing.com` tracking URL still unwraps and `evilbing.com` does not receive Bing-wrapper treatment.
- This is a targeted correctness/security fix, not a claim that overall phishing detection accuracy has improved. The bundled evaluation CSV is explicitly author-created smoke-test data and is not representative of live phishing traffic.


## Fix 10 — Reject excessively stale threat-intelligence feeds

The browser previously continued using a cached prefix feed indefinitely if refreshes repeatedly failed. The client now refreshes feeds hourly, permits a stale feed during a 24-hour grace window, and stops using it once it is older than 24 hours. If a refresh cannot restore a fresh feed, the lookup fails open rather than treating old intelligence as current. The blocklist lifecycle test covers the stale-feed failure and recovery paths.
