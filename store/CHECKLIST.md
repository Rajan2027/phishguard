# Publishing checklist

Verified against Google’s “Supplying Images” page when this was written: the store icon (128×128 PNG) and at least
one screenshot are mandatory; screenshots are 1280×800 or 640×400, up to five; the small promo tile is 440×280 and
the marquee 1400×560. Extensions without a small promo tile are listed after those with one. Re-check the dashboard
before submitting, since requirements change.

## 1. Server
- [ ] Deploy using the Docker or uvicorn steps in server/README.md and confirm `https://[API HOST]/healthz` answers.
- [ ] Load a feed (check its licence and terms first) and confirm the extension's stored feed timestamp (`prefixListFetchedAt`) updates.
- [ ] Decide retention periods and schedule the feedback prune (not implemented yet; roadmap R-14).

## 2. Build
- [ ] `npm install && npm test`
- [ ] `npm run build -- --api https://[API HOST]` → `dist/phishguard-<version>.zip` (manifest at the zip root).
- [ ] Load `dist/phishguard/` via chrome://extensions → Developer mode → Load unpacked, and run the manual tests below.

## 3. Manual tests (nothing here has been run in a real Chrome yet)
- [ ] Host store/test-page.html; red and dashed outlines appear as labelled; clicking a red link shows the dialog;
      Escape and the default button both mean “don’t open”.
- [ ] Host store/test-login-page.html on a non-local address: a full-page warning appears, listing the brand claim
      and the cross-site password form. On localhost or a private address it must NOT warn (those are exempt).
- [ ] Wrapped links on the test page (Safe Links, Google, Facebook, Proofpoint, open redirect) are outlined red and the
      dialog names the real destination; the two control links are not outlined.
- [ ] The test page's homoglyph link (xn--pypal-4ve.example) is red and its dialog says the name mixes alphabets /
      imitates paypal.com; the honest “Bücher” control is not outlined. Also try a few real international sites you use.
- [ ] A real login page you use (your bank, GitHub, Microsoft 365) shows no warning. Try several; these are the
      false positives that matter most.
- [ ] Popup shows verdict and reasons; the Trust button is hidden on shared-hosting domains.
- [ ] Turn on “Block risky pages before they load”: Chrome shows its permission prompt; `http://192.0.2.10/account/verify`
      lands on the blocked page; “Go back”, “Continue anyway”, “Always trust” and “Report as safe” each work.
- [ ] Turn the option off: the permission is removed and blocking stops.
- [ ] With the blocklist option on: the first lookup downloads the list; in the service worker's DevTools Network tab, ordinary
      sites generate NO requests, and a listed test host triggers exactly one small confirm request.
- [ ] With the server options on: a listed hostname is flagged; a young domain gets an age reason; server down → no errors, local checks still work.
- [ ] Check dark mode for popup, dialog and blocked page.

## 4. Store assets
- [ ] Screenshots, 1280×800, real captures: (1) test page with outlined links; (2) the warning dialog; (3) the popup verdict;
      (4) the blocked page; (5) the popup’s three optional settings with their notes.
- [ ] Small promo tile: store/promo-small-440x280.png (generated; regenerate with `python3 tools/make-icons.py`).

## 5. Policy and listing
- [ ] Fill and publish store/PRIVACY.md at its own URL; put the URL in LISTING.md and the dashboard.
- [ ] Paste LISTING.md and PERMISSIONS.md text into the dashboard; complete the privacy-practices form.
- [ ] Host the test page and paste the reviewer instructions.
- [ ] Register a developer account (one-time registration fee), upload the zip, submit.

## Expect scrutiny
The content script runs on all http(s) pages and there is an optional browsing-history permission, which are the kinds
of requests that draw closer review. Clear, honest justifications and a policy that matches the code are what to lean on.
