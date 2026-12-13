// Real-browser tests: loads the unpacked extension into Chromium and drives store/test-page.html.
//
// STATUS: written but NOT yet run (the sandbox these were authored in has no browser). Run locally:
//     npx playwright install chromium
//     npm run test:e2e
// Notes on what can't be automated here:
//  - The dialog lives in a CLOSED shadow root on purpose, so Playwright can't query inside it. These
//    tests assert on its host element and on keyboard behaviour (the safe button is focused by default).
//  - The popup reads the *active tab*, which is the popup itself when opened as a tab, so it isn't covered.
//  - "Block before load" needs Chrome's permission prompt, which can't be accepted from automation.
const { test: base, expect, chromium } = require('@playwright/test');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const PAGE = fs.readFileSync(path.join(ROOT, 'store', 'test-page.html'));
const LOGIN_PAGE = fs.readFileSync(path.join(ROOT, 'store', 'test-login-page.html'));

const test = base.extend({
  server: [async ({}, use) => {
    const srv = http.createServer((req, res) => { res.setHeader('content-type', 'text/html'); res.end(req.url.startsWith('/login') ? LOGIN_PAGE : PAGE); });
    await new Promise(r => srv.listen(0, r));
    await use('http://localhost:' + srv.address().port + '/');
    srv.close();
  }, { scope: 'test' }],

  context: async ({}, use) => {
    const ctx = await chromium.launchPersistentContext('', {
      channel: 'chromium', // the new headless mode, which supports extensions
      args: ['--disable-extensions-except=' + ROOT, '--load-extension=' + ROOT,
        '--host-resolver-rules=MAP demo-host.example 127.0.0.1'] // PhishGuard exempts localhost/private addresses, so use a public-looking name
    });
    await use(ctx);
    await ctx.close();
  },

  extensionId: async ({ context }, use) => {
    let [sw] = context.serviceWorkers();
    if (!sw) sw = await context.waitForEvent('serviceworker');
    await use(new URL(sw.url()).host);
  }
});

const DIALOG_HOST = 'html > div[style*="2147483647"]'; // the closed-shadow host element is visible, its contents are not

test('outlines exactly the links the test page labels', async ({ context, server }) => {
  const page = await context.newPage();
  await page.goto(server);
  await expect(page.locator('a.pg-high')).toHaveCount(10);
  await expect(page.locator('a.pg-medium')).toHaveCount(2);
  for (const a of await page.locator('a[data-expect="low"]').all()) {
    await expect(a).not.toHaveClass(/pg-/);
  }
});

test('a high-risk link asks first; Escape (the safe default) cancels', async ({ context, server }) => {
  const page = await context.newPage();
  await page.route('https://paypa1.example/**', route => route.fulfill({ body: 'reached' }));
  await page.goto(server);
  await expect(page.locator('a.pg-high').first()).toBeVisible();

  await page.locator('a[href="https://paypa1.example/login"]').click();
  await expect(page.locator(DIALOG_HOST)).toHaveCount(1);
  expect(page.url()).toBe(server);

  await page.keyboard.press('Escape');
  await expect(page.locator(DIALOG_HOST)).toHaveCount(0);
  expect(page.url()).toBe(server);
});

test('"Open anyway" lets the navigation through', async ({ context, server }) => {
  const page = await context.newPage();
  await page.route('https://paypa1.example/**', route => route.fulfill({ body: 'reached' }));
  await page.goto(server);
  await expect(page.locator('a.pg-high').first()).toBeVisible();

  await page.locator('a[href="https://paypa1.example/login"]').click();
  await expect(page.locator(DIALOG_HOST)).toHaveCount(1);
  await page.keyboard.press('Tab');   // focus moves from "Don’t open it" to "Open anyway"
  await page.keyboard.press('Enter');
  await page.waitForURL('https://paypa1.example/login');
});

test('medium-risk links are outlined but navigate normally', async ({ context, server }) => {
  const page = await context.newPage();
  await page.route('https://evil.example/**', route => route.fulfill({ body: 'reached' }));
  await page.goto(server);
  await expect(page.locator('a.pg-medium').first()).toBeVisible();
  await page.locator('a[href="https://evil.example/signin"]').click();
  await page.waitForURL('https://evil.example/signin');
  await expect(page.locator(DIALOG_HOST)).toHaveCount(0);
});

test('the blocked page degrades safely when it has no record', async ({ context, extensionId }) => {
  const page = await context.newPage();
  await page.goto('chrome-extension://' + extensionId + '/blocked.html');
  await expect(page.locator('#continue')).toBeHidden();
  await expect(page.locator('#report')).toBeHidden();
  await expect(page.locator('#back')).toBeVisible();
});

test('the popup opens without errors', async ({ context, extensionId }) => {
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.goto('chrome-extension://' + extensionId + '/popup.html');
  await expect(page.locator('#title')).not.toHaveText('Checking…'); // finished rendering (as the "can’t be checked" state)
  expect(errors).toEqual([]);
});

test('a fake “PayPal” login whose form posts to another site gets a full-page warning', async ({ context, server }) => {
  const page = await context.newPage();
  const port = new URL(server).port;
  await page.goto('http://demo-host.example:' + port + '/login');
  await expect(page.locator(DIALOG_HOST)).toHaveCount(1);
  await page.keyboard.press('Escape'); // the safe default: go back (here: no history, so the page becomes about:blank)
  await expect(page.locator(DIALOG_HOST)).toHaveCount(0);
});
