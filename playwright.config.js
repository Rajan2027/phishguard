const { defineConfig } = require('@playwright/test');

module.exports = defineConfig({
  testDir: 'e2e',
  workers: 1,          // one persistent browser profile with the extension loaded
  retries: 0,
  timeout: 30000,
  reporter: 'list'
});
