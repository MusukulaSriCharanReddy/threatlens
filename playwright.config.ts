import { defineConfig, devices } from "@playwright/test";

const APP_PORT = 8797;
const FIXTURE_PORT = 8796;

export default defineConfig({
  testDir: "e2e",
  timeout: 45_000,
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["github"], ["list"]] : "list",
  use: {
    baseURL: `http://localhost:${APP_PORT}`,
    trace: "retain-on-failure",
    // Set PLAYWRIGHT_CHANNEL=chrome to use an installed Chrome instead of downloading Chromium.
    channel: process.env.PLAYWRIGHT_CHANNEL || undefined
  },
  projects: [
    { name: "desktop", use: { ...devices["Desktop Chrome"] } },
    { name: "mobile", use: { ...devices["Pixel 7"] } }
  ],
  webServer: [
    {
      command: "node e2e/fixtures/phishing-site.mjs",
      url: `http://localhost:${FIXTURE_PORT}/blog`,
      env: { FIXTURE_PORT: String(FIXTURE_PORT) },
      reuseExistingServer: false
    },
    {
      // Requires `npm run build`. Private networks are allowed only so the server can reach the local fixture site.
      command: "node packages/server/dist/index.js",
      url: `http://localhost:${APP_PORT}/api/health`,
      env: {
        PORT: String(APP_PORT),
        DATA_DIR: "test-results/e2e-data",
        FETCH_ALLOW_PRIVATE_NETWORKS: "true",
        LOG_REQUESTS: "false"
      },
      reuseExistingServer: false
    }
  ]
});
