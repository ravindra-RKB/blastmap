import { defineConfig } from '@playwright/test'

// The tests start their own fake GitHub and BlastMap. They need PostgreSQL:
//   docker compose --profile test up -d testdb
// CHANNEL=msedge or CHANNEL=chrome uses an installed browser.
const channel = process.env.CHANNEL

export default defineConfig({
  testDir: 'e2e',
  globalSetup: './e2e/setup.ts',
  timeout: 30_000,
  retries: 0,
  workers: 1,
  reporter: 'list',
  use: { baseURL: process.env.E2E_URL ?? '', trace: 'retain-on-failure', ...(channel ? { channel } : {}) },
})
