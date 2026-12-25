import { defineConfig } from '@playwright/test'

/// The browser tests, which drive the shipped binary rather than a development server.
///
/// They are deliberately few. Each one stands for a bug that got past the unit suites and
/// was only visible in a browser, so the suite is a record of the ways this application
/// has actually broken rather than a second attempt at covering everything.
///
/// Both engines matter: Chromium is what development happens in, and WebKit is what the
/// packaged macOS application runs, which until now was never tested at all.
export default defineConfig({
  testDir: './e2e',
  // The test captures are generated, not stored, so a fresh clone has to make them first.
  globalSetup: './e2e/global-setup.ts',
  fullyParallel: true,
  // Each worker starts its own engine process, which reads captures with tshark, so a
  // wide fan-out buys nothing.
  workers: 2,
  forbidOnly: !!process.env.CI,
  // No retries. A test that passes on a second attempt is usually a timing race, and
  // timing races are most of what this suite exists to catch.
  retries: 0,
  reporter: process.env.CI
    ? [['github'], ['html', { open: 'never' }]]
    : [['list'], ['html', { open: 'never' }]],
  use: {
    // Without this the traffic dots never stop moving and the canvas cannot be measured
    // twice and compared. The application reads the same setting to hold them still.
    reducedMotion: 'reduce',
    // The sign-in tests serve TLS with a certificate the engine signs itself, because
    // that is the arrangement every browser supports. Nothing vouches for it and nothing
    // is meant to: what is under test is signing in.
    ignoreHTTPSErrors: true,
    viewport: { width: 1400, height: 900 },
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [
    { name: 'chromium', use: { browserName: 'chromium' } },
    { name: 'webkit', use: { browserName: 'webkit' } },
  ],
})
