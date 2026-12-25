/// The handful of things every browser test does: make a session, put a capture in it,
/// go back to the list, open one again.
///
/// Each one waits on something the engine only produces when the work is genuinely
/// finished, rather than on a delay. Adding a capture waits for the source to appear in
/// the bar, because that is written after the packets have been read and the model rebuilt.

import { expect, type Page } from '@playwright/test'
import { join } from 'node:path'
import { fixtures } from './engine'

/// Makes a session and opens it, which is what the button does.
export async function createSession(page: Page, name: string): Promise<void> {
  await page.fill('#session-name', name)
  await page.getByRole('button', { name: 'Create session' }).click()
  // The session is open once the bar carrying its name is on screen.
  await expect(page.locator('button[title="Back to all sessions"]')).toBeVisible()
}

/// Adds a capture from `fixtures/` to the open session and waits for it to be read.
export async function addCapture(page: Page, file: string): Promise<void> {
  await page.locator('input[type="file"]').setInputFiles(join(fixtures, file))
  // Reading a capture runs tshark, so this is given room; the signal is the source
  // appearing in the bar, which happens only after the model has been rebuilt.
  await expect(page.getByRole('button', { name: `Remove ${file} from this session` })).toBeVisible({
    timeout: 120_000,
  })
  await expect(page.locator('main canvas')).toBeAttached()
}

export async function backToSessions(page: Page): Promise<void> {
  await page.locator('button[title="Back to all sessions"]').click()
  await expect(page.locator('#session-name')).toBeVisible()
}

export async function openSession(page: Page, name: string): Promise<void> {
  await page.getByRole('button', { name: `Open session ${name}` }).click()
  await expect(page.locator('button[title="Back to all sessions"]')).toBeVisible()
}

/// Waits for the session list to have actually arrived.
///
/// The box for starting a new session is on screen straight away, while the list itself
/// comes from the engine a moment later — so "the page is up" is not the same as "the
/// sessions are there", and reading the order too early reads an empty list.
export async function waitForSessionList(page: Page, count: number): Promise<void> {
  await expect(page.locator('#session-name')).toBeVisible()
  await expect(page.getByRole('button', { name: /^Open session / })).toHaveCount(count)
}

/// The names in the session list, top to bottom.
export async function sessionOrder(page: Page): Promise<string[]> {
  const labels = await page.getByRole('button', { name: /^Open session / }).evaluateAll((nodes) =>
    nodes.map((n) => n.getAttribute('aria-label') ?? ''),
  )
  return labels.map((l) => l.replace(/^Open session /, ''))
}
