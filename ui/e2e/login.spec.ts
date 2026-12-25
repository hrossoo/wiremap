/// Signing in, when the engine is told to ask for a name and a password.
///
/// This exists because a content-security policy was published that forbade the login
/// page's own request to the engine. The page rendered perfectly, the form worked, the
/// button depressed, and nobody could ever sign in. No unit test noticed, because the
/// policy is only enforced by a browser. So this check does the one thing that catches it:
/// signs in for real, and fails if the browser reports a policy violation.
///
/// The password is made up here at run time and never reaches a command line or any
/// output: `set-password` reads it from standard input precisely so it cannot be seen in
/// `ps` by everyone else on the machine.

import { randomBytes } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { expect, test as base } from '@playwright/test'
import { binary, startEngine, type Running } from './engine'

const USER = 'tester'

let engine: Running
let password: string

base.beforeAll(async () => {
  password = randomBytes(18).toString('base64url')
  engine = await startEngine(['--require-login'], (dataDir) => {
    execFileSync(binary(), ['set-password', '--username', USER], {
      input: `${password}\n`,
      env: { ...process.env, WIREMAP_DATA_DIR: dataDir, RUST_LOG: 'off' },
      stdio: ['pipe', 'ignore', 'pipe'],
    })
  })
})

base.afterAll(() => {
  engine?.stop()
})

base('a name and password let you in, and the page is allowed to ask', async ({ page }) => {
  // Anything the browser refuses to do on policy grounds is reported here. The failure
  // being guarded against produced exactly this and nothing else.
  const refusals: string[] = []
  page.on('console', (msg) => {
    const text = msg.text()
    if (/content security policy|refused to connect|violates/i.test(text)) refusals.push(text)
  })

  // In this mode the address carries no token: the sign-in page is what answers.
  await page.goto(engine.url)
  await expect(page.locator('#username')).toBeVisible()

  await page.fill('#username', USER)
  await page.fill('#password', password)
  await page.click('#go')

  // Getting in means the application itself, which only appears once the engine has
  // accepted the password and set its cookie.
  const arrived = await page
    .locator('#session-name')
    .waitFor({ state: 'visible', timeout: 20_000 })
    .then(() => true)
    .catch(() => false)

  // Asserted before the one below, because when a policy forbids the page its own
  // request this is the reason and the other is only the symptom: an application that
  // was never asked for, waited on until the clock runs out.
  expect(refusals, 'the browser refused the sign-in page its own request').toEqual([])
  expect(arrived, 'the password was accepted but the application never loaded').toBe(true)
})

base('a wrong password does not let you in', async ({ page }) => {
  await page.goto(engine.url)
  await page.fill('#username', USER)
  await page.fill('#password', 'not the password')
  await page.click('#go')

  await expect(page.getByRole('alert')).not.toBeEmpty()
  await expect(page.locator('#session-name')).toHaveCount(0)
})
