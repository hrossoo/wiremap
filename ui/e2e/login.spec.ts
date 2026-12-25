/// Signing in, when the engine is told to ask for a name and a password.
///
/// This exists because a content-security policy was published that forbade the login
/// page's own request to the engine. The page rendered perfectly, the form worked, the
/// button depressed, and nobody could ever sign in. No unit test noticed, because the
/// policy is only enforced by a browser. So these sign in for real, and fail if the
/// browser reports a policy violation.
///
/// Two engines are used. One speaks TLS, which is the arrangement every browser supports
/// and the one a deployment reachable from anywhere has to use anyway. The other is on
/// plain loopback, which is the convenient case and the one that depends on the browser
/// treating `127.0.0.1` as trustworthy — Chromium does, and WebKit on Linux does not, so
/// that test says which of the two it is rather than simply going red.
///
/// The password is invented here at run time and never reaches a command line or any
/// output: `set-password` reads it from standard input precisely so that it cannot be
/// read out of `ps` by everyone else on the machine.

import { execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { join } from 'node:path'
import { expect, test as base } from '@playwright/test'
import { binary, startEngine, type Running } from './engine'

const USER = 'tester'

/// Puts a password on the storage an engine is about to use.
function givePassword(dataDir: string, password: string): void {
  execFileSync(binary(), ['set-password', '--username', USER], {
    input: `${password}\n`,
    env: { ...process.env, WIREMAP_DATA_DIR: dataDir, RUST_LOG: 'off' },
    stdio: ['pipe', 'ignore', 'pipe'],
  })
}

let plain: Running
let secure: Running
let password: string

base.beforeAll(async () => {
  password = randomBytes(18).toString('base64url')

  plain = await startEngine(['--require-login'], (dataDir) => givePassword(dataDir, password))

  secure = await startEngine(['--require-login'], (dataDir) => {
    givePassword(dataDir, password)
    // Self-signed, naming 127.0.0.1 rather than localhost: the engine listens on the
    // address, and a certificate naming the wrong host is a different failure that would
    // only muddy this one. The browsers are told to accept it; what is under test is
    // signing in, not who vouches for the certificate.
    execFileSync(binary(), ['gen-cert', '--host', '127.0.0.1', dataDir], { stdio: 'ignore' })
    return ['--tls-cert', join(dataDir, 'wiremap.crt'), '--tls-key', join(dataDir, 'wiremap.key')]
  })
})

base.afterAll(() => {
  plain?.stop()
  secure?.stop()
})

/// Collects anything the browser refuses on policy grounds. The failure this guards
/// against produced exactly that and nothing else.
function watchForRefusals(page: import('@playwright/test').Page): string[] {
  const refusals: string[] = []
  page.on('console', (msg) => {
    const text = msg.text()
    if (/content security policy|refused to connect|violates/i.test(text)) refusals.push(text)
  })
  return refusals
}

async function signIn(page: import('@playwright/test').Page, pass: string): Promise<boolean> {
  await expect(page.locator('#username')).toBeVisible()
  await page.fill('#username', USER)
  await page.fill('#password', pass)
  await page.click('#go')
  return await page
    .locator('#session-name')
    .waitFor({ state: 'visible', timeout: 20_000 })
    .then(() => true)
    .catch(() => false)
}

base('a name and password let you in over TLS, and the page is allowed to ask', async ({ page }) => {
  const refusals = watchForRefusals(page)
  await page.goto(secure.url)
  const arrived = await signIn(page, password)

  // Asserted first, because when a policy forbids the page its own request this is the
  // reason and the other is only the symptom.
  expect(refusals, 'the browser refused the sign-in page its own request').toEqual([])
  expect(arrived, 'the password was accepted but the application never loaded').toBe(true)
})

base('a wrong password does not let you in', async ({ page }) => {
  await page.goto(secure.url)
  await expect(page.locator('#username')).toBeVisible()
  await page.fill('#username', USER)
  await page.fill('#password', 'not the password')
  await page.click('#go')

  await expect(page.getByRole('alert')).not.toBeEmpty()
  await expect(page.locator('#session-name')).toHaveCount(0)
})

base('on plain loopback, signing in works wherever the browser keeps the cookie', async ({
  page,
  browserName,
}) => {
  const refusals = watchForRefusals(page)
  await page.goto(plain.url)
  const arrived = await signIn(page, password)

  expect(refusals, 'the browser refused the sign-in page its own request').toEqual([])
  if (arrived) return

  // It did not get in, and the policy is not the reason. The session cookie is marked
  // `Secure` whether or not the engine is speaking TLS, so the remaining explanation is
  // a browser that will not keep such a cookie from a plain-HTTP address. Browsers are
  // allowed to differ here — WebKit on Linux does — and that is a documented limitation
  // with a documented answer, TLS, which the test above covers. Anything else is a real
  // failure and is reported as one.
  const kept = await page.context().cookies()
  const sessionCookie = kept.find((c) => c.name.includes('wiremap'))
  expect(
    sessionCookie,
    'signing in failed for some reason other than the browser dropping the cookie',
  ).toBeUndefined()
  base.skip(
    true,
    `${browserName} will not keep a Secure cookie from a plain-HTTP loopback address; ` +
      'TLS is the supported arrangement for it and is covered above',
  )
})
