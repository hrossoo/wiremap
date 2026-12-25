/// Starts a real engine for the browser tests to drive.
///
/// These tests exist because the unit suites cannot see the bugs that matter most. A
/// content-security policy that forbids the login page's own fetch, a canvas that never
/// gets drawn on, a drag that moves things on screen but never saves — every one of those
/// passed hundreds of green unit tests and only showed itself when the real binary served
/// a real browser. So this harness runs the shipped binary, with the interface compiled
/// into it, and talks to it the way a person does.
///
/// One engine per worker, each with its own storage, so the suite can run in parallel and
/// never touches the sessions belonging to whoever is running it.

import { test as base } from '@playwright/test'
import { spawn, type ChildProcess } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
export const repoRoot = resolve(here, '../..')
export const fixtures = join(repoRoot, 'fixtures')

/// The engine binary, which has to be one built with the interface inside it.
///
/// `WIREMAP_BIN` wins, which is how the workflow points at its release build. Otherwise
/// whichever of the two profiles was built most recently, because a local run is nearly
/// always testing the thing just rebuilt.
export function binary(): string {
  const fromEnv = process.env.WIREMAP_BIN
  if (fromEnv) {
    if (!existsSync(fromEnv)) throw new Error(`WIREMAP_BIN is set to ${fromEnv}, which does not exist`)
    return fromEnv
  }
  const built = ['release', 'debug']
    .map((profile) => join(repoRoot, 'target', profile, 'wiremap-engine'))
    .filter((p) => existsSync(p))
    .sort((a, b) => statSync(b).mtimeMs - statSync(a).mtimeMs)
  if (!built.length) {
    throw new Error(
      'there is no engine binary to test. The interface is compiled into it, so both halves\n' +
        'have to be built:\n\n' +
        '    cd ui && npm run build\n' +
        '    cargo build -p wiremap-engine --features embed-ui\n',
    )
  }
  return built[0]
}

export interface Engine {
  /// The address the engine printed, with its one-time token in it. Every test has to
  /// open this rather than the bare origin: each test gets a fresh browser context, so
  /// the token held in session storage is gone and the interface would have nothing to
  /// talk to the engine with.
  url: string
  origin: string
  dataDir: string
  /// Anything the engine wrote to stderr, for when a test fails and the reason is in there.
  stderr: () => string
}

export interface Running extends Engine {
  stop: () => void
}

/// Launches `wiremap-engine serve --json` and waits for it to say where it is listening.
///
/// `prepare` runs against the fresh storage before the engine starts, which is how the
/// sign-in test puts a password there. It may return further arguments, for the ones that
/// name a file inside that storage — a certificate, say, whose path is not known until
/// the directory exists.
export async function startEngine(
  args: string[] = [],
  prepare?: (dataDir: string) => string[] | void,
): Promise<Running> {
  const dataDir = mkdtempSync(join(tmpdir(), 'wiremap-e2e-'))
  const extra = prepare?.(dataDir) ?? []
  const proc: ChildProcess = spawn(binary(), ['serve', '--json', ...args, ...extra], {
    env: {
      ...process.env,
      // No port is asked for, so the engine takes one the operating system hands out and
      // workers cannot collide.
      WIREMAP_DATA_DIR: dataDir,
      // A Wireshark profile with dissectors switched off makes every capture read as
      // empty, which looks exactly like a Wiremap bug and is not one. The suite brings
      // its own empty profile rather than inheriting the one on this machine.
      WIRESHARK_CONFIG_DIR: join(dataDir, 'wireshark'),
      RUST_LOG: 'off',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  })

  let err = ''
  proc.stderr?.on('data', (b: Buffer) => {
    err += b.toString()
  })

  const stop = () => {
    if (!proc.killed) proc.kill('SIGTERM')
    try {
      rmSync(dataDir, { recursive: true, force: true })
    } catch {
      // A session still being written is not worth failing a test over.
    }
  }

  const handshake = await new Promise<{ url: string }>((ok, fail) => {
    let out = ''
    const timer = setTimeout(() => {
      fail(new Error(`the engine did not say it was listening within 30s.\nstdout: ${out}\nstderr: ${err}`))
    }, 30_000)
    const settle = (fn: () => void) => {
      clearTimeout(timer)
      fn()
    }
    proc.on('error', (e) => settle(() => fail(e)))
    proc.on('exit', (code) =>
      settle(() => fail(new Error(`the engine exited with ${code} before listening.\nstderr: ${err}`))),
    )
    proc.stdout?.on('data', (b: Buffer) => {
      out += b.toString()
      // Logging can reach stdout ahead of the handshake, so every line is tried rather
      // than assuming the first one is the answer.
      for (const line of out.split('\n')) {
        try {
          const parsed = JSON.parse(line)
          if (parsed && typeof parsed.url === 'string') {
            settle(() => ok(parsed))
            return
          }
        } catch {
          // Not the handshake line. Keep reading.
        }
      }
    })
  })

  return {
    url: handshake.url,
    origin: new URL(handshake.url).origin,
    dataDir,
    stderr: () => err,
    stop,
  }
}

/// The engine shared by every test this worker runs, in the ordinary one-time-token mode.
// eslint-disable-next-line @typescript-eslint/no-empty-object-type -- no test-scoped
// fixtures are added here, and this is the shape Playwright expects for that.
export const test = base.extend<{}, { engine: Engine }>({
  engine: [
    async ({}, use) => {
      const running = await startEngine()
      await use(running)
      running.stop()
    },
    { scope: 'worker' },
  ],
})

export { expect } from '@playwright/test'
