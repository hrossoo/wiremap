// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/// A deployment that asks for a password can sign a page out from under itself: the
/// session runs out, or someone signs out in another tab. What the page did then was show
/// "Not signed in" against every panel on screen, which explains nothing and offers no way
/// back. The two cases below are easy to get the wrong way round, and getting them wrong
/// is invisible in ordinary use: on a deployment the page would hang on dead panels, and
/// locally a mistyped token would bounce you to a sign-in page this engine does not have.

const fetchMock = vi.fn()
const assign = vi.fn()

/// Module state is settled at import time (the token, and which kind of engine this is),
/// so each case gets a fresh copy of the module.
async function freshApi() {
  vi.resetModules()
  const mod = await import('./api')
  mod.leaveFor.page = assign
  return mod
}

const reply = (status: number, body: unknown) =>
  Promise.resolve({
    ok: status >= 200 && status < 300,
    status,
    statusText: 'Unauthorized',
    json: () => Promise.resolve(body),
  } as Response)

beforeEach(() => {
  fetchMock.mockReset()
  vi.stubGlobal('fetch', fetchMock)
  assign.mockReset()
  sessionStorage.clear()
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('losing a signed-in session', () => {
  it('sends the browser to the sign-in page', async () => {
    const { api } = await freshApi()
    fetchMock.mockReturnValue(
      reply(401, { error: 'Not signed in.', login_required: true }),
    )

    await expect(api.listSessions()).rejects.toThrow('Not signed in.')

    expect(assign).toHaveBeenCalledWith('/login')
  })

  it('stays put when this engine has no sign-in page', async () => {
    const { api } = await freshApi()
    // The local engine's 401: the token is wrong. There is nowhere to send anyone, and
    // the error itself is the useful thing to read.
    fetchMock.mockReturnValue(reply(401, { error: 'Bad token.' }))

    await expect(api.listSessions()).rejects.toThrow('Bad token.')

    expect(assign).not.toHaveBeenCalled()
  })

  it('leaves other failures alone', async () => {
    const { api } = await freshApi()
    fetchMock.mockReturnValue(reply(500, { error: 'tshark fell over.' }))

    await expect(api.listSessions()).rejects.toThrow('tshark fell over.')

    expect(assign).not.toHaveBeenCalled()
  })
})

describe('which kind of engine this is', () => {
  it('counts a signed-in browser as allowed to talk, with no token', async () => {
    const mod = await freshApi()
    expect(mod.hasToken()).toBe(false)

    fetchMock.mockReturnValue(reply(200, { login_required: true }))
    await mod.initAuth()

    expect(mod.isLoginMode()).toBe(true)
    expect(mod.hasToken()).toBe(true)
  })

  it('still wants a token from an engine that mints one', async () => {
    const mod = await freshApi()
    fetchMock.mockReturnValue(reply(200, { login_required: false }))
    await mod.initAuth()

    expect(mod.isLoginMode()).toBe(false)
    expect(mod.hasToken()).toBe(false)
  })

  it('does not get stuck when the engine cannot be reached', async () => {
    const mod = await freshApi()
    fetchMock.mockRejectedValue(new Error('connection refused'))

    await expect(mod.initAuth()).resolves.toBeUndefined()
    expect(mod.isLoginMode()).toBe(false)
  })
})
