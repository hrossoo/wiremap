// Talking to the local engine.

import type {
  CaptureStatus,
  ConfigFormat,
  GeoStatus,
  EngineEvent,
  Interface,
  Model,
  ObjectReport,
  Overlap,
  PacketDetail,
  PacketRow,
  SessionMeta,
  SessionSummary,
  Source,
  ToolStatus,
} from './types'

/// The engine mints a token at start-up and puts it in the address it prints. It is kept
/// for the tab's lifetime so a reload does not need the query string again.
function readToken(): string {
  const fromUrl = new URLSearchParams(window.location.search).get('token')
  if (fromUrl) {
    sessionStorage.setItem('wiremap-token', fromUrl)
    // Take the token out of the address bar so it is not left in history.
    const clean = window.location.pathname + window.location.hash
    window.history.replaceState({}, '', clean)
    return fromUrl
  }
  return sessionStorage.getItem('wiremap-token') ?? ''
}

let token = readToken()

/// Whether this engine signs people in instead of using a start-up token. Settled once,
/// before anything is rendered, because the answer decides what the first screen is.
let loginMode = false

/// Ask the engine which kind it is. The engine only serves this page to a signed-in
/// browser when it wants a password, so arriving here at all in that mode means we are
/// in; what this settles is that the missing token is expected rather than a mistake.
export async function initAuth(): Promise<void> {
  try {
    const res = await fetch('/api/auth/state', { credentials: 'same-origin' })
    if (!res.ok) return
    const body = await res.json()
    loginMode = Boolean(body?.login_required)
  } catch {
    // Unreachable engine is handled by the first real request, which says so properly.
  }
}

/// Whether this page is allowed to talk to the engine at all: it has the start-up token,
/// or it is signed in. Without this a signed-in browser was shown the screen telling it
/// to go and find a token, which in that mode does not exist and would not work.
export function hasToken() {
  return token.length > 0 || loginMode
}

export function isLoginMode() {
  return loginMode
}

/// Leaving the page, behind a name that can be replaced. A browser's `location` cannot be
/// stood in for — the standard forbids it — so without this seam the one thing worth
/// checking here, that losing a session takes you to the sign-in page and that a bad token
/// does not, could not be tested at all.
export const leaveFor = { page: (to: string) => window.location.assign(to) }

/// The session token, for the few requests that do not go through `request`.
export function getToken() {
  return token
}

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`/api${path}`, {
    ...init,
    headers: {
      ...(init?.body ? { 'content-type': 'application/json' } : {}),
      ...(token ? { 'x-wiremap-token': token } : {}),
      ...init?.headers,
    },
  })
  if (!res.ok) {
    let message = `${res.status} ${res.statusText}`
    let body: { error?: string; login_required?: boolean } | null = null
    try {
      body = await res.json()
      if (body?.error) message = body.error
    } catch {
      // Keep the status line when the body is not JSON.
    }
    // A signed-in session can end while the page is still open — it was signed out
    // somewhere else, or it simply ran out. Showing "Not signed in" against every panel
    // on the screen explains nothing and offers no way forward, so go to the page that
    // does. Only on a deployment that asks for a password: locally there is nowhere to
    // send anyone, and the token being wrong is a real error worth reading.
    if (res.status === 401 && body?.login_required) {
      leaveFor.page('/login')
    }
    throw new ApiError(message, res.status)
  }
  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

export const api = {
  doctor: () =>
    request<{ tools: ToolStatus; geo: GeoStatus; formats: ConfigFormat[]; version: string }>(
      '/doctor',
    ),
  interfaces: () => request<Interface[]>('/interfaces'),

  listSessions: () => request<{ sessions: SessionSummary[] }>('/sessions').then((r) => r.sessions),
  createSession: (name: string) =>
    request<SessionMeta>('/sessions', { method: 'POST', body: JSON.stringify({ name }) }),
  getSession: (id: string) => request<SessionMeta>(`/sessions/${id}`),
  renameSession: (id: string, name: string) =>
    request<SessionMeta>(`/sessions/${id}`, { method: 'PATCH', body: JSON.stringify({ name }) }),
  setNotes: (id: string, notes: string) =>
    request<SessionMeta>(`/sessions/${id}`, { method: 'PATCH', body: JSON.stringify({ notes }) }),
  deleteSession: (id: string) => request<void>(`/sessions/${id}`, { method: 'DELETE' }),

  model: (id: string) => request<Model>(`/sessions/${id}/model`),
  /// The order the session list has been arranged into. The whole list is sent rather
  /// than one move, so two windows cannot each store half a change.
  setSessionOrder: (ids: string[]) =>
    request<{ order: string[] }>('/session-order', {
      method: 'PUT',
      body: JSON.stringify({ order: ids }),
    }),

  layout: (id: string) => request<Record<string, unknown>>(`/sessions/${id}/layout`),
  saveLayout: (id: string, layout: unknown) =>
    request<void>(`/sessions/${id}/layout`, { method: 'PUT', body: JSON.stringify(layout) }),

  addSourceByPath: (id: string, path: string, kind: 'capture' | 'config' = 'capture') =>
    request<Source>(`/sessions/${id}/sources`, {
      method: 'POST',
      body: JSON.stringify({ path, kind }),
    }),

  /// Sends a dropped file's bytes. `onProgress` reports upload progress, which matters
  /// for a capture of any size.
  uploadSource: (
    id: string,
    file: File,
    kind: 'capture' | 'config' = 'capture',
    onProgress?: (fraction: number) => void,
  ) =>
    new Promise<Source>((resolve, reject) => {
      const xhr = new XMLHttpRequest()
      const q = new URLSearchParams({ filename: file.name, kind })
      xhr.open('PUT', `/api/sessions/${id}/sources/upload?${q}`)
      if (token) xhr.setRequestHeader('x-wiremap-token', token)
      xhr.upload.onprogress = (e) => {
        if (e.lengthComputable && onProgress) onProgress(e.loaded / e.total)
      }
      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          try {
            resolve(JSON.parse(xhr.responseText))
          } catch {
            reject(new ApiError('The engine sent a reply that could not be read.', xhr.status))
          }
        } else {
          let message = `${xhr.status} ${xhr.statusText}`
          try {
            const body = JSON.parse(xhr.responseText)
            if (body?.error) message = body.error
          } catch {
            /* keep the status line */
          }
          reject(new ApiError(message, xhr.status))
        }
      }
      xhr.onerror = () => reject(new ApiError('The upload could not reach the engine.', 0))
      xhr.send(file)
    }),

  removeSource: (id: string, sourceId: string) =>
    request<void>(`/sessions/${id}/sources/${sourceId}`, { method: 'DELETE' }),

  /// Packets matching whatever the view is asking for. Everything given is combined, so
  /// a protocol and an address together mean that device's packets in that protocol.
  packets: (
    id: string,
    opts: {
      source?: string
      stream?: number
      frame?: number
      protocol?: string
      address?: string
      filter?: string
      limit?: number
      offset?: number
    },
  ) => {
    const q = new URLSearchParams()
    for (const [k, v] of Object.entries(opts)) {
      if (v !== undefined && v !== null && v !== '') q.set(k, String(v))
    }
    return request<{ packets: PacketRow[]; filter: string; source: string; offset: number }>(
      `/sessions/${id}/packets?${q}`,
    )
  },

  /// One packet in full. `bytes` adds the hex dump; `reveal` leaves credentials in.
  packetDetail: (
    id: string,
    frame: number,
    opts: { source?: string; bytes?: boolean; reveal?: boolean } = {},
  ) => {
    const q = new URLSearchParams({ frame: String(frame) })
    if (opts.source) q.set('source', opts.source)
    if (opts.bytes) q.set('bytes', 'true')
    if (opts.reveal) q.set('reveal', 'true')
    return request<PacketDetail>(`/sessions/${id}/packet?${q}`)
  },

  /// The files that crossed the network in this session's captures.
  objects: (id: string, opts: { source?: string; force?: boolean } = {}) => {
    const q = new URLSearchParams()
    if (opts.source) q.set('source', opts.source)
    if (opts.force) q.set('force', 'true')
    return request<ObjectReport>(`/sessions/${id}/objects?${q}`)
  },

  /// Where to download one extracted file. The token goes in the address because this is
  /// followed by the browser rather than fetched.
  objectFileUrl: (id: string, source: string, file: string) => {
    const q = new URLSearchParams({ source, file, token })
    return `/api/sessions/${id}/objects/file?${q}`
  },

  reveal: (id: string, source: string, frame: number) =>
    request<{ secret: string | null }>(
      `/sessions/${id}/reveal?source=${encodeURIComponent(source)}&frame=${frame}`,
    ).then((r) => r.secret),

  overlap: (a: string, b: string) => request<Overlap>(`/sessions/${a}/overlap/${b}`),

  startCapture: (session: string, iface: string) =>
    request<CaptureStatus>('/capture/start', {
      method: 'POST',
      body: JSON.stringify({ session, interface: iface }),
    }),
  stopCapture: () => request<CaptureStatus>('/capture/stop', { method: 'POST' }),
  captureStatus: () =>
    request<{ running: boolean; status?: CaptureStatus; model?: Model }>('/capture/status'),
}

/// Subscribes to engine events, reconnecting if the socket drops.
export function subscribe(onEvent: (e: EngineEvent) => void): () => void {
  let socket: WebSocket | null = null
  let closed = false
  let retry = 500

  const connect = () => {
    if (closed) return
    const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws'
    socket = new WebSocket(`${scheme}://${window.location.host}/api/ws?token=${token}`)
    socket.onopen = () => {
      retry = 500
    }
    socket.onmessage = (ev) => {
      try {
        onEvent(JSON.parse(ev.data))
      } catch {
        // Ignore anything that is not an event we understand.
      }
    }
    socket.onclose = () => {
      if (closed) return
      setTimeout(connect, retry)
      retry = Math.min(retry * 2, 10_000)
    }
    socket.onerror = () => socket?.close()
  }
  connect()

  return () => {
    closed = true
    socket?.close()
  }
}

// ---------------------------------------------------------------- formatting

export function humanBytes(n: number): string {
  if (n < 1000) return `${n} B`
  const units = ['kB', 'MB', 'GB', 'TB']
  let v = n / 1000
  let i = 0
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000
    i++
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[i]}`
}

export function humanCount(n: number): string {
  if (n < 1000) return String(n)
  if (n < 1_000_000) return `${(n / 1000).toFixed(n < 10_000 ? 1 : 0)}k`
  return `${(n / 1_000_000).toFixed(1)}M`
}

export function humanDuration(secs: number): string {
  if (!isFinite(secs) || secs <= 0) return '0s'
  if (secs < 1) return `${(secs * 1000).toFixed(0)}ms`
  if (secs < 60) return `${secs.toFixed(secs < 10 ? 1 : 0)}s`
  const m = Math.floor(secs / 60)
  const s = Math.round(secs % 60)
  if (m < 60) return `${m}m ${s}s`
  const h = Math.floor(m / 60)
  return `${h}h ${m % 60}m`
}

export function plural(n: number, one: string, many: string): string {
  return `${humanCount(n)} ${n === 1 ? one : many}`
}
