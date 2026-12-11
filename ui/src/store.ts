import { create } from 'zustand'
import { api, subscribe } from './api'
import type {
  CaptureStatus,
  ConfigFormat,
  Flag,
  GeoStatus,
  Interface,
  Model,
  SessionMeta,
  SessionSummary,
  ToolStatus,
  Zone,
} from './types'

export type Tab =
  | 'inventory'
  | 'external'
  | 'flows'
  | 'objects'
  | 'flags'
  | 'credentials'
  | 'packets'

/// How much of a crowded map to draw. The map also uses the size of the window, so a
/// larger screen shows more at every setting; this is the deliberate override.
export type Detail = 'grouped' | 'more' | 'everything'

export const DETAIL_STEPS: Detail[] = ['grouped', 'more', 'everything']

interface BuildStatus {
  session: string
  source: string
  packets: number
  total: number | null
}

interface State {
  // --- engine
  tools: ToolStatus | null
  geo: GeoStatus | null
  formats: ConfigFormat[]
  interfaces: Interface[]
  connected: boolean

  // --- sessions
  sessions: SessionSummary[]
  session: SessionMeta | null
  model: Model | null
  loading: boolean
  building: BuildStatus | null
  error: string | null
  uploading: { name: string; fraction: number } | null

  // --- live capture
  capture: CaptureStatus | null
  /// The model from the capture in progress, which replaces the stored one while running.
  liveModel: Model | null

  // --- view
  selected: string | null
  hover: string | null
  search: string
  tab: Tab
  /// A protocol group id, as the model lists them: everything narrows to it.
  protocol: string | null
  /// A zone id the map and tables are narrowed to.
  zone: string | null
  /// Map density, over and above what the window size allows.
  detail: Detail
  /// Groups the person has opened out on the map, by group key.
  expanded: string[]
  /// The packet the inspector is showing.
  packet: number | null
  /// Which capture that frame number belongs to. Frame numbers start again at 1 in every
  /// capture, so a number on its own names a different packet in each one: following
  /// "frame 1234" from a file carved out of the second capture used to open frame 1234 of
  /// the first, under the same heading, as though it were the evidence.
  packetSource: string | null
  /// Bucket range the timeline is filtered to, or null for the whole capture.
  window: [number, number] | null
  playing: boolean
  playhead: number | null
  showLabels: boolean
  animate: boolean
  inspectorOpen: boolean

  /// How big the person has made each area, in pixels, or null where they have not said
  /// and the built-in size is used. Kept per session, beside the pinned device positions,
  /// because how you want the window divided up depends on what you are looking at: a
  /// session full of carved files wants a tall table, one you are reading a map from wants
  /// the map.
  panes: Panes

  // --- actions
  init: () => Promise<void>
  refreshSessions: () => Promise<void>
  openSession: (id: string) => Promise<void>
  closeSession: () => void
  createSession: (name: string) => Promise<string>
  deleteSession: (id: string) => Promise<void>
  renameSession: (id: string, name: string) => Promise<void>
  reloadModel: () => Promise<void>
  uploadFiles: (files: File[]) => Promise<void>
  addFilesByPath: (paths: string[]) => Promise<void>
  removeSource: (sourceId: string) => Promise<void>
  startCapture: (iface: string) => Promise<void>
  stopCapture: () => Promise<void>
  select: (id: string | null) => void
  setHover: (id: string | null) => void
  setSearch: (q: string) => void
  setTab: (t: Tab) => void
  setProtocol: (p: string | null) => void
  setZone: (z: string | null) => void
  setDetail: (d: Detail) => void
  toggleExpanded: (group: string) => void
  /// Puts every opened-out group back. Opening one is a click on the node that stands
  /// for it; that node is then gone, so without this there is nothing left to click and
  /// the group stays open for the rest of the session.
  collapseGroups: () => void
  selectPacket: (frame: number | null, source?: string | null) => void
  clearFilters: () => void
  setWindow: (w: [number, number] | null) => void
  setPlaying: (p: boolean) => void
  setPlayhead: (p: number | null) => void
  toggleLabels: () => void
  toggleAnimate: () => void
  toggleInspector: () => void
  /// Sets one area's size. `commit` writes it to the session; a drag passes false while
  /// the pointer is moving and true when it is let go, so a drag is one write rather than
  /// one per pixel.
  setPane: (which: keyof Panes, px: number | null, commit?: boolean) => void
  /// Puts the session list in this order and remembers it.
  reorderSessions: (ids: string[]) => Promise<void>
  dismissError: () => void
}

export interface Panes {
  /// Width of the details panel down the right.
  inspector: number | null
  /// Height of the traffic-over-time strip.
  timeline: number | null
  /// Height of the tables along the bottom.
  tables: number | null
}

export const NO_PANES: Panes = { inspector: null, timeline: null, tables: null }

/// What each area may be dragged to. The smallest sizes are what the thing inside still
/// reads as itself rather than a sliver; the map's own minimum is what is left over, and
/// is enforced where the dividers are drawn.
export const PANE_LIMITS: Record<keyof Panes, { min: number; max: number; fallback: number }> = {
  // The fallbacks are the sizes these areas had before any of this could be dragged:
  // 22rem of details, 92px of lanes, 18rem of table.
  inspector: { min: 240, max: 900, fallback: 352 },
  timeline: { min: 48, max: 400, fallback: 92 },
  tables: { min: 120, max: 1200, fallback: 288 },
}

export function clampPane(which: keyof Panes, px: number): number {
  const { min, max } = PANE_LIMITS[which]
  return Math.max(min, Math.min(max, Math.round(px)))
}

/// Reads back the sizes stored with a session's layout.
///
/// Anything unrecognised gives null, which means "use the built-in size": the file is on
/// disk and could have been written by an older version, edited by hand, or be from a
/// window far bigger than this one. Each size is clamped on the way in, so a stored width
/// wider than the screen cannot leave the map with no room at all.
export function readPanes(stored: unknown): Panes | null {
  if (!stored || typeof stored !== 'object') return null
  const panes = (stored as { panes?: unknown }).panes
  if (!panes || typeof panes !== 'object') return null
  const read = (which: keyof Panes) => {
    const v = (panes as Record<string, unknown>)[which]
    return typeof v === 'number' && Number.isFinite(v) ? clampPane(which, v) : null
  }
  return { inspector: read('inspector'), timeline: read('timeline'), tables: read('tables') }
}

/// Captures can hold anything; a config file is recognised by extension so it is routed
/// to the configuration parser rather than treated as a capture.
export function kindForFile(name: string): 'capture' | 'config' {
  const lower = name.toLowerCase()
  if (/\.(pcap|pcapng|cap|pcap\.gz|pcapng\.gz)$/.test(lower)) return 'capture'
  if (/\.(cfg|conf|txt|xml|rsc|json|ios|set)$/.test(lower)) return 'config'
  return 'capture'
}

const prefersReducedMotion =
  typeof window !== 'undefined' &&
  window.matchMedia?.('(prefers-reduced-motion: reduce)').matches === true

export const useStore = create<State>((set, get) => ({
  tools: null,
  geo: null,
  formats: [],
  interfaces: [],
  connected: false,
  sessions: [],
  session: null,
  model: null,
  loading: false,
  building: null,
  error: null,
  uploading: null,
  capture: null,
  liveModel: null,
  selected: null,
  hover: null,
  search: '',
  tab: 'inventory',
  protocol: null,
  zone: null,
  detail: 'grouped',
  expanded: [],
  packet: null,
  packetSource: null,
  window: null,
  playing: false,
  playhead: null,
  showLabels: true,
  animate: !prefersReducedMotion,
  inspectorOpen: true,
  panes: NO_PANES,

  init: async () => {
    try {
      const [doctor, sessions] = await Promise.all([api.doctor(), api.listSessions()])
      set({
        tools: doctor.tools,
        geo: doctor.geo,
        formats: doctor.formats,
        sessions,
        connected: true,
      })
      if (doctor.tools.can_capture) {
        api.interfaces().then((interfaces) => set({ interfaces })).catch(() => {})
      }
      // Pick up a capture that was already running, e.g. after a reload.
      const cap = await api.captureStatus().catch(() => null)
      if (cap?.running && cap.status) {
        set({ capture: cap.status, liveModel: cap.model ?? null })
      }
    } catch (e) {
      set({ error: e instanceof Error ? e.message : String(e), connected: false })
    }

    subscribe((ev) => {
      const s = get()
      switch (ev.type) {
        case 'build-progress':
          set({
            building: {
              session: ev.session,
              source: ev.source,
              packets: ev.packets,
              total: ev.total,
            },
          })
          break
        case 'model-changed':
          if (s.session?.id === ev.session) void s.reloadModel()
          void s.refreshSessions()
          break
        case 'capture':
          set({ capture: ev.status })
          if (ev.status.running) {
            api
              .captureStatus()
              .then((r) => set({ liveModel: r.model ?? null }))
              .catch(() => {})
          }
          break
        case 'sessions-changed':
          void s.refreshSessions()
          break
      }
    })
  },

  refreshSessions: async () => {
    try {
      set({ sessions: await api.listSessions() })
    } catch (e) {
      set({ error: e instanceof Error ? e.message : String(e) })
    }
  },

  setPane: (which, px, commit = true) => {
    const panes = { ...get().panes, [which]: px === null ? null : clampPane(which, px) }
    set({ panes })
    if (!commit) return
    const id = get().session?.id
    // Only the sizes are sent. The engine merges what it is given into the rest of the
    // layout, so saving these does not disturb where the devices were dragged to.
    if (id) void api.saveLayout(id, { panes }).catch(() => {})
  },

  reorderSessions: async (ids) => {
    const by = new Map(get().sessions.map((s) => [s.id, s]))
    const next = ids.map((id) => by.get(id)).filter((s): s is SessionSummary => Boolean(s))
    // Shown in the new order straight away; if the engine refuses, the list is fetched
    // again so nothing is left showing an order that was not stored.
    set({ sessions: next })
    try {
      await api.setSessionOrder(ids)
    } catch (e) {
      set({ error: e instanceof Error ? e.message : String(e) })
      void get().refreshSessions()
    }
  },

  openSession: async (id) => {
    set({
      loading: true,
      error: null,
      selected: null,
      window: null,
      search: '',
      protocol: null,
      zone: null,
      expanded: [],
      packet: null,
      packetSource: null,
      // Cleared rather than carried over: these belong to the session being left.
      panes: NO_PANES,
    })
    try {
      const session = await api.getSession(id)
      set({ session })
      // Both before the map appears, and both in the one update. Fetching the sizes
      // afterwards meant the map was mounted and framed for areas of the built-in size,
      // and then the saved sizes arrived and the space it had been framed for shrank
      // under it — the map is not refitted on a resize, by design, so it stayed framed
      // for a window it no longer had. On this machine that was a race; over a network
      // it would lose every time.
      const [model, saved] = await Promise.all([
        api.model(id),
        api.layout(id).catch(() => null),
      ])
      const panes = readPanes(saved)
      set({ model, loading: false, building: null, ...(panes ? { panes } : {}) })
    } catch (e) {
      set({ loading: false, building: null, error: e instanceof Error ? e.message : String(e) })
    }
  },

  closeSession: () => set({ session: null, model: null, selected: null, window: null }),

  createSession: async (name) => {
    const meta = await api.createSession(name)
    await get().refreshSessions()
    return meta.id
  },

  deleteSession: async (id) => {
    await api.deleteSession(id)
    if (get().session?.id === id) get().closeSession()
    await get().refreshSessions()
  },

  renameSession: async (id, name) => {
    const meta = await api.renameSession(id, name)
    if (get().session?.id === id) set({ session: meta })
    await get().refreshSessions()
  },

  reloadModel: async () => {
    const id = get().session?.id
    if (!id) return
    try {
      const [session, model] = await Promise.all([api.getSession(id), api.model(id)])
      set({ session, model, building: null })
    } catch (e) {
      set({ building: null, error: e instanceof Error ? e.message : String(e) })
    }
  },

  uploadFiles: async (files) => {
    const id = get().session?.id
    if (!id) return
    for (const file of files) {
      set({ uploading: { name: file.name, fraction: 0 } })
      try {
        await api.uploadSource(id, file, kindForFile(file.name), (fraction) =>
          set({ uploading: { name: file.name, fraction } }),
        )
      } catch (e) {
        set({ error: e instanceof Error ? e.message : String(e) })
      }
    }
    set({ uploading: null })
    await get().reloadModel()
    await get().refreshSessions()
  },

  /// In the desktop app a dropped file arrives as a real path, so the engine reads it
  /// where it already is instead of the bytes being uploaded through the browser.
  addFilesByPath: async (paths) => {
    let id = get().session?.id
    if (!id) {
      const first = paths[0]?.split('/').pop() ?? 'Dropped capture'
      id = await get().createSession(first.replace(/\.(pcap|pcapng|cap|gz)$/i, ''))
      await get().openSession(id)
    }
    for (const path of paths) {
      const name = path.split('/').pop() ?? path
      set({ uploading: { name, fraction: 1 } })
      try {
        await api.addSourceByPath(id, path, kindForFile(name))
      } catch (e) {
        set({ error: e instanceof Error ? e.message : String(e) })
      }
    }
    set({ uploading: null })
    await get().reloadModel()
    await get().refreshSessions()
  },

  removeSource: async (sourceId) => {
    const id = get().session?.id
    if (!id) return
    try {
      await api.removeSource(id, sourceId)
      await get().reloadModel()
    } catch (e) {
      set({ error: e instanceof Error ? e.message : String(e) })
    }
  },

  startCapture: async (iface) => {
    const id = get().session?.id
    if (!id) return
    try {
      const status = await api.startCapture(id, iface)
      set({ capture: status, error: null })
    } catch (e) {
      set({ error: e instanceof Error ? e.message : String(e) })
    }
  },

  stopCapture: async () => {
    try {
      await api.stopCapture()
      set({ capture: null, liveModel: null })
      await get().reloadModel()
      await get().refreshSessions()
    } catch (e) {
      set({ error: e instanceof Error ? e.message : String(e) })
    }
  },

  select: (id) => set({ selected: id, inspectorOpen: id ? true : get().inspectorOpen }),
  setHover: (id) => set({ hover: id }),
  setSearch: (q) => set({ search: q }),
  setTab: (t) => set({ tab: t }),
  setProtocol: (p) => set({ protocol: p }),
  setZone: (z) => set({ zone: z }),
  setDetail: (d) => set({ detail: d }),
  collapseGroups: () => set({ expanded: [] }),
  toggleExpanded: (group) => {
    const open = get().expanded
    set({
      expanded: open.includes(group) ? open.filter((g) => g !== group) : [...open, group],
    })
  },
  selectPacket: (frame, source) => set({ packet: frame, packetSource: source ?? null }),
  clearFilters: () => set({ protocol: null, zone: null, search: '', window: null }),
  setWindow: (w) => set({ window: w }),
  setPlaying: (p) => set({ playing: p }),
  setPlayhead: (p) => set({ playhead: p }),
  toggleLabels: () => set({ showLabels: !get().showLabels }),
  toggleAnimate: () => set({ animate: !get().animate }),
  toggleInspector: () => set({ inspectorOpen: !get().inspectorOpen }),
  dismissError: () => set({ error: null }),
}))

/// The model on show: the running capture's while one is live, otherwise the stored one.
export function activeModel(s: State): Model | null {
  if (s.capture?.running && s.capture.session === s.session?.id && s.liveModel) return s.liveModel
  return s.model
}

/// Flag severity per host, for the outlines on the map.
export function flaggedHosts(flags: Flag[]): Map<string, 'high' | 'medium' | 'low' | 'info'> {
  const order = { high: 3, medium: 2, low: 1, info: 0 } as const
  const out = new Map<string, 'high' | 'medium' | 'low' | 'info'>()
  for (const f of flags) {
    for (const h of f.hosts) {
      const prev = out.get(h)
      if (!prev || order[f.severity] > order[prev]) out.set(h, f.severity)
    }
  }
  return out
}

/// One searchable string per host, built once per model.
///
/// Rebuilding these on every keystroke made search take over a second on a capture with
/// a few thousand devices, which is exactly when search matters most.
const searchIndexes = new WeakMap<Model, { id: string; text: string }[]>()

function searchIndex(model: Model) {
  let index = searchIndexes.get(model)
  if (!index) {
    index = model.hosts.map((h) => ({
      id: h.id,
      text: [
        h.label,
        h.mac ?? '',
        ...h.ips,
        ...h.names.map((n) => n.name),
        h.vendor ?? '',
        ...h.roles,
        h.device_type,
        h.subnet ?? '',
        h.domain ?? '',
        h.place?.country ?? '',
        h.place?.organisation ?? '',
        ...h.listening_ports.map(String),
      ]
        .join(' ')
        .toLowerCase(),
    }))
    searchIndexes.set(model, index)
  }
  return index
}

/// Hosts matching a search, over everything a person would think to type.
export function searchMatches(model: Model, query: string): Set<string> | null {
  const q = query.trim().toLowerCase()
  if (!q) return null
  const out = new Set<string>()
  for (const entry of searchIndex(model)) {
    if (entry.text.includes(q)) out.add(entry.id)
  }
  return out
}

/// The zone a host is in, and the zones inside a zone.
export function zonesById(model: Model): Map<string, Zone> {
  return new Map(model.zones.map((z) => [z.id, z]))
}

/// Every host a zone covers, including the zones nested inside it: asking for a country
/// gives every host in every network placed there.
export function hostsInZone(model: Model, zoneId: string): Set<string> {
  const out = new Set<string>()
  const wanted = new Set<string>([zoneId])
  // One pass is enough: zones nest one deep (a region holding networks).
  for (const z of model.zones) {
    if (z.parent && wanted.has(z.parent)) wanted.add(z.id)
  }
  for (const z of model.zones) {
    if (wanted.has(z.id)) for (const h of z.host_ids) out.add(h)
  }
  return out
}

/// Hosts that took part in a protocol group's conversations.
export function hostsUsingProtocol(model: Model, protocolId: string): Set<string> {
  const group = model.protocols.find((g) => g.id === protocolId)
  const apps = new Set(group ? group.apps : [])
  const out = new Set<string>()
  for (const f of model.flows) {
    if (apps.has(f.app)) {
      out.add(f.a)
      out.add(f.b)
    }
  }
  return out
}

/// The hosts left after the search, the chosen protocol and the chosen zone are applied.
///
/// `null` means "no filter at all", which the map and the tables both treat as "show
/// everything" rather than as an empty result.
export function filteredHosts(
  model: Model,
  opts: { search?: string; protocol?: string | null; zone?: string | null },
): Set<string> | null {
  const sets: Set<string>[] = []
  const bySearch = searchMatches(model, opts.search ?? '')
  if (bySearch) sets.push(bySearch)
  if (opts.protocol) sets.push(hostsUsingProtocol(model, opts.protocol))
  if (opts.zone) sets.push(hostsInZone(model, opts.zone))
  if (sets.length === 0) return null
  // Intersect: each filter narrows the last.
  return sets.reduce((acc, s) => new Set([...acc].filter((id) => s.has(id))))
}

/// Whether anything is narrowing the view, which is what the "clear" control needs.
export function hasFilters(s: {
  search: string
  protocol: string | null
  zone: string | null
  window: [number, number] | null
}): boolean {
  return !!(s.search.trim() || s.protocol || s.zone || s.window)
}

/// Share of each link's traffic that falls inside the chosen time window, which is what
/// makes the map's particles follow the timeline selection.
export function rateForWindow(model: Model, window: [number, number] | null): Map<string, number> | null {
  if (!window) return null
  const [lo, hi] = window
  const out = new Map<string, number>()
  for (const s of model.timeline.by_link) {
    let inside = 0
    let total = 0
    for (const [bucket, bytes] of s.points) {
      total += bytes
      if (bucket >= lo && bucket <= hi) inside += bytes
    }
    out.set(s.key, total > 0 ? inside / total : 0)
  }
  return out
}
