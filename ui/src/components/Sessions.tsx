import { useCallback, useRef, useState } from 'react'
import { humanBytes, humanCount } from '../api'
import { useStore } from '../store'
import type { SessionSummary } from '../types'

/// The list with one card put at a given place. Exported so the rule can be tested
/// without a pointer. Returns the list it was given, by
/// identity, when the move would do nothing, so a caller can tell "no change" cheaply.
export function moved(list: string[], id: string, to: number): string[] {
  const from = list.indexOf(id)
  if (from < 0 || to < 0 || to >= list.length || to === from) return list
  const next = list.slice()
  next.splice(from, 1)
  next.splice(to, 0, id)
  return next
}

/// Dragging sessions into an order of your own.
///
/// Pointer events rather than HTML drag-and-drop, for two reasons: the window already
/// listens for dropped files everywhere, and the desktop shell takes native file drops
/// over, which is reported to swallow HTML drag events. Pointer events also cover touch,
/// and leave a plain click on a card meaning "open this session".
///
/// While a drag is going on the order shown is held here and nothing is sent; the engine
/// is told once, when the card is let go.
function useReorder(ids: string[]) {
  const reorder = useStore((s) => s.reorderSessions)
  const [dragging, setDragging] = useState<string | null>(null)
  const [preview, setPreview] = useState<string[] | null>(null)
  const cards = useRef(new Map<string, HTMLElement>())

  const register = useCallback((id: string, el: HTMLElement | null) => {
    if (el) cards.current.set(id, el)
    else cards.current.delete(id)
  }, [])

  const shown = preview ?? ids

  const start = (id: string) => (e: React.PointerEvent) => {
    e.preventDefault()
    e.stopPropagation()
    setDragging(id)
    setPreview(ids)
    // The order as it stands during the drag, kept here rather than read back from state:
    // the listeners below are made once, so anything they read from the render they were
    // made in is frozen at the moment the drag started.
    let latest = ids
    // Where each place in the list sits on screen, in list order, as it is right now.
    const slots = ids
      .map((cardId) => cards.current.get(cardId)?.getBoundingClientRect())
      .filter((r): r is DOMRect => Boolean(r))

    const onMove = (ev: PointerEvent) => {
      // Which place in the list the pointer is over, worked out from where the places
      // *are*, measured once when the drag began.
      //
      // Measuring the cards as the drag goes along looks more obvious and does not work:
      // the cards are rearranged as the order changes, the page has not necessarily been
      // redrawn by the time the next movement arrives, and so the measurements describe
      // an arrangement that is one step out of date. Dragging a card to the end of the
      // list left it a place short of the end. The places themselves never move — only
      // which card is sitting in each of them — so they are the thing to measure.
      let to = -1
      let best = Infinity
      slots.forEach((r, i) => {
        const dx = ev.clientX - (r.left + r.width / 2)
        const dy = ev.clientY - (r.top + r.height / 2)
        const d = dx * dx + dy * dy
        if (d < best) {
          best = d
          to = i
        }
      })
      if (to < 0) return
      const next = moved(latest, id, to)
      if (next === latest) return
      latest = next
      setPreview(latest)
    }

    const finish = () => {
      // On window, not on the handle: dragging reorders the cards, and moving a card in
      // the page takes the pointer capture off it, after which the handle never hears
      // that the drag ended. The order was then shown rearranged and silently never
      // saved — it came back as it was on the next reload.
      window.removeEventListener('pointermove', onMove)
      window.removeEventListener('pointerup', finish)
      window.removeEventListener('pointercancel', finish)
      setDragging(null)
      setPreview(null)
      const same = latest.length === ids.length && latest.every((v, i) => v === ids[i])
      if (!same) void reorder(latest)
    }
    window.addEventListener('pointermove', onMove)
    window.addEventListener('pointerup', finish)
    window.addEventListener('pointercancel', finish)
  }

  /// The same thing without a pointer: Alt with an arrow key moves the focused card one
  /// place. Without this the order could only be set by dragging, which is no use to
  /// anyone working by keyboard.
  const nudge = (id: string) => (e: React.KeyboardEvent) => {
    if (!e.altKey) return
    const earlier = e.key === 'ArrowLeft' || e.key === 'ArrowUp'
    const later = e.key === 'ArrowRight' || e.key === 'ArrowDown'
    if (!earlier && !later) return
    e.preventDefault()
    const at = ids.indexOf(id)
    const next = moved(ids, id, earlier ? at - 1 : at + 1)
    if (next !== ids) void reorder(next)
  }

  return { shown, dragging, register, start, nudge }
}

/// The start screen: pick up where you left off, or begin something new.
export function SessionList() {
  const store = useStore()
  const [name, setName] = useState('')
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const byId = new Map(store.sessions.map((s) => [s.id, s]))
  const order = useReorder(store.sessions.map((s) => s.id))

  const create = async () => {
    setBusy(true)
    try {
      const id = await store.createSession(name || defaultName())
      setName('')
      await store.openSession(id)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="mx-auto flex min-h-full w-full max-w-4xl flex-col px-6 py-10">
      <header className="mb-8">
        <div className="flex items-baseline gap-3">
          <h1 className="text-2xl font-semibold tracking-tight">Wiremap</h1>
          <span className="text-sm text-text-dim">network maps from packet captures</span>
        </div>
        <p className="mt-2 max-w-2xl text-sm leading-relaxed text-text-dim">
          A session holds what you are looking at: captures you record here, capture files you
          drop in, and device configuration files. Everything stays on this machine.
        </p>
      </header>

      <ToolWarning />

      <div className="panel mb-8 rounded-xl border p-4">
        <label htmlFor="session-name" className="mb-2 block text-sm font-medium">
          Start a new session
        </label>
        <div className="flex flex-wrap gap-2">
          <input
            id="session-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && !busy && create()}
            placeholder={defaultName()}
            className="min-w-0 flex-1 rounded-md border border-line bg-ink-700 px-3 py-2 text-sm
              placeholder:text-text-dim/60"
          />
          <button className="btn-primary" onClick={create} disabled={busy}>
            {busy ? 'Creating…' : 'Create session'}
          </button>
        </div>
        <p className="mt-2 text-xs text-text-dim">
          Then drop a capture in, or press Capture to record from an interface on this Mac.
        </p>
      </div>

      <h2 className="mb-3 text-sm font-medium text-text-dim">
        {store.sessions.length === 0
          ? 'No sessions yet'
          : `${humanCount(store.sessions.length)} session${store.sessions.length === 1 ? '' : 's'}`}
        {store.sessions.length > 1 && (
          <span className="ml-2 font-normal text-text-dim/70">
            · drag a card by its handle to put them in your own order
          </span>
        )}
      </h2>

      <div className="grid gap-3 sm:grid-cols-2">
        {order.shown.map((id) => {
          const s = byId.get(id)
          if (!s) return null
          return (
            <SessionCard
              key={s.id}
              session={s}
              dragging={order.dragging === s.id}
              register={order.register}
              onGrab={order.start(s.id)}
              onNudge={order.nudge(s.id)}
              onOpen={() => store.openSession(s.id)}
              onDelete={() => setConfirmDelete(s.id)}
            />
          )
        })}
      </div>

      {confirmDelete && (
        <ConfirmDelete
          session={store.sessions.find((s) => s.id === confirmDelete)!}
          onCancel={() => setConfirmDelete(null)}
          onConfirm={async () => {
            await store.deleteSession(confirmDelete)
            setConfirmDelete(null)
          }}
        />
      )}
    </div>
  )
}

function SessionCard({
  session,
  dragging,
  register,
  onGrab,
  onNudge,
  onOpen,
  onDelete,
}: {
  session: SessionSummary
  dragging: boolean
  register: (id: string, el: HTMLElement | null) => void
  onGrab: (e: React.PointerEvent) => void
  onNudge: (e: React.KeyboardEvent) => void
  onOpen: () => void
  onDelete: () => void
}) {
  const captures = session.sources.filter((s) => s.kind !== 'config').length
  const configs = session.sources.filter((s) => s.kind === 'config').length
  return (
    <div
      ref={(el) => register(session.id, el)}
      className={`panel group relative rounded-xl border p-4 transition hover:border-line-bright ${
        dragging ? 'border-sky-400 opacity-70 shadow-xl' : ''
      }`}
    >
      {/* The handle: a card is dragged by this and opened by anywhere else, so neither
          gets in the way of the other. Always rendered rather than appearing on hover,
          because on a touch screen there is no hover to appear on. */}
      <button
        onPointerDown={onGrab}
        onKeyDown={onNudge}
        aria-label={`Move ${session.name}. Hold Alt with an arrow key to move it one place.`}
        title="Drag to reorder · Alt with an arrow key moves it one place"
        className="absolute right-2 top-2 flex h-11 w-11 cursor-grab touch-none items-center justify-center
          rounded-md text-text-dim/50 transition hover:bg-ink-600 hover:text-text
          focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400 active:cursor-grabbing"
      >
        <svg width="10" height="16" viewBox="0 0 10 16" aria-hidden fill="currentColor">
          {[0, 1, 2].map((row) =>
            [0, 1].map((col) => (
              <circle key={`${row}-${col}`} cx={1.5 + col * 7} cy={3 + row * 5} r="1.5" />
            )),
          )}
        </svg>
      </button>
      <button
        onClick={onOpen}
        className="w-full cursor-pointer text-left focus-visible:outline-none"
        aria-label={`Open session ${session.name}`}
      >
        {/* Room on the right for the handle, which is drawn over this row. */}
        <div className="flex items-start justify-between gap-2 pr-12">
          <h3 className="truncate text-sm font-medium">{session.name}</h3>
          {session.flags > 0 && (
            <span className="shrink-0 rounded-full bg-amber-400/15 px-2 py-0.5 text-[11px] font-medium text-amber-300">
              {session.flags} flag{session.flags === 1 ? '' : 's'}
            </span>
          )}
        </div>
        <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-text-dim">
          {session.has_model ? (
            <>
              <span>{humanCount(session.hosts)} assets</span>
              <span>{humanCount(session.packets)} packets</span>
            </>
          ) : session.sources.length === 0 ? (
            <span className="italic">empty</span>
          ) : (
            <span className="italic">not read yet</span>
          )}
          <span>{humanBytes(session.bytes)}</span>
        </div>
        <div className="mt-2 flex flex-wrap gap-1.5">
          {captures > 0 && (
            <span className="chip">
              {captures} capture{captures === 1 ? '' : 's'}
            </span>
          )}
          {configs > 0 && (
            <span className="chip">
              {configs} config{configs === 1 ? '' : 's'}
            </span>
          )}
          <span className="chip">{new Date(session.updated).toLocaleString()}</span>
        </div>
      </button>
      <div className="mt-3 flex justify-end opacity-0 transition group-hover:opacity-100 focus-within:opacity-100">
        <button
          onClick={onDelete}
          className="cursor-pointer rounded px-2 py-1 text-xs text-text-dim hover:text-rose-300"
        >
          Delete
        </button>
      </div>
    </div>
  )
}

function ConfirmDelete({
  session,
  onCancel,
  onConfirm,
}: {
  session: SessionSummary
  onCancel: () => void
  onConfirm: () => void
}) {
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-ink-900/80 p-4"
      role="dialog"
      aria-modal="true"
    >
      <div className="panel w-full max-w-md rounded-xl border p-5">
        <h3 className="text-sm font-medium">Delete “{session.name}”?</h3>
        <p className="mt-2 text-sm leading-relaxed text-text-dim">
          This removes the session and the {session.sources.length} file
          {session.sources.length === 1 ? '' : 's'} stored inside it, including any capture
          recorded here. It cannot be undone.
        </p>
        <div className="mt-5 flex justify-end gap-2">
          <button className="btn-ghost" onClick={onCancel}>
            Keep it
          </button>
          <button className="btn-danger" onClick={onConfirm}>
            Delete session
          </button>
        </div>
      </div>
    </div>
  )
}

/// Says plainly what will and will not work, rather than failing later.
export function ToolWarning() {
  const tools = useStore((s) => s.tools)
  if (!tools) return null
  if (!tools.tshark) {
    return (
      <div className="mb-6 rounded-xl border border-rose-500/40 bg-rose-500/5 p-4">
        <h3 className="text-sm font-medium text-rose-200">Wireshark was not found</h3>
        <p className="mt-1.5 text-sm leading-relaxed text-text-dim">
          Wiremap reads packets with Wireshark&rsquo;s <code className="font-mono">tshark</code>,
          which gives it Wireshark&rsquo;s full protocol coverage. Install Wireshark from{' '}
          <span className="font-mono">wireshark.org/download</span> and reopen Wiremap.
        </p>
      </div>
    )
  }
  if (!tools.can_capture) {
    return (
      <div className="mb-6 rounded-xl border border-amber-500/40 bg-amber-500/5 p-4">
        <h3 className="text-sm font-medium text-amber-200">Live capture is unavailable</h3>
        <p className="mt-1.5 text-sm leading-relaxed text-text-dim">
          Capture files will work normally. {tools.capture_hint}
        </p>
      </div>
    )
  }
  return null
}

function defaultName(): string {
  return `Session ${new Date().toLocaleDateString(undefined, {
    day: 'numeric',
    month: 'short',
  })}`
}
