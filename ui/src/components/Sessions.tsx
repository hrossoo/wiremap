import { useState } from 'react'
import { humanBytes, humanCount } from '../api'
import { useStore } from '../store'
import type { SessionSummary } from '../types'

/// The start screen: pick up where you left off, or begin something new.
export function SessionList() {
  const store = useStore()
  const [name, setName] = useState('')
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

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
      </h2>

      <div className="grid gap-3 sm:grid-cols-2">
        {store.sessions.map((s) => (
          <SessionCard
            key={s.id}
            session={s}
            onOpen={() => store.openSession(s.id)}
            onDelete={() => setConfirmDelete(s.id)}
          />
        ))}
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
  onOpen,
  onDelete,
}: {
  session: SessionSummary
  onOpen: () => void
  onDelete: () => void
}) {
  const captures = session.sources.filter((s) => s.kind !== 'config').length
  const configs = session.sources.filter((s) => s.kind === 'config').length
  return (
    <div className="panel group rounded-xl border p-4 transition hover:border-line-bright">
      <button
        onClick={onOpen}
        className="w-full cursor-pointer text-left focus-visible:outline-none"
        aria-label={`Open session ${session.name}`}
      >
        <div className="flex items-start justify-between gap-2">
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
