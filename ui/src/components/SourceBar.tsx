import { useState } from 'react'
import { humanBytes, humanCount, humanDuration } from '../api'
import { useStore } from '../store'
import type { Source } from '../types'

/// What this session is built from, and the controls for adding more.
export function SourceBar() {
  const store = useStore()
  const session = store.session
  const capture = store.capture
  const capturing = capture?.running && capture.session === session?.id
  const [iface, setIface] = useState('')
  const [confirmRemove, setConfirmRemove] = useState<Source | null>(null)

  if (!session) return null
  const usable = store.interfaces.filter((i) => !i.loopback || i.name === 'lo0')
  const chosen = iface || usable.find((i) => i.description === 'Wi-Fi')?.name || usable[0]?.name || ''

  return (
    <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line bg-ink-700/60 px-4 py-2">
      <span className="text-[11px] font-semibold uppercase tracking-wide text-text-dim">Sources</span>

      {session.sources.length === 0 && !capturing && (
        <span className="text-xs text-text-dim">
          none yet — drop a capture file anywhere in this window
        </span>
      )}

      {session.sources.map((s) => (
        <SourceChip key={s.id} source={s} onRemove={() => setConfirmRemove(s)} />
      ))}

      {capturing && capture && (
        <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/50 bg-rose-500/10 px-2.5 py-0.5 text-[11px] text-rose-200">
          <span className="relative inline-flex h-2 w-2">
            <span className="absolute inline-flex h-2 w-2 animate-ping rounded-full bg-rose-400 opacity-70" />
            <span className="relative inline-flex h-2 w-2 rounded-full bg-rose-400" />
          </span>
          recording {capture.interface} · {humanCount(capture.packets)} packets ·{' '}
          {humanBytes(capture.bytes_on_disk)}
        </span>
      )}

      <div className="ml-auto flex items-center gap-2">
        {store.uploading && (
          <span className="text-[11px] text-text-dim">
            {store.uploading.name} {Math.round(store.uploading.fraction * 100)}%
          </span>
        )}
        {store.tools?.can_capture && (
          <>
            {!capturing ? (
              <>
                <label htmlFor="iface" className="sr-only">
                  Interface to capture from
                </label>
                <select
                  id="iface"
                  value={chosen}
                  onChange={(e) => setIface(e.target.value)}
                  className="cursor-pointer rounded-md border border-line bg-ink-700 px-2 py-1.5 text-xs"
                >
                  {usable.map((i) => (
                    <option key={i.name} value={i.name}>
                      {i.name}
                      {i.description ? ` — ${i.description}` : ''}
                      {i.addresses.length ? ` (${i.addresses[0]})` : ''}
                    </option>
                  ))}
                </select>
                <button
                  className="btn-primary !px-3 !py-1.5 !text-xs"
                  disabled={!chosen}
                  onClick={() => store.startCapture(chosen)}
                >
                  Capture
                </button>
              </>
            ) : (
              <button className="btn-danger !px-3 !py-1.5 !text-xs" onClick={store.stopCapture}>
                Stop capture
              </button>
            )}
          </>
        )}
        <AddFileButton />
      </div>

      {confirmRemove && (
        <RemoveSourceDialog
          source={confirmRemove}
          onCancel={() => setConfirmRemove(null)}
          onConfirm={async () => {
            await store.removeSource(confirmRemove.id)
            setConfirmRemove(null)
          }}
        />
      )}
    </div>
  )
}

function SourceChip({ source, onRemove }: { source: Source; onRemove: () => void }) {
  const kindLabel =
    source.kind === 'config' ? 'config' : source.kind === 'live-capture' ? 'recorded' : 'capture'
  const detail =
    source.kind === 'config'
      ? (source.format ?? 'not recognised')
      : [
          source.packets !== null ? `${humanCount(source.packets)} packets` : null,
          source.duration_secs ? humanDuration(source.duration_secs) : null,
          humanBytes(source.bytes_on_disk),
        ]
          .filter(Boolean)
          .join(' · ')

  return (
    <span
      className={`group inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] ${
        source.error
          ? 'border-rose-500/40 bg-rose-500/5 text-rose-200'
          : 'border-line bg-ink-700 text-text-dim'
      }`}
      title={source.error ?? source.origin ?? undefined}
    >
      <span className="font-medium text-text">{source.file}</span>
      <span className="opacity-70">
        {kindLabel} · {source.error ? 'unreadable' : detail}
      </span>
      <button
        onClick={onRemove}
        className="ml-0.5 cursor-pointer rounded px-1 opacity-0 transition
          group-hover:opacity-100 focus-visible:opacity-100 hover:text-rose-300"
        aria-label={`Remove ${source.file} from this session`}
      >
        ×
      </button>
    </span>
  )
}

function AddFileButton() {
  const upload = useStore((s) => s.uploadFiles)
  return (
    <label className="btn-ghost !px-3 !py-1.5 !text-xs">
      Add file
      <input
        type="file"
        multiple
        className="sr-only"
        accept=".pcap,.pcapng,.cap,.gz,.cfg,.conf,.txt,.xml,.rsc,.json"
        onChange={(e) => {
          const files = Array.from(e.target.files ?? [])
          if (files.length) void upload(files)
          e.target.value = ''
        }}
      />
    </label>
  )
}

function RemoveSourceDialog({
  source,
  onCancel,
  onConfirm,
}: {
  source: Source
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
        <h3 className="text-sm font-medium">Remove “{source.file}”?</h3>
        <p className="mt-2 text-sm leading-relaxed text-text-dim">
          The file is deleted from this session and the map is rebuilt without it.
          {source.kind === 'live-capture'
            ? ' This capture was recorded here, so this is the only copy.'
            : ' Your original file elsewhere on disk is untouched.'}
        </p>
        <div className="mt-5 flex justify-end gap-2">
          <button className="btn-ghost" onClick={onCancel}>
            Keep it
          </button>
          <button className="btn-danger" onClick={onConfirm}>
            Remove source
          </button>
        </div>
      </div>
    </div>
  )
}
