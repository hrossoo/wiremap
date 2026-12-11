import { useEffect, useState } from 'react'
import { hasToken, humanCount } from './api'
import { FilterBar } from './components/FilterBar'
import { Inspector } from './components/Inspector'
import { SessionList } from './components/Sessions'
import { SourceBar } from './components/SourceBar'
import { Tables } from './components/Tables'
import { Timeline } from './components/Timeline'
import { TopBar } from './components/TopBar'
import { MapCanvas } from './map/MapCanvas'
import { useStore } from './store'

export function App() {
  const store = useStore()
  const [dragOver, setDragOver] = useState(false)

  useEffect(() => {
    void store.init()
    // init runs once for the life of the window.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // The desktop shell reports drops with real paths, which skips the upload entirely.
  useEffect(() => {
    const onNativeDrop = (e: Event) => {
      const detail = (e as CustomEvent<{ paths?: string[] }>).detail
      const paths = detail?.paths ?? []
      if (paths.length) void useStore.getState().addFilesByPath(paths)
    }
    window.addEventListener('wiremap-files-dropped', onNativeDrop)
    return () => window.removeEventListener('wiremap-files-dropped', onNativeDrop)
  }, [])

  // Dropping a file anywhere in the window adds it to the open session.
  useEffect(() => {
    const onDragOver = (e: DragEvent) => {
      if (!e.dataTransfer?.types.includes('Files')) return
      e.preventDefault()
      setDragOver(true)
    }
    const onDragLeave = (e: DragEvent) => {
      if (e.relatedTarget === null) setDragOver(false)
    }
    const onDrop = (e: DragEvent) => {
      e.preventDefault()
      setDragOver(false)
      const files = Array.from(e.dataTransfer?.files ?? [])
      if (!files.length) return
      const s = useStore.getState()
      if (s.session) {
        void s.uploadFiles(files)
      } else {
        // Dropping onto the start screen makes a session for the files.
        void (async () => {
          const name = files[0].name.replace(/\.(pcap|pcapng|cap|gz)$/i, '')
          const id = await s.createSession(name || 'Dropped capture')
          await s.openSession(id)
          await useStore.getState().uploadFiles(files)
        })()
      }
    }
    window.addEventListener('dragover', onDragOver)
    window.addEventListener('dragleave', onDragLeave)
    window.addEventListener('drop', onDrop)
    return () => {
      window.removeEventListener('dragover', onDragOver)
      window.removeEventListener('dragleave', onDragLeave)
      window.removeEventListener('drop', onDrop)
    }
  }, [])

  if (!hasToken() && !store.connected) {
    return <NeedsToken />
  }

  return (
    <div className="flex h-full flex-col overflow-hidden">
      {store.error && <ErrorBanner message={store.error} onDismiss={store.dismissError} />}

      {!store.session ? (
        <main className="min-h-0 flex-1 overflow-y-auto">
          <SessionList />
        </main>
      ) : (
        <>
          <TopBar />
          <SourceBar />
          <FilterBar />
          {/* The floor under the map. Every area below and beside it may be dragged, and
              a size saved on a larger screen may be opened on a smaller one, so without
              a floor here the map can be squeezed to nothing — and a map with no room
              stops drawing itself, which is the black rectangle all over again. The
              shortfall comes out of the areas that can give way, not out of this. */}
          <div className="flex min-h-[200px] flex-1 shrink-0">
            <main className="relative min-w-[320px] flex-1">
              {store.loading ? <Building /> : <MapCanvas />}
            </main>
            {/* Each of these draws its own divider, because each of them decides for
                itself whether it is on screen at all and a divider with nothing on the
                far side of it is just a line in the way. */}
            <Inspector />
          </div>
          <Timeline />
          <Tables />
        </>
      )}

      {dragOver && <DropOverlay hasSession={!!store.session} />}
      {store.uploading && <UploadToast name={store.uploading.name} fraction={store.uploading.fraction} />}
    </div>
  )
}

/// Progress that says what is being read, rather than an unexplained spinner.
function Building() {
  const building = useStore((s) => s.building)
  return (
    <div className="flex h-full items-center justify-center p-8">
      <div className="w-full max-w-sm text-center">
        <p className="text-sm font-medium">
          {building ? `Reading ${building.source}` : 'Reading the capture'}
        </p>
        <p className="mt-1 text-xs text-text-dim">
          {building
            ? building.total
              ? `${humanCount(building.packets)} of ${humanCount(building.total)} packets`
              : `${humanCount(building.packets)} packets so far`
            : 'dissecting packets and resolving which address belongs to which device'}
        </p>
        <div className="mt-3 h-1 overflow-hidden rounded-full bg-ink-600">
          <div
            className="h-full rounded-full bg-sky-400 transition-[width] duration-300"
            style={{
              width:
                building?.total && building.total > 0
                  ? `${Math.min(100, (building.packets / building.total) * 100)}%`
                  : '35%',
            }}
          />
        </div>
      </div>
    </div>
  )
}

function DropOverlay({ hasSession }: { hasSession: boolean }) {
  return (
    <div className="pointer-events-none fixed inset-0 z-40 flex items-center justify-center bg-ink-900/70 p-8">
      <div className="rounded-2xl border-2 border-dashed border-sky-400/60 bg-ink-800/90 px-10 py-8 text-center">
        <p className="text-sm font-medium text-sky-200">Drop to add</p>
        <p className="mt-1 text-xs text-text-dim">
          {hasSession
            ? 'captures (.pcap, .pcapng) and device configuration files'
            : 'a new session will be created for these files'}
        </p>
      </div>
    </div>
  )
}

function UploadToast({ name, fraction }: { name: string; fraction: number }) {
  return (
    <div className="fixed bottom-4 right-4 z-40 w-72 rounded-lg border border-line bg-ink-800 p-3 shadow-xl">
      <p className="truncate text-xs font-medium">{name}</p>
      <div className="mt-2 h-1 overflow-hidden rounded-full bg-ink-600">
        <div className="h-full rounded-full bg-sky-400" style={{ width: `${fraction * 100}%` }} />
      </div>
      <p className="mt-1 text-[11px] text-text-dim">{Math.round(fraction * 100)}% uploaded</p>
    </div>
  )
}

function ErrorBanner({ message, onDismiss }: { message: string; onDismiss: () => void }) {
  return (
    <div
      role="alert"
      className="flex shrink-0 items-start gap-3 border-b border-rose-500/40 bg-rose-500/10 px-4 py-2.5"
    >
      <p className="min-w-0 flex-1 text-xs leading-relaxed text-rose-100">{message}</p>
      <button
        onClick={onDismiss}
        className="shrink-0 cursor-pointer rounded px-2 text-xs text-rose-200 hover:text-white"
      >
        Dismiss
      </button>
    </div>
  )
}

function NeedsToken() {
  return (
    <div className="flex h-full items-center justify-center p-8">
      <div className="max-w-md text-center">
        <h1 className="text-lg font-semibold">Wiremap needs its address</h1>
        <p className="mt-2 text-sm leading-relaxed text-text-dim">
          The engine prints a link with a one-time token when it starts. Open that link rather
          than this page on its own, so nothing else on this machine can read your captures.
        </p>
      </div>
    </div>
  )
}
