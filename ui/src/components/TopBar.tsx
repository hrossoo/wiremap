import { useEffect, useRef, useState } from 'react'
import { humanBytes, humanCount, humanDuration } from '../api'
import { activeModel, useStore } from '../store'
import { ExportMenu } from './ExportMenu'

export function TopBar() {
  const store = useStore()
  const model = activeModel(store)
  const session = store.session
  const [renaming, setRenaming] = useState(false)
  const [draft, setDraft] = useState('')
  const searchRef = useRef<HTMLInputElement | null>(null)

  // "/" focuses search, Escape clears the selection: the two things wanted constantly.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null
      const typing =
        target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.isContentEditable)
      if (e.key === '/' && !typing) {
        e.preventDefault()
        searchRef.current?.focus()
      } else if (e.key === 'Escape') {
        if (typing && target === searchRef.current) {
          store.setSearch('')
          searchRef.current?.blur()
        } else if (store.selected) {
          store.select(null)
        }
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [store])

  if (!session) return null

  return (
    <header className="flex shrink-0 flex-wrap items-center gap-x-4 gap-y-2 border-b border-line bg-ink-800 px-4 py-2.5">
      <button
        onClick={store.closeSession}
        className="btn-ghost !px-2.5 !py-1.5 !text-xs"
        title="Back to all sessions"
      >
        ← Sessions
      </button>

      {renaming ? (
        <input
          autoFocus
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onBlur={async () => {
            if (draft.trim() && draft !== session.name) await store.renameSession(session.id, draft.trim())
            setRenaming(false)
          }}
          onKeyDown={(e) => {
            if (e.key === 'Enter') (e.target as HTMLInputElement).blur()
            if (e.key === 'Escape') setRenaming(false)
          }}
          className="rounded border border-line bg-ink-700 px-2 py-1 text-sm font-medium"
        />
      ) : (
        <button
          onClick={() => {
            setDraft(session.name)
            setRenaming(true)
          }}
          className="cursor-pointer truncate text-sm font-medium hover:text-sky-300"
          title="Rename this session"
        >
          {session.name}
        </button>
      )}

      {model && model.stats.packets > 0 && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11.5px] text-text-dim">
          {/* Each count opens the list it counts: a number on screen that cannot be
              opened is a dead end, and these are the obvious things to click.
              Opening it clears the narrowing as well as the zone. These tiles count the
              whole capture, so landing on a list cut down by a protocol chip or a search
              shows a smaller number than the one just clicked, with the reason off the
              top of the screen. */}
          <Stat
            label="assets"
            value={humanCount(model.stats.hosts)}
            onClick={() => {
              store.setTab('inventory')
              store.clearFilters()
            }}
            title="List every device found, clearing any narrowing"
          />
          <Stat
            label="local"
            value={humanCount(model.stats.local_hosts)}
            tone="text-sky-300"
            onClick={() => {
              store.setTab('inventory')
              store.clearFilters()
            }}
            title="List the devices on this network, clearing any narrowing"
          />
          <Stat
            label="internet"
            value={humanCount(model.stats.external_hosts)}
            tone="text-violet-300"
            onClick={() => {
              store.setTab('external')
              store.clearFilters()
            }}
            title="List the hosts out on the internet, with the domain and country of each, clearing any narrowing"
          />
          <Stat
            label="flows"
            value={humanCount(model.stats.flows)}
            onClick={() => {
              store.setTab('flows')
              store.clearFilters()
            }}
            title="List every conversation, clearing any narrowing"
          />
          <Stat
            label="packets"
            value={humanCount(model.stats.packets)}
            onClick={() => {
              store.setTab('packets')
              store.selectPacket(null)
            }}
            title="Open the packet inspector"
          />
          <Stat label="data" value={humanBytes(model.stats.bytes)} />
          <Stat label="span" value={humanDuration(model.stats.duration_secs)} />
        </div>
      )}

      <div className="ml-auto flex items-center gap-2">
        <div className="relative">
          <input
            ref={searchRef}
            value={store.search}
            onChange={(e) => store.setSearch(e.target.value)}
            placeholder="Search assets…  /"
            aria-label="Search assets by name, address, MAC, vendor, role or port"
            className="w-56 rounded-md border border-line bg-ink-700 py-1.5 pl-3 pr-8 text-xs
              placeholder:text-text-dim/60"
          />
          {store.search && (
            <button
              onClick={() => store.setSearch('')}
              className="absolute right-1.5 top-1/2 -translate-y-1/2 cursor-pointer rounded px-1
                text-text-dim hover:text-text"
              aria-label="Clear search"
            >
              ×
            </button>
          )}
        </div>
        <ExportMenu />
        <button
          onClick={store.toggleInspector}
          className="btn-ghost !px-2.5 !py-1.5 !text-xs"
          title="Show or hide the detail panel"
        >
          {store.inspectorOpen ? 'Hide details' : 'Details'}
        </button>
      </div>
    </header>
  )
}

function Stat({
  label,
  value,
  tone,
  onClick,
  title,
}: {
  label: string
  value: string
  tone?: string
  onClick?: () => void
  title?: string
}) {
  const body = (
    <>
      <span className={`font-medium ${tone ?? 'text-text'}`}>{value}</span>{' '}
      <span className="text-text-dim">{label}</span>
    </>
  )
  if (!onClick) return <span className="whitespace-nowrap">{body}</span>
  return (
    <button
      onClick={onClick}
      title={title}
      className="cursor-pointer whitespace-nowrap rounded px-1 py-0.5 transition hover:bg-ink-600
        focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-sky-400"
    >
      {body}
    </button>
  )
}
