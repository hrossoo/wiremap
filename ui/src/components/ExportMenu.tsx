import { useEffect, useRef, useState } from 'react'
import { getToken } from '../api'
import {
  carveSelection,
  exportFindings,
  exportFlows,
  exportInventory,
  exportMapImage,
  exportModel,
} from '../export'
import { activeModel, useStore } from '../store'

export function ExportMenu() {
  const store = useStore()
  const model = activeModel(store)
  const [open, setOpen] = useState(false)
  const [note, setNote] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const ref = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    if (!open) return
    const onClick = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as globalThis.Node)) setOpen(false)
    }
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && setOpen(false)
    document.addEventListener('mousedown', onClick)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onClick)
      document.removeEventListener('keydown', onKey)
    }
  }, [open])

  if (!model || !store.session) return null
  const name = store.session.name
  const selected = store.selected ? model.hosts.find((h) => h.id === store.selected) : null

  const run = async (fn: () => void | Promise<void>, message: string) => {
    setBusy(true)
    setNote(null)
    try {
      await fn()
      setNote(message)
      setTimeout(() => setNote(null), 4000)
    } catch (e) {
      setNote(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
      setOpen(false)
    }
  }

  return (
    <div className="relative" ref={ref}>
      <button
        onClick={() => setOpen(!open)}
        className="btn-ghost !px-2.5 !py-1.5 !text-xs"
        aria-expanded={open}
        aria-haspopup="menu"
      >
        Export
      </button>
      {open && (
        <div
          role="menu"
          className="absolute right-0 z-50 mt-1 w-72 rounded-lg border border-line bg-ink-800 p-1 shadow-2xl"
        >
          <Item onClick={() => run(() => exportMapImage(name), 'Map saved as a picture.')}>
            Map as PNG
            <Hint>exactly as it looks now</Hint>
          </Item>
          <Separator />
          <Item onClick={() => run(() => exportInventory(model, name, false), 'Inventory saved.')}>
            Inventory as CSV
          </Item>
          <Item onClick={() => run(() => exportInventory(model, name, true), 'Internet hosts saved.')}>
            Internet hosts as CSV
          </Item>
          <Item onClick={() => run(() => exportFlows(model, name), 'Flows saved.')}>
            Flows as CSV
          </Item>
          <Item
            onClick={() => run(() => exportFindings(model, name, store.session?.sources ?? []), 'Findings saved.')}
            disabled={model.flags.length === 0}
          >
            Findings as CSV
          </Item>
          <Separator />
          <Item onClick={() => run(() => exportModel(model, name), 'Model saved as JSON.')}>
            Everything as JSON
            <Hint>no captured secret is in this file</Hint>
          </Item>
          <Separator />
          <Item
            disabled={!selected || busy}
            onClick={() =>
              run(async () => {
                if (!selected || !store.session) return
                const n = await carveSelection(
                  store.session.id,
                  name,
                  selected.ips,
                  getToken(),
                )
                setNote(`${n} packets saved as a capture file.`)
              }, 'Capture saved.')
            }
          >
            {selected ? `Carve ${selected.label}'s packets` : 'Carve a device’s packets'}
            <Hint>
              {selected
                ? 'a smaller capture file holding only this device'
                : 'select a device on the map first'}
            </Hint>
          </Item>
        </div>
      )}
      {note && (
        <div className="absolute right-0 top-full z-50 mt-1 w-64 rounded-md border border-line bg-ink-700 px-3 py-2 text-[11px] text-text-dim shadow-xl">
          {note}
        </div>
      )}
    </div>
  )
}

function Item({
  children,
  onClick,
  disabled,
}: {
  children: React.ReactNode
  onClick: () => void
  disabled?: boolean
}) {
  return (
    <button
      role="menuitem"
      onClick={onClick}
      disabled={disabled}
      className="block w-full cursor-pointer rounded px-2.5 py-2 text-left text-xs text-text
        transition hover:bg-ink-600 disabled:cursor-not-allowed disabled:text-text-dim
        disabled:hover:bg-transparent"
    >
      {children}
    </button>
  )
}

function Hint({ children }: { children: React.ReactNode }) {
  return <span className="mt-0.5 block text-[10.5px] text-text-dim">{children}</span>
}

function Separator() {
  return <div className="my-1 border-t border-line" />
}
