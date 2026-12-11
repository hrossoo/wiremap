import { useEffect, useMemo, useState } from 'react'
import { humanBytes, humanCount, humanDuration } from '../api'
import { appColour } from '../map/draw'
import { DEVICE_LABEL } from '../map/icons'
import {
  activeModel,
  filteredHosts,
  useStore,
  zonesById,
  type Tab,
} from '../store'
import type { Flow, Host, Model } from '../types'
import { Divider } from './Divider'
import { CredentialCard, FlagCard } from './Inspector'
import { Objects } from './Objects'
import { PacketInspector } from './PacketInspector'

const TABS: { id: Tab; label: string }[] = [
  { id: 'inventory', label: 'Assets' },
  { id: 'external', label: 'Internet hosts' },
  { id: 'flows', label: 'Flows' },
  { id: 'objects', label: 'Objects' },
  { id: 'flags', label: 'Findings' },
  { id: 'credentials', label: 'Credentials' },
  { id: 'packets', label: 'Packets' },
]

export function Tables() {
  const store = useStore()
  const model = activeModel(store)
  const [open, setOpen] = useState(true)
  const [tall, setTall] = useState(false)
  const [smart, setSmart] = useState(true)

  // Opening a packet needs room: its field tree is the point of opening it, and in a
  // short panel it is a few lines of a long document.
  const packet = store.packet
  useEffect(() => {
    if (packet !== null) {
      setOpen(true)
      setTall(true)
    }
  }, [packet])

  if (!model) return null

  const counts: Record<Tab, number> = {
    inventory: model.hosts.filter((h) => !h.external).length,
    external: model.hosts.filter((h) => h.external).length,
    flows: model.flows.length,
    objects: 0,
    flags: model.flags.length,
    credentials: model.credentials.length,
    packets: 0,
  }

  // The packet inspector and the object list both want room; the others are fine short.
  // A size the person dragged to beats either, because they have said what they want and
  // having it overruled by opening a packet would feel like the window fighting back.
  const chosen = store.panes.tables
  const heightClass = chosen !== null || !open ? '' : tall ? 'h-[62vh]' : 'h-72'

  return (
    <>
      {/* Nothing to resize while the tables are closed: the row of tabs is all there is. */}
      {open && <Divider pane="tables" side="above" label="the tables" />}
      <section
        className={`flex min-h-0 shrink flex-col overflow-hidden bg-ink-800 ${
          open ? '' : 'border-t border-line'
        } ${heightClass}`}
        style={chosen !== null && open ? { height: chosen } : undefined}
      >
      <div className="flex items-center gap-1 overflow-x-auto px-2 py-1.5">
        {TABS.map((t) => (
          <button
            key={t.id}
            onClick={() => {
              store.setTab(t.id)
              setOpen(true)
            }}
            className={`cursor-pointer whitespace-nowrap rounded-md px-2.5 py-1.5 text-xs font-medium transition
              focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-sky-400 ${
                store.tab === t.id && open
                  ? 'bg-ink-600 text-text'
                  : 'text-text-dim hover:bg-ink-700 hover:text-text'
              }`}
          >
            {t.label}
            {counts[t.id] > 0 && (
              <span className="ml-1.5 text-[10.5px] text-text-dim">{humanCount(counts[t.id])}</span>
            )}
          </button>
        ))}
        <div className="ml-auto flex items-center gap-2 pr-1">
          {store.selected && (
            <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-text-dim">
              <input
                type="checkbox"
                checked={smart}
                onChange={(e) => setSmart(e.target.checked)}
                className="cursor-pointer accent-sky-500"
              />
              Only the selection
            </label>
          )}
          {open && (
            <button
              onClick={() => setTall(!tall)}
              className="cursor-pointer rounded px-2 py-1 text-xs text-text-dim hover:text-text"
              title={tall ? 'Give the map its room back' : 'Give this panel most of the window'}
            >
              {tall ? 'Shorter' : 'Taller'}
            </button>
          )}
          <button
            onClick={() => setOpen(!open)}
            className="cursor-pointer rounded px-2 py-1 text-xs text-text-dim hover:text-text"
          >
            {open ? 'Hide ▾' : 'Show ▴'}
          </button>
        </div>
      </div>

      {open && (
        // The packet inspector and the object list scroll their own panes, so the shell
        // must not scroll as well or the two fight each other.
        <div
          className={`min-h-0 flex-1 ${
            store.tab === 'packets' || store.tab === 'objects' ? 'overflow-hidden' : 'overflow-auto'
          }`}
        >
          {store.tab === 'inventory' && <HostTable model={model} external={false} smart={smart} />}
          {store.tab === 'external' && <HostTable model={model} external smart={smart} />}
          {store.tab === 'flows' && <FlowTable model={model} smart={smart} />}
          {store.tab === 'objects' && <Objects />}
          {store.tab === 'flags' && <FlagList model={model} smart={smart} />}
          {store.tab === 'credentials' && <CredentialList model={model} />}
          {store.tab === 'packets' && <PacketInspector />}
        </div>
      )}
      </section>
    </>
  )
}

/// How many rows are put in the page at once. Sorting and searching still run over
/// everything; only the drawing is limited, because a browser cannot lay out tens of
/// thousands of rows without locking up.
const PAGE = 400

type SortDir = 'asc' | 'desc'

function useSort<T>(rows: T[], initial: keyof T & string, dir: SortDir = 'desc') {
  const [key, setKey] = useState<string>(initial)
  const [direction, setDirection] = useState<SortDir>(dir)
  const sorted = useMemo(() => {
    const out = [...rows]
    out.sort((a, b) => {
      const av = (a as Record<string, unknown>)[key]
      const bv = (b as Record<string, unknown>)[key]
      let cmp: number
      if (typeof av === 'number' && typeof bv === 'number') cmp = av - bv
      else cmp = String(av ?? '').localeCompare(String(bv ?? ''), undefined, { numeric: true })
      return direction === 'asc' ? cmp : -cmp
    })
    return out
  }, [rows, key, direction])

  const onSort = (k: string) => {
    if (k === key) setDirection(direction === 'asc' ? 'desc' : 'asc')
    else {
      setKey(k)
      setDirection('desc')
    }
  }
  return { sorted, key, direction, onSort }
}

/// Says plainly that the table is showing part of the data, with a way to see more.
function MoreRows({
  shown,
  total,
  onMore,
}: {
  shown: number
  total: number
  onMore: () => void
}) {
  if (shown >= total) return null
  return (
    <div className="flex items-center gap-3 border-t border-line bg-ink-800/60 px-3 py-2 text-[11.5px] text-text-dim">
      <span>
        Showing {shown.toLocaleString()} of {total.toLocaleString()} rows, largest first.
      </span>
      <button onClick={onMore} className="cursor-pointer text-sky-300 hover:underline">
        Show {Math.min(PAGE, total - shown).toLocaleString()} more
      </button>
    </div>
  )
}

function Th({
  children,
  sortKey,
  state,
}: {
  children: React.ReactNode
  sortKey: string
  state: { key: string; direction: SortDir; onSort: (k: string) => void }
}) {
  const active = state.key === sortKey
  return (
    <th
      className="th"
      onClick={() => state.onSort(sortKey)}
      aria-sort={active ? (state.direction === 'asc' ? 'ascending' : 'descending') : 'none'}
    >
      {children}
      <span className={`ml-1 ${active ? 'text-sky-300' : 'opacity-0'}`}>
        {state.direction === 'asc' ? '▲' : '▼'}
      </span>
    </th>
  )
}

function HostTable({
  model,
  external,
  smart,
}: {
  model: Model
  external: boolean
  smart: boolean
}) {
  const store = useStore()
  // The same filter set the map uses, so the table and the picture never disagree about
  // which devices are in view.
  const matches = useMemo(
    () =>
      filteredHosts(model, {
        search: store.search,
        protocol: store.protocol,
        zone: store.zone,
      }),
    [model, store.search, store.protocol, store.zone],
  )
  const zones = useMemo(() => zonesById(model), [model])
  const rows = useMemo(() => {
    let hosts = model.hosts.filter((h) => h.external === external)
    if (matches) hosts = hosts.filter((h) => matches.has(h.id))
    if (smart && store.selected) {
      const connected = new Set<string>([store.selected])
      for (const l of model.links) {
        if (l.a === store.selected) connected.add(l.b)
        if (l.b === store.selected) connected.add(l.a)
      }
      hosts = hosts.filter((h) => connected.has(h.id))
    }
    return hosts.map((h) => ({
      ...h,
      addresses: h.ips.join(', '),
      name: h.names[0]?.name ?? '',
      roleText: h.roles.join(' '),
      ports: h.listening_ports.join(' '),
      kind: DEVICE_LABEL[h.device_type],
      country: h.place?.country ?? '',
      network: h.place?.organisation ?? '',
      domainName: h.domain ?? '',
      where: (h.zone ? zones.get(h.zone)?.label : '') ?? '',
      whereWhy: (h.zone ? zones.get(h.zone)?.reason : '') ?? '',
    }))
  }, [model, external, matches, smart, store.selected, zones])
  const sort = useSort(rows, 'bytes')
  const [limit, setLimit] = useState(PAGE)
  useEffect(
    () => setLimit(PAGE),
    [external, store.search, store.selected, smart, store.protocol, store.zone],
  )
  const visible = sort.sorted.slice(0, limit)

  if (rows.length === 0) {
    return (
      <TableEmpty>
        No {external ? 'internet hosts' : 'devices'} are left once the filters above are applied.
        Clear the protocol, the part of the network or the search to see the rest.
      </TableEmpty>
    )
  }

  return (
    <>
    <table className="w-full border-collapse text-text">
      <thead>
        <tr>
          <Th sortKey="label" state={sort}>
            Device
          </Th>
          {!external && (
            <Th sortKey="kind" state={sort}>
              Kind
            </Th>
          )}
          <Th sortKey="addresses" state={sort}>
            Address
          </Th>
          {external && (
            <Th sortKey="domainName" state={sort}>
              Domain
            </Th>
          )}
          {!external && (
            <Th sortKey="mac" state={sort}>
              MAC
            </Th>
          )}
          {!external && (
            <Th sortKey="vendor" state={sort}>
              Vendor
            </Th>
          )}
          <Th sortKey="roleText" state={sort}>
            Roles
          </Th>
          <Th sortKey="ports" state={sort}>
            Answering on
          </Th>
          <Th sortKey="where" state={sort}>
            Part of
          </Th>
          <Th sortKey="packets" state={sort}>
            Packets
          </Th>
          <Th sortKey="bytes" state={sort}>
            Data
          </Th>
          {external && (
            <Th sortKey="country" state={sort}>
              Country
            </Th>
          )}
          {external && (
            <Th sortKey="network" state={sort}>
              Network
            </Th>
          )}
          {external && (
            <Th sortKey="hops" state={sort}>
              Hops
            </Th>
          )}
        </tr>
      </thead>
      <tbody>
        {visible.map((h) => (
          <tr
            key={h.id}
            className={`row-hover ${store.selected === h.id ? 'bg-sky-400/10' : ''}`}
            onClick={() => store.select(h.id)}
          >
            <td className="td font-medium">{h.label}</td>
            {!external && (
              <td className="td text-text-dim" title={h.device_type_reason ?? undefined}>
                {h.kind}
              </td>
            )}
            <td className="td font-mono text-[11.5px] text-text-dim">{h.addresses || '—'}</td>
            {external && (
              <td className="td text-text-dim" title="The domain this address answers for">
                {h.domainName || '—'}
              </td>
            )}
            {!external && <td className="td font-mono text-[11.5px] text-text-dim">{h.mac ?? '—'}</td>}
            {!external && <td className="td text-text-dim">{h.vendor ?? '—'}</td>}
            <td className="td">
              <span className="flex flex-wrap gap-1">
                {h.roles.map((r) => (
                  <span key={r} className="chip !py-0">
                    {r.replace('-', ' ')}
                  </span>
                ))}
              </span>
            </td>
            <td className="td font-mono text-[11.5px] text-text-dim">{h.ports || '—'}</td>
            <td className="td text-text-dim" title={h.whereWhy || undefined}>
              {h.where ? (
                <button
                  className="cursor-pointer hover:text-text hover:underline"
                  onClick={(e) => {
                    e.stopPropagation()
                    store.setZone(h.zone ?? null)
                  }}
                >
                  {h.where}
                </button>
              ) : (
                '—'
              )}
            </td>
            <td className="td text-right tabular-nums text-text-dim">{humanCount(h.packets)}</td>
            <td className="td text-right tabular-nums">{humanBytes(h.bytes)}</td>
            {external && <td className="td text-text-dim">{h.country || '—'}</td>}
            {external && (
              <td className="td max-w-xs truncate text-text-dim">{h.network || '—'}</td>
            )}
            {external && (
              <td className="td text-right tabular-nums text-text-dim">{h.hops ?? '—'}</td>
            )}
          </tr>
        ))}
      </tbody>
    </table>
    <MoreRows shown={visible.length} total={rows.length} onMore={() => setLimit(limit + PAGE)} />
    </>
  )
}

function FlowTable({ model, smart }: { model: Model; smart: boolean }) {
  const store = useStore()
  const label = (id: string) => model.hosts.find((h) => h.id === id)?.label ?? id
  const inProtocol = useMemo(
    () =>
      store.protocol
        ? new Set(model.protocols?.find((g) => g.id === store.protocol)?.apps ?? [])
        : null,
    [model, store.protocol],
  )
  const zoneHosts = useMemo(
    () => (store.zone ? filteredHosts(model, { zone: store.zone }) : null),
    [model, store.zone],
  )
  const rows = useMemo(() => {
    let flows: Flow[] = model.flows
    if (inProtocol) flows = flows.filter((f) => inProtocol.has(f.app))
    if (zoneHosts) flows = flows.filter((f) => zoneHosts.has(f.a) || zoneHosts.has(f.b))
    if (smart && store.selected) {
      flows = flows.filter((f) => f.a === store.selected || f.b === store.selected)
    }
    if (store.window) {
      const [lo, hi] = store.window
      const bucket = model.timeline.bucket_secs
      const from = model.timeline.start + lo * bucket
      const to = model.timeline.start + (hi + 1) * bucket
      flows = flows.filter((f) => f.last_seen >= from && f.first_seen <= to)
    }
    return flows.map((f) => ({
      ...f,
      fromLabel: label(f.a),
      toLabel: label(f.b),
      total: f.bytes_ab + f.bytes_ba,
      ports: `${f.a_port ?? ''}→${f.b_port ?? ''}`,
      state: !f.syn ? '' : f.reset && !f.syn_ack ? 'refused' : f.syn_ack ? 'open' : 'no answer',
    }))
  }, [model, smart, store.selected, store.window, inProtocol, zoneHosts])
  const sort = useSort(rows, 'total')
  const [limit, setLimit] = useState(PAGE)
  useEffect(
    () => setLimit(PAGE),
    [smart, store.selected, store.window, store.protocol, store.zone],
  )
  const visible = sort.sorted.slice(0, limit)

  if (rows.length === 0) return <TableEmpty>No conversations in this selection.</TableEmpty>

  return (
    <>
    {model.truncated && model.truncated.flows_shown < model.truncated.flows_total && (
      <p className="border-b border-line bg-ink-700/40 px-3 py-2 text-[11.5px] text-text-dim">
        This capture holds {model.truncated.flows_total.toLocaleString()} conversations. The{' '}
        {model.truncated.flows_shown.toLocaleString()} largest were loaded; the rest are counted
        in the totals but not listed here.
      </p>
    )}
    <table className="w-full border-collapse">
      <thead>
        <tr>
          <Th sortKey="app" state={sort}>
            Protocol
          </Th>
          <Th sortKey="fromLabel" state={sort}>
            From
          </Th>
          <Th sortKey="toLabel" state={sort}>
            To
          </Th>
          <Th sortKey="ports" state={sort}>
            Ports
          </Th>
          <Th sortKey="state" state={sort}>
            State
          </Th>
          <Th sortKey="total" state={sort}>
            Data
          </Th>
          <Th sortKey="retransmissions" state={sort}>
            Retrans
          </Th>
          <Th sortKey="first_seen" state={sort}>
            Started
          </Th>
        </tr>
      </thead>
      <tbody>
        {visible.map((f) => (
          <tr key={f.id} className="row-hover" onClick={() => store.select(f.a)}>
            <td className="td">
              <span className="inline-flex items-center gap-1.5">
                <span
                  className="inline-block h-1.5 w-1.5 rounded-full"
                  style={{ background: appColour(f.app) }}
                />
                {f.app}
              </span>
            </td>
            <td className="td">{f.fromLabel}</td>
            <td className="td">{f.toLabel}</td>
            <td className="td font-mono text-[11.5px] text-text-dim">
              {f.a_port ?? '—'} → {f.b_port ?? '—'}
            </td>
            <td
              className={`td ${
                f.state === 'refused'
                  ? 'text-rose-300'
                  : f.state === 'no answer'
                    ? 'text-amber-300'
                    : 'text-text-dim'
              }`}
            >
              {f.state || '—'}
            </td>
            <td className="td text-right tabular-nums">{humanBytes(f.total)}</td>
            <td className="td text-right tabular-nums text-text-dim">
              {f.retransmissions || '—'}
            </td>
            <td className="td text-right tabular-nums text-text-dim">
              {humanDuration(f.first_seen - model.start)}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
    <MoreRows shown={visible.length} total={rows.length} onMore={() => setLimit(limit + PAGE)} />
    </>
  )
}

function FlagList({ model, smart }: { model: Model; smart: boolean }) {
  const store = useStore()
  const flags = useMemo(() => {
    if (smart && store.selected) return model.flags.filter((f) => f.hosts.includes(store.selected!))
    return model.flags
  }, [model, smart, store.selected])

  if (flags.length === 0) {
    return (
      <TableEmpty>
        Nothing was flagged{smart && store.selected ? ' for this device' : ''}. That is a result,
        not a gap: the rules that ran found no address conflicts, no second DHCP server, no
        cleartext credentials and no default SNMP community.
      </TableEmpty>
    )
  }
  return (
    <div className="grid gap-2 p-3 sm:grid-cols-2 xl:grid-cols-3">
      {flags.map((f) => (
        <button
          key={f.id}
          className="cursor-pointer text-left"
          onClick={() => f.hosts[0] && store.select(f.hosts[0])}
        >
          <FlagCard flag={f} />
        </button>
      ))}
    </div>
  )
}

function CredentialList({ model }: { model: Model }) {
  if (model.credentials.length === 0) {
    return (
      <TableEmpty>
        No credentials were sent in the clear in this capture. Encrypted logins are invisible
        here by design, so this says nothing about passwords inside TLS or SSH.
      </TableEmpty>
    )
  }
  return (
    <div className="grid gap-2 p-3 sm:grid-cols-2 xl:grid-cols-3">
      {model.credentials.map((c) => (
        <CredentialCard key={c.id} cred={c} model={model} />
      ))}
    </div>
  )
}

function TableEmpty({ children }: { children: React.ReactNode }) {
  return (
    <p className="max-w-2xl p-4 text-xs leading-relaxed text-text-dim">{children}</p>
  )
}

export type { Host }
