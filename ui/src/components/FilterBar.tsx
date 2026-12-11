import { useState } from 'react'
import { humanBytes, humanCount, plural } from '../api'
import { activeModel, hasFilters, hostsInZone, hostsUsingProtocol, useStore } from '../store'
import type { Model, ProtocolGroup, Zone } from '../types'

/// Protocol and zone chips: the two ways to narrow everything at once.
///
/// The engine decides what the groups are and writes the display filter for each, so
/// clicking "TLS" here and reading the packets in the inspector are the same query. The
/// view never invents a filter of its own, which is what keeps the chip's count and the
/// packet list from disagreeing.
export function FilterBar() {
  const store = useStore()
  const model = activeModel(store)
  const [showAllProtocols, setShowAllProtocols] = useState(false)
  const [showAllZones, setShowAllZones] = useState(false)
  if (!model) return null
  // A session of configuration files alone has no packets, but it does have devices and
  // zones, and the inventory can set a zone filter from a device's own row. This bar is
  // the only thing that can clear one, so bowing out here left that filter in force with
  // nothing on screen to lift it: the inventory showed part of the network and said
  // nothing about why. Now the bar stays for as long as there is anything to clear.
  const narrowed = hasFilters(store)
  if (model.stats.packets === 0 && !narrowed) return null

  const protocols = model.protocols ?? []
  const zones = model.zones ?? []
  // Nested zones are reached from their parent chip, so the bar itself stays short.
  const topZones = zones.filter((z) => !z.parent)
  const children = (id: string) => zones.filter((z) => z.parent === id)

  const PROTOCOL_CHIPS = 9
  const ZONE_CHIPS = 6
  const shownProtocols = showAllProtocols ? protocols : protocols.slice(0, PROTOCOL_CHIPS)
  const shownZones = showAllZones ? topZones : topZones.slice(0, ZONE_CHIPS)

  const openZone = store.zone ? zones.find((z) => z.id === store.zone) : null
  const inZone = openZone?.parent ? zones.find((z) => z.id === openZone.parent) : null

  return (
    <div className="flex shrink-0 flex-col gap-1.5 border-b border-line bg-ink-900/60 px-3 py-2">
      {protocols.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <Caption>Protocols</Caption>
          {shownProtocols.map((g) => (
            <ProtocolChip key={g.id} group={g} model={model} />
          ))}
          {protocols.length > PROTOCOL_CHIPS && (
            <MoreButton
              open={showAllProtocols}
              hidden={protocols.length - PROTOCOL_CHIPS}
              onClick={() => setShowAllProtocols(!showAllProtocols)}
            />
          )}
        </div>
      )}

      {topZones.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <Caption>Parts of the network</Caption>
          {shownZones.map((z) => (
            <ZoneChip key={z.id} zone={z} model={model} />
          ))}
          {topZones.length > ZONE_CHIPS && (
            <MoreButton
              open={showAllZones}
              hidden={topZones.length - ZONE_CHIPS}
              onClick={() => setShowAllZones(!showAllZones)}
            />
          )}
        </div>
      )}

      {/* Inside a region: its operators, so "United States" opens out into who is there. */}
      {openZone && children(openZone.id).length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5">
          <Caption>Inside {openZone.label}</Caption>
          {children(openZone.id).map((z) => (
            <ZoneChip key={z.id} zone={z} model={model} />
          ))}
        </div>
      )}
      {inZone && (
        <div className="flex flex-wrap items-center gap-1.5">
          <Caption>Part of</Caption>
          <ZoneChip zone={inZone} model={model} />
        </div>
      )}

      <ActiveFilters model={model} />
    </div>
  )
}

function Caption({ children }: { children: React.ReactNode }) {
  return (
    <span className="mr-0.5 shrink-0 text-[10px] font-semibold uppercase tracking-wide text-text-dim/70">
      {children}
    </span>
  )
}

function MoreButton({
  open,
  hidden,
  onClick,
}: {
  open: boolean
  hidden: number
  onClick: () => void
}) {
  return (
    <button
      onClick={onClick}
      className="cursor-pointer rounded-full px-2 py-0.5 text-[11px] text-sky-300 transition
        hover:bg-sky-400/10 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1
        focus-visible:outline-sky-400"
    >
      {open ? 'fewer' : `${hidden} more`}
    </button>
  )
}

function ProtocolChip({ group, model }: { group: ProtocolGroup; model: Model }) {
  const store = useStore()
  const on = store.protocol === group.id
  const hosts = hostsUsingProtocol(model, group.id).size
  return (
    <button
      onClick={() => {
        if (on) {
          store.setProtocol(null)
          return
        }
        store.setProtocol(group.id)
        // Choosing a protocol is nearly always a question about its packets, so the
        // packet list comes up with it rather than waiting to be found.
        store.setTab('packets')
        store.selectPacket(null)
      }}
      aria-pressed={on}
      title={`${group.note}\n${group.apps.join(', ')}\nFilter: ${group.filter}\n${plural(
        hosts,
        'device',
        'devices',
      )} took part`}
      className={`flex cursor-pointer items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11.5px]
        transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1
        focus-visible:outline-sky-400 ${
          on
            ? 'border-sky-400/70 bg-sky-400/15 text-sky-100'
            : 'border-line bg-ink-700/60 text-text-dim hover:border-line-bright hover:text-text'
        }`}
    >
      <span className="font-medium">{group.label}</span>
      {group.encrypted && (
        <span aria-hidden title="encrypted, so its contents are not readable here">
          🔒
        </span>
      )}
      <span className="tabular-nums text-text-dim">{humanBytes(group.bytes)}</span>
      <span className="tabular-nums text-text-dim/70">{humanCount(group.packets)}p</span>
    </button>
  )
}

function ZoneChip({ zone, model }: { zone: Zone; model: Model }) {
  const store = useStore()
  const on = store.zone === zone.id
  const hosts = hostsInZone(model, zone.id).size
  return (
    <button
      onClick={() => store.setZone(on ? null : zone.id)}
      aria-pressed={on}
      title={`${zone.reason}\n${plural(hosts, 'device', 'devices')}${
        zone.subnets.length ? `\n${zone.subnets.join(', ')}` : ''
      }`}
      className={`flex cursor-pointer items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11.5px]
        transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1
        focus-visible:outline-sky-400 ${
          on
            ? 'border-emerald-400/70 bg-emerald-400/15 text-emerald-100'
            : 'border-line bg-ink-700/60 text-text-dim hover:border-line-bright hover:text-text'
        }`}
    >
      <span className="font-medium">{zone.label}</span>
      <span className="rounded bg-ink-900/50 px-1 text-[10px] uppercase tracking-wide">
        {ZONE_WORDS[zone.kind] ?? zone.kind}
      </span>
      <span className="tabular-nums text-text-dim">{hosts}</span>
    </button>
  )
}

/// Plain words for each kind of zone. The engine's own names are short identifiers; these
/// are what a person reads.
const ZONE_WORDS: Record<string, string> = {
  wan: 'WAN',
  lan: 'LAN',
  soho: 'SOHO',
  guest: 'separate',
  'io-t': 'devices',
  dmz: 'DMZ',
  vpn: 'VPN',
  'link-local': 'self-assigned',
  internet: 'internet',
  region: 'location',
  multicast: 'group',
}

/// What is currently narrowing the view, in a sentence, with one control to undo it all.
function ActiveFilters({ model }: { model: Model }) {
  const store = useStore()
  if (!hasFilters(store)) return null
  const protocol = model.protocols?.find((g) => g.id === store.protocol)
  const zone = model.zones?.find((z) => z.id === store.zone)
  const parts: string[] = []
  if (store.search.trim()) parts.push(`matching “${store.search.trim()}”`)
  if (protocol) parts.push(`in ${protocol.label}`)
  if (zone) parts.push(`in ${zone.label}`)
  if (store.window) parts.push('in the chosen time window')

  return (
    <div className="flex flex-wrap items-center gap-2 text-[11px] text-text-dim">
      <span>Showing only what is {parts.join(', ')}.</span>
      {protocol && (
        <code className="rounded bg-ink-900/60 px-1.5 py-0.5 font-mono text-[10.5px] text-text-dim/90">
          {protocol.filter}
        </code>
      )}
      <button
        onClick={store.clearFilters}
        className="cursor-pointer text-sky-300 underline-offset-2 hover:underline"
      >
        Clear
      </button>
    </div>
  )
}
